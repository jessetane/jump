import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { PassThrough, Readable } from 'node:stream'
import { fileURLToPath } from 'node:url'
import zlib from 'node:zlib'
import { VIRTUAL_UPSTREAM_IP, useServer, baseUrl, testDbPath, createTestSession, withUpstream, withDnsTest, withEnv, withMockFetch, mcp, req, db, providers, proxy, upstream, netMod, utilMod } from './helpers.js'

useServer()

test('provider URL allowlists, target resolution, path traversal, and SSRF IP/hostname blocklist', async () => {
	assert.equal(providers.google.isAllowedUrl('https://www.googleapis.com/drive/v3/files').allowed, true)
	assert.equal(providers.google.isAllowedUrl('https://sheets.googleapis.com:443/v4/spreadsheets/1').allowed, true)
	assert.equal(providers.google.isAllowedUrl('https://sheets.googleapis.com:8443/v4/spreadsheets/1').allowed, false)
	assert.equal(providers.google.isAllowedUrl('http://www.googleapis.com/drive/v3/files').allowed, false)
	assert.equal(providers.google.isAllowedUrl('https://evilgoogleapis.com/x').allowed, false)
	assert.equal(providers.google.isAllowedUrl('https://user:pass@www.googleapis.com/drive/v3/files').allowed, false)
	assert.equal(providers.github.isAllowedUrl('https://api.github.com/repos/acme/app').allowed, true)
	assert.equal(providers.github.isAllowedUrl('https://api.github.com:8443/user').allowed, false)
	assert.equal(providers.github.isAllowedUrl('https://evil.com/repos').allowed, false)
	const customProv = providers.createProvider({ id: 'scoped_prov', baseUrl: 'https://api.custom.dev/v2/tenant-a' })
	assert.equal(customProv.isAllowedUrl('https://api.custom.dev/v2/tenant-a/items').allowed, true)
	assert.equal(customProv.isAllowedUrl('https://api.custom.dev/v2/tenant-a/%2e%2e/tenant-b').allowed, false)
	assert.equal(customProv.isAllowedUrl('https://api.custom.dev/v2/tenant-a/..;/tenant-b').allowed, false, 'Matrix-param ..; traversal must not escape baseUrl prefix')
	assert.equal(customProv.isAllowedUrl('https://api.custom.dev/v2/tenant-a/%2e%2e%3bfoo=1/tenant-b').allowed, false)
	assert.equal(customProv.isAllowedUrl('https://api.custom.dev/v2/tenant-a\\..\\tenant-b').allowed, false)
	assert.equal(netMod.hasPathTraversal('/v1/public/%252e%252e/admin'), true)
	assert.equal(netMod.hasPathTraversal('/v1/public%5cadmin'), true)
	assert.equal(netMod.hasPathTraversal('/v1/items;v=2'), false)
	assert.equal(netMod.hasPathTraversal('/v1/foo..bar/items'), false)
	assert.equal(netMod.hasPathTraversal('/storage/v1/b/my-bucket/o/folder%2Ffile.pdf'), false)
	assert.equal(netMod.resolveTargetUrl('https:/api.example.com/v1/items'), 'https://api.example.com/v1/items')
	assert.equal(netMod.resolveTargetUrl('HTTPS:/api.example.com/v1/items'), 'https://api.example.com/v1/items')
	assert.equal(netMod.resolveTargetUrl('HTTPS://www.googleapis.com/drive/v3/files', 'https://www.googleapis.com'), 'HTTPS://www.googleapis.com/drive/v3/files')
	assert.equal(netMod.resolveTargetUrl('ftp://evil.com/file', 'https://api.example.com'), 'ftp://evil.com/file')
	assert.equal(providers.google.normalizeTargetUrl('HTTPS://www.googleapis.com/drive/v3/files'), 'HTTPS://www.googleapis.com/drive/v3/files')
	assert.equal(providers.google.isAllowedUrl('HTTP://www.googleapis.com/drive/v3/files').allowed, false)
	assert.equal(netMod.resolveTargetUrl('/v1/items', 'https://api.example.com/base/'), 'https://api.example.com/base/v1/items')
	await assert.rejects(() => upstream.sendUpstreamHop('ftp://8.8.8.8/file', { method: 'GET', headers: {}, timeoutMs: 1000 }), err => err.status === 400)
	await assert.rejects(() => upstream.sendUpstreamHop('http://8.8.8.8/file', { method: 'GET', headers: {}, timeoutMs: 1000 }), err => err.status === 400)
	for (const blocked of [
		'https://user:pass@fcc.gov/api',
		'http://fcc.gov/api',
		'https://localhost',
		'https://localhost.',
		'https://localhost..',
		'https://metadata.google.internal',
		'https://127.0.0.1',
		'https://169.254.169.254',
		'https://10.0.0.1',
		'https://192.168.1.1',
		'https://172.16.0.5',
		'https://100.64.0.1',
		'https://192.0.2.1',
		'https://[::ffff:127.0.0.1]',
		'https://[::ffff:1.1.1.1]',
		'https://[fc0::1]',
		'https://[fd1::1]',
		'https://[fe80::1]',
		'https://[64:ff9b::a9fe:a9fe]',
		'https://[2002:a9fe:a9fe::]'
	]) {
		assert.equal(netMod.validateBaseUrl(blocked), null, `Must block unsafe baseUrl: ${blocked}`)
	}
	for (const allowed of ['https://fcc.gov/api/v1/', 'https://1.1.1.1', 'https://100.128.0.1', 'https://[2606:4700:4700::1111]']) {
		assert.ok(netMod.validateBaseUrl(allowed), `Must allow public baseUrl: ${allowed}`)
	}
})

test('socket-pinned single-lookup DNS resolution blocks private answers and defeats DNS rebinding', async () => {
	const tlsReceived = []
	let loopbackTrapHits = 0
	let tlsPort = 0
	const dnsFixtures = {
		'loopback-v4.example.test': [{ address: '127.0.0.1', family: 4 }],
		'loopback-v6.example.test': [{ address: '::1', family: 6 }],
		'rfc1918.example.test': [{ address: '10.0.0.5', family: 4 }],
		'rfc6598.example.test': [{ address: '100.64.1.20', family: 4 }],
		'nat64.example.test': [{ address: '64:ff9b::a9fe:a9fe', family: 6 }],
		'ula.example.test': [{ address: 'fd00:ec2::254', family: 6 }],
		'mixed.example.test': [{ address: VIRTUAL_UPSTREAM_IP, family: 4 }, { address: '192.168.1.10', family: 4 }],
		'public.example.test': [{ address: VIRTUAL_UPSTREAM_IP, family: 4 }]
	}
	const lookupCounts = new Map()
	const dialedIps = []
	let rebindAttempt = 0
	await withUpstream({ host: 'public.example.test' }, (upReq, res) => {
		tlsReceived.push({ sni: upReq.socket.servername, host: upReq.headers.host, url: upReq.url })
		if (upReq.url === '/bounce-to-cgnat') {
			res.writeHead(302, { location: `https://rfc6598.example.test:${tlsPort}/internal` })
			res.end()
			return
		}
		if (upReq.url === '/v1/first') res.setHeader('connection', 'close')
		res.writeHead(200, { 'content-type': 'application/json' })
		res.end(JSON.stringify({ ok: true, sni: upReq.socket.servername, host: upReq.headers.host, te: upReq.headers['transfer-encoding'] || null }))
	}, async ({ port }) => {
		tlsPort = port
		await withUpstream({ host: 'trap.example.test' }, (upReq, res) => {
			loopbackTrapHits++
			res.writeHead(200, { 'content-type': 'application/json' })
			res.end(JSON.stringify({ leaked: true }))
		}, async () => {
			await withDnsTest({
				lookup: async (host, opts, orig) => {
					lookupCounts.set(host, (lookupCounts.get(host) || 0) + 1)
					if (host === 'rebind.example.test') {
						rebindAttempt++
						return rebindAttempt === 1 ? [{ address: VIRTUAL_UPSTREAM_IP, family: 4 }] : [{ address: '127.0.0.1', family: 4 }]
					}
					if (Object.hasOwn(dnsFixtures, host)) return dnsFixtures[host]
					return orig(host, opts)
				},
				onDial: ip => dialedIps.push(ip)
			}, async () => {
				const { user, session } = createTestSession({ account: 'dns-ssrf@example.com', capabilities: ['admin'], withApp: false })
				for (const [idx, host] of Object.keys(dnsFixtures).filter(h => h !== 'public.example.test').entries()) {
					const provider = `ssrf_${idx}`
					const app = db.apps.create({ userId: user.id, provider, type: 'static', baseUrl: `https://${host}:${tlsPort}`, credentials: { headers: { authorization: 'Bearer sk' } } })
					db.links.create({ sessionId: session.id, appId: app.id })
					assert.equal((await mcp(session.token, `${provider}_http`, { url: '/v1/data' })).isError, true)
					assert.equal((await req('GET', `/api/${provider}/v1/data`, { token: session.token })).status, 403)
				}
				assert.deepEqual(dialedIps, [], 'No TCP socket may dial on blocked DNS answers')
				assert.deepEqual(tlsReceived, [])
				const pubApp = db.apps.create({ userId: user.id, provider: 'ssrf_pub', type: 'static', baseUrl: `https://public.example.test:${tlsPort}`, credentials: { headers: { authorization: 'Bearer sk_pub' } } })
				db.links.create({ sessionId: session.id, appId: pubApp.id })
				lookupCounts.clear()
				const okPubRes = await mcp(session.token, 'ssrf_pub_http', { url: '/v1/ok', headers: { host: 'evil.com', 'transfer-encoding': 'chunked' } })
				assert.equal(okPubRes.isError, undefined)
				assert.deepEqual(JSON.parse(okPubRes.content[0].text), { ok: true, sni: 'public.example.test', host: `public.example.test:${tlsPort}`, te: null })
				assert.equal(lookupCounts.get('public.example.test'), 1)
				assert.equal((await mcp(session.token, 'ssrf_pub_http', { url: '/bounce-to-cgnat' })).isError, true)
				const ip4App = db.apps.create({ userId: user.id, provider: 'ssrf_ip4', type: 'static', baseUrl: `https://${VIRTUAL_UPSTREAM_IP}:${tlsPort}`, credentials: { headers: { authorization: 'Bearer sk_ip4' } } })
				db.links.create({ sessionId: session.id, appId: ip4App.id })
				dialedIps.length = 0
				assert.equal((await mcp(session.token, 'ssrf_ip4_http', { url: '/v1/ip4' })).isError, undefined)
				assert.deepEqual(dialedIps, [VIRTUAL_UPSTREAM_IP])
				const rebindApp = db.apps.create({ userId: user.id, provider: 'ssrf_rebind', type: 'static', baseUrl: `https://rebind.example.test:${tlsPort}`, credentials: { headers: { authorization: 'Bearer sk_rebind' } } })
				db.links.create({ sessionId: session.id, appId: rebindApp.id })
				dialedIps.length = 0
				assert.equal((await mcp(session.token, 'ssrf_rebind_http', { url: '/v1/first' })).isError, undefined)
				assert.equal(lookupCounts.get('rebind.example.test'), 1, 'Exact 1 lookup on first request prevents 2nd-lookup TOCTOU')
				assert.equal((await mcp(session.token, 'ssrf_rebind_http', { url: '/v1/second' })).isError, true)
				assert.equal(loopbackTrapHits, 0)
			})
		})
	})
})

test('upstream redirects validate targets, strip headers/query secrets cross-origin and on bounce-back, and downgrade 303', async () => {
	const cdnReceived = []
	let apiPort = 0
	const qSecret = 'SUPER_SECRET_QUERY_KEY_998877'
	await withUpstream({ host: 'cdn.example.test' }, async (upReq, res) => {
		const chunks = []
		for await (const c of upReq) chunks.push(c)
		cdnReceived.push({ method: upReq.method, url: upReq.url, headers: upReq.headers, body: Buffer.concat(chunks).toString('utf8') })
		if (upReq.url === '/bounce-to-api') {
			res.writeHead(302, { location: `https://api.example.test:${apiPort}/echo-auth` })
			res.end()
			return
		}
		if (upReq.url === '/bounce-to-qauth') {
			res.writeHead(302, { location: `https://api.example.test:${apiPort}/qauth/dest?page=9` })
			res.end()
			return
		}
		res.writeHead(200, { 'content-type': 'application/octet-stream' })
		res.end(Buffer.from('archive-bytes'))
	}, async ({ url: cdnUrl }) => {
		await withUpstream({ host: 'api.example.test' }, async (upReq, res) => {
			if (upReq.url === '/repos/acme/tarball') {
				res.writeHead(302, { location: `${cdnUrl}/dl/tarball.gz?sig=1` })
				res.end()
				return
			}
			if (upReq.url === '/bounce-back-auth') {
				res.writeHead(302, { location: `${cdnUrl}/bounce-to-api` })
				res.end()
				return
			}
			if (upReq.url === '/echo-auth') {
				res.writeHead(200, { 'content-type': 'application/json' })
				res.end(JSON.stringify({ auth: upReq.headers.authorization || null, cookie: upReq.headers.cookie || null }))
				return
			}
			if (upReq.url === '/public/bounce-admin') {
				res.writeHead(302, { location: '/admin/secrets' })
				res.end()
				return
			}
			if (upReq.url === '/admin/secrets') {
				res.writeHead(200)
				res.end('secret')
				return
			}
			if (upReq.url === '/post-303') {
				res.writeHead(303, { location: `${cdnUrl}/after-post` })
				res.end()
				return
			}
			if (upReq.url === '/post-302') {
				res.writeHead(302, { location: `${cdnUrl}/after-post-302` })
				res.end()
				return
			}
			if (upReq.url === '/post-307') {
				res.writeHead(307, { location: '/guarded' })
				res.end()
				return
			}
			if (upReq.url === '/post-308-cdn') {
				res.writeHead(308, { location: `${cdnUrl}/after-post-308` })
				res.end()
				return
			}
			if (upReq.url === '/guarded') {
				const chunks = []
				for await (const c of upReq) chunks.push(c)
				res.writeHead(200, { 'content-type': 'application/json' })
				res.end(JSON.stringify({ method: upReq.method, body: Buffer.concat(chunks).toString('utf8') }))
				return
			}
			if (upReq.url === '/ssrf-meta') {
				res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' })
				res.end()
				return
			}
			if (upReq.url === '/userinfo-hop') {
				res.writeHead(302, { location: `https://user:secret@${new URL(cdnUrl).host}/after` })
				res.end()
				return
			}
			if (upReq.url === '/loop') {
				res.writeHead(302, { location: '/loop' })
				res.end()
				return
			}
			if (upReq.url.startsWith('/qauth/start')) {
				res.writeHead(302, { location: '/qauth/dest?page=2' })
				res.end()
				return
			}
			if (upReq.url.startsWith('/qauth/bounce')) {
				res.writeHead(302, { location: `${cdnUrl}/bounce-to-qauth` })
				res.end()
				return
			}
			if (upReq.url.startsWith('/qauth/cdn')) {
				res.writeHead(302, { location: `${cdnUrl}/cdn?ApiKey=override&asset=1` })
				res.end()
				return
			}
			if (upReq.url.startsWith('/qauth/raw-rel')) {
				res.writeHead(302, { location: `/v2/next?apikey=${qSecret}&ok=1#sec` })
				res.end()
				return
			}
			if (upReq.url.startsWith('/qauth/raw-abs')) {
				res.writeHead(302, { location: `https://other.example.test/next?ApiKey=${qSecret}&ok=1#frag` })
				res.end()
				return
			}
			if (upReq.url.startsWith('/qauth/raw-proto')) {
				res.writeHead(302, { location: `//other.example.test/next?apikey=${qSecret}&ok=1#frag` })
				res.end()
				return
			}
			if (upReq.url.startsWith('/qauth/raw-clean')) {
				res.writeHead(302, { location: '/v2/keep?safe=1#h' })
				res.end()
				return
			}
			if (upReq.url.startsWith('/qauth/raw-bad-loc')) {
				res.writeHead(302, { location: `http://[::1:bad/?ApiKey=${qSecret}` })
				res.end()
				return
			}
			if (upReq.url.startsWith('/qauth/dest')) {
				res.writeHead(200, { 'content-type': 'application/json' })
				res.end(JSON.stringify({ url: upReq.url }))
				return
			}
			res.writeHead(404)
			res.end()
		}, async ({ url: apiUrl, port }) => {
			apiPort = port
			const { user, session } = createTestSession({ account: 'redirects@example.com', capabilities: ['admin'], withApp: false })
			const ghApp = db.apps.create({
				userId: user.id,
				provider: 'github',
				type: 'static',
				baseUrl: apiUrl,
				credentials: { headers: { authorization: 'Bearer ghp_secret', 'x-tenant': 'acme', cookie: 'sid=gh_cookie_secret' } }
			})
			db.links.create({
				sessionId: session.id,
				appId: ghApp.id,
				policy: [
					{ action: 'deny', path: '/admin/**' },
					{ action: 'deny', methods: ['POST'], path: '/guarded', body: { forbidden: true } },
					{ action: 'allow', path: '/**' }
				]
			})
			const qApp = db.apps.create({
				userId: user.id,
				provider: 'namecheap',
				type: 'static',
				baseUrl: apiUrl,
				credentials: { query: { ApiKey: qSecret } }
			})
			db.links.create({ sessionId: session.id, appId: qApp.id, policy: [{ action: 'allow', path: '/qauth/**' }] })
			const okDl = await mcp(session.token, 'github_http', { url: '/repos/acme/tarball' })
			assert.equal(Buffer.from(JSON.parse(okDl.content[0].text).data, 'base64').toString('utf8'), 'archive-bytes')
			assert.equal(cdnReceived[0].headers.authorization, undefined)
			assert.equal(cdnReceived[0].headers['x-tenant'], undefined)
			assert.equal(cdnReceived[0].headers.cookie, undefined)
			const httpRedirect = await req('GET', '/api/github/repos/acme/tarball', { token: session.token, redirect: 'manual' })
			assert.equal(httpRedirect.status, 302)
			assert.equal((await mcp(session.token, 'github_http', { url: '/public/bounce-admin' })).isError, true, 'Same-origin redirect re-checks policy')
			const bounceBack = JSON.parse((await mcp(session.token, 'github_http', { url: '/bounce-back-auth' })).content[0].text)
			assert.equal(bounceBack.auth, null, 'Off-origin then back-origin redirect must not re-attach auth')
			assert.equal(bounceBack.cookie, null, 'Off-origin then back-origin redirect must not re-attach cookie')
			cdnReceived.length = 0
			assert.equal((await mcp(session.token, 'github_http', { url: '/post-303', method: 'POST', body: { a: 1 } })).isError, undefined)
			assert.equal(cdnReceived[0].method, 'GET')
			assert.equal(cdnReceived[0].headers['content-type'], undefined)
			assert.equal(cdnReceived[0].body, '')
			cdnReceived.length = 0
			assert.equal((await mcp(session.token, 'github_http', { url: '/post-302', method: 'POST', body: { a: 1 } })).isError, undefined)
			assert.equal(cdnReceived[0].method, 'GET')
			assert.equal(cdnReceived[0].headers['content-type'], undefined)
			assert.equal(cdnReceived[0].body, '')
			const ok307 = await mcp(session.token, 'github_http', { url: '/post-307', method: 'POST', body: { forbidden: false } })
			assert.equal(ok307.isError, undefined)
			assert.deepEqual(JSON.parse(ok307.content[0].text), { method: 'POST', body: '{"forbidden":false}' })
			assert.equal((await mcp(session.token, 'github_http', { url: '/post-307', method: 'POST', body: { forbidden: true } })).isError, true, '307 same-origin redirect preserves POST body for policy re-check')
			cdnReceived.length = 0
			assert.equal((await mcp(session.token, 'github_http', { url: '/post-308-cdn', method: 'POST', body: { keep: 1 } })).isError, undefined)
			assert.equal(cdnReceived[0].method, 'POST')
			assert.equal(cdnReceived[0].body, '{"keep":1}')
			assert.equal(cdnReceived[0].headers.authorization, undefined)
			assert.equal((await mcp(session.token, 'github_http', { url: '/ssrf-meta' })).isError, true)
			const userinfoRes = await mcp(session.token, 'github_http', { url: '/userinfo-hop' })
			assert.equal(userinfoRes.isError, true)
			assert.equal(userinfoRes.content[0].text.includes('secret'), false)
			assert.equal((await mcp(session.token, 'github_http', { url: '/loop' })).isError, true)
			assert.equal(JSON.parse((await mcp(session.token, 'namecheap_http', { url: '/qauth/start' })).content[0].text).url, `/qauth/dest?page=2&ApiKey=${qSecret}`)
			cdnReceived.length = 0
			assert.equal((await mcp(session.token, 'namecheap_http', { url: '/qauth/cdn' })).isError, undefined)
			assert.equal(cdnReceived[0].url.includes(qSecret), false)
			assert.equal(JSON.parse((await mcp(session.token, 'namecheap_http', { url: '/qauth/bounce' })).content[0].text).url, '/qauth/dest?page=9')
			const rawRel = await req('GET', '/api/namecheap/qauth/raw-rel', { token: session.token, redirect: 'manual' })
			assert.equal(rawRel.status, 302)
			assert.equal(rawRel.headers.get('location'), '/v2/next?ok=1#sec')
			const rawAbs = await req('GET', '/api/namecheap/qauth/raw-abs', { token: session.token, redirect: 'manual' })
			assert.equal(rawAbs.status, 302)
			assert.equal(rawAbs.headers.get('location'), 'https://other.example.test/next?ok=1#frag')
			const rawProto = await req('GET', '/api/namecheap/qauth/raw-proto', { token: session.token, redirect: 'manual' })
			assert.equal(rawProto.status, 302)
			assert.equal(rawProto.headers.get('location'), '//other.example.test/next?ok=1#frag')
			const rawClean = await req('GET', '/api/namecheap/qauth/raw-clean', { token: session.token, redirect: 'manual' })
			assert.equal(rawClean.status, 302)
			assert.equal(rawClean.headers.get('location'), '/v2/keep?safe=1#h')
			const origConsoleError = console.error
			let errLogs = ''
			console.error = (...args) => { errLogs += args.map(String).join(' ') }
			let rawBadLoc
			try {
				rawBadLoc = await req('GET', '/api/namecheap/qauth/raw-bad-loc', { token: session.token, redirect: 'manual' })
			} finally {
				console.error = origConsoleError
			}
			assert.equal(rawBadLoc.status, 502)
			assert.equal(errLogs.includes(qSecret), false)
			assert.equal(rawBadLoc.text.includes(qSecret), false)
			db.sqlite.exec('PRAGMA wal_checkpoint(FULL);')
			assert.equal(fs.readFileSync(testDbPath).includes(qSecret), false)
		})
	})
})

test('MCP buffered decompression/limits vs HTTP streaming, body-inspection guards, timeouts, and teardown', async () => {
	await assert.rejects(() => upstream.readResponseBody(Readable.from([Buffer.alloc(500), Buffer.alloc(600)]), 1000), err => err.status === 413)
	const gzBr = zlib.brotliCompressSync(zlib.gzipSync(Buffer.from('stacked-ok')))
	assert.equal((await upstream.readResponseBody(Object.assign(Readable.from([gzBr]), { headers: { 'content-encoding': 'gzip, br' } }), 1000)).toString('utf8'), 'stacked-ok')
	await assert.rejects(() => upstream.readResponseBody(Object.assign(Readable.from([gzBr]), { headers: { 'content-encoding': 'gzip, bogus' } }), 1000), err => err.status === 502)
	const truncGz = zlib.gzipSync(Buffer.from('truncated-gzip-payload')).subarray(0, -8)
	await assert.rejects(() => upstream.readResponseBody(Object.assign(Readable.from([truncGz]), { headers: { 'content-encoding': 'gzip' } }), 1000), err => err.status === 502)
	const bodilessErr = new PassThrough()
	upstream.drainSilently(bodilessErr)
	assert.doesNotThrow(() => bodilessErr.destroy(new Error('reset')))
	let lastAcceptEnc = null
	let uploadAborted = false
	let uploadHits = 0
	let lastUploadBody = ''
	let lastUploadContentLength = null
	let early200Bytes = 0
	let early413Bytes = 0
	await withUpstream(async (upReq, res) => {
		lastAcceptEnc = upReq.headers['accept-encoding'] || null
		if (upReq.url === '/gzip') {
			res.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'gzip' })
			res.end(zlib.gzipSync(Buffer.from(JSON.stringify({ ok: 'gz' }))))
			return
		}
		if (upReq.url === '/zstd') {
			res.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'zstd' })
			res.end(zlib.zstdCompressSync(Buffer.from(JSON.stringify({ ok: 'zstd' }))))
			return
		}
		if (upReq.url === '/empty-204-gzip') {
			res.writeHead(204, { 'content-encoding': 'gzip' })
			res.end()
			return
		}
		if (upReq.url === '/not-modified-304') {
			res.writeHead(304, { etag: '"v1"' })
			res.end()
			return
		}
		if (upReq.url === '/image-png') {
			res.writeHead(200, { 'content-type': 'image/png' })
			res.end(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))
			return
		}
		if (upReq.url === '/latin1') {
			res.writeHead(200, { 'content-type': 'text/plain; charset=latin1' })
			res.end(Buffer.from([0x43, 0x61, 0x66, 0xe9]))
			return
		}
		if (upReq.url === '/bomb') {
			res.writeHead(200, { 'content-type': 'text/plain', 'content-encoding': 'gzip' })
			res.end(zlib.gzipSync(Buffer.alloc(2 * 1024 * 1024, 0x41)))
			return
		}
		if (upReq.url === '/large-stream') {
			res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': String(1536 * 1024), 'set-cookie': 'bad=1', 'x-content-type-options': 'bogus' })
			if (upReq.method !== 'HEAD') res.write(Buffer.alloc(1536 * 1024, 0x5a))
			res.end()
			return
		}
		if (upReq.url === '/upload-stream') {
			uploadHits++
			const chunks = []
			let bytes = 0
			for await (const c of upReq) {
				bytes += c.byteLength
				if (bytes <= 4096) chunks.push(c)
			}
			lastUploadBody = bytes <= 4096 ? Buffer.concat(chunks).toString('utf8') : ''
			lastUploadContentLength = upReq.headers['content-length'] || null
			res.writeHead(200, { 'content-type': 'application/json' })
			res.end(JSON.stringify({ bytes }))
			return
		}
		if (upReq.url === '/pre-byte-reset') {
			res.writeHead(200, { 'content-encoding': 'gzip', 'content-length': '5000000', location: '/leak' })
			res.flushHeaders()
			setTimeout(() => res.socket?.destroy(), 10)
			return
		}
		if (upReq.url === '/upload-abort') {
			upReq.on('error', () => {})
			upReq.on('close', () => { if (!upReq.complete) uploadAborted = true })
			upReq.resume()
			return
		}
		if (upReq.url === '/early-413' || upReq.url === '/early-200') {
			const is200 = upReq.url === '/early-200'
			upReq.on('error', () => {})
			upReq.on('data', chunk => {
				if (is200) early200Bytes += chunk.byteLength
				else early413Bytes += chunk.byteLength
				if (!res.headersSent) {
					res.writeHead(is200 ? 200 : 413, { 'content-type': 'application/json' })
					setTimeout(() => res.end(JSON.stringify({ early: is200 ? 200 : 413 })), 15)
				}
			})
			return
		}
		if (upReq.url === '/active-trickle') {
			res.writeHead(200, { 'content-type': 'text/plain' })
			for (let i = 0; i < 4; i++) {
				await new Promise(r => setTimeout(r, 60))
				res.write(`p${i};`)
			}
			res.end()
			return
		}
		if (upReq.url === '/hung-silence') {
			res.writeHead(200, { 'content-type': 'text/plain' })
			res.write('start;')
			return
		}
		if (upReq.url === '/ws-upgrade') {
			res.writeHead(101, { Connection: 'Upgrade', Upgrade: 'websocket' })
			res.end()
			return
		}
		if (upReq.url === '/upstream-500') {
			res.writeHead(500, { 'content-type': 'application/json' })
			res.end(JSON.stringify({ error: 'upstream crash' }))
			return
		}
		if (upReq.url === '/gzip-500') {
			res.writeHead(500, { 'content-type': 'application/json', 'content-encoding': 'gzip' })
			res.end(zlib.gzipSync(Buffer.from(JSON.stringify({ error: 'gz crash' }))))
			return
		}
		if (upReq.url === '/binary-400') {
			res.writeHead(400, { 'content-type': 'application/octet-stream' })
			res.end(Buffer.from([0x00, 0xff, 0x10]))
			return
		}
		res.writeHead(200, { 'content-type': 'application/json' })
		res.end(JSON.stringify({ method: upReq.method }))
	}, async ({ url: upstreamUrl }) => {
		await withEnv({ MAX_FILE_SIZE_MB: '1' }, async () => {
			const { user, session } = createTestSession({ account: 'stream@example.com', capabilities: ['admin'], withApp: false })
			const app = db.apps.create({ userId: user.id, provider: 'comp', type: 'static', baseUrl: upstreamUrl, credentials: { headers: { authorization: 'Bearer sk_comp' } } })
			db.links.create({ sessionId: session.id, appId: app.id })
			assert.deepEqual(JSON.parse((await mcp(session.token, 'comp_http', { url: '/gzip', headers: { 'accept-encoding': 'bogus' } })).content[0].text), { ok: 'gz' })
			assert.equal(lastAcceptEnc, 'gzip, br, zstd')
			assert.deepEqual(JSON.parse((await mcp(session.token, 'comp_http', { url: '/zstd' })).content[0].text), { ok: 'zstd' })
			assert.equal((await mcp(session.token, 'comp_http', { url: '/empty-204-gzip', method: 'DELETE' })).isError, undefined)
			const imgRes = await mcp(session.token, 'comp_http', { url: '/image-png' })
			assert.deepEqual(imgRes.content[0], { type: 'image', mimeType: 'image/png', data: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).toString('base64') })
			assert.equal((await mcp(session.token, 'comp_http', { url: '/latin1' })).content[0].text, 'Café')
			assert.equal((await mcp(session.token, 'comp_http', { url: '/bomb' })).isError, true)
			const mcp500 = await mcp(session.token, 'comp_http', { url: '/upstream-500' })
			assert.equal(mcp500.isError, true)
			assert.equal(mcp500.content[0].text, 'Comp API Error (500): {"error":"upstream crash"}')
			const http500 = await req('GET', '/api/comp/upstream-500', { token: session.token })
			assert.equal(http500.status, 500)
			assert.deepEqual(http500.data, { error: 'upstream crash' })
			assert.equal(db.logs.listByUserId(user.id, { provider: 'comp' }).find(l => l.url.endsWith('/upstream-500')).error, '{"error":"upstream crash"}')
			const bin400 = await req('GET', '/api/comp/binary-400', { token: session.token })
			assert.equal(bin400.status, 400)
			assert.equal(db.logs.listByUserId(user.id, { provider: 'comp' }).find(l => l.url.endsWith('/binary-400')).error, 'HTTP 400')
			assert.equal((await mcp(session.token, 'comp_http', { url: '/ws-upgrade' })).isError, true)
			assert.equal((await mcp(session.token, 'comp_http', { url: '/gzip', method: 'CONNECT' })).isError, true)
			const httpLarge = await fetch(`${baseUrl()}/api/comp/large-stream`, { headers: { authorization: `Bearer ${session.token}` } })
			assert.equal(httpLarge.status, 200)
			assert.equal((await httpLarge.arrayBuffer()).byteLength, 1536 * 1024)
			assert.equal(httpLarge.headers.get('set-cookie'), null)
			assert.equal(httpLarge.headers.get('x-content-type-options'), 'nosniff')
			assert.equal(httpLarge.headers.get('content-security-policy'), 'sandbox')
			assert.equal((await req('HEAD', '/api/comp/large-stream', { token: session.token })).status, 200)
			assert.equal((await mcp(session.token, 'comp_http', { url: '/large-stream', method: 'HEAD' })).isError, undefined)
			assert.equal((await mcp(session.token, 'comp_http', { url: '/large-stream', method: 'GET' })).isError, true)
			const resetRes = await req('GET', '/api/comp/pre-byte-reset', { token: session.token })
			assert.equal(resetRes.status, 502)
			assert.equal(resetRes.headers.get('content-encoding'), null)
			assert.equal(resetRes.headers.get('location'), null)
			const rawHttp = (method, urlPath, { token: tok, headers = {}, chunks = null } = {}) => new Promise((resolve, reject) => {
				const u = new URL(baseUrl())
				const out = http.request({
					hostname: u.hostname,
					port: u.port,
					path: urlPath,
					method,
					headers: { authorization: `Bearer ${tok}`, ...headers }
				}, up => {
					const bufs = []
					up.on('data', c => bufs.push(c))
					up.on('end', () => resolve({ status: up.statusCode, headers: up.headers, body: Buffer.concat(bufs) }))
				})
				out.on('error', reject)
				if (chunks) {
					for (const ch of chunks) out.write(ch)
				}
				out.end()
			})
			const http304 = await rawHttp('GET', '/api/comp/not-modified-304', { token: session.token })
			assert.equal(http304.status, 304)
			assert.equal(http304.headers.etag, '"v1"')
			assert.equal(http304.body.byteLength, 0)
			const httpGz = await rawHttp('GET', '/api/comp/gzip', { token: session.token })
			assert.equal(httpGz.status, 200)
			assert.equal(httpGz.headers['content-encoding'], 'gzip')
			assert.deepEqual(JSON.parse(zlib.gunzipSync(httpGz.body).toString('utf8')), { ok: 'gz' })
			const gz500 = await rawHttp('GET', '/api/comp/gzip-500', { token: session.token })
			assert.equal(gz500.status, 500)
			assert.deepEqual(JSON.parse(zlib.gunzipSync(gz500.body).toString('utf8')), { error: 'gz crash' })
			assert.equal(db.logs.listByUserId(user.id, { provider: 'comp' }).find(l => l.url.endsWith('/gzip-500')).error, 'HTTP 500')
			const httpChunked = await rawHttp('POST', '/api/comp/upload-stream', {
				token: session.token,
				headers: { 'content-type': 'text/plain' },
				chunks: ['hello-', 'chunked']
			})
			assert.equal(httpChunked.status, 200)
			assert.equal(JSON.parse(httpChunked.body.toString('utf8')).bytes, 13)
			assert.equal(lastUploadBody, 'hello-chunked')
			assert.equal(lastUploadContentLength, null, 'Uninspected HTTP upload preserves chunked streaming without Content-Length')
			const httpUp = await req('POST', '/api/comp/upload-stream', { token: session.token, headers: { 'content-type': 'application/octet-stream' }, body: Buffer.alloc(1536 * 1024, 0x42) })
			assert.equal(httpUp.data.bytes, 1536 * 1024)
			const inspectedSess = db.sessions.create({ userId: user.id, capabilities: [] })
			db.links.create({ sessionId: inspectedSess.id, appId: app.id, policy: [{ action: 'deny', methods: ['POST'], body: '*secret*' }, { action: 'allow', methods: ['POST'], path: '/upload-stream' }] })
			const gzDenied = await req('POST', '/api/comp/upload-stream', {
				token: inspectedSess.token,
				headers: { 'content-type': 'application/json', 'content-encoding': 'gzip' },
				body: zlib.gzipSync(Buffer.from(JSON.stringify({ msg: 'secret' })))
			})
			assert.equal(gzDenied.status, 415, 'Body-inspected HTTP requests reject Content-Encoding with 415')
			const hitsBefore = uploadHits
			const allowedHttpBody = JSON.stringify({ msg: 'hello-http' })
			const allowedHttp = await req('POST', '/api/comp/upload-stream', {
				token: inspectedSess.token,
				headers: { 'content-type': 'application/json' },
				body: allowedHttpBody
			})
			assert.equal(allowedHttp.status, 200)
			assert.equal(lastUploadBody, allowedHttpBody)
			assert.equal(lastUploadContentLength, String(Buffer.byteLength(allowedHttpBody)))
			assert.equal((await req('POST', '/api/comp/upload-stream', {
				token: inspectedSess.token,
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({ msg: 'contains secret here' })
			})).status, 403)
			assert.equal(uploadHits, hitsBefore + 1, 'Denied HTTP body never reaches upstream')
			assert.equal((await req('POST', '/api/comp/upload-stream', {
				token: inspectedSess.token,
				headers: { 'content-type': 'application/octet-stream' },
				body: Buffer.alloc(1024 * 1024 + 1, 0x61)
			})).status, 413, 'Inspected HTTP request body enforces 1 MB getRawBody limit')
			const jsonPolicySess = db.sessions.create({ userId: user.id, capabilities: [] })
			db.links.create({
				sessionId: jsonPolicySess.id,
				appId: app.id,
				policy: [
					{ action: 'deny', methods: ['POST'], body: { role: 'admin' } },
					{ action: 'allow', methods: ['POST'], path: '/upload-stream' }
				]
			})
			assert.equal((await req('POST', '/api/comp/upload-stream', {
				token: jsonPolicySess.token,
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({ role: 'user' })
			})).status, 200)
			assert.equal((await req('POST', '/api/comp/upload-stream', {
				token: jsonPolicySess.token,
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({ role: 'admin' })
			})).status, 403)
			assert.equal((await req('POST', '/api/comp/upload-stream', {
				token: jsonPolicySess.token,
				headers: { 'content-type': 'application/json' },
				body: '{malformed'
			})).status, 403, 'Malformed JSON under inspecting HTTP policy fails closed')
			const chunkedAllow = await rawHttp('POST', '/api/comp/upload-stream', {
				token: jsonPolicySess.token,
				headers: { 'content-type': 'application/json' },
				chunks: ['{"role":', '"user"}']
			})
			assert.equal(chunkedAllow.status, 200)
			assert.equal(lastUploadContentLength, String(Buffer.byteLength('{"role":"user"}')))
			const chunkedDeny = await rawHttp('POST', '/api/comp/upload-stream', {
				token: jsonPolicySess.token,
				headers: { 'content-type': 'application/json' },
				chunks: ['{"role":', '"admin"}']
			})
			assert.equal(chunkedDeny.status, 403, 'Chunked upload still enforces JSON body policy')
			const formPolicySess = db.sessions.create({ userId: user.id, capabilities: [] })
			db.links.create({
				sessionId: formPolicySess.id,
				appId: app.id,
				policy: [
					{ action: 'deny', methods: ['POST'], body: { tag: 'evil' }, bodyType: 'form' },
					{ action: 'allow', methods: ['POST'], path: '/upload-stream' }
				]
			})
			assert.equal((await req('POST', '/api/comp/upload-stream', {
				token: formPolicySess.token,
				headers: { 'content-type': 'application/x-www-form-urlencoded' },
				body: 'tag=ok'
			})).status, 200)
			assert.equal((await req('POST', '/api/comp/upload-stream', {
				token: formPolicySess.token,
				headers: { 'content-type': 'application/x-www-form-urlencoded' },
				body: 'tag=evil'
			})).status, 403)
			assert.equal(uploadHits, hitsBefore + 4, 'Only allowed inspected requests reach upstream')
			const uninspectedSess = db.sessions.create({ userId: user.id, capabilities: [] })
			db.links.create({ sessionId: uninspectedSess.id, appId: app.id, policy: [{ action: 'allow', methods: ['POST'], path: '/upload-stream' }] })
			assert.equal((await req('POST', '/api/comp/upload-stream', {
				token: uninspectedSess.token,
				headers: { 'content-type': 'application/json', 'content-encoding': 'gzip' },
				body: zlib.gzipSync(Buffer.from(JSON.stringify({ ok: 1 })))
			})).status, 200, 'Compressed uploads pass through when no body policy inspects body')
			const port = new URL(baseUrl()).port
			await new Promise((resolve, reject) => {
				const sock = net.createConnection({ host: '127.0.0.1', port }, () => {
					sock.write(`POST /api/comp/upload-abort HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ${session.token}\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\npartial`)
					setTimeout(() => { sock.end(); resolve() }, 20)
				})
				sock.on('error', reject)
			})
			for (let i = 0; i < 40 && !uploadAborted; i++) await new Promise(r => setTimeout(r, 10))
			assert.equal(uploadAborted, true)
			const runEarly = p => new Promise((resolve, reject) => {
				let settled = false
				let gotRes = false
				const r = http.request(`${baseUrl()}${p}`, {
					method: 'POST',
					headers: { authorization: `Bearer ${session.token}`, 'content-type': 'application/octet-stream', 'content-length': String(2 * 1024 * 1024) }
				}, res => {
					gotRes = true
					const chunks = []
					res.on('data', c => chunks.push(c))
					res.on('end', () => { settled = true; resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }) })
				})
				r.on('error', err => { if (!settled && err.code !== 'EPIPE' && err.code !== 'ECONNRESET') reject(err) })
				const pump = async () => {
					const chunk = Buffer.alloc(64 * 1024, 0x44)
					for (let i = 0; i < 32 && !gotRes && !settled && !r.destroyed; i++) {
						r.write(chunk)
						await new Promise(done => setTimeout(done, 15))
					}
					if (!gotRes && !settled && !r.destroyed) r.end()
				}
				pump()
			})
			const e413 = await runEarly('/api/comp/early-413')
			assert.equal(e413.status, 413)
			assert.equal(e413.headers.connection, 'close')
			assert.ok(early413Bytes < 1024 * 1024)
			const e200 = await runEarly('/api/comp/early-200')
			assert.equal(e200.status, 200)
			assert.equal(e200.headers.connection, 'close')
			assert.ok(early200Bytes < 1024 * 1024)
			await withEnv({ UPSTREAM_TIMEOUT_MS: '180' }, async () => {
				const trickle = await req('GET', '/api/comp/active-trickle', { token: session.token })
				assert.equal(trickle.status, 200)
				assert.equal(trickle.text, 'p0;p1;p2;p3;')
				assert.equal((await mcp(session.token, 'comp_http', { url: '/hung-silence' })).isError, true)
			})
		})
	})
})

test('structured credentials attachment, header hygiene, unit replacement, and app disambiguation', async () => {
	const captured = []
	await withUpstream((upReq, res) => {
		const chunks = []
		upReq.on('data', c => chunks.push(c))
		upReq.on('end', () => {
			captured.push({ method: upReq.method, url: upReq.url, headers: upReq.headers, body: Buffer.concat(chunks).toString('utf8') })
			res.writeHead(200, { 'content-type': 'application/json' })
			res.end(JSON.stringify({ ok: true, url: upReq.url, auth: upReq.headers.authorization || null, body: captured.at(-1).body }))
		})
	}, async ({ url: upstreamUrl }) => {
		const { user, session } = createTestSession({ account: 'creds-proxy@example.com', capabilities: ['admin'], withApp: false })
		const basicApp = JSON.parse((await mcp(session.token, 'control', { action: 'connect_app', provider: 'mailgun', credentials: { basic: 'api:key-mg' }, baseUrl: upstreamUrl })).content[0].text).app
		await mcp(session.token, 'control', { action: 'link_app', sessionId: session.id, appId: basicApp.id })
		await mcp(session.token, 'mailgun_http', {
			url: '/v3/messages',
			method: 'POST',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: 'Bearer spoof' },
			body: { from: 'a@b.com', tag: ['x', 'y'], vars: { plan: 'pro' } }
		})
		assert.equal(captured.at(-1).headers.authorization, `Basic ${Buffer.from('api:key-mg').toString('base64')}`)
		assert.equal(captured.at(-1).body, 'from=a%40b.com&tag=x&tag=y&vars=%7B%22plan%22%3A%22pro%22%7D')
		const scopedCt = db.sessions.create({ userId: user.id, capabilities: [] })
		db.links.create({ sessionId: scopedCt.id, appId: basicApp.id, policy: [{ action: 'deny', methods: ['POST'], body: { tag: 'evil' }, bodyType: 'form' }, { action: 'allow', methods: ['POST'], path: '/v3/messages' }] })
		const ctDiffBlocked = await mcp(scopedCt.token, 'mailgun_http', {
			url: '/v3/messages',
			method: 'POST',
			headers: { 'Content-Type': 'application/json', 'content-type': 'application/x-www-form-urlencoded' },
			body: { tag: 'evil' }
		})
		assert.equal(ctDiffBlocked.isError, true, 'Mixed-case Content-Type cannot bypass form body policy')
		await mcp(session.token, 'mailgun_http', { url: '/v3/get-strip', method: 'GET', body: { unwanted: 1 } })
		assert.equal(captured.at(-1).body, '', 'GET strips body')
		assert.equal(captured.at(-1).headers['content-type'], undefined)
		const notionConnect = await mcp(session.token, 'control', {
			action: 'connect_app',
			provider: 'notion',
			credentials: {
				bearer: 'Bearer secret_notion',
				headers: { 'Notion-Version': '2022-06-28', constructor: 'ctor_val' },
				query: { workspace: 'ws_1', ApiKey: 'k_1' }
			},
			baseUrl: upstreamUrl
		})
		assert.equal(notionConnect.isError, undefined, notionConnect.content[0].text)
		const notionApp = JSON.parse(notionConnect.content[0].text).app
		await mcp(session.token, 'control', { action: 'link_app', sessionId: session.id, appId: notionApp.id })
		const notionMcp = await mcp(session.token, 'notion_http', {
			url: '/v1/pages?WORKspace=spoof&apikey=spoof&page=1',
			headers: { 'notion-version': '1999', authorization: 'Bearer spoof' }
		})
		assert.equal(notionMcp.isError, undefined)
		assert.equal(captured.at(-1).headers.authorization, 'Bearer secret_notion')
		assert.equal(captured.at(-1).headers['notion-version'], '2022-06-28')
		const notionHttp = await req('POST', '/api/notion/v1/pages?WORKspace=spoof&apikey=spoof&page=1', {
			token: session.token,
			headers: { 'notion-version': '1999', cookie: 'sid=1', 'x-api-key': 'api_secret', 'x-safe': 'keep' },
			body: Buffer.from('raw')
		})
		assert.equal(notionHttp.status, 200, notionHttp.text)
		assert.equal(captured.at(-1).headers.authorization, 'Bearer secret_notion')
		assert.equal(captured.at(-1).headers['notion-version'], '2022-06-28')
		assert.equal(captured.at(-1).headers.constructor, 'ctor_val')
		assert.equal(captured.at(-1).headers.cookie, undefined)
		assert.equal(captured.at(-1).headers['x-api-key'], undefined)
		assert.equal(captured.at(-1).headers['x-safe'], 'keep')
		const qUrl = new URL(captured.at(-1).url, upstreamUrl)
		assert.equal(qUrl.searchParams.get('workspace'), 'ws_1')
		assert.equal(qUrl.searchParams.get('WORKspace'), null)
		assert.equal(qUrl.searchParams.get('ApiKey'), 'k_1')
		assert.equal(qUrl.searchParams.get('apikey'), null)
		await mcp(session.token, 'control', { action: 'update_app', appId: notionApp.id, credentials: { query: { api_key: 'replaced_only' } } })
		assert.equal(db.apps.get(notionApp.id).credentials.headers, undefined, 'Unit credential replacement removes stale headers')
		assert.deepEqual(db.apps.get(notionApp.id).credentials.query, { api_key: 'replaced_only' })
		const colonBearer = JSON.parse((await mcp(session.token, 'control', { action: 'connect_app', provider: 'colon_b', credentials: 'part1:part2', baseUrl: upstreamUrl })).content[0].text).app
		db.links.create({ sessionId: session.id, appId: colonBearer.id })
		await mcp(session.token, 'colon_b_http', { url: '/c' })
		assert.equal(captured.at(-1).headers.authorization, 'Bearer part1:part2', 'String credentials with colon stay Bearer')
		const cookieApp = JSON.parse((await mcp(session.token, 'control', { action: 'connect_app', provider: 'cookie_api', credentials: { headers: { cookie: 'session=cookie_secret_99; theme=dark' } }, baseUrl: upstreamUrl })).content[0].text).app
		db.links.create({ sessionId: session.id, appId: cookieApp.id })
		assert.equal((await mcp(session.token, 'cookie_api_http', { url: '/c', headers: { cookie: 'spoof=1' } })).isError, undefined)
		assert.equal(captured.at(-1).headers.cookie, 'session=cookie_secret_99; theme=dark')
		assert.equal((await req('GET', '/api/cookie_api/c', { token: session.token, headers: { cookie: 'caller=evil' } })).status, 200)
		assert.equal(captured.at(-1).headers.cookie, 'session=cookie_secret_99; theme=dark')
		assert.equal((await req('GET', '/api/colon_b/c', { token: session.token, headers: { 'x-upstream-app': 'colon_b' } })).status, 404, 'Non-ID selector rejected even on single-linked provider')
		const m1 = db.apps.create({ userId: session.userId, provider: 'stripe', type: 'static', name: 'Personal', account: 'p@example.com', baseUrl: upstreamUrl, credentials: { headers: { authorization: 'Bearer sk_1' } } })
		const m2 = db.apps.create({ userId: session.userId, provider: 'stripe', type: 'static', name: 'Work', account: 'w@example.com', baseUrl: upstreamUrl, credentials: { headers: { authorization: 'Bearer sk_2' } } })
		const m3 = db.apps.create({ userId: session.userId, provider: 'stripe', type: 'static', name: 'Billing', account: 'w@example.com', baseUrl: upstreamUrl, credentials: { headers: { authorization: 'Bearer sk_3' } } })
		db.links.create({ sessionId: session.id, appId: m1.id, policy: [{ action: 'allow', path: '/p/**' }] })
		db.links.create({ sessionId: session.id, appId: m2.id, policy: [{ action: 'allow', path: '/w/**' }] })
		db.links.create({ sessionId: session.id, appId: m3.id, policy: [{ action: 'allow', path: '/b/**' }] })
		assert.equal((await mcp(session.token, 'stripe_http', { url: '/p/1' })).isError, true, 'Multiple linked apps without app param fails')
		assert.equal((await mcp(session.token, 'stripe_http', { url: '/w/1', app: 'w@example.com' })).isError, true, 'Non-ID account selector rejected')
		assert.equal((await mcp(session.token, 'stripe_http', { url: '/b/1', app: 'billing' })).isError, true, 'Non-ID name selector rejected')
		assert.equal((await mcp(session.token, 'stripe_http', { url: '/b/1', app: m3.id })).isError, undefined)
		assert.equal(captured.at(-1).headers.authorization, 'Bearer sk_3')
		assert.equal((await mcp(session.token, 'stripe_http', { url: '/p/1', app: m1.id })).isError, undefined)
		assert.equal(captured.at(-1).headers.authorization, 'Bearer sk_1')
		assert.equal((await mcp(session.token, 'stripe_http', { url: '/p/1', app: 'non-existent' })).isError, true)
		assert.equal((await req('GET', '/api/stripe/p/1', { token: session.token })).status, 400)
		assert.equal((await req('GET', '/api/stripe/p/1', { token: session.token, headers: { 'x-upstream-app': 'non-existent' } })).status, 404)
		assert.equal((await req('GET', '/api/stripe/b/1', { token: session.token, headers: { 'x-upstream-app': 'billing' } })).status, 404)
		const httpSelId = await req('GET', '/api/stripe/p/1?app=upstream-app&other=1', { token: session.token, headers: { 'x-upstream-app': m1.id } })
		assert.equal(httpSelId.status, 200)
		assert.equal(captured.at(-1).headers.authorization, 'Bearer sk_1')
		assert.equal(captured.at(-1).headers['x-upstream-app'], undefined)
		assert.equal(captured.at(-1).url, '/p/1?app=upstream-app&other=1')
		const httpSelThird = await req('GET', '/api/stripe/b/1?other=2', { token: session.token, headers: { 'x-upstream-app': m3.id } })
		assert.equal(httpSelThird.status, 200)
		assert.equal(captured.at(-1).headers.authorization, 'Bearer sk_3')
		assert.equal(captured.at(-1).url, '/b/1?other=2')
		const httpOpts = await req('OPTIONS', '/api/stripe/b/1', { token: session.token, headers: { 'x-upstream-app': m3.id } })
		assert.equal(httpOpts.status, 200)
		assert.equal(captured.at(-1).method, 'OPTIONS')
		assert.equal(captured.at(-1).headers.authorization, 'Bearer sk_3')
		assert.equal((await mcp(session.token, 'stripe_http', { url: '/b/1', app: m3.id })).isError, undefined)
		assert.equal(captured.at(-1).headers['user-agent'], 'app-test')
		await withEnv({ USER_AGENT: 'custom-agent/2.0' }, async () => {
			assert.equal((await mcp(session.token, 'stripe_http', { url: '/b/1', app: m3.id })).isError, undefined)
			assert.equal(captured.at(-1).headers['user-agent'], 'custom-agent/2.0')
		})
		await withEnv({ USER_AGENT: undefined }, async () => {
			assert.equal((await mcp(session.token, 'stripe_http', { url: '/b/1', app: m3.id })).isError, undefined)
			assert.equal(captured.at(-1).headers['user-agent'], utilMod.APP_NAME)
		})
		const mixedSess = db.sessions.create({ userId: session.userId, capabilities: [] })
		const ghPersonal = db.apps.create({ userId: session.userId, provider: 'github', type: 'oauth', name: 'Personal', account: 'octo', credentials: { accessToken: 'gho_personal' } })
		const ghEnterprise = db.apps.create({ userId: session.userId, provider: 'github', type: 'static', name: 'GHE', baseUrl: upstreamUrl, credentials: { headers: { authorization: 'Bearer ghp_enterprise' } } })
		db.links.create({ sessionId: mixedSess.id, appId: ghPersonal.id })
		db.links.create({ sessionId: mixedSess.id, appId: ghEnterprise.id })
		assert.equal((await mcp(mixedSess.token, 'github_http', { url: '/user' })).isError, true, 'Mixed OAuth and static apps on same provider require explicit app selector')
		assert.equal((await mcp(mixedSess.token, 'github_http', { url: '/user', app: ghEnterprise.id })).isError, undefined)
		assert.equal(captured.at(-1).headers.authorization, 'Bearer ghp_enterprise')
		assert.equal((await mcp(mixedSess.token, 'github_http', { url: 'https://api.github.com/user', app: ghEnterprise.id })).isError, true, 'Static GitHub app must stay pinned to its own baseUrl')
		assert.equal((await mcp(mixedSess.token, 'github_http', { url: `${upstreamUrl}/user`, app: ghPersonal.id })).isError, true, 'OAuth GitHub app must stay pinned to https://api.github.com')
		const gMixedSess = db.sessions.create({ userId: session.userId, capabilities: [] })
		const gOauth = db.apps.create({ userId: session.userId, provider: 'google', type: 'oauth', name: 'Work Google', account: 'alice@example.com', credentials: { accessToken: 'ya29_work' } })
		const gStatic = db.apps.create({ userId: session.userId, provider: 'google', type: 'static', name: 'Custom Proxy', baseUrl: upstreamUrl, credentials: { headers: { authorization: 'Bearer g_static' } } })
		db.links.create({ sessionId: gMixedSess.id, appId: gOauth.id })
		db.links.create({ sessionId: gMixedSess.id, appId: gStatic.id })
		assert.equal((await mcp(gMixedSess.token, 'google_http', { url: '/drive/v3/files' })).isError, true, 'Mixed OAuth and static Google apps require explicit app selector')
		assert.equal((await mcp(gMixedSess.token, 'google_http', { url: '/drive/v3/files', app: gStatic.id })).isError, undefined)
		assert.equal(captured.at(-1).headers.authorization, 'Bearer g_static')
		assert.equal((await mcp(gMixedSess.token, 'google_http', { url: 'https://www.googleapis.com/drive/v3/files', app: gStatic.id })).isError, true, 'Static Google app must stay pinned to its own baseUrl')
		assert.equal((await mcp(gMixedSess.token, 'google_http', { url: `${upstreamUrl}/drive/v3/files`, app: gOauth.id })).isError, true, 'OAuth Google app must stay pinned to *.googleapis.com')
		const gTools = (await req('POST', '/mcp', { token: gMixedSess.token, body: { jsonrpc: '2.0', id: 9, method: 'tools/list', params: {} } })).data.result.tools
		const gToolDesc = gTools.find(t => t.name === 'google_http').description
		assert.match(gToolDesc, new RegExp(`Custom Proxy \\[id=${gStatic.id}, ${upstreamUrl.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\]`))
		assert.deepEqual(
			proxy.formatLinkedApps([{ targetId: 'no-base-id', app: { id: 'no-base-id', name: 'No Base' } }], providers.getProvider('stripe'), { includeBaseUrl: true }),
			['No Base [id=no-base-id]']
		)
	})
})

test('aborted streams fail immediately when destroyed before sendUpstreamHop or getRawBody attaches listeners', async () => {
	const destroyedBody = new PassThrough()
	destroyedBody.destroy()
	await assert.rejects(() => upstream.sendUpstreamHop('https://api.example.test/up', { method: 'POST', headers: {}, bodyStream: destroyedBody, timeoutMs: 5000 }), err => err.status === 400 && err.message === 'Client upload aborted')
	const erroredBody = new PassThrough()
	erroredBody.on('error', () => {})
	erroredBody.destroy(new Error('socket reset'))
	await assert.rejects(() => upstream.sendUpstreamHop('https://api.example.test/up', { method: 'POST', headers: {}, bodyStream: erroredBody, timeoutMs: 5000 }), err => err.status === 400 && err.message === 'socket reset')
	const destroyedRaw = new PassThrough()
	destroyedRaw.destroy()
	await assert.rejects(() => utilMod.getRawBody(destroyedRaw), err => err.status === 400 && err.message === 'Request stream closed prematurely')
	await withEnv({ GOOGLE_CLIENT_ID: 'gid', GOOGLE_CLIENT_SECRET: 'gsec', UPSTREAM_TIMEOUT_MS: '5000' }, async () => {
		const { user, session } = createTestSession({ account: 'abort-refresh@example.com', capabilities: ['admin'], withApp: false })
		const gApp = db.apps.create({ userId: user.id, provider: 'google', type: 'oauth', account: 'abort-refresh@example.com', expiresAt: Date.now() - 60000, credentials: { accessToken: 'stale_tok', refreshToken: 'ref_tok' } })
		db.links.create({ sessionId: session.id, appId: gApp.id })
		let releaseRefresh
		const refreshGate = new Promise(r => { releaseRefresh = r })
		let refreshStartedResolve
		const refreshStarted = new Promise(r => { refreshStartedResolve = r })
		const dialedHosts = []
		await withDnsTest({ onDial: host => dialedHosts.push(host) }, async () => {
			await withMockFetch(async (input, init, origFetch) => {
				const u = typeof input === 'string' ? input : input.url
				if (u === 'https://oauth2.googleapis.com/token') {
					refreshStartedResolve()
					await refreshGate
					return Response.json({ access_token: 'fresh_tok', expires_in: 3600 })
				}
				return origFetch(input, init)
			}, async () => {
				const port = new URL(baseUrl()).port
				const sock = net.createConnection({ host: '127.0.0.1', port })
				await new Promise((resolve, reject) => {
					sock.once('connect', () => {
						sock.write(`POST /api/google/https://www.googleapis.com/upload/drive/v3/files HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ${session.token}\r\nContent-Length: 1048576\r\n\r\npartial`)
						resolve()
					})
					sock.once('error', reject)
				})
				await refreshStarted
				sock.destroy()
				await new Promise(r => setTimeout(r, 30))
				releaseRefresh()
				let logs = []
				for (let i = 0; i < 40; i++) {
					logs = db.logs.listByUserId(user.id, { provider: 'google' })
					if (logs.length > 0) break
					await new Promise(r => setTimeout(r, 15))
				}
				assert.equal(logs.length, 1)
				assert.equal(logs[0].status, 400)
				assert.match(logs[0].error, /Client upload aborted|aborted/)
				assert.equal(dialedHosts.length, 0)
			})
		})
	})
})

test('upstream 4xx/5xx error echoes redact injected query and header secrets from logs and shared callers', async () => {
	await withUpstream((r, upstreamRes) => {
		upstreamRes.statusCode = 400
		upstreamRes.setHeader('content-type', 'application/json')
		const rawCookie = r.headers.cookie || ''
		const quotedTok = rawCookie.match(/session="([^"]+)"/)?.[1] || ''
		const sigTok = decodeURIComponent(rawCookie.match(/sig=([^;]+)/)?.[1] || '')
		upstreamRes.end(JSON.stringify({ error: `Bad request for https://upstream.test${r.url} (hdr=${r.headers['x-secret-hdr'] || ''}, cookie=${rawCookie}, tok=${quotedTok}, sig=${sigTok})` }))
	}, async ({ url: upstreamUrl }) => {
		const { session: ownerSess } = createTestSession({ account: 'leak-owner@example.com', capabilities: ['admin'], withApp: false })
		const { user: recipient, session: recipientSess } = createTestSession({ account: 'leak-recipient@example.com', capabilities: ['admin'], withApp: false })
		const app = db.apps.create({
			userId: ownerSess.userId,
			provider: 'secret_echo',
			type: 'static',
			name: 'Echo API',
			baseUrl: upstreamUrl,
			credentials: {
				headers: { 'x-secret-hdr': 'hdr_secret_value_99', cookie: 'session="cookie_secret_value_77"; sig=s%3Asigned_cookie%2B88%3D%3D; ; theme=dark' },
				query: { api_key: 'q_secret_leak_tok', v: '2' }
			}
		})
		const shareRes = await mcp(ownerSess.token, 'control', { action: 'share_app', appId: app.id, account: 'leak-recipient@example.com' })
		assert.equal(shareRes.isError, undefined, shareRes.content[0].text)
		const shareId = JSON.parse(shareRes.content[0].text).shareId
		db.links.create({ sessionId: recipientSess.id, appId: app.id, shareId })
		const mcpErr = await mcp(recipientSess.token, 'secret_echo_http', { url: '/items?keep=yes' })
		assert.equal(mcpErr.isError, true)
		assert.equal(mcpErr.content[0].text.includes('q_secret_leak_tok'), false, 'MCP error must redact query secret')
		assert.equal(mcpErr.content[0].text.includes('hdr_secret_value_99'), false, 'MCP error must redact header secret')
		assert.equal(mcpErr.content[0].text.includes('cookie_secret_value_77'), false, 'MCP error must redact quoted cookie secret')
		assert.equal(mcpErr.content[0].text.includes('s:signed_cookie+88=='), false, 'MCP error must redact decoded cookie secret')
		assert.equal(mcpErr.content[0].text.includes('s%3Asigned_cookie%2B88%3D%3D'), false, 'MCP error must redact encoded cookie secret')
		assert.match(mcpErr.content[0].text, /v=\[REDACTED\]/)
		assert.match(mcpErr.content[0].text, /api_key=\[REDACTED\]/)
		assert.match(mcpErr.content[0].text, /tok=\[REDACTED\], sig=\[REDACTED\]/)
		const httpErr = await req('GET', '/api/secret_echo/items?keep=yes', { token: recipientSess.token })
		assert.equal(httpErr.status, 400)
		const recipientLogs = db.logs.listByUserId(recipient.id, { provider: 'secret_echo' })
		assert.equal(recipientLogs.length, 2)
		for (const entry of recipientLogs) {
			assert.equal(entry.error.includes('q_secret_leak_tok'), false, 'Audit log must redact echoed query secret')
			assert.equal(entry.error.includes('hdr_secret_value_99'), false, 'Audit log must redact echoed header secret')
			assert.equal(entry.error.includes('cookie_secret_value_77'), false, 'Audit log must redact echoed quoted cookie secret')
			assert.equal(entry.error.includes('s:signed_cookie+88=='), false, 'Audit log must redact echoed decoded cookie secret')
			assert.match(entry.error, /api_key=\[REDACTED\]/)
		}
	})
})

test('upstream trace headers are captured in audit logs across buffered, streaming, error, and legacy-DB paths', async () => {
	assert.equal(upstream.extractRequestId(null), null)
	assert.equal(upstream.extractRequestId(new Headers({ 'Request-Id': '  req_hdr_1\r\n ' })), 'req_hdr_1')
	assert.equal(upstream.extractRequestId({ 'x-request-id': ['req_arr_1', 'req_arr_2'] }), 'req_arr_1')
	assert.equal(upstream.extractRequestId({ 'x-github-request-id': 'gh_1', 'x-vendor-tid': 'tid_1' }, ['x-vendor-tid', 'x-github-request-id']), 'tid_1')
	await withUpstream((r, upstreamRes) => {
		const u = new URL(r.url, 'https://upstream.test')
		if (u.pathname === '/ok') {
			upstreamRes.statusCode = 200
			upstreamRes.setHeader('request-id', 'req_ok_123')
			upstreamRes.setHeader('content-type', 'application/json')
			upstreamRes.end(JSON.stringify({ ok: true }))
			return
		}
		if (u.pathname === '/fail') {
			upstreamRes.statusCode = 502
			upstreamRes.setHeader('x-request-id', 'req_fail_456')
			upstreamRes.setHeader('content-type', 'application/json')
			upstreamRes.end(JSON.stringify({ error: 'bad gateway' }))
			return
		}
		upstreamRes.statusCode = 200
		upstreamRes.setHeader('x-request-id', 'req_tok=trace_secret_tok')
		upstreamRes.setHeader('content-type', 'application/json')
		upstreamRes.end(JSON.stringify({ ok: true }))
	}, async ({ url: upstreamUrl }) => {
		const { user, session } = createTestSession({ account: 'trace-id@example.com', capabilities: ['admin'], withApp: false })
		const app = db.apps.create({
			userId: user.id,
			provider: 'trace_prov',
			type: 'static',
			name: 'Trace API',
			baseUrl: upstreamUrl,
			credentials: { headers: { authorization: 'Bearer trace_secret_tok' } }
		})
		db.links.create({ sessionId: session.id, appId: app.id })
		assert.equal((await mcp(session.token, 'trace_prov_http', { url: '/ok' })).isError, undefined)
		assert.equal((await mcp(session.token, 'trace_prov_http', { url: '/fail' })).isError, true)
		assert.equal((await req('GET', '/api/trace_prov/ok', { token: session.token })).status, 200)
		assert.equal((await req('GET', '/api/trace_prov/fail', { token: session.token })).status, 502)
		assert.equal((await mcp(session.token, 'trace_prov_http', { url: '/redact' })).isError, undefined)
		const listRes = JSON.parse((await mcp(session.token, 'control', { action: 'list_logs', provider: 'trace_prov', limit: 10 })).content[0].text).logs
		assert.equal(listRes.length, 5)
		assert.equal(listRes[4].requestId, 'req_ok_123')
		assert.equal(listRes[3].requestId, 'req_fail_456')
		assert.equal(listRes[2].requestId, 'req_ok_123')
		assert.equal(listRes[1].requestId, 'req_fail_456')
		assert.equal(listRes[0].requestId, 'req_tok=[REDACTED]')
	})
	await withUpstream((r, upstreamRes) => {
		upstreamRes.statusCode = 200
		upstreamRes.setHeader('x-github-request-id', 'gh_req_789')
		upstreamRes.setHeader('content-type', 'application/json')
		upstreamRes.end(JSON.stringify({ login: 'octocat' }))
	}, async ({ url: upstreamUrl }) => {
		const { user, session } = createTestSession({ account: 'gh-trace@example.com', capabilities: ['admin'], withApp: false })
		const ghApp = db.apps.create({
			userId: user.id,
			provider: 'github',
			type: 'static',
			name: 'GHE Trace',
			baseUrl: upstreamUrl,
			credentials: { headers: { authorization: 'Bearer ghp_trace' } }
		})
		db.links.create({ sessionId: session.id, appId: ghApp.id })
		assert.equal((await mcp(session.token, 'github_http', { url: '/user' })).isError, undefined)
		const ghLogs = db.logs.listByUserId(user.id, { provider: 'github' })
		assert.equal(ghLogs[0].requestId, 'gh_req_789')
	})
	const migDbPath = path.join(os.tmpdir(), `app-logs-mig-${process.pid}.db`)
	const rootDir = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
	try {
		const oldDb = new DatabaseSync(migDbPath)
		oldDb.exec(`
			CREATE TABLE users (id TEXT PRIMARY KEY, created TEXT NOT NULL, updated TEXT NOT NULL);
			CREATE TABLE logs (
				id TEXT PRIMARY KEY,
				user_id TEXT NOT NULL,
				session_id TEXT,
				app_id TEXT,
				provider TEXT NOT NULL,
				method TEXT NOT NULL,
				url TEXT NOT NULL,
				allowed INTEGER NOT NULL,
				status INTEGER,
				duration INTEGER,
				error TEXT,
				created TEXT NOT NULL
			);
		`)
		oldDb.close()
		const mig = spawnSync(process.execPath, [
			'--input-type=module',
			'-e',
			"import { createDb } from './db/index.js'; const db = createDb({ dbPath: process.env.DB_PATH }); const u = db.users.create(); const l = db.logs.create({ userId: u.id, provider: 'stripe', method: 'GET', url: 'https://api.stripe.com/v1/charges', allowed: true, status: 200, requestId: 'req_mig_1' }); console.log(JSON.stringify(db.logs.listByUserId(u.id))); db.close(); if (l.requestId !== 'req_mig_1') process.exit(1);"
		], {
			cwd: rootDir,
			env: { ...process.env, DB_PATH: migDbPath },
			encoding: 'utf8'
		})
		assert.equal(mig.status, 0, mig.stderr)
		assert.equal(JSON.parse(mig.stdout.trim())[0].requestId, 'req_mig_1')
	} finally {
		for (const suffix of ['', '-wal', '-shm', '.key']) fs.rmSync(`${migDbPath}${suffix}`, { force: true })
	}
})

test('provider defaultHeaders apply Accept JSON by default for quickbooks while preserving explicit overrides and logging intuit_tid', async () => {
	const seenAccepts = []
	await withUpstream((r, upstreamRes) => {
		seenAccepts.push({ url: r.url, accept: r.headers.accept || null })
		upstreamRes.statusCode = 200
		upstreamRes.setHeader('intuit_tid', 'intuit-tid-999')
		upstreamRes.setHeader('content-type', r.headers.accept === 'application/pdf' ? 'application/pdf' : 'application/json')
		upstreamRes.end(r.headers.accept === 'application/pdf' ? 'PDF_BYTES' : JSON.stringify({ ok: true }))
	}, async ({ url: upstreamUrl }) => {
		const { user, session } = createTestSession({ account: 'qb-proxy@example.com', capabilities: ['admin'], withApp: false })
		const qbApp = db.apps.create({
			userId: user.id,
			provider: 'quickbooks',
			type: 'static',
			name: 'QB Mock',
			baseUrl: `${upstreamUrl}/v3/company/913035`,
			credentials: { headers: { authorization: 'Bearer qb_tok' } }
		})
		db.links.create({ sessionId: session.id, appId: qbApp.id })
		const defaultRes = await mcp(session.token, 'quickbooks_http', { url: 'companyinfo/913035' })
		assert.equal(defaultRes.isError, undefined)
		const pdfRes = await mcp(session.token, 'quickbooks_http', {
			url: 'invoice/1/pdf',
			headers: { Accept: 'application/pdf' }
		})
		assert.equal(pdfRes.isError, undefined)
		const streamRes = await req('GET', '/api/quickbooks/query?query=SELECT', { token: session.token })
		assert.equal(streamRes.status, 200)
		const streamPdfRes = await req('GET', '/api/quickbooks/invoice/1/pdf', {
			token: session.token,
			headers: { accept: 'application/pdf' }
		})
		assert.equal(streamPdfRes.status, 200)
		const crossRealm = await mcp(session.token, 'quickbooks_http', { url: `${upstreamUrl}/v3/company/999999/companyinfo/999999` })
		assert.equal(crossRealm.isError, true)
		assert.deepEqual(seenAccepts, [
			{ url: '/v3/company/913035/companyinfo/913035', accept: 'application/json' },
			{ url: '/v3/company/913035/invoice/1/pdf', accept: 'application/pdf' },
			{ url: '/v3/company/913035/query?query=SELECT', accept: 'application/json' },
			{ url: '/v3/company/913035/invoice/1/pdf', accept: 'application/pdf' }
		])
		const qbLogs = db.logs.listByUserId(user.id, { provider: 'quickbooks' })
		assert.equal(qbLogs[0].allowed, false)
		assert.equal(qbLogs[0].requestId, undefined)
		assert.equal(qbLogs[1].requestId, 'intuit-tid-999')
		assert.equal(qbLogs[2].requestId, 'intuit-tid-999')
		assert.equal(qbLogs[3].requestId, 'intuit-tid-999')
		assert.equal(qbLogs[4].requestId, 'intuit-tid-999')
	})
})

test('MCP requests with non-empty string body require explicit Content-Type header while policy denials still win first', async () => {
	const received = []
	await withUpstream((r, upstreamRes) => {
		const chunks = []
		r.on('data', c => chunks.push(c))
		r.on('end', () => {
			received.push({ method: r.method, url: r.url, ct: r.headers['content-type'] || null, body: Buffer.concat(chunks).toString('utf8') })
			upstreamRes.writeHead(200, { 'content-type': 'application/json' })
			upstreamRes.end(JSON.stringify({ ok: true }))
		})
	}, async ({ url: upstreamUrl }) => {
		const { user, session } = createTestSession({ account: 'str-body@example.com', capabilities: ['admin'], withApp: false })
		const app = db.apps.create({
			userId: user.id,
			provider: 'github',
			type: 'static',
			name: 'StrBody',
			baseUrl: upstreamUrl,
			credentials: { headers: { authorization: 'Bearer tok' } },
			policy: [
				{ action: 'deny', methods: ['POST'], path: '/blocked', description: 'Blocked by policy' },
				{ action: 'allow', methods: ['GET', 'POST'], path: '/**' }
			]
		})
		db.links.create({ sessionId: session.id, appId: app.id })
		const missingCt = await mcp(session.token, 'github_http', { url: '/items', method: 'POST', body: '{"a":1}' })
		assert.equal(missingCt.isError, true)
		assert.match(missingCt.content[0].text, /Pass JSON request bodies as an object/)
		const blockedFirst = await mcp(session.token, 'github_http', { url: '/blocked', method: 'POST', body: '{"a":1}' })
		assert.equal(blockedFirst.isError, true)
		assert.match(blockedFirst.content[0].text, /Blocked by policy/)
		const withCt = await mcp(session.token, 'github_http', { url: '/items', method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: 'hello' })
		assert.equal(withCt.isError, undefined)
		const emptyOnPost = await mcp(session.token, 'github_http', { url: '/items', method: 'POST', body: '' })
		assert.equal(emptyOnPost.isError, undefined)
		const getWithStr = await mcp(session.token, 'github_http', { url: '/items', method: 'GET', body: 'ignored' })
		assert.equal(getWithStr.isError, undefined)
		assert.deepEqual(received, [
			{ method: 'POST', url: '/items', ct: 'text/plain', body: 'hello' },
			{ method: 'POST', url: '/items', ct: null, body: '' },
			{ method: 'GET', url: '/items', ct: null, body: '' }
		])
	})
})
