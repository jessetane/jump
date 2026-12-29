import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import fs from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { Readable } from 'node:stream'
import { fileURLToPath } from 'node:url'
import { useServer, baseUrl, createTestSession, withEnv, mcp, req, db, api, mcpMod, netMod, utilMod, server } from './helpers.js'
import { getProvider, parseProviderTool } from '../providers/index.js'

const dirname = path.dirname(fileURLToPath(import.meta.url))
useServer()

test('HTTP security headers, malformed URL 400, OPTIONS CORS, and 404 routing', async () => {
	const health = await req('HEAD', '/api/health')
	assert.equal(health.status, 200)
	assert.equal(health.headers.get('x-content-type-options'), 'nosniff')
	for (const p of ['/', '/oauth/authorize']) {
		const res = await req('GET', p)
		assert.equal(res.status, 200)
		assert.equal(res.headers.get('access-control-allow-origin'), null)
		assert.equal(res.headers.get('x-frame-options'), 'DENY')
		assert.equal(res.headers.get('referrer-policy'), 'same-origin')
		assert.equal(res.headers.get('cache-control'), 'no-store')
		assert.equal(res.headers.get('x-content-type-options'), 'nosniff')
		assert.equal(res.headers.get('content-security-policy'), "frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
		assert.ok(res.text.includes(`<h1>${utilMod.APP_NAME}</h1>`))
		assert.equal(res.text.includes('{{APP_NAME}}'), false)
		assert.equal(res.text.includes('{{HEAD_META}}'), false)
		assert.match(res.text, /<meta property="og:title" content="[^"]+">/)
		assert.ok(res.text.includes(`<meta property="og:description" content="${utilMod.escapeHtml(utilMod.APP_DESCRIPTION)}">`))
		assert.ok(res.text.includes(`<meta property="og:image" content="${baseUrl()}/icon.png">`))
		assert.ok(res.text.includes(`<meta name="twitter:image" content="${baseUrl()}/icon.png">`))
		assert.ok(res.text.includes('<link rel="icon" type="image/svg+xml" href="/favicon.svg">'))
		assert.ok(res.text.includes('<link rel="icon" type="image/png" sizes="32x32" href="/favicon.png">'))
		assert.ok(res.text.includes('<link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">'))
	}
	const forwardedIndex = await req('GET', '/', { headers: { 'x-forwarded-host': 'app.example.com', 'x-forwarded-proto': 'https' } })
	assert.equal(forwardedIndex.status, 200)
	assert.ok(forwardedIndex.text.includes('<meta property="og:image" content="https://app.example.com/icon.png">'))
	const svgRes = await fetch(`${baseUrl()}/favicon.svg`)
	assert.equal(svgRes.status, 200)
	assert.equal(svgRes.headers.get('content-type'), 'image/svg+xml; charset=utf-8')
	assert.match(await svgRes.text(), /^<svg[^>]*viewBox="0 0 100 100"/)
	const icoRes = await fetch(`${baseUrl()}/favicon.ico`)
	assert.equal(icoRes.status, 200)
	assert.equal(icoRes.headers.get('content-type'), 'image/x-icon')
	const icoBuf = Buffer.from(await icoRes.arrayBuffer())
	assert.equal(icoBuf.readUInt16LE(2), 1)
	assert.equal(icoBuf.readUInt16LE(4), 2)
	for (const [iconPath, expectedSize] of [['/favicon.png', 32], ['/apple-touch-icon.png', 180], ['/icon.png', 512]]) {
		const iconRes = await fetch(`${baseUrl()}${iconPath}`)
		assert.equal(iconRes.status, 200)
		assert.equal(iconRes.headers.get('content-type'), 'image/png')
		const pngBuf = Buffer.from(await iconRes.arrayBuffer())
		assert.deepEqual(pngBuf.subarray(0, 8), Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))
		assert.equal(pngBuf.readUInt32BE(16), expectedSize)
		assert.equal(pngBuf.readUInt32BE(20), expectedSize)
	}
	assert.equal((await req('PUT', '/')).status, 405)
	assert.equal((await req('OPTIONS', '/oauth/token')).status, 204)
	const corsApi = await req('OPTIONS', '/api/sessions')
	assert.equal(corsApi.status, 204)
	assert.match(corsApi.headers.get('access-control-allow-methods'), /\bHEAD\b/)
	const { session: corsSess } = createTestSession({ account: 'cors-opt@example.com', withApp: false })
	assert.equal((await req('OPTIONS', '/api/sessions', { token: corsSess.token })).status, 405)
	assert.equal((await req('OPTIONS', '/api/sessions', { token: corsSess.token, headers: { 'access-control-request-method': 'GET' } })).status, 204)
	assert.equal((await req('GET', '/unknown-route')).status, 404)
	const badRawUrl = await new Promise((resolve, reject) => {
		const sock = net.createConnection({ host: '127.0.0.1', port: new URL(baseUrl()).port }, () => {
			sock.end('GET http://[bad]/foo HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
		})
		const chunks = []
		sock.on('data', c => chunks.push(c))
		sock.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
		sock.on('error', reject)
	})
	assert.match(badRawUrl, /^HTTP\/1\.1 400 Bad Request/)
	const abortedStream = new Readable({ read () {} })
	const rawP = utilMod.getRawBody(abortedStream)
	abortedStream.push(Buffer.from('partial'))
	abortedStream.destroy()
	await assert.rejects(rawP, /Request stream closed prematurely/)
})

test('MCP JSON-RPC framing, method guards, and internal error masking', async () => {
	const { session } = createTestSession({ account: 'mcp-rpc@example.com', capabilities: ['admin'] })
	assert.equal((await req('GET', '/mcp', { token: session.token })).status, 405)
	assert.equal((await req('POST', '/mcp', { token: session.token, headers: { 'content-type': 'application/json' }, body: '{"bad' })).data.error.code, -32700)
	for (const badRpc of ['null', '123', '"str"', '[]', '{"jsonrpc":"2.0","id":42}']) {
		const res = await req('POST', '/mcp', { token: session.token, headers: { 'content-type': 'application/json' }, body: badRpc })
		assert.equal(res.status, 200)
		assert.equal(res.data.error.code, -32600)
	}
	const zeroId = await req('POST', '/mcp', { token: session.token, body: { jsonrpc: '2.0', id: 0, method: '' } })
	assert.equal(zeroId.data.id, 0)
	assert.equal(zeroId.data.error.code, -32600)
	assert.equal((await req('POST', '/mcp', { token: session.token, body: { jsonrpc: '2.0', id: 1, method: 'toString', params: {} } })).data.error.code, -32601)
	const initRes = await req('POST', '/mcp', { token: session.token, body: { jsonrpc: '2.0', id: 10, method: 'initialize', params: { protocolVersion: '2025-03-26', clientInfo: { name: 'test-client', version: '1.0' } } } })
	assert.equal(initRes.status, 200)
	assert.equal(initRes.data.id, 10)
	assert.equal(initRes.data.result.protocolVersion, '2025-03-26')
	assert.deepEqual(initRes.data.result.capabilities, { tools: { listChanged: false } })
	assert.equal(initRes.data.result.serverInfo.name, utilMod.APP_NAME)
	assert.ok(initRes.data.result.serverInfo.version)
	assert.match(initRes.data.result.instructions, new RegExp(`${baseUrl().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/api/<provider>/<url>`))
	assert.match(initRes.data.result.instructions, /create_session/)
	const workerSess = db.sessions.create({ userId: session.userId, capabilities: [] })
	const workerInit = await req('POST', '/mcp', { token: workerSess.token, body: { jsonrpc: '2.0', id: 13, method: 'initialize', params: {} } })
	assert.match(workerInit.data.result.instructions, /\/api\/<provider>\/<url>/)
	assert.match(workerInit.data.result.instructions, /control create_session/)
	db.sessions.remove(workerSess.id)
	const initDefault = await req('POST', '/mcp', { token: session.token, body: { jsonrpc: '2.0', id: 11, method: 'initialize', params: {} } })
	assert.equal(initDefault.data.result.protocolVersion, '2024-11-05')
	const pingRes = await req('POST', '/mcp', { token: session.token, body: { jsonrpc: '2.0', id: 12, method: 'ping', params: {} } })
	assert.equal(pingRes.status, 200)
	assert.equal(pingRes.data.id, 12)
	assert.deepEqual(pingRes.data.result, {})
	assert.equal((await req('POST', '/mcp', { token: session.token, body: { jsonrpc: '2.0', method: 'notifications/initialized', params: {} } })).status, 202)
	const missingName = await req('POST', '/mcp', { token: session.token, body: { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { arguments: {} } } })
	assert.equal(missingName.data.result.isError, true)
	const unknownTool = await req('POST', '/mcp', { token: session.token, body: { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'missing', arguments: {} } } })
	assert.equal(unknownTool.data.result.isError, true)
	for (const badArgs of ['bad', [1, 2], 123, null]) {
		const res = await req('POST', '/mcp', { token: session.token, body: { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'control', arguments: badArgs } } })
		assert.equal(res.data.result.isError, true)
		assert.match(res.data.result.content[0].text, /arguments must be an object/)
	}
	const protoAction = await mcpMod.executeTool('control', { action: 'toString' }, 'invalid-token')
	assert.equal(protoAction.isError, true)
	assert.match(protoAction.content[0].text, /Unknown action: toString/)
	const origErr = console.error
	const logged = []
	console.error = (...args) => logged.push(args)
	try {
		const internal = mcpMod.formatError(new Error('SQLITE_ERROR: schema detail'), 'control')
		assert.equal(internal.isError, true)
		assert.equal(internal.content[0].text, 'Internal Server Error')
		const configErr = mcpMod.formatError(Object.assign(new Error('GOOGLE_CLIENT_SECRET missing'), { status: 500 }), 'google_api')
		assert.equal(configErr.isError, true)
		assert.equal(configErr.content[0].text, 'Internal Server Error')
		const dataOnly500 = mcpMod.formatError(Object.assign(new Error('OAuth config detail'), { status: 500, data: { error: 'internal' } }), 'google_api')
		assert.equal(dataOnly500.isError, true)
		assert.equal(dataOnly500.content[0].text, 'Internal Server Error')
		const upstream500 = mcpMod.formatError(Object.assign(new Error('{"error":"upstream crash"}'), { status: 500, upstream: true }), 'google_api')
		assert.equal(upstream500.isError, true)
		assert.equal(upstream500.content[0].text, 'Google API Error (500): {"error":"upstream crash"}')
		assert.equal(logged.length, 3)
		const op = mcpMod.formatError(Object.assign(new Error('App not found: x'), { status: 404 }), 'control')
		assert.equal(op.content[0].text, 'App not found: x')
	} finally {
		console.error = origErr
	}
})

test('canonical REST contract rejects method/payload smuggling, trailing slashes, reserved subpaths, and bad encoding', async () => {
	const { session, app } = createTestSession({ account: 'rest-contract@example.com', capabilities: ['admin'] })
	assert.equal((await req('GET', '/api/whoami')).data.authenticated, false)
	assert.equal((await req('GET', '/api/sessions')).status, 401)
	assert.equal((await req('DELETE', '/api/sessions?allOthers=true')).status, 401)
	const sess2 = db.sessions.create({ userId: session.userId, capabilities: [] })
	db.links.create({ sessionId: sess2.id, appId: app.id })
	assert.equal((await req('GET', `/api/sessions/${sess2.id}`, { token: session.token })).data.session.token, undefined)
	const rotated = await req('PATCH', `/api/sessions/${sess2.id}`, { token: session.token, body: { rotateToken: true } })
	assert.equal(rotated.status, 200)
	assert.equal(rotated.data.session.id, sess2.id)
	assert.equal((await req('GET', '/api/whoami', { token: sess2.token })).data.authenticated, false)
	assert.equal((await req('GET', '/api/whoami', { token: rotated.data.session.token })).data.authenticated, true)
	assert.equal(db.links.listBySessionId(sess2.id).length, 1, 'rotateToken preserves session links')
	assert.equal((await req('DELETE', `/api/sessions/${sess2.id}`, { token: session.token })).status, 200)
	assert.equal((await req('DELETE', `/api/sessions/${sess2.id}`, { token: session.token })).status, 404)
	assert.equal((await mcp(session.token, 'control', { action: 'revoke_session', sessionId: sess2.id })).isError, true)
	assert.equal((await req('GET', '/api/whoami', { token: rotated.data.session.token })).data.authenticated, false)
	const sess3 = db.sessions.create({ userId: session.userId, capabilities: [] })
	assert.equal((await req('DELETE', '/api/sessions?allOthers=true', { token: session.token })).status, 200)
	assert.equal((await req('GET', '/api/whoami', { token: session.token })).data.authenticated, true)
	assert.equal((await req('GET', '/api/whoami', { token: sess3.token })).data.authenticated, false)
	assert.equal((await req('DELETE', '/api/sessions', { token: session.token })).status, 400, 'Bare DELETE /api/sessions requires allOthers=true')
	assert.equal((await req('DELETE', `/api/sessions?sessionId=${session.id}`, { token: session.token })).status, 400)
	assert.equal((await req('DELETE', '/api/sessions?all_others=true', { token: session.token })).status, 400)
	assert.equal((await req('DELETE', '/api/sessions', { token: session.token, body: { allOthers: true } })).status, 400)
	assert.equal((await req('DELETE', '/api/logins', { token: session.token })).status, 405)
	assert.equal((await req('PUT', `/api/sessions/${session.id}`, { token: session.token, body: { name: 'X' } })).status, 405)
	assert.equal((await req('PATCH', '/api/user', { token: session.token, body: { name: 'X' } })).status, 404)
	assert.equal((await req('GET', '/api/apps?provider=stripe', { token: session.token })).status, 400)
	assert.equal((await req('POST', '/api/apps', { token: session.token, body: '["arr"]', headers: { 'content-type': 'application/json' } })).status, 400)
	assert.equal((await req('PATCH', `/api/apps/${app.id}`, { token: session.token, body: { appId: app.id, name: 'X' } })).status, 400)
	for (const p of ['/api/toString', '/api/constructor/foo', '/api/__proto__/foo', '/api/sessions/', '/api/apps/', '/api/logins/', '/api/health/extra', '/api/whoami/extra', '/api/links/123', '/api/shares/123', '/api/logs/123']) {
		assert.equal((await req('GET', p, { token: session.token })).status, 404, `Reserved/trailing path must 404: ${p}`)
	}
	assert.equal(getProvider('constructor').id, 'constructor')
	assert.equal(getProvider('__proto__').id, '__proto__')
	assert.equal(parseProviderTool('constructor_api'), null)
	assert.equal(parseProviderTool('__proto___api'), null)
	assert.equal((await req('POST', '/api/apps', { token: session.token, body: { provider: 'constructor', credentials: 'sk' } })).status, 400)
	assert.equal((await req('DELETE', '/api/apps/%E0%A4%A', { token: session.token })).status, 400)
	const specialApp = db.apps.create({ id: 'app:sp/id%1', userId: session.userId, provider: 'stripe', type: 'static', baseUrl: 'https://api.stripe.com', credentials: { headers: { authorization: 'Bearer sk' } } })
	const patchStatic = await req('PATCH', `/api/apps/${encodeURIComponent(specialApp.id)}`, { token: session.token, body: { name: 'Renamed', credentials: 'sk_new', baseUrl: 'https://api.stripe.com/v1' } })
	assert.equal(patchStatic.status, 200)
	assert.equal('account' in patchStatic.data.app, false, 'Static app responses must omit account')
	const updatedSpecial = db.apps.get(specialApp.id)
	assert.equal(updatedSpecial.name, 'Renamed')
	assert.equal(updatedSpecial.credentials.headers.authorization, 'Bearer sk_new')
	assert.equal(updatedSpecial.baseUrl, 'https://api.stripe.com/v1')
	assert.equal(updatedSpecial.account, null)
	assert.equal((await req('PATCH', `/api/apps/${encodeURIComponent(specialApp.id)}`, { token: session.token, body: { account: 'biz@stripe.test' } })).status, 400)
	for (const forbiddenOauthPatch of [{ credentials: 'bad' }, { baseUrl: 'https://www.googleapis.com' }, { account: 'x' }]) {
		assert.equal((await req('PATCH', `/api/apps/${app.id}`, { token: session.token, body: forbiddenOauthPatch })).status, 400)
	}
	assert.equal((await req('DELETE', `/api/apps/${encodeURIComponent(specialApp.id)}?revoke=false`, { token: session.token })).status, 200)
	assert.equal((await req('GET', '/api/google/v1/customers', { token: session.token, headers: { 'x-upstream-app': '' } })).status, 400, 'Empty X-Upstream-App header fails 400')
})

test('strict input validation parity, requireBoolean, invalid credential rejection, and log retention pruning', async () => {
	const { user, session, app } = createTestSession({ account: 'validation@example.com', capabilities: ['admin'] })
	const target = db.sessions.create({ userId: user.id, capabilities: ['admin'] })
	assert.deepEqual((await req('PATCH', `/api/sessions/${target.id}`, { token: session.token, body: { capabilities: [] } })).data.session.capabilities, [])
	assert.equal((await req('PATCH', `/api/sessions/${target.id}`, { token: session.token, body: { capabilities: ['bogus'] } })).status, 400)
	assert.equal((await req('PATCH', `/api/sessions/${target.id}`, { token: session.token, body: { capabilities: 'admin' } })).status, 400)
	assert.equal((await req('DELETE', '/api/sessions?allOthers=invalid', { token: session.token })).status, 400)
	assert.equal((await req('DELETE', `/api/apps/${app.id}?revoke=invalid`, { token: session.token })).status, 400)
	assert.equal((await req('GET', '/api/logs?allowed=invalid', { token: session.token })).status, 400)
	assert.throws(() => api.proxy.listLogs(session.token, { allowed: 'invalid' }), /allowed must be a boolean/)
	for (const key of ['sessionId', 'appId', 'provider']) {
		for (const badVal of [true, 123, {}, ['x']]) {
			assert.throws(() => api.proxy.listLogs(session.token, { [key]: badVal }), new RegExp(`${key} must be a string`))
			const res = await mcp(session.token, 'control', { action: 'list_logs', [key]: badVal })
			assert.equal(res.isError, true)
			assert.match(res.content[0].text, new RegExp(`${key} must be a string`))
		}
	}
	const nonAdmin = db.sessions.create({ userId: user.id, capabilities: [] })
	const nonAdminBadType = await mcp(nonAdmin.token, 'control', { action: 'list_logs', sessionId: 123 })
	assert.equal(nonAdminBadType.isError, true)
	assert.match(nonAdminBadType.content[0].text, /sessionId must be a string/)
	assert.equal((await mcp(nonAdmin.token, 'control', { action: 'list_logs', sessionId: '   ' })).isError, undefined)
	for (const badLimit of ['abc', '0', '-5', '1001', '1.5', '']) {
		assert.equal((await req('GET', `/api/logs?limit=${encodeURIComponent(badLimit)}`, { token: session.token })).status, 400)
		assert.throws(() => api.proxy.listLogs(session.token, { limit: badLimit }), /limit must be an integer between 1 and 1000/)
	}
	assert.equal((await req('GET', '/api/logs?limit=10', { token: session.token })).status, 200)
	const l1 = db.logs.create({ userId: user.id, sessionId: session.id, appId: app.id, provider: 'stripe', method: 'GET', url: 'https://api.stripe.com/v1/ok', allowed: true, status: 200 })
	const l2 = db.logs.create({ userId: user.id, sessionId: target.id, appId: app.id, provider: 'google', method: 'POST', url: 'https://www.googleapis.com/denied', allowed: false, status: 403 })
	const filteredLogs1 = await req('GET', '/api/logs?provider=stripe&allowed=true&limit=1', { token: session.token })
	assert.equal(filteredLogs1.status, 200)
	assert.deepEqual(filteredLogs1.data.logs.map(l => l.id), [l1.id])
	const filteredLogs2 = await req('GET', `/api/logs?sessionId=${target.id}&allowed=false`, { token: session.token })
	assert.equal(filteredLogs2.status, 200)
	assert.deepEqual(filteredLogs2.data.logs.map(l => l.id), [l2.id])
	db.sqlite.prepare('DELETE FROM logs WHERE id IN (?, ?)').run(l1.id, l2.id)
	const staticStripe = db.apps.create({ userId: user.id, provider: 'stripe', type: 'static', baseUrl: 'https://api.stripe.com', credentials: { headers: { authorization: 'Bearer sk_val' } } })
	for (const bad of [
		{ action: 'update_app', appId: app.id },
		{ action: 'update_app', appId: app.id, name: 'X', apiKey: 'legacy' },
		{ action: 'connect_app', provider: 'google', services: 'gmail' },
		{ action: 'connect_app', provider: 'google', services: null },
		{ action: 'connect_app', provider: 'google', services: [] },
		{ action: 'connect_app', provider: 'google', services: [123] },
		{ action: 'connect_app', provider: 'google', services: [''] },
		{ action: 'connect_app', provider: 'google', services: ['gmail:'] },
		{ action: 'connect_app', provider: 'google', services: [':read'] },
		{ action: 'connect_app', provider: 'google', services: ['bogus'] },
		{ action: 'connect_app', provider: 'github', services: ['notifications:write'] },
		{ action: 'connect_app', provider: 'stripe', credentials: 'sk_test', baseUrl: 'https://api.stripe.com', services: ['read'] },
		{ action: 'connect_app', provider: 'stripe', services: ['read'] },
		{ action: 'connect_app', provider: 'google', appUrl: 'https://evil.com' },
		{ action: 'connect_app', type: 'bogus' },
		{ action: 'connect_app', appId: app.id, provider: 'github' },
		{ action: 'connect_app', appId: app.id, name: 'X' },
		{ action: 'connect_app', appId: app.id, type: 'static' },
		{ action: 'connect_app', appId: app.id, credentials: 'x' },
		{ action: 'connect_app', appId: app.id, account: 'x@example.com' },
		{ action: 'connect_app', appId: app.id, baseUrl: 'https://www.googleapis.com' },
		{ action: 'connect_app', appId: app.id, policy: [] },
		{ action: 'connect_app', appId: app.id, link: false },
		{ action: 'connect_app', provider: 'stripe', credentials: 'sk_test', baseUrl: 'https://api.stripe.com', policy: 'bad' },
		{ action: 'connect_app', provider: 'stripe', credentials: 'sk_test', baseUrl: 'https://api.stripe.com', link: 'bogus' },
		{ action: 'connect_app', provider: 'google', link: 123 },
		{ action: 'connect_app', appId: staticStripe.id, type: 'oauth' },
		{ action: 'connect_app', appId: staticStripe.id, name: 'X' },
		{ action: 'connect_app', appId: staticStripe.id, credentials: 'x' },
		{ action: 'connect_app', appId: staticStripe.id, services: ['read'] },
		{ action: 'connect_app', appId: staticStripe.id, link: true },
		{ action: 'connect_app', provider: 'stripe', type: 'oauth' },
		{ action: 'connect_app', provider: 'google', type: 'oauth', credentials: 'x' },
		{ action: 'connect_app', provider: 'google', baseUrl: 'https://www.googleapis.com' },
		{ action: 'connect_app', provider: 'google', account: 'x@example.com' },
		{ action: 'connect_app', provider: 'github', type: 'static', services: ['repo'] },
		{ action: 'connect_app', provider: 'stripe', baseUrl: 'http://insecure.example.com' },
		{ action: 'connect_app', provider: 'stripe', credentials: 'sk_test', baseUrl: 'https://api.stripe.com', account: 'acct_123' },
		{ action: 'connect_app', credentials: 'sk_test', baseUrl: 'https://api.stripe.com' },
		{ action: 'connect_app' },
		{ action: 'connect_app', type: 'oauth' },
		{ action: 'list_apps', provider: 'stripe' },
		{ action: 'update_session' },
		{ action: 'revoke_session', sessionId: '' },
		{ action: 'create_session', linkAppIds: ['missing'] },
		{ action: 'create_session', policy: [{ action: 'allow' }] },
		{ action: 'create_session', linkAppIds: [], policy: [] },
		{ action: 'create_session', ttl: 0 },
		{ action: 'create_session', ttl: -5 },
		{ action: 'create_session', ttl: 0.0001 },
		{ action: 'create_session', ttl: true },
		{ action: 'create_session', ttl: {} },
		{ action: 'create_session', ttl: '60' },
		{ action: 'create_session', ttl: NaN },
		{ action: 'create_session', ttl: Infinity },
		{ action: 'create_session', ttl: 1e16 }
	]) {
		assert.equal((await mcp(session.token, 'control', bad)).isError, true)
	}
	const beforeTtl = Date.now()
	const ttlRes = await req('POST', '/api/sessions', { token: session.token, body: { name: 'Ephemeral', linkAppIds: [app.id], policy: [{ action: 'allow', methods: ['GET'], path: '/v1/invoices/**' }], ttl: 60 } })
	assert.equal(ttlRes.status, 201)
	assert.ok(ttlRes.data.session.expiresAt >= beforeTtl + 59000 && ttlRes.data.session.expiresAt <= Date.now() + 61000)
	assert.equal((await req('GET', '/api/whoami', { token: ttlRes.data.session.token })).data.authenticated, true)
	const ttlRotated = await req('PATCH', `/api/sessions/${ttlRes.data.session.id}`, { token: session.token, body: { rotateToken: true } })
	assert.equal(ttlRotated.status, 200)
	assert.equal(ttlRotated.data.session.expiresAt, ttlRes.data.session.expiresAt, 'rotateToken must preserve fixed TTL expiry')
	const nullTtlRes = JSON.parse((await mcp(session.token, 'control', { action: 'create_session', name: 'Persistent', ttl: null })).content[0].text)
	assert.equal(nullTtlRes.session.expiresAt, null)
	db.sqlite.prepare('UPDATE sessions SET expires_at = ? WHERE id = ?').run(Date.now() - 1000, ttlRes.data.session.id)
	assert.equal((await req('GET', '/api/whoami', { token: ttlRotated.data.session.token })).data.authenticated, false)
	assert.equal((await req('POST', '/mcp', { token: ttlRotated.data.session.token, body: { jsonrpc: '2.0', id: 52, method: 'tools/list', params: {} } })).status, 401)
	assert.equal((await req('GET', '/api/google/drive/v3/files', { token: ttlRotated.data.session.token })).status, 401)
	assert.equal((await req('GET', '/api/sessions', { token: session.token })).data.sessions.some(s => s.id === ttlRes.data.session.id), false)
	assert.equal((await req('GET', `/api/sessions/${ttlRes.data.session.id}`, { token: session.token })).status, 404)
	assert.equal((await req('PATCH', `/api/sessions/${ttlRes.data.session.id}`, { token: session.token, body: { rotateToken: true } })).status, 404)
	assert.equal((await req('POST', '/api/links', { token: session.token, body: { sessionId: ttlRes.data.session.id, appId: app.id } })).status, 404)
	assert.equal((await req('DELETE', `/api/links?sessionId=${ttlRes.data.session.id}&appId=${app.id}`, { token: session.token })).status, 404)
	assert.equal((await req('DELETE', `/api/sessions/${ttlRes.data.session.id}`, { token: session.token })).status, 404)
	const bulkRevoke = await req('DELETE', '/api/sessions?allOthers=true', { token: session.token })
	assert.equal(bulkRevoke.status, 200)
	assert.equal(bulkRevoke.data.count, 3, 'Expired TTL session excluded from bulk revoke count')
	const expOauthSess = db.sessions.create({ userId: user.id, refreshToken: 'rt_keep_until_dormant', expiresAt: Date.now() - 1000 })
	const expOauthRotated = await req('PATCH', `/api/sessions/${expOauthSess.id}`, { token: session.token, body: { rotateToken: true } })
	assert.equal(expOauthRotated.status, 200)
	assert.ok(expOauthRotated.data.session.expiresAt > Date.now() + 3500 * 1000, 'rotateToken must extend expiresAt for refreshable OAuth session')
	db.sqlite.prepare('UPDATE sessions SET expires_at = ? WHERE id = ?').run(Date.now() - 1000, expOauthSess.id)
	db.sessions.prune()
	assert.equal(db.sessions.get(ttlRes.data.session.id), null)
	assert.ok(db.sessions.get(expOauthSess.id), 'prune must preserve expired OAuth session while refreshToken is active')
	db.sessions.remove(expOauthSess.id)
	db.sessions.remove(nullTtlRes.session.id)
	assert.equal((await req('POST', '/api/sessions', { token: session.token, body: { linkAppIds: ['Test Google App'] } })).status, 404, 'admin appId requires canonical UUID without name fallback')
	const adminTools = await req('POST', '/mcp', { token: session.token, body: { jsonrpc: '2.0', id: 51, method: 'tools/list', params: {} } })
	const adminGoogleTool = adminTools.data.result.tools.find(t => t.name === 'google_api')
	assert.equal(adminGoogleTool.description, `Make HTTP requests directly to Google APIs (e.g. Drive, Docs, Sheets, Calendar, Gmail, Tasks) restricted to *.googleapis.com. Automatically attaches the user's Google OAuth Bearer token. Linked apps: Test Google App [id=${app.id}, https://www.googleapis.com]. Direct HTTP (code mode): ${baseUrl()}/api/google/<url> with Authorization: Bearer <token> (mint via control create_session).`)
	assert.equal((await req('POST', '/api/links', { token: session.token, body: { sessionId: session.id } })).status, 400)
	assert.equal((await req('POST', '/api/links', { token: session.token, body: { appId: app.id } })).status, 400)
	assert.equal((await req('DELETE', '/api/links', { token: session.token, body: { appId: app.id } })).status, 400)
	const restServicesConnect = await req('POST', '/api/apps', { token: session.token, body: { provider: 'google', services: ['gmail', 'calendar:write'] } })
	assert.equal(restServicesConnect.status, 201)
	assert.match(restServicesConnect.data.connectUrl, /^https?:\/\/[^/]+\/providers\/google\/connect\?code=/)
	assert.equal((await req('POST', '/api/apps', { token: session.token, body: { provider: 'google', services: ['bogus'] } })).status, 400)
	for (const badProv of ['self', 'sessions', 'my.api']) {
		assert.equal((await mcp(session.token, 'control', { action: 'connect_app', provider: badProv, credentials: 'sk', baseUrl: 'https://api.stripe.com' })).isError, true)
	}
	for (const badCreds of ['', '   ', 'tok\r\ninj: 1', {}, { bearer: 'a', basic: 'u:p' }, { basic: 'nocolon' }, { basic: ' : ' }, { headers: { connection: 'close' } }, { headers: { host: 'evil.com' } }, { headers: { cookie: 'x=1\r\ninj: 1' } }, { headers: { Cookie: 'a=1', cookie: 'b=2' } }, { query: { ApiKey: '1', apikey: '2' } }]) {
		assert.equal((await req('POST', '/api/apps', { token: session.token, body: { provider: 'stripe', credentials: badCreds, baseUrl: 'https://api.stripe.com' } })).status, 400)
	}
	const cookieAppRes = await req('POST', '/api/apps', { token: session.token, body: { provider: 'stripe', credentials: { headers: { Cookie: 'sid=abc123' } }, baseUrl: 'https://api.stripe.com' } })
	assert.equal(cookieAppRes.status, 201)
	assert.deepEqual(db.apps.get(cookieAppRes.data.app.id).credentials.headers, { cookie: 'sid=abc123' })
	assert.ok(db.links.listBySessionId(session.id).some(l => l.appId === cookieAppRes.data.app.id), 'inline static connect_app links to calling session by default')
	const unlinkedInline = JSON.parse((await mcp(session.token, 'control', { action: 'connect_app', provider: 'stripe', credentials: 'sk_unlinked', baseUrl: 'https://api.stripe.com', link: false })).content[0].text).app
	assert.equal(db.links.listBySessionId(session.id).some(l => l.appId === unlinkedInline.id), false, 'inline static connect_app respects link: false')
	const unlinkedRest = await req('POST', '/api/apps', { token: session.token, body: { provider: 'stripe', credentials: 'sk_rest_unlinked', baseUrl: 'https://api.stripe.com', link: false } })
	assert.equal(unlinkedRest.status, 201)
	assert.equal(db.links.listBySessionId(session.id).some(l => l.appId === unlinkedRest.data.app.id), false, 'REST POST /api/apps respects link: false')
	const spaceBasic = await req('POST', '/api/apps', { token: session.token, body: { provider: 'stripe', credentials: { basic: ' user:pass ' }, baseUrl: 'https://api.stripe.com' } })
	assert.equal(spaceBasic.status, 201)
	assert.equal(db.apps.get(spaceBasic.data.app.id).credentials.headers.authorization, `Basic ${Buffer.from(' user:pass ').toString('base64')}`)
	const multiStripeTools = await req('POST', '/mcp', { token: session.token, body: { jsonrpc: '2.0', id: 52, method: 'tools/list', params: {} } })
	const multiStripeTool = multiStripeTools.data.result.tools.find(t => t.name === 'stripe_api')
	assert.match(multiStripeTool.description, new RegExp(`Direct HTTP \\(code mode\\): ${baseUrl().replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&')}/api/stripe/<url> with Authorization: Bearer <token> and X-Upstream-App: <id> \\(mint via control create_session\\)\\.$`))
	await withEnv({ UPSTREAM_TIMEOUT_MS: undefined }, () => assert.equal(utilMod.positiveNumberEnv('UPSTREAM_TIMEOUT_MS', 60000), 60000))
	await withEnv({ UPSTREAM_TIMEOUT_MS: '  ' }, () => assert.equal(utilMod.positiveNumberEnv('UPSTREAM_TIMEOUT_MS', 60000), 60000))
	await withEnv({ UPSTREAM_TIMEOUT_MS: '25' }, () => assert.equal(utilMod.positiveNumberEnv('UPSTREAM_TIMEOUT_MS', 60000), 25))
	for (const badEnv of ['0', '-5', 'Infinity', '10mb']) {
		await withEnv({ UPSTREAM_TIMEOUT_MS: badEnv }, () => assert.throws(() => utilMod.positiveNumberEnv('UPSTREAM_TIMEOUT_MS', 60000), /Invalid UPSTREAM_TIMEOUT_MS/))
	}
	const upd = db.apps.update(app.id, { credentials: { accessToken: 'ya29.2', refreshToken: '1//r' }, expiresAt: null, scopes: null })
	assert.equal(upd.expiresAt, null)
	const mixedSess = db.sessions.create({ userId: user.id, capabilities: [] })
	const ghOauth = db.apps.create({ userId: user.id, provider: 'github', type: 'oauth', name: 'Personal', account: 'octo', credentials: { accessToken: 'gho_1' } })
	const ghStatic = db.apps.create({ userId: user.id, provider: 'github', type: 'static', name: 'Acme GHE', baseUrl: 'https://github.acme.com/api/v3', credentials: { headers: { authorization: 'Bearer ghp_1' } } })
	db.links.create({ sessionId: mixedSess.id, appId: ghOauth.id })
	db.links.create({ sessionId: mixedSess.id, appId: ghStatic.id })
	const mixedTools = await req('POST', '/mcp', { token: mixedSess.token, body: { jsonrpc: '2.0', id: 50, method: 'tools/list', params: {} } })
	const ghTool = mixedTools.data.result.tools.find(t => t.name === 'github_api')
	assert.equal(ghTool.description, `Make HTTP requests to GitHub APIs. Automatically attaches the configured GitHub credentials. Linked apps: Personal (octo) [id=${ghOauth.id}, https://api.github.com], Acme GHE [id=${ghStatic.id}, https://github.acme.com/api/v3]. Direct HTTP (code mode): ${baseUrl()}/api/github/<url> with Authorization: Bearer <token> and X-Upstream-App: <id> (mint via control create_session).`)
	assert.equal(ghTool.inputSchema.properties.url.description, "Target HTTPS URL or relative path against the linked app's base URL.")
	assert.equal(upd.scopes, null)
	const oldLog = db.logs.create({ userId: user.id, sessionId: session.id, appId: app.id, provider: 'stripe', method: 'GET', url: 'https://api.stripe.com/old', allowed: true, status: 200 })
	db.sqlite.prepare('UPDATE logs SET created = ? WHERE id = ?').run(new Date(Date.now() - 35 * 86400 * 1000).toISOString(), oldLog.id)
	assert.equal(db.logs.listByUserId(user.id).length, 0)
	db.logs.prune()
	assert.equal(db.sqlite.prepare('SELECT id FROM logs WHERE id = ?').get(oldLog.id), undefined)
})

test('getBaseUrl / getClientIp fail-closed proxy trust, OAuth rate limiting, and graceful SIGTERM shutdown', async () => {
	assert.equal(netMod.getBaseUrl({ socket: { remoteAddress: '127.0.0.1' }, headers: { 'x-forwarded-host': 'app.acme.com:443', 'x-forwarded-proto': 'https' } }), 'https://app.acme.com')
	assert.equal(netMod.getBaseUrl({ socket: { remoteAddress: '127.0.0.1' }, headers: { 'x-forwarded-host': 'evil.com"><script>' } }), 'http://localhost:8080')
	assert.equal(netMod.getBaseUrl({ socket: { remoteAddress: '203.0.113.5' }, headers: { host: '127.0.0.1:8080', 'x-forwarded-host': 'evil.com', 'x-forwarded-proto': 'https' } }), 'http://127.0.0.1:8080')
	assert.equal(netMod.getBaseUrl({ socket: {}, headers: { host: '127.0.0.1:8080', 'x-forwarded-host': 'evil.com' } }), 'http://127.0.0.1:8080')
	assert.equal(netMod.getClientIp({ socket: { remoteAddress: '127.0.0.1' }, headers: { 'x-forwarded-for': '203.0.113.9, 198.51.100.7' } }), '198.51.100.7')
	assert.equal(netMod.getClientIp({ socket: {}, headers: { 'x-forwarded-for': '198.51.100.7' } }), null)
	assert.throws(() => netMod.parseAppUrl('https://pinned.acme.com/sub'), /Invalid APP_URL/)
	await withEnv({ APP_URL: netMod.parseAppUrl('https://pinned.acme.com:443///') }, () => {
		assert.equal(netMod.getBaseUrl({ headers: { host: 'evil.com' } }), 'https://pinned.acme.com')
	})
	await withEnv({ OAUTH_RATE_LIMIT: '2' }, async () => {
		for (let i = 0; i < 2; i++) assert.equal((await req('GET', '/oauth/authorize', { headers: { 'x-forwarded-for': '198.51.100.88' } })).status, 200)
		assert.equal((await req('GET', '/oauth/authorize', { headers: { 'x-forwarded-for': '198.51.100.1, 198.51.100.88' } })).status, 429)
		assert.equal((await req('GET', '/api/health', { headers: { 'x-forwarded-for': '198.51.100.88' } })).status, 200)
	})
	assert.equal(server.headersTimeout, 15000)
	assert.equal(server.keepAliveTimeout, 125000)
	const probe = http.createServer()
	await new Promise(resolve => probe.listen(0, '127.0.0.1', resolve))
	const freePort = probe.address().port
	await new Promise(resolve => probe.close(resolve))
	const subDbPath = path.join(os.tmpdir(), `app-shutdown-${process.pid}.db`)
	for (const [envKey, envVal, errMatch] of [
		['USER_AGENT', 'bad\nagent', /USER_AGENT must be a single-line string/],
		['SSO_DOMAINS', 'bad-entry', /Invalid SSO_DOMAINS entry/],
		['OAUTH_PROVIDERS', 'stripe', /Invalid OAUTH_PROVIDERS provider/],
		['OAUTH_RATE_LIMIT', 'abc', /Invalid OAUTH_RATE_LIMIT/]
	]) {
		const env = { ...process.env, HOST: '127.0.0.1', PORT: String(freePort), DB_PATH: subDbPath, USER_AGENT: 'app-test' }
		if (envVal === undefined) delete env[envKey]
		else env[envKey] = envVal
		const bootFail = spawnSync(process.execPath, [path.join(dirname, '..', 'index.js')], {
			cwd: dirname,
			env,
			encoding: 'utf8'
		})
		for (const suffix of ['', '-wal', '-shm', '.key']) fs.rmSync(`${subDbPath}${suffix}`, { force: true })
		assert.notEqual(bootFail.status, 0)
		assert.match(bootFail.stderr, errMatch)
	}
	const child = spawn(process.execPath, [path.join(dirname, '..', 'index.js')], {
		cwd: dirname,
		env: { ...process.env, HOST: '127.0.0.1', PORT: String(freePort), DB_PATH: subDbPath, USER_AGENT: 'app-test' },
		stdio: ['ignore', 'pipe', 'pipe']
	})
	let inflight = null
	try {
		await new Promise((resolve, reject) => {
			let out = ''
			child.stdout.on('data', c => { out += c.toString('utf8'); if (out.includes(`${utilMod.APP_NAME} listening on`)) resolve() })
			child.once('exit', code => reject(new Error(`Exited early: ${code}`)))
		})
		const body = JSON.stringify({ redirect_uris: ['http://127.0.0.1:9999/cb'] })
		inflight = net.connect(freePort, '127.0.0.1')
		inflight.on('error', () => {})
		await new Promise(resolve => inflight.once('connect', resolve))
		let rawReply = ''
		inflight.on('data', c => { rawReply += c.toString('utf8') })
		inflight.write(`POST /oauth/register HTTP/1.1\r\nHost: 127.0.0.1:${freePort}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n`)
		await new Promise(r => setTimeout(r, 20))
		const exitPromise = new Promise(resolve => child.once('exit', (code, signal) => resolve({ code, signal })))
		child.kill('SIGTERM')
		await new Promise(r => setTimeout(r, 15))
		child.kill('SIGTERM')
		await new Promise(r => setTimeout(r, 25))
		if (!inflight.destroyed) inflight.write(body)
		await new Promise(resolve => inflight.destroyed ? resolve() : inflight.once('close', resolve))
		assert.match(rawReply, /^HTTP\/1\.1 201 /)
		const exitRes = await Promise.race([exitPromise, new Promise(r => setTimeout(() => r({ timedOut: true }), 1500).unref())])
		assert.equal(exitRes.code, 0)
	} finally {
		inflight?.destroy()
		if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
		for (const suffix of ['', '-wal', '-shm', '.key']) fs.rmSync(`${subDbPath}${suffix}`, { force: true })
	}
})

test('pinned app docs: connect, update, clear, browser connect UI, OAuth carry-over, lazy tools/list hint, and legacy DB migration', async () => {
	const { session: adminSess, app: oauthApp } = createTestSession({ account: 'docs-admin@example.com', capabilities: ['admin'] })
	const docText = '# Squarespace DNS\n- `GET /api/account/1/domains/{id}/custom-record-set`'
	const created = JSON.parse((await mcp(adminSess.token, 'control', {
		action: 'connect_app',
		provider: 'squarespace',
		name: 'Squarespace DNS',
		baseUrl: 'https://account.squarespace.com',
		credentials: { headers: { cookie: 'member-session=secret' } },
		docs: `  ${docText}\n  `
	})).content[0].text).app
	assert.equal(created.hasDocs, true)
	assert.equal('docs' in created, false, 'connect_app omits full docs body')
	const listed = JSON.parse((await mcp(adminSess.token, 'control', { action: 'list_apps' })).content[0].text).apps
	const listedSq = listed.find(a => a.id === created.id)
	assert.equal(listedSq.hasDocs, true)
	assert.equal('docs' in listedSq, false, 'list_apps omits full docs body')
	const whoamiRes = await req('GET', '/api/whoami', { token: adminSess.token })
	const whoamiSq = whoamiRes.data.session.apps.find(a => a.id === created.id)
	assert.equal(whoamiSq.hasDocs, true)
	assert.equal('docs' in whoamiSq, false, 'whoami omits full docs body')
	const summaryApp = db.apps.listByUserId(adminSess.userId).find(a => a.id === created.id)
	assert.equal(summaryApp.hasDocs, true)
	assert.equal('docs' in summaryApp, false, 'db.apps.listByUserId omits docs blob')
	const summaryLink = db.links.listBySessionId(adminSess.id).find(l => l.appId === created.id)
	assert.equal(summaryLink.app.hasDocs, true)
	assert.equal('docs' in summaryLink.app, false, 'db.links.listBySessionId omits docs blob')
	const toolsWithDocs = (await req('POST', '/mcp', { token: adminSess.token, body: { jsonrpc: '2.0', id: 101, method: 'tools/list', params: {} } })).data.result.tools
	const sqTool = toolsWithDocs.find(t => t.name === 'squarespace_api')
	assert.equal(sqTool.description.includes(`Squarespace DNS [id=${created.id}, https://account.squarespace.com, hasDocs]`), true)
	assert.equal(sqTool.description.includes('Call control({ action: "get_app", appId }) to read pinned API docs.'), true)
	const googleToolNoDocs = toolsWithDocs.find(t => t.name === 'google_api')
	assert.equal(googleToolNoDocs.description.includes('hasDocs'), false)
	assert.equal(googleToolNoDocs.description.includes('pinned API docs'), false)
	const fetchedMcp = JSON.parse((await mcp(adminSess.token, 'control', { action: 'get_app', appId: created.id })).content[0].text).app
	assert.equal(fetchedMcp.docs, docText)
	assert.equal('hasDocs' in fetchedMcp, false)
	const fetchedRest = await req('GET', `/api/apps/${created.id}`, { token: adminSess.token })
	assert.equal(fetchedRest.status, 200)
	assert.equal(fetchedRest.data.app.docs, docText)
	const badAppIdDocs = await mcp(adminSess.token, 'control', { action: 'connect_app', appId: created.id, docs: 123 })
	assert.equal(badAppIdDocs.isError, true)
	assert.match(badAppIdDocs.content[0].text, /use update_app instead/)
	assert.equal((await req('PATCH', `/api/apps/${created.id}`, { token: adminSess.token, body: { docs: 123 } })).status, 400)
	assert.equal((await req('PATCH', `/api/apps/${created.id}`, { token: adminSess.token, body: { docs: 'x'.repeat(256 * 1024 + 1) } })).status, 400)
	const updatedRest = await req('PATCH', `/api/apps/${created.id}`, { token: adminSess.token, body: { docs: '# Updated\n`POST /dns`' } })
	assert.equal(updatedRest.status, 200)
	assert.equal(updatedRest.data.app.hasDocs, true)
	assert.equal((await req('GET', `/api/apps/${created.id}`, { token: adminSess.token })).data.app.docs, '# Updated\n`POST /dns`')
	const oauthUpdated = await req('PATCH', `/api/apps/${oauthApp.id}`, { token: adminSess.token, body: { docs: 'Custom OAuth notes' } })
	assert.equal(oauthUpdated.status, 200)
	assert.equal((await req('GET', `/api/apps/${oauthApp.id}`, { token: adminSess.token })).data.app.docs, 'Custom OAuth notes')
	const clearedDocs = JSON.parse((await mcp(adminSess.token, 'control', { action: 'update_app', appId: created.id, docs: '   ' })).content[0].text).app
	assert.equal('hasDocs' in clearedDocs, false)
	assert.equal((await req('GET', `/api/apps/${created.id}`, { token: adminSess.token })).data.app.docs, null)
	const toolsAfterClear = (await req('POST', '/mcp', { token: adminSess.token, body: { jsonrpc: '2.0', id: 102, method: 'tools/list', params: {} } })).data.result.tools
	assert.equal(toolsAfterClear.find(t => t.name === 'squarespace_api').description.includes('hasDocs'), false)
	const browserStart = JSON.parse((await mcp(adminSess.token, 'control', {
		action: 'connect_app',
		provider: 'uisp',
		name: 'UISP Docs',
		baseUrl: 'https://uisp.example.com',
		docs: 'Initial UISP docs </script><script>alert(1)</script>'
	})).content[0].text)
	const browserCode = new URL(browserStart.connectUrl).searchParams.get('code')
	const browserPage = await req('GET', `/apps/connect?code=${encodeURIComponent(browserCode)}`)
	assert.equal(browserPage.status, 200)
	assert.ok(browserPage.text.includes('name="docs"'))
	assert.equal(browserPage.text.includes('</script><script>alert(1)'), false, 'connect-static escapes </script> inside docs init JSON')
	const browserInit = JSON.parse(browserPage.text.match(/const initData = (\{[^\n]+\})/)[1])
	assert.equal(browserInit.docs, 'Initial UISP docs </script><script>alert(1)</script>')
	const browserSubmit = await req('POST', '/apps/connect', {
		headers: { 'content-type': 'application/json', origin: baseUrl() },
		body: { code: browserCode, provider: 'uisp', name: 'UISP Docs', baseUrl: 'https://uisp.example.com', docs: 'Submitted UISP docs', credentials: 'tok_uisp' }
	})
	assert.equal(browserSubmit.status, 200)
	const browserAppId = browserSubmit.data.appId
	assert.equal((await req('GET', `/api/apps/${browserAppId}`, { token: adminSess.token })).data.app.docs, 'Submitted UISP docs')
	const rotateStart = JSON.parse((await mcp(adminSess.token, 'control', { action: 'connect_app', appId: browserAppId })).content[0].text)
	const rotateCode = new URL(rotateStart.connectUrl).searchParams.get('code')
	const rotateInit = JSON.parse((await req('GET', `/apps/connect?code=${encodeURIComponent(rotateCode)}`)).text.match(/const initData = (\{[^\n]+\})/)[1])
	assert.equal(rotateInit.docs, 'Submitted UISP docs')
	assert.equal((await req('POST', '/apps/connect', {
		headers: { 'content-type': 'application/json', origin: baseUrl() },
		body: { code: rotateCode, provider: 'uisp', name: 'UISP Docs', baseUrl: 'https://uisp.example.com', credentials: 'tok_uisp_2' }
	})).status, 200)
	assert.equal((await req('GET', `/api/apps/${browserAppId}`, { token: adminSess.token })).data.app.docs, 'Submitted UISP docs', 'Omitting docs on rotation preserves existing docs')
	const legacyDbPath = path.join(os.tmpdir(), `app-legacy-apps-${process.pid}.db`)
	try {
		const { DatabaseSync } = await import('node:sqlite')
		const legacyDb = new DatabaseSync(legacyDbPath)
		legacyDb.exec(`
			CREATE TABLE users (id TEXT PRIMARY KEY, created TEXT NOT NULL, updated TEXT NOT NULL);
			CREATE TABLE apps (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, provider TEXT NOT NULL, type TEXT NOT NULL, name TEXT, account TEXT, base_url TEXT, credentials TEXT, scopes TEXT, expires_at INTEGER, policy TEXT, created TEXT NOT NULL, updated TEXT NOT NULL);
		`)
		legacyDb.close()
		const migrateRun = spawnSync(process.execPath, ['--input-type=module', '-e', "import './db/index.js';"], {
			cwd: path.join(dirname, '..'),
			env: { ...process.env, DB_PATH: legacyDbPath },
			encoding: 'utf8'
		})
		assert.equal(migrateRun.status, 0, migrateRun.stderr)
		const migratedDb = new DatabaseSync(legacyDbPath)
		assert.equal(migratedDb.prepare("PRAGMA table_info('apps')").all().some(c => c.name === 'docs'), true)
		migratedDb.close()
	} finally {
		for (const suffix of ['', '-wal', '-shm', '.key']) fs.rmSync(`${legacyDbPath}${suffix}`, { force: true })
	}
})

test('GET /api/providers requires auth and returns configured OAuth app providers', async () => {
	assert.equal((await req('GET', '/api/providers')).status, 401)
	const { session } = createTestSession({ capabilities: [] })
	const res = await req('GET', '/api/providers', { token: session.token })
	assert.equal(res.status, 200)
	assert.ok(Array.isArray(res.data.providers))
	for (const p of res.data.providers) {
		assert.deepEqual(Object.keys(p).sort(), ['id', 'name'])
	}
	assert.equal((await req('GET', '/api/providers?extra=1', { token: session.token })).status, 400)
})
