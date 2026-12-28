import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'
import { cleanupDbFiles, useServer, createTestSession, withMockFetch, req, app, db, cryptoMod } from './helpers.js'
import { createCore } from '../core.js'

const dirname = path.dirname(fileURLToPath(import.meta.url))
const entryPath = path.join(dirname, '..', 'index.js')

useServer()

async function waitForHealth (base, timeoutMs = 5000) {
	const deadline = Date.now() + timeoutMs
	while (Date.now() < deadline) {
		try {
			const res = await fetch(`${base}/api/health`)
			if (res.status === 200) return
		} catch {}
		await new Promise(resolve => setTimeout(resolve, 25))
	}
	throw new Error('Headless server did not become healthy in time')
}

async function withHeadlessServer (envOverrides, fn) {
	const dbPath = path.join(os.tmpdir(), `jump-headless-${process.pid}-${randomUUID()}.db`)
	const port = 20000 + Math.floor(Math.random() * 20000)
	const base = `http://127.0.0.1:${port}`
	let output = ''
	const child = spawn(process.execPath, [entryPath], {
		env: {
			...process.env,
			DB_PATH: dbPath,
			HOST: '127.0.0.1',
			PORT: String(port),
			HEADLESS: '1',
			APP_URL: '',
			GOOGLE_CLIENT_ID: '',
			GOOGLE_CLIENT_SECRET: '',
			SSO_DOMAINS: 'ignored-in-headless',
			OAUTH_RATE_LIMIT: '1000',
			...envOverrides
		},
		stdio: ['ignore', 'pipe', 'pipe']
	})
	child.stdout.on('data', chunk => { output += chunk.toString() })
	child.stderr.on('data', chunk => { output += chunk.toString() })
	try {
		await waitForHealth(base)
		return await fn({ base, dbPath, output: () => output })
	} finally {
		child.kill('SIGTERM')
		await new Promise(resolve => child.once('exit', resolve))
		cleanupDbFiles(dbPath)
	}
}

async function rpc (base, token, method, params) {
	const headers = { 'content-type': 'application/json' }
	if (token) headers.authorization = `Bearer ${token}`
	const res = await fetch(`${base}/mcp`, {
		method: 'POST',
		headers,
		body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
	})
	return { status: res.status, headers: res.headers, data: await res.json() }
}

test('headless mode disables Shell surface, skips logins table, and enforces ROOT_TOKEN user lifecycle', async () => {
	for (const [key, val, pattern] of [
		['HEADLESS', 'maybe', /Invalid HEADLESS/],
		['ROOT_TOKEN', 'has spaces', /Invalid ROOT_TOKEN/]
	]) {
		const dbPath = path.join(os.tmpdir(), `jump-headless-bad-${process.pid}-${randomUUID()}.db`)
		try {
			const res = spawnSync(process.execPath, [entryPath], {
				env: { ...process.env, DB_PATH: dbPath, PORT: '0', [key]: val },
				encoding: 'utf8',
				timeout: 5000
			})
			assert.notEqual(res.status, 0)
			assert.match(res.stderr, pattern)
		} finally {
			cleanupDbFiles(dbPath)
		}
	}
	const rootToken = 'test-root-secret-token'
	await withHeadlessServer({ ROOT_TOKEN: rootToken }, async ({ base, dbPath, output }) => {
		assert.doesNotMatch(output(), /\[bootstrap\]/, 'Headless mode skips bootstrapLocalAdmin')
		const sqlite = new DatabaseSync(dbPath, { readOnly: true })
		try {
			const loginsTable = sqlite.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'logins'").get()
			assert.equal(loginsTable, undefined, 'Headless mode never initializes logins table')
		} finally {
			sqlite.close()
		}
		assert.equal((await fetch(`${base}/api/health`)).status, 200)
		for (const [method, urlPath] of [
			['GET', '/'],
			['HEAD', '/'],
			['GET', '/api/whoami'],
			['POST', '/api/logins'],
			['DELETE', '/api/logins/x'],
			['GET', '/.well-known/oauth-protected-resource'],
			['GET', '/.well-known/oauth-authorization-server'],
			['GET', '/.well-known/openid-configuration'],
			['POST', '/oauth/register'],
			['POST', '/oauth/token'],
			['POST', '/oauth/revoke'],
			['OPTIONS', '/oauth/token'],
			['GET', '/oauth/authorize'],
			['POST', '/oauth/authorize/consent'],
			['GET', '/oauth/verify'],
			['GET', '/api/users/'],
			['GET', '/api/users/a/b/c']
		]) {
			const res = await fetch(`${base}${urlPath}`, { method })
			assert.equal(res.status, 404, `Expected 404 for ${method} ${urlPath}`)
		}
		const unauthUser = await fetch(`${base}/api/users`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
		assert.equal(unauthUser.status, 401)
		assert.equal(unauthUser.headers.get('www-authenticate'), 'Bearer')
		const wrongRoot = await fetch(`${base}/api/users`, {
			method: 'POST',
			headers: { authorization: 'Bearer wrong', 'content-type': 'application/json' },
			body: '{}'
		})
		assert.equal(wrongRoot.status, 401)
		const rootHeaders = { authorization: `Bearer ${rootToken}`, 'content-type': 'application/json' }
		const agent1Res = await fetch(`${base}/api/users`, { method: 'POST', headers: rootHeaders, body: JSON.stringify({ id: 'agent_1' }) })
		assert.equal(agent1Res.status, 201)
		assert.equal((await agent1Res.json()).user.id, 'agent_1')
		assert.equal((await fetch(`${base}/api/users`, { method: 'POST', headers: rootHeaders, body: JSON.stringify({ id: 'agent_1' }) })).status, 409)
		const agent2Res = await fetch(`${base}/api/users`, { method: 'POST', headers: rootHeaders, body: '{}' })
		assert.equal(agent2Res.status, 201)
		const agent2Id = (await agent2Res.json()).user.id
		assert.equal((await fetch(`${base}/api/users/agent_1/sessions`, { method: 'POST', headers: rootHeaders, body: JSON.stringify({ userId: 'agent_1' }) })).status, 400)
		assert.equal((await fetch(`${base}/api/users/missing/sessions`, { method: 'POST', headers: rootHeaders, body: '{}' })).status, 404)
		assert.equal((await fetch(`${base}/api/users/missing`, { method: 'DELETE', headers: { authorization: `Bearer ${rootToken}` } })).status, 404)
		assert.equal((await fetch(`${base}/api/apps`, { headers: { authorization: `Bearer ${rootToken}` } })).status, 401, 'ROOT_TOKEN cannot call user endpoints')
		assert.equal((await fetch(`${base}/api/sessions`, { headers: { authorization: `Bearer ${rootToken}` } })).status, 401)
		assert.equal((await fetch(`${base}/api/logs`, { headers: { authorization: `Bearer ${rootToken}` } })).status, 401)
		const s1Res = await fetch(`${base}/api/users/agent_1/sessions`, {
			method: 'POST',
			headers: rootHeaders,
			body: JSON.stringify({ name: 'Agent 1 Admin', capabilities: ['admin'] })
		})
		assert.equal(s1Res.status, 201)
		const s1Token = (await s1Res.json()).session.token
		const s2Res = await fetch(`${base}/api/users/${agent2Id}/sessions`, {
			method: 'POST',
			headers: rootHeaders,
			body: JSON.stringify({ name: 'Agent 2 Admin', capabilities: ['admin'] })
		})
		assert.equal(s2Res.status, 201)
		const s2Token = (await s2Res.json()).session.token
		assert.equal((await fetch(`${base}/api/users`, { method: 'POST', headers: { authorization: `Bearer ${s1Token}`, 'content-type': 'application/json' }, body: '{}' })).status, 401)
		assert.equal((await fetch(`${base}/api/users/agent_1/sessions`, { method: 'POST', headers: { authorization: `Bearer ${s1Token}`, 'content-type': 'application/json' }, body: '{}' })).status, 401)
		assert.equal((await fetch(`${base}/api/users/agent_1`, { method: 'DELETE', headers: { authorization: `Bearer ${s1Token}` } })).status, 401)
		const browserInit = await fetch(`${base}/api/apps`, {
			method: 'POST',
			headers: { authorization: `Bearer ${s1Token}`, 'content-type': 'application/json' },
			body: JSON.stringify({ provider: 'stripe', type: 'static', baseUrl: 'https://api.stripe.com' })
		})
		assert.equal(browserInit.status, 201)
		const connectUrl = (await browserInit.json()).connectUrl
		const setupCode = new URL(connectUrl).searchParams.get('code')
		assert.equal((await fetch(connectUrl)).status, 200)
		const submitRes = await fetch(`${base}/apps/connect`, {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({ code: setupCode, provider: 'stripe', credentials: 'sk_headless' })
		})
		assert.equal(submitRes.status, 200)
		const appId = (await submitRes.json()).appId
		assert.equal((await fetch(`${base}/api/shares`, {
			method: 'POST',
			headers: { authorization: `Bearer ${s1Token}`, 'content-type': 'application/json' },
			body: JSON.stringify({ appId, account: 'alice@example.com' })
		})).status, 400)
		assert.equal((await fetch(`${base}/api/shares`, {
			method: 'POST',
			headers: { authorization: `Bearer ${s1Token}`, 'content-type': 'application/json' },
			body: JSON.stringify({ appId, userId: 'agent_1' })
		})).status, 400)
		assert.equal((await fetch(`${base}/api/shares`, {
			method: 'POST',
			headers: { authorization: `Bearer ${s1Token}`, 'content-type': 'application/json' },
			body: JSON.stringify({ appId, userId: 'missing-user' })
		})).status, 404)
		const shareRes = await fetch(`${base}/api/shares`, {
			method: 'POST',
			headers: { authorization: `Bearer ${s1Token}`, 'content-type': 'application/json' },
			body: JSON.stringify({ appId, userId: agent2Id })
		})
		assert.equal(shareRes.status, 201)
		const agent1Apps = await (await fetch(`${base}/api/apps`, { headers: { authorization: `Bearer ${s1Token}` } })).json()
		assert.deepEqual(agent1Apps.apps[0].shares, [{ userId: agent2Id, policy: null }])
		const agent2Apps = await (await fetch(`${base}/api/apps`, { headers: { authorization: `Bearer ${s2Token}` } })).json()
		assert.equal(agent2Apps.apps[0].sharedBy, 'agent_1')
		assert.equal((await fetch(`${base}/api/shares?appId=${appId}&userId=${agent2Id}`, {
			method: 'DELETE',
			headers: { authorization: `Bearer ${s1Token}` }
		})).status, 200)
		const unauthMcp = await rpc(base, null, 'tools/list', {})
		assert.equal(unauthMcp.status, 401)
		assert.equal(unauthMcp.headers.get('www-authenticate'), 'Bearer')
		const toolsRes = await rpc(base, s1Token, 'tools/list', {})
		assert.equal(toolsRes.status, 200)
		const controlTool = toolsRes.data.result.tools.find(t => t.name === 'control')
		const actions = controlTool.inputSchema.properties.action.enum
		for (const shellAction of ['whoami', 'link_login', 'unlink_login']) {
			assert.equal(actions.includes(shellAction), false, `Headless control omits ${shellAction}`)
		}
		assert.equal('userId' in controlTool.inputSchema.properties, true)
		assert.equal('account' in controlTool.inputSchema.properties, false)
		assert.equal('loginId' in controlTool.inputSchema.properties, false)
		assert.equal('merge' in controlTool.inputSchema.properties, false)
		const missingAction = await rpc(base, s1Token, 'tools/call', { name: 'control', arguments: {} })
		assert.equal(missingAction.data.result.isError, true)
		assert.match(missingAction.data.result.content[0].text, /action is required/)
		for (const shellAction of ['whoami', 'link_login', 'unlink_login']) {
			const call = await rpc(base, s1Token, 'tools/call', { name: 'control', arguments: { action: shellAction } })
			assert.equal(call.data.result.isError, true)
			assert.match(call.data.result.content[0].text, /Unknown action/)
		}
		const sessionsData = await (await fetch(`${base}/api/sessions`, { headers: { authorization: `Bearer ${s1Token}` } })).json()
		assert.equal(sessionsData.sessions[0].userId, 'agent_1')
		assert.equal('account' in sessionsData.sessions[0], false)
		const delRes = await fetch(`${base}/api/users/agent_1`, { method: 'DELETE', headers: { authorization: `Bearer ${rootToken}` } })
		assert.equal(delRes.status, 200)
		assert.equal((await fetch(`${base}/api/apps`, { headers: { authorization: `Bearer ${s1Token}` } })).status, 401)
	})
	await withHeadlessServer({ ROOT_TOKEN: '' }, async ({ base }) => {
		assert.equal((await fetch(`${base}/api/users`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).status, 404)
		assert.equal((await fetch(`${base}/api/users/x`, { method: 'DELETE' })).status, 404)
		assert.equal((await fetch(`${base}/api/users/x/sessions`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).status, 404)
	})
})

test('/api/users stays disabled without ROOT_TOKEN and headless /oauth/callback rejects auth/login before exchanging', async () => {
	assert.equal((await req('POST', '/api/users', { body: {} })).status, 404)
	assert.equal((await req('DELETE', '/api/users/x')).status, 404)
	assert.equal((await req('POST', '/api/users/x/sessions', { body: {} })).status, 404)
	const core = createCore({ dbPath: ':memory:' })
	const { user } = core.api.users.create({ id: 'cb-headless' })
	const { session } = core.api.users.createSession({ userId: user.id, capabilities: ['admin'] })
	const recipient = core.api.users.create({ id: 'log-recipient' })
	const sharedApp = core.db.apps.create({ userId: user.id, provider: 'stripe', type: 'static', baseUrl: 'https://api.stripe.com' })
	core.db.shares.upsert({ appId: sharedApp.id, userId: recipient.user.id })
	core.db.logs.create({ userId: recipient.user.id, appId: sharedApp.id, provider: 'stripe', method: 'GET', url: 'https://api.stripe.com/v1', allowed: true, status: 200 })
	const ownerLogs = core.db.logs.listByUserId(user.id)
	assert.equal(ownerLogs[0].userId, 'log-recipient')
	assert.equal('account' in ownerLogs[0], false)
	let exchangeCalled = 0
	try {
		await withMockFetch(async () => {
			exchangeCalled++
			return Response.json({ access_token: 'nope' })
		}, async () => {
			for (const mode of ['auth', 'login']) {
				const state = core.db.states.createState({ mode, provider: 'google', sessionId: session.id })
				let statusCode = null
				let body = ''
				const fakeReq = { method: 'GET', url: `/oauth/callback?code=abc&state=${state}`, headers: { host: 'localhost:8080' } }
				const fakeRes = {
					headersSent: false,
					setHeader () {},
					get statusCode () { return statusCode },
					set statusCode (v) { statusCode = v },
					end (chunk) { if (chunk) body += chunk }
				}
				await core.handleHttp(fakeReq, fakeRes, {
					pathname: '/oauth/callback',
					rawPathname: '/oauth/callback',
					url: new URL(`http://localhost:8080/oauth/callback?code=abc&state=${state}`),
					query: { code: 'abc', state },
					token: null,
					rootToken: null
				})
				assert.equal(statusCode, 403, `Headless callback rejects mode=${mode}`)
				assert.equal(exchangeCalled, 0, `Headless callback never exchanges upstream code for mode=${mode}`)
				assert.match(body, /Invalid or expired OAuth state/)
			}
		})
	} finally {
		await core.close()
	}
})

test('createCore runs isolated multi-instance :memory: cores with zero cross-talk and clean close()', async () => {
	const coreA = createCore({
		dbPath: ':memory:',
		encryptionKey: cryptoMod.generateKey(),
		rootToken: 'root-a',
		appUrl: 'https://core-a.example.test',
		oauth: { google: { clientId: 'cid-a', clientSecret: 'sec-a' } }
	})
	const coreB = createCore({
		dbPath: ':memory:',
		encryptionKey: cryptoMod.generateKey(),
		rootToken: 'root-b',
		appUrl: 'https://core-b.example.test',
		oauth: { google: { clientId: 'cid-b', clientSecret: 'sec-b' } }
	})
	try {
		assert.equal(coreA.api.shell, null)
		assert.equal(coreA.api.oauth, null)
		assert.equal(coreB.api.shell, null)
		assert.equal(coreB.api.oauth, null)
		assert.equal(coreA.db.sqlite.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'logins'").get(), undefined)
		const userA = coreA.api.users.create({ id: 'shared-id' }).user
		const userB = coreB.api.users.create({ id: 'shared-id' }).user
		assert.equal(userA.id, 'shared-id')
		assert.equal(userB.id, 'shared-id')
		const sessA = coreA.api.users.createSession({ userId: userA.id, capabilities: ['admin'] }).session
		const sessB = coreB.api.users.createSession({ userId: userB.id, capabilities: ['admin'] }).session
		assert.equal(coreB.db.sessions.resolve(sessA.token), null, 'Session from coreA must not authenticate on coreB')
		assert.equal(coreA.db.sessions.resolve(sessB.token), null, 'Session from coreB must not authenticate on coreA')
		const appA = coreA.db.apps.create({
			userId: userA.id,
			provider: 'stripe',
			type: 'static',
			baseUrl: 'https://api.stripe.com',
			credentials: { bearer: 'sk_core_a' }
		})
		const rawCtA = coreA.db.sqlite.prepare('SELECT credentials FROM apps WHERE id = ?').get(appA.id).credentials
		assert.equal(coreB.db.apps.get(appA.id), null)
		assert.throws(() => coreB.db.keyring.decryptSecret(rawCtA, cryptoMod.secretContext(appA.id, 'stripe', 'static')), /unable to authenticate/i, 'Distinct encryption keys isolate ciphertexts')
		const urlA = coreA.providers.google.buildAuthUrl({ state: 's1', callbackUrl: 'https://core-a.example.test/oauth/callback' })
		const urlB = coreB.providers.google.buildAuthUrl({ state: 's2', callbackUrl: 'https://core-b.example.test/oauth/callback' })
		assert.equal(new URL(urlA).searchParams.get('client_id'), 'cid-a')
		assert.equal(new URL(urlB).searchParams.get('client_id'), 'cid-b')
		await new Promise(resolve => coreA.server.listen(0, '127.0.0.1', resolve))
		await new Promise(resolve => coreB.server.listen(0, '127.0.0.1', resolve))
		const baseA = `http://127.0.0.1:${coreA.server.address().port}`
		const baseB = `http://127.0.0.1:${coreB.server.address().port}`
		assert.equal((await fetch(`${baseA}/api/users`, { method: 'POST', headers: { authorization: 'Bearer root-b', 'content-type': 'application/json' }, body: '{}' })).status, 401)
		assert.equal((await fetch(`${baseB}/api/users`, { method: 'POST', headers: { authorization: 'Bearer root-a', 'content-type': 'application/json' }, body: '{}' })).status, 401)
		assert.equal((await fetch(`${baseA}/api/users`, { method: 'POST', headers: { authorization: 'Bearer root-a', 'content-type': 'application/json' }, body: '{}' })).status, 201)
		assert.equal((await fetch(`${baseB}/api/whoami`)).status, 404)
	} finally {
		await coreA.close()
		await coreB.close()
		await coreA.close()
	}
})

test('createCore closes db on invalid oauthProviders and dedupes concurrent close()', async () => {
	const dbPath = path.join(os.tmpdir(), `jump-init-fail-${process.pid}-${randomUUID()}.db`)
	try {
		assert.throws(
			() => createCore({ dbPath, oauthProviders: 'invalid_provider' }),
			/Invalid OAUTH_PROVIDERS provider/i
		)
	} finally {
		cleanupDbFiles(dbPath)
	}
	const core = createCore({ dbPath: ':memory:' })
	await new Promise(resolve => core.server.listen(0, '127.0.0.1', resolve))
	async function closeAndAssert () {
		await core.close()
		assert.equal(core.server.listening, false)
	}
	await Promise.all([closeAndAssert(), closeAndAssert()])
})
