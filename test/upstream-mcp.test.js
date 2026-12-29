import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createCore } from '../core.js'
import { callUpstreamMcp, discoverOAuth, exchangeMcpOAuthCode, parseSseJsonRpc, refreshMcpOAuthToken, revokeMcpOAuthToken } from '../upstream-mcp.js'
import { parseProviderTool } from '../providers/index.js'
import { evaluatePolicy, validatePolicy } from '../policy.js'
import {
	useServer,
	createTestSession,
	withUpstream,
	mcp,
	req,
	baseUrl
} from './helpers.js'

useServer()

function readBody (httpReq) {
	return new Promise((resolve, reject) => {
		const chunks = []
		httpReq.on('data', c => chunks.push(c))
		httpReq.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
		httpReq.on('error', reject)
	})
}

function sendJson (res, data, status = 200, headers = {}) {
	res.writeHead(status, { 'content-type': 'application/json', ...headers })
	res.end(JSON.stringify(data))
}

function mcpResult (res) {
	assert.equal(res.isError, undefined, res.content?.[0]?.text)
	return JSON.parse(res.content[0].text)
}

async function rpcToolsList (token, serverBase = baseUrl()) {
	const res = await fetch(`${serverBase}/mcp`, {
		method: 'POST',
		headers: {
			authorization: `Bearer ${token}`,
			'content-type': 'application/json'
		},
		body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })
	})
	const data = await res.json()
	return data.result.tools
}

async function rpcCall (token, name, args = {}, serverBase = baseUrl()) {
	const res = await fetch(`${serverBase}/mcp`, {
		method: 'POST',
		headers: {
			authorization: `Bearer ${token}`,
			'content-type': 'application/json'
		},
		body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } })
	})
	const data = await res.json()
	return data.result
}

test('parseProviderTool parses _http and _mcp suffixes and rejects reserved/legacy names', () => {
	assert.deepEqual(parseProviderTool('google_http'), { provider: 'google', protocol: 'http' })
	assert.deepEqual(parseProviderTool('notion_mcp'), { provider: 'notion', protocol: 'mcp' })
	assert.deepEqual(parseProviderTool('My-App_MCP'), { provider: 'my-app', protocol: 'mcp' })
	assert.equal(parseProviderTool('google_api'), null)
	assert.equal(parseProviderTool('constructor_http'), null)
	assert.equal(parseProviderTool('__proto___mcp'), null)
	assert.equal(parseProviderTool('users_mcp'), null)
})

test('policy validates and evaluates explicit MCP methods, params, and filter rules', () => {
	assert.equal(validatePolicy([{ action: 'allow', methods: ['tools/call'], params: { name: 'list_*', arguments: { filter: { status: 'open' } } } }]).valid, true)
	assert.equal(validatePolicy([{ action: 'allow', methods: ['resources/*'], params: { uri: 'docs://public/**' } }]).valid, true)
	assert.equal(validatePolicy([{ action: 'allow', methods: ['ping'], params: null }]).valid, true)
	assert.equal(validatePolicy([{ action: 'allow', methods: ['tools/list'], filter: false }]).valid, true)
	assert.equal(validatePolicy([{ action: 'allow', methods: ['tools/*'], filter: true }]).valid, true)
	assert.equal(validatePolicy([{ action: 'allow', filter: false }]).valid, true)
	assert.equal(validatePolicy([{ action: 'allow', methods: ['tool/call'] }]).valid, false)
	assert.equal(validatePolicy([{ action: 'allow', methods: ['TOOLS/CALL'] }]).valid, false)
	assert.equal(validatePolicy([{ action: 'allow', methods: ['PING'] }]).valid, false)
	assert.equal(validatePolicy([{ action: 'allow', methods: ['GET'], params: { name: 'x' } }]).valid, false)
	assert.equal(validatePolicy([{ action: 'allow', methods: ['tools/call'], body: { a: 1 } }]).valid, false)
	assert.equal(validatePolicy([{ action: 'allow', methods: ['tools/call'], query: { a: '1' } }]).valid, false)
	assert.equal(validatePolicy([{ action: 'allow', params: { name: 'x' }, query: { a: '1' } }]).valid, false)
	assert.equal(validatePolicy([{ action: 'allow', params: { name: 'x' }, body: { a: 1 } }]).valid, false)
	assert.equal(validatePolicy([{ action: 'allow', methods: ['tools/call'], params: {} }]).valid, false)
	assert.equal(validatePolicy([{ action: 'allow', methods: ['tools/call'], params: { arguments: {} } }]).valid, false)
	assert.equal(validatePolicy([{ action: 'deny', methods: ['tools/list'], filter: false }]).valid, false)
	assert.equal(validatePolicy([{ action: 'allow', methods: ['tools/call'], filter: false }]).valid, false)
	assert.equal(validatePolicy([{ action: 'allow', methods: ['tools/list'], filter: 'no' }]).valid, false)
	assert.equal(validatePolicy([{ action: 'allow', methods: ['tools/list'], body: { a: 1 }, filter: false }]).valid, false)
	const policy = [
		{ action: 'allow', methods: ['ping', 'tools/list'] },
		{ action: 'deny', methods: ['tools/call'], params: { name: 'delete_*' }, description: 'No deletes' },
		{ action: 'allow', methods: ['tools/call'], params: { name: ['list_*', 'get_*'] } },
		{ action: 'allow', methods: ['tools/call'], params: { name: 'send_email', arguments: { to: '*@example.com' } } },
		{ action: 'allow', methods: ['resources/read'], params: { uri: 'docs://public/**' } }
	]
	assert.equal(evaluatePolicy(policy, { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'list_items', arguments: {} } }).allowed, true)
	assert.equal(evaluatePolicy(policy, { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'delete_item', arguments: {} } }).allowed, false)
	assert.equal(evaluatePolicy(policy, { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'send_email', arguments: { to: 'a@example.com' } } }).allowed, true)
	assert.equal(evaluatePolicy(policy, { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'send_email', arguments: { to: 'a@evil.test' } } }).allowed, false)
	assert.deepEqual(evaluatePolicy(policy, { url: 'https://mcp.example.test/mcp', method: 'tools/list', params: {} }), { allowed: true, filter: true })
	assert.deepEqual(evaluatePolicy([{ action: 'allow', methods: ['tools/list'], filter: false }], { url: 'https://mcp.example.test/mcp', method: 'tools/list', params: {} }), { allowed: true, filter: false })
	assert.deepEqual(evaluatePolicy(null, { url: 'https://mcp.example.test/mcp', method: 'tools/list', params: {} }), { allowed: true })
	assert.equal(evaluatePolicy(policy, { url: 'https://mcp.example.test/mcp', method: 'resources/read', params: { uri: 'docs://public/a' } }).allowed, true)
	assert.equal(evaluatePolicy(policy, { url: 'https://mcp.example.test/mcp', method: 'resources/read', params: { uri: 'docs://private/a' } }).allowed, false)
	assert.equal(evaluatePolicy(policy, { url: 'https://mcp.example.test/mcp', method: 'resources/list', params: {} }).allowed, false)
	assert.equal(evaluatePolicy([{ action: 'allow', methods: ['tools/call'], params: { name: 'list_*' } }], { url: 'https://mcp.example.test/mcp', method: 'tools/list', params: {} }).allowed, false)
	assert.equal(evaluatePolicy([{ action: 'allow', methods: ['tools/call'], params: { name: 'list_*' } }], { url: 'https://mcp.example.test/mcp', method: 'ping', params: {} }).allowed, false)
	assert.equal(evaluatePolicy([{ action: 'allow', methods: ['POST'] }], { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'list_items' } }).allowed, false)
	assert.equal(evaluatePolicy([{ action: 'allow', methods: ['tools/call'] }], { url: 'https://mcp.example.test/mcp', method: 'POST' }).allowed, false)
	assert.equal(evaluatePolicy([{ action: 'allow', body: { foo: 'bar' } }], { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'ping_tool', arguments: {} } }).allowed, false)
	assert.equal(evaluatePolicy([{ action: 'deny', body: { foo: 'bar' } }, { action: 'allow' }], { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'ping_tool', arguments: {} } }).allowed, true)
	assert.equal(evaluatePolicy([{ action: 'deny', params: { name: 'secret' } }, { action: 'allow' }], { url: 'https://mcp.example.test/mcp', method: 'GET' }).allowed, true)
	assert.equal(evaluatePolicy([{ action: 'deny', description: 'disabled' }], { url: 'https://mcp.example.test/mcp', method: 'tools/list', params: {} }).allowed, false)
	assert.equal(evaluatePolicy([{ action: 'deny', path: '/mcp' }, { action: 'allow' }], { url: 'https://mcp.example.test/mcp', method: 'tools/list', params: {} }).allowed, false)
	assert.equal(evaluatePolicy([{ action: 'allow', methods: ['tools/call'], params: { name: 'send_email', arguments: { to: '*@example.com' } } }], { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'send_email' }, ignoreArguments: true }).allowed, true)
	assert.equal(evaluatePolicy([{ action: 'allow', methods: ['tools/call'], params: { name: 'send_email', arguments: { to: '*@example.com' } } }], { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'delete_item' }, ignoreArguments: true }).allowed, false)
	assert.equal(evaluatePolicy([{ action: 'deny', methods: ['tools/call'], params: { name: 'list_items', arguments: { dangerous: true } } }, { action: 'allow', methods: ['tools/call'], params: { name: 'list_items' } }], { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'list_items' }, ignoreArguments: true }).allowed, true)
	assert.equal(evaluatePolicy(policy, { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'delete_item' }, ignoreArguments: true }).allowed, false)
	assert.equal(evaluatePolicy(policy, { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'list_items' }, ignoreArguments: true }).allowed, true)
	assert.equal(evaluatePolicy([{ action: 'allow', methods: ['tools/call'], params: { name: 'send', arguments: null } }], { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'send', arguments: {} } }).allowed, true)
	assert.equal(evaluatePolicy([{ action: 'allow', methods: ['tools/call'], params: { name: 'send', arguments: null } }], { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'send', arguments: null } }).allowed, true)
	assert.equal(evaluatePolicy([{ action: 'allow', methods: ['tools/call'], params: { name: 'send', arguments: null } }], { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'send' } }).allowed, true)
	assert.equal(evaluatePolicy([{ action: 'allow', methods: ['tools/call'], params: { name: 'send', arguments: null } }], { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'send', arguments: { a: 1 } } }).allowed, false)
	assert.equal(evaluatePolicy([{ action: 'deny', methods: ['tools/call'], params: { name: 'send', arguments: null } }, { action: 'allow' }], { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'send', arguments: {} } }).allowed, false)
	assert.equal(evaluatePolicy([{ action: 'deny', methods: ['tools/call'], params: { name: 'send', arguments: null } }, { action: 'allow' }], { url: 'https://mcp.example.test/mcp', method: 'tools/call', params: { name: 'send', arguments: { a: 1 } } }).allowed, true)
	assert.equal(evaluatePolicy([{ action: 'allow', methods: ['ping'], params: null }], { url: 'https://mcp.example.test/mcp', method: 'ping', params: {} }).allowed, true)
	assert.equal(evaluatePolicy([{ action: 'allow', methods: ['ping'], params: null }], { url: 'https://mcp.example.test/mcp', method: 'ping', params: { extra: 1 } }).allowed, false)
})

test('static, unauthenticated, SSE, stateful session, and side-by-side HTTP/MCP apps share policy and audit logs', async () => {
	const seen = []
	let deletedSessions = []
	await withUpstream(async (upReq, upRes) => {
		const rawBody = await readBody(upReq)
		const parsed = rawBody ? JSON.parse(rawBody) : null
		seen.push({
			method: upReq.method,
			url: upReq.url,
			headers: upReq.headers,
			body: parsed
		})
		if (upReq.url === '/http/hello') {
			sendJson(upRes, { kind: 'http' })
			return
		}
		if (upReq.url === '/mcp/sse') {
			upRes.writeHead(200, { 'content-type': 'text/event-stream', 'x-request-id': 'req_sse_1' })
			upRes.write(`event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: parsed.id, result: { content: [{ type: 'text', text: 'from-sse' }] } })}\n\n`)
			upRes.end()
			return
		}
		if (upReq.url === '/mcp/stateful') {
			if (upReq.method === 'DELETE') {
				deletedSessions.push(upReq.headers['mcp-session-id'])
				upRes.writeHead(204)
				upRes.end()
				return
			}
			if (parsed.method === 'initialize') {
				sendJson(upRes, { jsonrpc: '2.0', id: parsed.id, result: { protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'stateful', version: '1.0.0' } } }, 200, { 'mcp-session-id': 'sess-123' })
				return
			}
			if (parsed.method === 'notifications/initialized') {
				upRes.writeHead(202)
				upRes.end()
				return
			}
			if (!upReq.headers['mcp-session-id']) {
				sendJson(upRes, { error: 'Missing Mcp-Session-Id header; initialize required' }, 400)
				return
			}
			assert.equal(upReq.headers['mcp-session-id'], 'sess-123')
			sendJson(upRes, { jsonrpc: '2.0', id: parsed.id, result: { tools: [{ name: 'stateful_ping' }] } })
			return
		}
		if (upReq.url === '/mcp/err') {
			sendJson(upRes, { error: `Rejected token ${upReq.headers.authorization?.replace(/^Bearer\s+/, '')}` }, 401)
			return
		}
		if (upReq.url === '/mcp/basic' && parsed) {
			if (parsed.method === 'tools/list') {
				sendJson(upRes, { jsonrpc: '2.0', id: parsed.id, result: { tools: [{ name: 'list_items' }, { name: 'delete_item' }] } }, 200, { 'x-request-id': 'req_mcp_1' })
				return
			}
			if (parsed.method === 'tools/call') {
				sendJson(upRes, { jsonrpc: '2.0', id: parsed.id, result: { content: [{ type: 'text', text: JSON.stringify({ called: parsed.params.name, auth: upReq.headers.authorization || null }) }] } }, 200, { 'x-request-id': 'req_mcp_2' })
				return
			}
		}
		sendJson(upRes, { error: 'not found' }, 404)
	}, async ({ url: upstreamUrl }) => {
		const { session } = createTestSession({ capabilities: ['admin'] })
		const httpApp = mcpResult(await mcp(session.token, 'control', {
			action: 'connect_app',
			provider: 'github',
			baseUrl: `${upstreamUrl}/http`,
			credentials: 'http_tok'
		})).app
		const mcpApp = mcpResult(await mcp(session.token, 'control', {
			action: 'connect_app',
			provider: 'github',
			protocol: 'mcp',
			baseUrl: `${upstreamUrl}/mcp/basic`,
			credentials: 'mcp_secret_tok',
			policy: [
				{ action: 'allow', methods: ['ping', 'tools/list'] },
				{ action: 'deny', methods: ['tools/call'], params: { name: 'delete_*' }, description: 'Deletes blocked' },
				{ action: 'allow', methods: ['tools/call'], params: { name: ['list_*', 'send_msg'] } }
			]
		})).app
		assert.equal(mcpApp.protocol, 'mcp')
		assert.equal(httpApp.protocol, undefined)
		const tools = await rpcToolsList(session.token)
		assert.deepEqual(tools.map(t => t.name).sort(), ['control', 'github_http', 'github_mcp', 'google_http'])
		assert.deepEqual(mcpResult(await mcp(session.token, 'github_http', { url: '/hello' })), { kind: 'http' })
		assert.equal(seen.at(-1).headers.authorization, 'Bearer http_tok')
		const listed = mcpResult(await mcp(session.token, 'github_mcp', { method: 'tools/list' }))
		assert.deepEqual(listed.tools.map(t => t.name), ['list_items'])
		assert.equal(seen.at(-1).headers.authorization, 'Bearer mcp_secret_tok')
		const called = mcpResult(await mcp(session.token, 'github_mcp', { method: 'tools/call', params: { name: 'list_items', arguments: {} } }))
		assert.deepEqual(JSON.parse(called.content[0].text), { called: 'list_items', auth: 'Bearer mcp_secret_tok' })
		const denied = await mcp(session.token, 'github_mcp', { method: 'tools/call', params: { name: 'delete_item', arguments: {} } })
		assert.equal(denied.isError, true)
		assert.match(denied.content[0].text, /Deletes blocked/)
		const emptyPolicyChild = mcpResult(await mcp(session.token, 'control', {
			action: 'create_session',
			name: 'deny-all',
			linkAppIds: [mcpApp.id],
			policy: []
		}))
		const deniedList = await mcp(emptyPolicyChild.session.token, 'github_mcp', { method: 'tools/list' })
		assert.equal(deniedList.isError, true)
		const blanketDenyChild = mcpResult(await mcp(session.token, 'control', {
			action: 'create_session',
			name: 'blanket-deny',
			linkAppIds: [mcpApp.id],
			policy: [{ action: 'deny', description: 'MCP disabled' }]
		}))
		const blanketDeniedList = await mcp(blanketDenyChild.session.token, 'github_mcp', { method: 'tools/list' })
		assert.equal(blanketDeniedList.isError, true)
		assert.match(blanketDeniedList.content[0].text, /MCP disabled/)
		const blanketDeniedPing = await mcp(blanketDenyChild.session.token, 'github_mcp', { method: 'ping' })
		assert.equal(blanketDeniedPing.isError, true)
		const noListChild = mcpResult(await mcp(session.token, 'control', {
			action: 'create_session',
			name: 'no-tools-list',
			linkAppIds: [mcpApp.id],
			policy: [{ action: 'allow', methods: ['tools/call'], params: { name: 'list_*' } }]
		}))
		const noListRes = await mcp(noListChild.session.token, 'github_mcp', { method: 'tools/list' })
		assert.equal(noListRes.isError, true)
		assert.match(noListRes.content[0].text, /tools\/list/)
		const unfilteredChild = mcpResult(await mcp(session.token, 'control', {
			action: 'create_session',
			name: 'unfiltered-blocked-by-parent',
			linkAppIds: [mcpApp.id],
			policy: [{ action: 'allow', methods: ['tools/list'], filter: false }, { action: 'allow' }]
		}))
		const stillFiltered = mcpResult(await mcp(unfilteredChild.session.token, 'github_mcp', { method: 'tools/list' }))
		assert.deepEqual(stillFiltered.tools.map(t => t.name), ['list_items'])
		const openInspectApp = mcpResult(await mcp(session.token, 'control', {
			action: 'connect_app',
			provider: 'inspectmcp',
			protocol: 'mcp',
			baseUrl: `${upstreamUrl}/mcp/basic`,
			credentials: null,
			link: false
		})).app
		const inspector = mcpResult(await mcp(session.token, 'control', {
			action: 'create_session',
			name: 'inspector',
			linkAppIds: [openInspectApp.id],
			policy: [{ action: 'allow', methods: ['tools/list'], filter: false }]
		}))
		const inspected = mcpResult(await mcp(inspector.session.token, 'inspectmcp_mcp', { method: 'tools/list' }))
		assert.deepEqual(inspected.tools.map(t => t.name), ['list_items', 'delete_item'])
		const inspectorCall = await mcp(inspector.session.token, 'inspectmcp_mcp', { method: 'tools/call', params: { name: 'list_items', arguments: {} } })
		assert.equal(inspectorCall.isError, true)
		const badMethod = await mcp(session.token, 'github_mcp', { method: 'initialize' })
		assert.equal(badMethod.isError, true)
		const logs = mcpResult(await mcp(session.token, 'control', { action: 'list_logs', provider: 'github' })).logs
		assert.ok(logs.some(l => l.method === 'MCP' && l.url.endsWith('#list_items') && l.allowed === true && l.requestId === 'req_mcp_2'))
		assert.ok(logs.some(l => l.method === 'MCP' && l.url.endsWith('#delete_item') && l.allowed === false))
		const openApp = mcpResult(await mcp(session.token, 'control', {
			action: 'connect_app',
			provider: 'openmcp',
			protocol: 'mcp',
			baseUrl: `${upstreamUrl}/mcp/basic`,
			credentials: null
		})).app
		const openCall = mcpResult(await mcp(session.token, 'openmcp_mcp', { method: 'tools/call', params: { name: 'list_items' } }))
		assert.equal(JSON.parse(openCall.content[0].text).auth, null)
		mcpResult(await mcp(session.token, 'control', { action: 'update_app', appId: mcpApp.id, credentials: null }))
		const clearedCall = mcpResult(await mcp(session.token, 'github_mcp', { method: 'tools/call', params: { name: 'list_items' } }))
		assert.equal(JSON.parse(clearedCall.content[0].text).auth, null)
		assert.ok(openApp.id)
		mcpResult(await mcp(session.token, 'control', {
			action: 'connect_app',
			provider: 'ssemcp',
			protocol: 'mcp',
			baseUrl: `${upstreamUrl}/mcp/sse`,
			credentials: null
		}))
		const sseCall = mcpResult(await mcp(session.token, 'ssemcp_mcp', { method: 'tools/call', params: { name: 'echo' } }))
		assert.equal(sseCall.content[0].text, 'from-sse')
		mcpResult(await mcp(session.token, 'control', {
			action: 'connect_app',
			provider: 'statemcp',
			protocol: 'mcp',
			baseUrl: `${upstreamUrl}/mcp/stateful`,
			credentials: null
		}))
		const statefulList = mcpResult(await mcp(session.token, 'statemcp_mcp', { method: 'tools/list' }))
		assert.deepEqual(statefulList.tools.map(t => t.name), ['stateful_ping'])
		assert.deepEqual(deletedSessions, ['sess-123'])
		mcpResult(await mcp(session.token, 'control', {
			action: 'connect_app',
			provider: 'errmcp',
			protocol: 'mcp',
			baseUrl: `${upstreamUrl}/mcp/err`,
			credentials: 'super_secret_token_xyz'
		}))
		const errRes = await mcp(session.token, 'errmcp_mcp', { method: 'tools/list' })
		assert.equal(errRes.isError, true)
		assert.equal(errRes.content[0].text.includes('super_secret_token_xyz'), false)
		assert.match(errRes.content[0].text, /\[REDACTED\]/)
		const flow = mcpResult(await mcp(session.token, 'control', {
			action: 'connect_app',
			provider: 'browsermcp',
			protocol: 'mcp',
			baseUrl: `${upstreamUrl}/mcp/basic`
		}, baseUrl()))
		assert.equal(flow.actionRequired, 'browser_flow')
		const code = new URL(flow.connectUrl).searchParams.get('code')
		const missingCreds = await req('POST', '/apps/connect', {
			body: { code, provider: 'browsermcp', baseUrl: `${upstreamUrl}/mcp/basic` },
			headers: { origin: baseUrl() }
		})
		assert.equal(missingCreds.status, 400)
		const missingMcpBase = await mcp(session.token, 'control', {
			action: 'connect_app',
			provider: 'nobase',
			protocol: 'mcp'
		})
		assert.equal(missingMcpBase.isError, true)
		assert.match(missingMcpBase.content[0].text, /Valid https:\/\/ baseUrl is required for MCP apps/)
		const submit = await req('POST', '/apps/connect', {
			body: { code, provider: 'browsermcp', baseUrl: `${upstreamUrl}/mcp/basic`, credentials: null },
			headers: { origin: baseUrl() }
		})
		assert.equal(submit.status, 200)
		assert.equal(submit.data.connected, true)
		const browserCall = mcpResult(await mcp(session.token, 'browsermcp_mcp', { method: 'tools/list' }))
		assert.equal(browserCall.tools.length, 2)
	})
})

test('headless MCP OAuth discovery, DCR, PKCE callback, refresh dedupe, reauth, and revoke', async () => {
	const core = createCore({ dbPath: ':memory:', rootToken: 'mcp-oauth-root', userAgent: 'jump-test-ua/9.9' })
	await new Promise(resolve => core.server.listen(0, '127.0.0.1', resolve))
	const corePort = core.server.address().port
	const coreBase = `http://127.0.0.1:${corePort}`
	let lastAuthParams = null
	let refreshCalls = 0
	let revokedToken = null
	let currentToken = 'access_v1'
	try {
		await withUpstream(async (upReq, upRes) => {
			const parsedUrl = new URL(upReq.url, 'https://api.example.test')
			const rawBody = await readBody(upReq)
			if (parsedUrl.pathname === '/mcp' && upReq.method === 'GET') {
				upRes.writeHead(401, {
					'www-authenticate': `Bearer resource_metadata="https://${upReq.headers.host}/.well-known/oauth-protected-resource"`
				})
				upRes.end()
				return
			}
			if (parsedUrl.pathname === '/.well-known/oauth-protected-resource') {
				assert.equal(upReq.headers['user-agent'], 'jump-test-ua/9.9')
				sendJson(upRes, {
					resource: `https://${upReq.headers.host}/mcp`,
					authorization_servers: [`https://${upReq.headers.host}`],
					scopes_supported: ['mcp:read', 'mcp:write']
				})
				return
			}
			if (parsedUrl.pathname === '/.well-known/oauth-authorization-server') {
				sendJson(upRes, {
					issuer: `https://${upReq.headers.host}`,
					authorization_endpoint: `https://${upReq.headers.host}/oauth/authorize`,
					token_endpoint: `https://${upReq.headers.host}/oauth/token`,
					registration_endpoint: `https://${upReq.headers.host}/oauth/register`,
					revocation_endpoint: `https://${upReq.headers.host}/oauth/revoke`
				})
				return
			}
			if (parsedUrl.pathname === '/oauth/register') {
				assert.equal(upReq.headers['user-agent'], 'jump-test-ua/9.9')
				sendJson(upRes, { client_id: 'dcr_client_1', client_secret: 'dcr_secret_1' }, 201)
				return
			}
			if (parsedUrl.pathname === '/oauth/token') {
				const form = new URLSearchParams(rawBody)
				assert.equal(upReq.headers.authorization, `Basic ${Buffer.from('dcr_client_1:dcr_secret_1').toString('base64')}`)
				assert.equal(form.get('resource'), `https://${upReq.headers.host}/mcp`)
				if (form.get('grant_type') === 'authorization_code') {
					const expectedChallenge = createHash('sha256').update(form.get('code_verifier')).digest('base64url')
					assert.equal(expectedChallenge, lastAuthParams.get('code_challenge'))
					sendJson(upRes, { access_token: 'access_v1', refresh_token: 'refresh_v1', expires_in: 3600, scope: 'mcp:read' })
					return
				}
				if (form.get('grant_type') === 'refresh_token') {
					refreshCalls++
					await new Promise(resolve => setTimeout(resolve, 40))
					currentToken = `access_v${refreshCalls + 1}`
					sendJson(upRes, { access_token: currentToken, refresh_token: `refresh_v${refreshCalls + 1}`, expires_in: 3600 })
					return
				}
			}
			if (parsedUrl.pathname === '/oauth/revoke') {
				revokedToken = new URLSearchParams(rawBody).get('token')
				sendJson(upRes, { ok: true })
				return
			}
			if (parsedUrl.pathname === '/mcp' && upReq.method === 'POST') {
				const body = JSON.parse(rawBody)
				assert.equal(upReq.headers.authorization, `Bearer ${currentToken}`)
				sendJson(upRes, { jsonrpc: '2.0', id: body.id, result: { ok: true, tokenSeen: currentToken } })
				return
			}
			if (parsedUrl.pathname === '/no-dcr/.well-known/oauth-authorization-server') {
				sendJson(upRes, {
					authorization_endpoint: `https://${upReq.headers.host}/oauth/authorize`,
					token_endpoint: `https://${upReq.headers.host}/oauth/token`
				})
				return
			}
			if (parsedUrl.pathname === '/no-dcr/mcp' && upReq.method === 'GET') {
				upRes.writeHead(401, {
					'www-authenticate': `Bearer resource_metadata="https://${upReq.headers.host}/no-dcr/.well-known/oauth-protected-resource"`
				})
				upRes.end()
				return
			}
			if (parsedUrl.pathname === '/no-dcr/.well-known/oauth-protected-resource') {
				sendJson(upRes, {
					resource: `https://${upReq.headers.host}/no-dcr/mcp`,
					authorization_servers: [`https://${upReq.headers.host}/no-dcr`]
				})
				return
			}
			sendJson(upRes, { error: 'not found' }, 404)
		}, async ({ url: upstreamUrl }) => {
			const userRes = await fetch(`${coreBase}/api/users`, {
				method: 'POST',
				headers: { authorization: 'Bearer mcp-oauth-root', 'content-type': 'application/json' },
				body: JSON.stringify({})
			})
			const { user } = await userRes.json()
			const sessRes = await fetch(`${coreBase}/api/users/${user.id}/sessions`, {
				method: 'POST',
				headers: { authorization: 'Bearer mcp-oauth-root', 'content-type': 'application/json' },
				body: JSON.stringify({ capabilities: ['admin'] })
			})
			const { session } = await sessRes.json()
			const noDcr = await rpcCall(session.token, 'control', {
				action: 'connect_app',
				provider: 'nodcr',
				protocol: 'mcp',
				baseUrl: `${upstreamUrl}/no-dcr/mcp`
			}, coreBase)
			assert.equal(noDcr.isError, true)
			assert.match(noDcr.content[0].text, /dynamic client registration/i)
			const oauthStart = mcpResult(await rpcCall(session.token, 'control', {
				action: 'connect_app',
				provider: 'linear',
				protocol: 'mcp',
				baseUrl: `${upstreamUrl}/mcp`,
				name: 'Linear MCP'
			}, coreBase))
			assert.equal(oauthStart.actionRequired, 'oauth_flow')
			const authUrl = new URL(oauthStart.connectUrl)
			lastAuthParams = authUrl.searchParams
			assert.equal(lastAuthParams.get('client_id'), 'dcr_client_1')
			assert.equal(lastAuthParams.get('code_challenge_method'), 'S256')
			assert.equal(lastAuthParams.get('scope'), 'mcp:read mcp:write')
			const rawStateRow = core.db.sqlite.prepare("SELECT payload FROM states WHERE type = 'state'").get()
			assert.equal(rawStateRow.payload.includes('dcr_secret_1'), false)
			assert.equal(rawStateRow.payload.includes('codeVerifier'), false)
			const cbRes = await fetch(`${coreBase}/oauth/callback?code=auth_code_1&state=${encodeURIComponent(lastAuthParams.get('state'))}`)
			assert.equal(cbRes.status, 200)
			const apps = mcpResult(await rpcCall(session.token, 'control', { action: 'list_apps' }, coreBase)).apps
			assert.equal(apps.length, 1)
			const linearApp = apps[0]
			assert.equal(linearApp.protocol, 'mcp')
			assert.equal(linearApp.type, 'oauth')
			const ping1 = mcpResult(await rpcCall(session.token, 'linear_mcp', { method: 'ping' }, coreBase))
			assert.deepEqual(ping1, { ok: true, tokenSeen: 'access_v1' })
			core.db.apps.update(linearApp.id, { expiresAt: Date.now() - 1000 })
			const [r1, r2] = await Promise.all([
				rpcCall(session.token, 'linear_mcp', { method: 'ping' }, coreBase),
				rpcCall(session.token, 'linear_mcp', { method: 'ping' }, coreBase)
			])
			assert.equal(refreshCalls, 1)
			assert.equal(mcpResult(r1).tokenSeen, 'access_v2')
			assert.equal(mcpResult(r2).tokenSeen, 'access_v2')
			const reauthStart = mcpResult(await rpcCall(session.token, 'control', {
				action: 'connect_app',
				appId: linearApp.id
			}, coreBase))
			assert.equal(reauthStart.actionRequired, 'oauth_flow')
			lastAuthParams = new URL(reauthStart.connectUrl).searchParams
			const reauthCb = await fetch(`${coreBase}/oauth/callback?code=auth_code_2&state=${encodeURIComponent(lastAuthParams.get('state'))}`)
			assert.equal(reauthCb.status, 200)
			await rpcCall(session.token, 'control', { action: 'disconnect_app', appId: linearApp.id }, coreBase)
			assert.equal(revokedToken, 'refresh_v1')
		})
	} finally {
		await core.close()
	}
})

test('MCP OAuth revoke and refresh stay on MCP path when using a built-in provider slug', async () => {
	const core = createCore({ dbPath: ':memory:', rootToken: 'mcp-builtin-root' })
	await new Promise(resolve => core.server.listen(0, '127.0.0.1', resolve))
	const coreBase = `http://127.0.0.1:${core.server.address().port}`
	let revokedToken = null
	try {
		await withUpstream(async (upReq, upRes) => {
			const parsedUrl = new URL(upReq.url, 'https://api.example.test')
			const rawBody = await readBody(upReq)
			if (parsedUrl.pathname === '/oauth/revoke') {
				revokedToken = new URLSearchParams(rawBody).get('token')
				sendJson(upRes, { ok: true })
				return
			}
			sendJson(upRes, { error: 'not found' }, 404)
		}, async ({ url: upstreamUrl }) => {
			const userRes = await fetch(`${coreBase}/api/users`, {
				method: 'POST',
				headers: { authorization: 'Bearer mcp-builtin-root', 'content-type': 'application/json' },
				body: JSON.stringify({})
			})
			const { user } = await userRes.json()
			const sessRes = await fetch(`${coreBase}/api/users/${user.id}/sessions`, {
				method: 'POST',
				headers: { authorization: 'Bearer mcp-builtin-root', 'content-type': 'application/json' },
				body: JSON.stringify({ capabilities: ['admin'] })
			})
			const { session } = await sessRes.json()
			const mcpApp = core.db.apps.create({
				userId: user.id,
				provider: 'github',
				protocol: 'mcp',
				type: 'oauth',
				name: 'GitHub MCP',
				baseUrl: `${upstreamUrl}/mcp`,
				credentials: {
					accessToken: 'mcp_access_1',
					refreshToken: 'mcp_refresh_1',
					revocationEndpoint: `${upstreamUrl}/oauth/revoke`
				},
				expiresAt: Date.now() - 1000
			})
			core.db.links.create({ sessionId: session.id, appId: mcpApp.id })
			const resolved = await core.providers.getProvider('github').resolveCredentials(mcpApp)
			assert.deepEqual(resolved, { headers: { authorization: 'Bearer mcp_access_1' } })
			await rpcCall(session.token, 'control', { action: 'disconnect_app', appId: mcpApp.id }, coreBase)
			assert.equal(revokedToken, 'mcp_refresh_1')
		})
	} finally {
		await core.close()
	}
})

test('MCP OAuth re-auth reuses DCR client on matching endpoints and clears old refreshToken on rotation', async () => {
	const core = createCore({ dbPath: ':memory:', rootToken: 'mcp-rotate-root' })
	await new Promise(resolve => core.server.listen(0, '127.0.0.1', resolve))
	const coreBase = `http://127.0.0.1:${core.server.address().port}`
	let regCount = 0
	let tokenPath = '/oauth/token'
	try {
		await withUpstream(async (upReq, upRes) => {
			const parsedUrl = new URL(upReq.url, 'https://api.example.test')
			const rawBody = await readBody(upReq)
			if (parsedUrl.pathname === '/mcp' && upReq.method === 'GET') {
				upRes.writeHead(401, {
					'www-authenticate': `Bearer resource_metadata="https://${upReq.headers.host}/.well-known/oauth-protected-resource"`
				})
				upRes.end()
				return
			}
			if (parsedUrl.pathname === '/.well-known/oauth-protected-resource') {
				sendJson(upRes, {
					resource: `https://${upReq.headers.host}/mcp`,
					authorization_servers: [`https://${upReq.headers.host}`]
				})
				return
			}
			if (parsedUrl.pathname === '/.well-known/oauth-authorization-server') {
				sendJson(upRes, {
					authorization_endpoint: `https://${upReq.headers.host}/oauth/authorize`,
					token_endpoint: `https://${upReq.headers.host}${tokenPath}`,
					registration_endpoint: `https://${upReq.headers.host}/oauth/register`
				})
				return
			}
			if (parsedUrl.pathname === '/oauth/register') {
				regCount++
				sendJson(upRes, { client_id: `dcr_${regCount}`, client_secret: `secret_${regCount}` }, 201)
				return
			}
			if (parsedUrl.pathname === '/oauth/token' || parsedUrl.pathname === '/v2/oauth/token') {
				const form = new URLSearchParams(rawBody)
				if (form.get('code') === 'code_1') {
					sendJson(upRes, { access_token: 'tok_1', refresh_token: 'ref_1', expires_in: 3600 })
					return
				}
				sendJson(upRes, { access_token: 'tok_2', expires_in: 3600 })
				return
			}
			sendJson(upRes, { error: 'not found' }, 404)
		}, async ({ url: upstreamUrl }) => {
			const userRes = await fetch(`${coreBase}/api/users`, {
				method: 'POST',
				headers: { authorization: 'Bearer mcp-rotate-root', 'content-type': 'application/json' },
				body: JSON.stringify({})
			})
			const { user } = await userRes.json()
			const sessRes = await fetch(`${coreBase}/api/users/${user.id}/sessions`, {
				method: 'POST',
				headers: { authorization: 'Bearer mcp-rotate-root', 'content-type': 'application/json' },
				body: JSON.stringify({ capabilities: ['admin'] })
			})
			const { session } = await sessRes.json()
			const start1 = mcpResult(await rpcCall(session.token, 'control', {
				action: 'connect_app',
				provider: 'rotatemcp',
				protocol: 'mcp',
				baseUrl: `${upstreamUrl}/mcp`
			}, coreBase))
			const state1 = new URL(start1.connectUrl).searchParams.get('state')
			assert.equal((await fetch(`${coreBase}/oauth/callback?code=code_1&state=${encodeURIComponent(state1)}`)).status, 200)
			const app = mcpResult(await rpcCall(session.token, 'control', { action: 'list_apps' }, coreBase)).apps[0]
			assert.equal(core.db.apps.get(app.id).credentials.refreshToken, 'ref_1')
			const reuseStart = mcpResult(await rpcCall(session.token, 'control', {
				action: 'connect_app',
				appId: app.id
			}, coreBase))
			assert.equal(regCount, 1)
			const reuseState = new URL(reuseStart.connectUrl).searchParams.get('state')
			assert.equal((await fetch(`${coreBase}/oauth/callback?code=code_reuse&state=${encodeURIComponent(reuseState)}`)).status, 200)
			assert.equal(core.db.apps.get(app.id).credentials.clientId, 'dcr_1')
			assert.equal(core.db.apps.get(app.id).credentials.refreshToken, 'ref_1')
			tokenPath = '/v2/oauth/token'
			const start2 = mcpResult(await rpcCall(session.token, 'control', {
				action: 'connect_app',
				appId: app.id
			}, coreBase))
			assert.equal(regCount, 2)
			const state2 = new URL(start2.connectUrl).searchParams.get('state')
			assert.equal((await fetch(`${coreBase}/oauth/callback?code=code_2&state=${encodeURIComponent(state2)}`)).status, 200)
			const updated = core.db.apps.get(app.id)
			assert.equal(updated.credentials.clientId, 'dcr_2')
			assert.equal(updated.credentials.refreshToken, null)
		})
	} finally {
		await core.close()
	}
})

test('MCP OAuth token, refresh, and revoke errors redact form secrets', async () => {
	await withUpstream(async (upReq, upRes) => {
		const rawBody = await readBody(upReq)
		sendJson(upRes, { error: `echoed ${rawBody} secret_client+val` }, 400)
	}, async ({ url: upstreamUrl }) => {
		const clientSecret = 'secret_client+val'
		await assert.rejects(
			() => exchangeMcpOAuthCode({
				tokenEndpoint: `${upstreamUrl}/oauth/token`,
				code: 'auth_code_secret',
				redirectUri: 'https://jump.example.test/oauth/callback',
				codeVerifier: 'pkce_verifier_secret',
				clientId: 'client_1',
				clientSecret
			}),
			err => {
				for (const secret of [clientSecret, 'auth_code_secret', 'pkce_verifier_secret']) {
					assert.equal(err.message.includes(secret), false, `leaked ${secret}`)
				}
				assert.match(err.message, /\[REDACTED\]/)
				return true
			}
		)
		await assert.rejects(
			() => refreshMcpOAuthToken({
				tokenEndpoint: `${upstreamUrl}/oauth/token`,
				refreshToken: 'refresh_secret_value',
				clientId: 'client_1',
				clientSecret
			}),
			err => {
				assert.equal(err.message.includes(clientSecret), false)
				assert.equal(err.message.includes('refresh_secret_value'), false)
				return true
			}
		)
		await assert.rejects(
			() => revokeMcpOAuthToken({
				revocationEndpoint: `${upstreamUrl}/oauth/revoke`,
				token: 'revoke_secret_value',
				clientId: 'client_1',
				clientSecret
			}),
			err => {
				assert.equal(err.message.includes(clientSecret), false)
				assert.equal(err.message.includes('revoke_secret_value'), false)
				return true
			}
		)
	})
})

test('MCP SSE returns before EOF, handles bare CR, and rejects JSON array payloads', async () => {
	const crParsed = parseSseJsonRpc('event: message\rdata: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\r\r', 1)
	assert.deepEqual(crParsed, { jsonrpc: '2.0', id: 1, result: { ok: true } })
	let openRes = null
	await withUpstream(async (upReq, upRes) => {
		const rawBody = await readBody(upReq)
		const parsed = rawBody ? JSON.parse(rawBody) : null
		if (upReq.url === '/mcp/open-sse') {
			openRes = upRes
			upRes.writeHead(200, { 'content-type': 'text/event-stream' })
			upRes.write(`event: message\rdata: ${JSON.stringify({ jsonrpc: '2.0', id: parsed.id, result: { streamed: true } })}\r\r`)
			return
		}
		if (upReq.url === '/mcp/array') {
			sendJson(upRes, [{ jsonrpc: '2.0', id: parsed.id, result: { bad: true } }])
			return
		}
		if (upReq.url === '/mcp/empty-rpc') {
			sendJson(upRes, { jsonrpc: '2.0', id: parsed.id })
			return
		}
		sendJson(upRes, { error: 'not found' }, 404)
	}, async ({ url: upstreamUrl }) => {
		try {
			const res = await callUpstreamMcp({
				url: `${upstreamUrl}/mcp/open-sse`,
				method: 'ping',
				timeoutMs: 2000
			})
			assert.deepEqual(res, { streamed: true })
			await assert.rejects(
				() => callUpstreamMcp({ url: `${upstreamUrl}/mcp/array`, method: 'ping', timeoutMs: 2000 }),
				err => err.status === 502
			)
			await assert.rejects(
				() => callUpstreamMcp({ url: `${upstreamUrl}/mcp/empty-rpc`, method: 'ping', timeoutMs: 2000 }),
				err => err.status === 502 && /missing result and error/i.test(err.message)
			)
			await assert.rejects(
				() => callUpstreamMcp({ url: 'https://user:pass@api.example.test/mcp', method: 'ping', timeoutMs: 2000 }),
				err => err.status === 400 && /embedded credentials/i.test(err.message)
			)
		} finally {
			openRes?.destroy()
		}
	})
})

test('discoverOAuth fails fast on blocked or broken metadata candidates', async () => {
	let hits = 0
	await withUpstream(async (upReq, upRes) => {
		const parsedUrl = new URL(upReq.url, 'https://api.example.test')
		if (parsedUrl.pathname === '/blocked/mcp') {
			upRes.writeHead(401, {
				'www-authenticate': 'Bearer resource_metadata="http://127.0.0.1/.well-known/oauth-protected-resource"'
			})
			upRes.end()
			return
		}
		if (parsedUrl.pathname === '/bad-enc/mcp') {
			upRes.writeHead(401)
			upRes.end()
			return
		}
		hits++
		upRes.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'bogus' })
		upRes.end('{}')
	}, async ({ url: upstreamUrl }) => {
		await assert.rejects(
			() => discoverOAuth(`${upstreamUrl}/blocked/mcp`),
			err => err.status === 403
		)
		assert.equal(hits, 0)
		await assert.rejects(
			() => discoverOAuth(`${upstreamUrl}/bad-enc/mcp`),
			err => err.status === 502
		)
		assert.equal(hits, 1)
	})
})

test('MCP JSON-RPC follows 307/308 redirects, strips auth cross-origin, ignores 302, and rechecks policy', async () => {
	let targetAuth = null
	let crossAuth = null
	await withUpstream(async (upReq, upRes) => {
		const rawBody = await readBody(upReq)
		const parsed = rawBody ? JSON.parse(rawBody) : null
		crossAuth = upReq.headers.authorization || null
		sendJson(upRes, { jsonrpc: '2.0', id: parsed.id, result: { hop: 'cross', method: upReq.method } })
	}, async ({ url: crossUrl }) => {
		await withUpstream(async (upReq, upRes) => {
			const rawBody = await readBody(upReq)
			const parsed = rawBody ? JSON.parse(rawBody) : null
			if (upReq.url === '/mcp') {
				upRes.writeHead(307, { location: '/mcp/v2' })
				upRes.end()
				return
			}
			if (upReq.url === '/mcp/v2') {
				targetAuth = upReq.headers.authorization || null
				sendJson(upRes, { jsonrpc: '2.0', id: parsed.id, result: { hop: 'same', method: upReq.method } })
				return
			}
			if (upReq.url === '/mcp/list') {
				upRes.writeHead(307, { location: '/mcp/list/v2' })
				upRes.end()
				return
			}
			if (upReq.url === '/mcp/list/v2') {
				sendJson(upRes, { jsonrpc: '2.0', id: parsed.id, result: { tools: [{ name: 'public' }, { name: 'secret' }] } })
				return
			}
			if (upReq.url === '/mcp/cross') {
				upRes.writeHead(308, { location: `${crossUrl}/mcp` })
				upRes.end()
				return
			}
			if (upReq.url === '/mcp/302') {
				upRes.writeHead(302, { location: '/mcp/v2' })
				upRes.end()
				return
			}
			sendJson(upRes, { error: 'not found' }, 404)
		}, async ({ url: upstreamUrl }) => {
			const credentials = { headers: { authorization: 'Bearer tok_redir' } }
			const same = await callUpstreamMcp({ url: `${upstreamUrl}/mcp`, credentials, method: 'ping' })
			assert.deepEqual(same, { hop: 'same', method: 'POST' })
			assert.equal(targetAuth, 'Bearer tok_redir')
			const cross = await callUpstreamMcp({ url: `${upstreamUrl}/mcp/cross`, credentials, method: 'ping' })
			assert.deepEqual(cross, { hop: 'cross', method: 'POST' })
			assert.equal(crossAuth, null)
			await assert.rejects(
				() => callUpstreamMcp({ url: `${upstreamUrl}/mcp/302`, credentials, method: 'ping' }),
				err => err.status === 302
			)
			const { session } = createTestSession({ capabilities: ['admin'] })
			mcpResult(await mcp(session.token, 'control', {
				action: 'connect_app',
				provider: 'redirmcp',
				protocol: 'mcp',
				baseUrl: `${upstreamUrl}/mcp`,
				credentials: 'tok_redir',
				policy: [{ action: 'deny', path: '/mcp/v2' }, { action: 'allow' }]
			}))
			const blocked = await mcp(session.token, 'redirmcp_mcp', { method: 'ping' })
			assert.equal(blocked.isError, true)
			assert.match(blocked.content[0].text, /Policy violation/i)
			const logsRes = await req('GET', '/api/logs?provider=redirmcp', { token: session.token })
			assert.equal(logsRes.data.logs[0].allowed, false)
			assert.equal(logsRes.data.logs[0].url, `${upstreamUrl}/mcp/v2#ping`)
			mcpResult(await mcp(session.token, 'control', {
				action: 'connect_app',
				provider: 'redirlist',
				protocol: 'mcp',
				baseUrl: `${upstreamUrl}/mcp/list`,
				credentials: 'tok_redir',
				policy: [{ action: 'deny', path: '/mcp/list/v2', methods: ['tools/call'], params: { name: 'secret' } }, { action: 'allow' }]
			}))
			const listed = mcpResult(await mcp(session.token, 'redirlist_mcp', { method: 'tools/list' }))
			assert.deepEqual(listed.tools, [{ name: 'public' }])
			const listLogs = await req('GET', '/api/logs?provider=redirlist', { token: session.token })
			assert.equal(listLogs.data.logs[0].allowed, true)
			assert.equal(listLogs.data.logs[0].url, `${upstreamUrl}/mcp/list/v2#tools/list`)
		})
	})
})
