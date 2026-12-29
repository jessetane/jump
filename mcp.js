import RpcEngine from 'rpc-engine'
import { ALLOWED_MCP_METHODS } from './policy.js'
import { parseProviderTool } from './providers/index.js'
import { getBaseUrl } from './net.js'
import { APP_NAME, APP_VERSION, CAPABILITIES, assertKeys, getBody, hasCapability, httpError, isPlainObject, sendJson } from './util.js'

export { createMcp }

function formatProviderServices (provider) {
	const entries = Object.values(provider.services || {})
	if (entries.length === 0) return ''
	const items = entries.map(svc => {
		const modes = Object.keys(svc.scopes || {})
		if (modes.length === 2 && modes.includes('read') && modes.includes('write')) return svc.id
		return `${svc.id} [${modes.join(', ')}]`
	})
	return `${provider.id}: ${items.join(', ')}`
}

function buildControlActions (api, shell) {
	const s = shell ? api.shell : null
	return Object.assign(Object.create(null), {
		...(s ? { whoami: { cap: null, handle: s.whoami, props: [] } } : {}),
		list_sessions: { cap: null, handle: s ? s.listSessions : api.auth.listSessions, props: [] },
		get_session: { cap: null, handle: s ? s.getSession : api.auth.getSession, props: ['sessionId'] },
		create_session: { cap: null, handle: api.auth.createSession, props: ['name', 'linkAppIds', 'policy', 'ttl', 'capabilities'] },
		update_session: { cap: null, handle: s ? s.updateSession : api.auth.updateSession, props: ['sessionId', 'name', 'capabilities', 'rotateToken'] },
		revoke_session: { cap: null, handle: api.auth.revokeSession, props: ['sessionId', 'allOthers'] },
		list_logs: { cap: null, handle: s ? s.listLogs : api.proxy.listLogs, props: ['sessionId', 'appId', 'provider', 'allowed', 'limit'] },
		get_app: { cap: null, handle: s ? s.getApp : api.apps.get, props: ['appId'] },
		list_apps: { cap: 'audit', handle: s ? s.listApps : api.apps.list, props: [] },
		connect_app: { cap: 'admin', handle: api.apps.connect, props: ['appId', 'provider', 'protocol', 'type', 'name', 'baseUrl', 'credentials', 'services', 'policy', 'docs', 'link', 'returnUrl'] },
		disconnect_app: { cap: 'admin', handle: api.apps.disconnect, props: ['appId', 'revoke'] },
		update_app: { cap: 'admin', handle: api.apps.update, props: ['appId', 'name', 'baseUrl', 'credentials', 'policy', 'docs'] },
		share_app: { cap: 'admin', handle: s ? s.share : api.apps.share, props: s ? ['appId', 'account', 'provider', 'policy'] : ['appId', 'userId', 'policy'] },
		unshare_app: { cap: 'admin', handle: s ? s.unshare : api.apps.unshare, props: s ? ['appId', 'account', 'provider'] : ['appId', 'userId'] },
		link_app: { cap: 'admin', handle: api.apps.link, props: ['sessionId', 'appId', 'policy'] },
		unlink_app: { cap: 'admin', handle: api.apps.unlink, props: ['sessionId', 'appId'] },
		...(s ? {
			link_login: { cap: 'admin', handle: s.linkLogin, props: ['provider', 'merge'] },
			unlink_login: { cap: 'admin', handle: s.unlinkLogin, props: ['loginId', 'provider', 'account'] }
		} : {})
	})
}

const POLICY_SCHEMA = {
	type: ['array', 'null'],
	description: 'Ordered list of rules evaluated top-to-bottom (first match wins; unmatched requests are denied). Semantics: (1) null or omitted = unrestricted allow-all; [] = deny-all. (2) Within a rule, all present fields (methods, origin, path, query, body, params) are ANDed; omitted fields match anything. Place specific deny rules BEFORE broader allow rules. (3) Applies to connect_app, update_app, create_session (with linkAppIds), link_app, and share_app; every configured layer (upstream app policy, optional share_app ceiling, parent session ceilings, and session link_app policy) must independently allow each request. (4) Prefer minimal allowlists over denylists.',
	items: {
		type: 'object',
		required: ['action'],
		properties: {
			action: {
				type: 'string',
				enum: ['allow', 'deny'],
				description: 'Rule outcome when all predicates on this rule match: "allow" or "deny".'
			},
			methods: {
				type: 'array',
				items: { type: 'string' },
				description: 'HTTP methods (case-insensitive: "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"), MCP methods (case-sensitive: "tools/list", "tools/call", "resources/list", "resources/read", "prompts/list", "prompts/get", "ping", or "tools/*", "resources/*", "prompts/*"), or "*". Omit (or use ["*"]) to match all methods.'
			},
			origin: {
				type: 'string',
				description: 'HTTPS origin glob without path or query (e.g. "https://sheets.googleapis.com" or "https://*.googleapis.com"). Always set origin on multi-host providers like Google so a path rule such as "/v4/spreadsheets/**" cannot match another host.'
			},
			path: {
				type: 'string',
				description: 'Case-insensitive URL pathname glob (* matches within one segment excluding "/", ** matches across segments). Trailing "/**" matches both the base path and all nested sub-paths (e.g. "/v1/events/**" matches "/v1/events" and "/v1/events/123"). Trailing slashes and safe percent-encoding are normalized automatically—write literal "@" rather than "%40", and never include "?query" here.'
			},
			query: {
				type: 'object',
				description: 'Non-empty map of URL query parameter names to expected primitive glob(s) or null. Matching is case-insensitive and "*" matches any character (including "/"). IMPORTANT: a string pattern requires the parameter to be PRESENT—use ["none", null] to allow a parameter to be either "none" or omitted, or null alone to require absence. For repeated parameters (?tag=a&tag=b), "allow" rules require EVERY value to match while "deny" rules trigger if ANY value matches.'
			},
			body: {
				type: ['object', 'string', 'array', 'null'],
				description: 'Optional request body constraint (omit to pass body through uninspected): (a) field-map object: non-empty map of literal field keys (or nested plain objects mirroring JSON, e.g. { recipient: { email: "*@good.com" } }; use flat keys like "metadata[env]" for form) to primitive glob(s) or null—same presence/absence and array semantics ("allow" = every element, "deny" = any element) as query; empty bodies evaluate as {}; (b) string or string[] of globs: case-insensitive full-body match where "*" crosses newlines (e.g. "*<DeleteDomain*" matches both "<DeleteDomain>" and "<DeleteDomain/>"); (c) null: requires an empty request body.'
			},
			bodyType: {
				type: 'string',
				enum: ['json', 'form'],
				description: 'Required serialization format when "body" is a field-map object (invalid otherwise): "json" (default) or "form" (application/x-www-form-urlencoded—use "form" for Stripe, Twilio, Mailgun, etc.). Caveat: if a non-empty payload cannot be parsed as bodyType, an "allow" rule skips it, whereas a "deny" rule FAILS CLOSED and blocks the request immediately so callers cannot bypass field blocks by switching formats.'
			},
			params: {
				type: ['object', 'null'],
				description: 'Optional MCP JSON-RPC params field-map constraint (nested plain object mirroring JSON params, e.g. { name: "search", arguments: { scope: "public" } } or { uri: "docs://public/**" }, or null to require empty params). For "tools/call", empty arguments ({}) normalize to absent so arguments: null matches omitted or empty arguments. Cannot be combined with query/body/bodyType or HTTP-only methods.'
			},
			filter: {
				type: 'boolean',
				description: 'Only valid on allow rules matching "tools/list". Defaults to true: strips tools from the tools/list response that cannot be called under any layer\'s policy (relaxing params.arguments since arguments are unknown until tools/call). Set filter: false on every active layer to return uncallable tools for inspection.'
			},
			description: {
				type: 'string',
				description: 'Optional human-readable label; returned as the error reason when a "deny" rule blocks a request.'
			}
		}
	}
}

function createMcp ({ db, api, providers, config = {}, shell = config.shell !== false }) {
	const controlActions = buildControlActions(api, shell)

	function buildControlTool (session) {
		const isAdmin = hasCapability(session, 'admin')
		const canAudit = hasCapability(session, 'audit')
		const grantableCaps = CAPABILITIES.filter(c => hasCapability(session, c))
		const propAllowed = { allOthers: isAdmin, capabilities: grantableCaps.length > 0 }
		const allowedActions = []
		const propNames = new Set()
		for (const [name, spec] of Object.entries(controlActions)) {
			if (spec.cap && !hasCapability(session, spec.cap)) continue
			allowedActions.push(name)
			for (const p of spec.props) {
				if (propAllowed[p] !== false) propNames.add(p)
			}
		}
		const providerGuides = isAdmin
			? providers.listOauthProviders('app').filter(p => p.services).map(formatProviderServices).filter(Boolean)
			: []
	const servicesDesc = 'Optional list of OAuth service permissions to pre-check on connect_app (e.g. ["<service1>", "<service2>:read", "<service2>:write"]). Bare "<service>" selects "read" (or the sole mode for single-mode services); specify "<service>:<mode>" for each desired mode.'
		+ (providerGuides.length > 0 ? ` Unqualified names support read & write unless noted — ${providerGuides.join('; ')}.` : '')
	const allProps = {
		sessionId: { type: 'string', description: 'Target session token ID.' },
		userId: { type: 'string', description: 'Target user ID (for share_app and unshare_app).' },
		appId: { type: 'string', description: isAdmin ? 'Target upstream or shared app ID (for get_app, connect_app to re-authenticate OAuth or rotate static credentials via browser, plus update_app, disconnect_app, share_app, unshare_app, link_app, unlink_app, list_logs).' : 'Target upstream or shared app ID (for get_app and list_logs).' },
		linkAppIds: {
			type: 'array',
			items: { type: 'string' },
			description: isAdmin
				? 'Optional list of upstream or shared app IDs to link immediately when action is create_session.'
				: 'List of linked app IDs from this session to expose to the child session when action is create_session.'
		},
		loginId: { type: 'string', description: 'Target login key ID (optional for unlink_login).' },
		name: { type: 'string', description: isAdmin ? 'Human-readable label for a session or upstream app.' : 'Human-readable label for a session.' },
		account: { type: 'string', description: 'Login key account or recipient user account identifier (e.g. email, username, or "provider:account").' },
		baseUrl: { type: 'string', description: 'Optional upstream base URL for custom or static-credential apps in connect_app and update_app (e.g. "https://api.stripe.com").' },
		credentials: {
			type: ['string', 'object', 'null'],
			description: 'Upstream static credentials for connect_app and update_app (omit on connect_app to return a browser URL so the user can submit keys without exposing them to the model; pass null on protocol "mcp" apps for unauthenticated servers): pass a string shorthand "<token>" for Bearer auth, or a structured object { bearer?, basic?, headers?, query? } where bearer is "<token>", basic is "user:pass", headers is { [name]: value } (e.g. { "x-api-key": "sk-ant-..." }), and query is { [name]: value }.',
			properties: {
				bearer: { type: 'string', description: 'Bearer token sent as Authorization: Bearer <token>.' },
				basic: { type: 'string', description: 'HTTP Basic credentials in "user:pass" format.' },
				headers: { type: 'object', description: 'Exact HTTP headers to attach on upstream requests (e.g. { "x-api-key": "sk-ant-...", "anthropic-version": "2023-06-01" }).' },
				query: { type: 'object', description: 'URL query parameters to attach on upstream requests (e.g. { ApiKey: "..." }).' }
			}
		},
		provider: { type: 'string', description: isAdmin ? (shell ? 'Upstream provider namespace / tool slug (e.g. "google", "stripe", "github"; exposes <provider>_http or <provider>_mcp), sign-in OAuth provider (for share_app, unshare_app, link_login, unlink_login), or log filter (for list_logs).' : 'Upstream provider namespace / tool slug (e.g. "google", "stripe", "github"; exposes <provider>_http or <provider>_mcp) or log filter (for list_logs).') : 'Upstream provider namespace filter for list_logs (e.g. "google", "stripe").' },
		protocol: { type: 'string', enum: ['http', 'mcp'], description: 'Optional upstream protocol for connect_app. Defaults to "http" (exposes <provider>_http); set "mcp" for upstream remote MCP servers (exposes <provider>_mcp).' },
		type: { type: 'string', enum: ['oauth', 'static'], description: 'Optional auth type for connect_app. Defaults to "oauth" for built-in OAuth providers (when credentials are omitted) and "static" otherwise; for protocol "mcp", omitting type and credentials auto-discovers OAuth/DCR and falls back to the browser setup form.' },
		services: { type: 'array', items: { type: 'string' }, description: servicesDesc },
		policy: POLICY_SCHEMA,
		docs: { type: ['string', 'null'], description: 'Optional API documentation or endpoint cheat-sheet (e.g. Markdown or OpenAPI summary, max 256 KB) pinned to this app for agents; pass null to clear.' },
		capabilities: {
			type: ['array', 'null'],
			items: { type: 'string', enum: grantableCaps },
			description: isAdmin
				? 'Optional session capabilities for create_session / update_session (e.g. ["audit"] for read-only logs/apps/sessions, ["admin"] for full control; omit or [] for default worker).'
				: 'Optional session capabilities for create_session (e.g. ["audit"] for read-only logs/apps/sessions; omit or [] for default worker).'
		},
		ttl: { type: ['number', 'null'], description: 'Optional session lifetime in seconds for create_session (omit or null for no expiry; use a short lifespan for one-off scripts to skip manual revocation).' },
		rotateToken: { type: 'boolean', description: 'When action is update_session, set to true to rotate and regenerate the session bearer token.' },
		merge: { type: 'boolean', description: 'When action is link_login, set to true to merge an existing account into the current user if that login is already registered.' },
		revoke: { type: 'boolean', description: 'When action is disconnect_app, set to false to remove locally without upstream revocation (defaults to true).' },
		link: { type: 'boolean', description: 'When action is connect_app for a new app, link the connected app to the calling session (defaults to true; pre-populates the browser checkbox when using a browser flow).' },
		returnUrl: { type: 'string', description: 'Optional relative path (starting with "/", rejecting "//" and "/\\") to return to after browser or OAuth connect completes.' },
		allOthers: { type: 'boolean', description: 'When action is revoke_session, set to true to revoke all other sessions.' },
		allowed: { type: 'boolean', description: 'When action is list_logs, filter logs by whether the request was allowed by policy.' },
		limit: { type: 'number', description: 'When action is list_logs, maximum number of log entries to return (defaults to 100, max 1000).' }
	}
	const properties = {
		action: {
			type: 'string',
			enum: allowedActions,
			description: isAdmin ? 'Control action to perform.' : 'Session control action to perform.'
		}
	}
	for (const name of propNames) {
		properties[name] = allProps[name]
	}
	const nonAdminTail = ' and mint or revoke narrower child sessions (e.g. short-lived tokens for code mode). Child sessions can only restrict (never widen) existing app or parent policies.'
	const description = isAdmin
		? `Administer MCP sessions, connected upstream apps, cross-user app shares, routing policies${shell ? ', login keys,' : ''} and usage logs. Note: link_app and share_app upsert in place—re-calling them replaces the existing policy.`
		: `${canAudit ? 'Inspect sessions, connected apps, and usage logs,' : 'Inspect this session or linked apps'}${nonAdminTail}`
	return {
		name: 'control',
		description,
		inputSchema: {
			type: 'object',
			properties
		}
	}
}

function buildProviderTool (providerName, providerLinks = [], { base = '', protocol = 'http' } = {}) {
	const provider = providers.getProvider(providerName)
	const id = provider.id
	const linkedApps = api.proxy.formatLinkedApps(providerLinks, provider, { includeBaseUrl: true, includeDocs: true })
	const appsHint = linkedApps.length > 0 ? ` Linked apps: ${linkedApps.join(', ')}.` : ''
	const docsHint = providerLinks.some(l => l.app?.hasDocs) ? ' Call control({ action: "get_app", appId }) to read pinned API docs.' : ''
	const multi = providerLinks.length > 1
	if (protocol === 'mcp') {
		return {
			name: `${id}_mcp`,
			description: `Proxy JSON-RPC calls to linked ${provider.name} MCP server(s). Start with method "tools/list" to discover available tools, then call "tools/call" with { name, arguments }. Automatically attaches configured credentials and enforces session policies.${appsHint}${docsHint}`,
			inputSchema: {
				type: 'object',
				properties: {
					method: {
						type: 'string',
						enum: [...ALLOWED_MCP_METHODS],
						description: 'MCP JSON-RPC method to invoke upstream.'
					},
					params: {
						type: 'object',
						description: 'Optional MCP method params (for "tools/call", pass { name, arguments }).'
					},
					app: {
						type: 'string',
						description: `${multi ? 'Target' : 'Optional target'} ${provider.name} MCP app ID${multi ? ' (required when multiple apps are linked).' : '.'}`
					}
				},
				required: multi ? ['method', 'app'] : ['method']
			}
		}
	}
	const extra = `${multi ? ' and X-Upstream-App: <id>' : ''} (mint via control create_session)`
	const httpHint = base
		? ` Direct HTTP (code mode): ${base}/api/${id}/<url> with Authorization: Bearer <token>${extra}.`
		: ''
	return {
		name: `${id}_http`,
		description: `${provider.toolDescription()}${appsHint}${docsHint}${httpHint}`,
		inputSchema: {
			type: 'object',
			properties: {
				url: {
					type: 'string',
					description: provider.urlParamDescription()
				},
				method: {
					type: 'string',
					description: 'HTTP method (GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS). Defaults to GET.'
				},
				body: {
					type: ['object', 'string'],
					description: 'Request body: pass an object for JSON (or form-encoded with headers["content-type"]); string bodies require headers["content-type"].'
				},
				headers: {
					type: 'object',
					description: 'Optional additional HTTP headers to include with the request.'
				},
				app: {
					type: 'string',
					description: `${multi ? 'Target' : 'Optional target'} ${provider.name} app ID${multi ? ' (required when multiple apps are linked).' : '.'}`
				}
			},
			required: multi ? ['url', 'app'] : ['url']
		}
	}
}

function formatContent (result) {
	if (result?.binary) {
		if (result.mimeType?.startsWith('image/')) {
			return [{ type: 'image', data: result.data, mimeType: result.mimeType }]
		}
		return [{
			type: 'text',
			text: JSON.stringify({
				mimeType: result.mimeType,
				...(result.charset && { charset: result.charset }),
				encoding: 'base64',
				data: result.data
			}, null, '\t')
		}]
	}
	return [{
		type: 'text',
		text: typeof result === 'string' ? result : JSON.stringify(result, null, '\t')
	}]
}

function formatError (err, toolName = 'tool') {
	if (!err?.status || (err.status === 500 && !err.upstream)) {
		console.error(err)
		return {
			isError: true,
			content: [{ type: 'text', text: 'Internal Server Error' }]
		}
	}
	console.warn(`[mcp] ${toolName} error (${err.status}): ${err.message}`)
	const parsedTool = err.upstream ? parseProviderTool(toolName) : null
	const prefix = parsedTool ? `${providers.getProvider(parsedTool.provider).name} ${parsedTool.protocol === 'mcp' ? 'MCP' : 'API'} Error (${err.status}): ` : ''
	return {
		isError: true,
		content: [{ type: 'text', text: `${prefix}${err.message}` }]
	}
}

async function executeTool (name, args = {}, auth, appUrl) {
	try {
		if (!name || typeof name !== 'string') {
			throw httpError(400, 'Tool name is required')
		}
		if (args !== undefined && !isPlainObject(args)) {
			throw httpError(400, 'Tool arguments must be an object')
		}
		if (name === 'control') {
			const { action: rawAction, ...actionArgs } = args
			if (!rawAction && !shell) {
				throw httpError(400, 'action is required')
			}
			const action = rawAction || 'whoami'
			const spec = controlActions[action]
			if (!spec) {
				throw httpError(400, `Unknown action: ${action}`)
			}
			const result = await spec.handle(auth, actionArgs, appUrl)
			return { content: formatContent(result) }
		}
		const parsedTool = parseProviderTool(name)
		if (!parsedTool) {
			throw httpError(400, `Unknown tool: ${name}`)
		}
		if (parsedTool.protocol === 'mcp') {
			assertKeys(args, ['method', 'params', 'app'])
			const result = await api.proxy.mcp({ ...args, provider: parsedTool.provider }, auth)
			return { content: formatContent(result) }
		}
		assertKeys(args, ['url', 'method', 'body', 'headers', 'app'])
		const result = await api.proxy.request({ ...args, provider: parsedTool.provider }, auth)
		return { content: formatContent(result) }
	} catch (err) {
		return formatError(err, typeof name === 'string' && name ? name : 'tools/call')
	}
}

function getAvailableTools (session, base) {
	const links = db.links.listBySessionId(session.id)
	const list = [buildControlTool(session)]
	const grouped = new Map()
	for (const link of links) {
		const p = link.app?.provider
		if (!p) continue
		const protocol = link.app?.protocol || 'http'
		const key = `${p}:${protocol}`
		if (!grouped.has(key)) grouped.set(key, { provider: p, protocol, links: [] })
		grouped.get(key).links.push(link)
	}
	for (const { provider: providerName, protocol, links: providerLinks } of grouped.values()) {
		list.push(buildProviderTool(providerName, providerLinks, { base, protocol }))
	}
	return list
}

function buildServerInstructions (session, base) {
	const lines = [
		`Proxies upstream HTTP APIs and MCP servers with server-held credentials and session policies. Use <provider>_http for small standalone HTTP calls and <provider>_mcp for upstream MCP servers; for multi-step workflows, cross-app syncs, bulk queries, loops, or binary/multipart payloads, prefer ephemeral scripts (code mode) making HTTP calls directly against ${base}/api/<provider>/<url> with Authorization: Bearer <token> (and X-Upstream-App: <id> when multiple apps share a provider) to maximize speed and minimize turns and token usage.`
	]
	if (hasCapability(session, 'admin')) {
		lines.push('Use control for sessions, apps, shares, policies, and logs; for script tokens, mint a child session via create_session using <provider>_http [id=...], minimal policy, and ttl (e.g. 300).')
	} else if (hasCapability(session, 'audit')) {
		lines.push('Use control to inspect sessions, apps, and logs, or mint a short-lived child session via create_session using <provider>_http [id=...], minimal policy, and ttl (e.g. 300) for script tokens.')
	} else {
		lines.push('For script tokens, mint a short-lived child session via control create_session using <provider>_http [id=...], minimal policy, and ttl (e.g. 300).')
	}
	return lines.join(' ')
}

function createRpcMethods (session, base) {
	return Object.assign(Object.create(null), {
		initialize: params => {
			const requested = params?.protocolVersion
			const protocolVersion = typeof requested === 'string' && requested ? requested : '2024-11-05'
			const client = params?.clientInfo ? `${params.clientInfo.name || 'unknown'}/${params.clientInfo.version || ''}` : 'unknown'
			console.log(`[mcp] initialize (client: ${client}, protocol: ${protocolVersion})`)
			return {
				protocolVersion,
				capabilities: { tools: { listChanged: false } },
				serverInfo: { name: APP_NAME, version: APP_VERSION },
				instructions: buildServerInstructions(session, base)
			}
		},
		'notifications/initialized': () => {
			console.log('[mcp] notifications/initialized')
			return {}
		},
		ping: () => {
			console.log('[mcp] ping')
			return {}
		},
		'tools/list': () => {
			console.log('[mcp] tools/list')
			return { tools: getAvailableTools(session, base) }
		},
		'tools/call': params => {
			const name = params?.name
			const args = params?.arguments
			const preview = isPlainObject(args) ? args : {}
			const detail = name === 'control'
				? ` action=${preview.action || (shell ? 'whoami' : '(missing)')}`
				: preview.method ? ` method=${String(preview.method).toUpperCase()}` : ''
			console.log(`[mcp] tools/call: name=${name || '(missing)'}${detail}`)
			return executeTool(name, args, session, base)
		}
	})
}

async function handleMcp (req, res, token, pathname = '/') {
	const base = getBaseUrl(req, config.appUrl)
	const session = db.sessions.resolve(token)
	if (!session) {
		const resourceSuffix = pathname.startsWith('/mcp/') ? pathname : ''
		const wwwAuth = shell
			? `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource${resourceSuffix}", authorization_uri="${base}/oauth/authorize"`
			: 'Bearer'
		sendJson(res, {
			jsonrpc: '2.0',
			id: null,
			error: { code: -32001, message: 'Unauthorized: Bearer token required' }
		}, 401, {
			'www-authenticate': wwwAuth
		})
		return
	}
	if (req.method !== 'POST') {
		throw httpError(405, 'Method Not Allowed')
	}
	const request = await getBody(req)
	let parsed
	try {
		parsed = JSON.parse(request)
	} catch (err) {
		console.warn(`[mcp] JSON-RPC parse error: ${err.message}`)
		sendJson(res, {
			jsonrpc: '2.0',
			id: null,
			error: { code: -32700, message: 'parse error' }
		})
		return
	}
	if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
		sendJson(res, {
			jsonrpc: '2.0',
			id: null,
			error: { code: -32600, message: 'Invalid Request' }
		})
		return
	}
	if (typeof parsed.method !== 'string' || !parsed.method) {
		sendJson(res, {
			jsonrpc: '2.0',
			id: 'id' in parsed ? parsed.id : null,
			error: { code: -32600, message: 'Invalid Request' }
		})
		return
	}
	const rpc = new RpcEngine({
		envelope: { jsonrpc: '2.0' },
		methods: createRpcMethods(session, base)
	})
	rpc.addEventListener('error', evt => {
		if (evt.error && evt.code !== -32601) console.error(evt.error)
	})
	const reply = await rpc.handle(parsed)
	if (reply) {
		res.statusCode = 200
		res.setHeader('content-type', 'application/json; charset=utf-8')
		res.end(JSON.stringify(reply))
	} else {
		res.statusCode = 202
		res.setHeader('content-type', 'application/json; charset=utf-8')
		res.end(JSON.stringify({ status: 'accepted' }))
	}
}

	return {
		executeTool,
		formatError,
		handleMcp
	}
}
