import { createHash, randomBytes } from 'node:crypto'
import { RESERVED_PROVIDERS, isValidProviderId, parseGrantedServices, normalizeServiceSelections } from '../providers/index.js'
import { parsePolicy } from '../policy.js'
import { validateBaseUrl } from '../net.js'
import { discoverOAuth, registerOAuthClient } from '../upstream-mcp.js'
import { APP_NAME, HOP_BY_HOP_HEADERS, assertKeys, hasCapability, httpError, isPlainObject, optionalString, parsePositiveNumber, requireBoolean, requireNonEmptyString } from '../util.js'

export { createAppsApi }

const STATIC_CONNECT_KEYS = ['code', 'provider', 'name', 'baseUrl', 'credentials', 'docs', 'link']
const MAX_APP_DOCS_BYTES = 256 * 1024
const ALLOWED_CREDENTIAL_KEYS = new Set(['bearer', 'basic', 'headers', 'query'])
const DISALLOWED_CREDENTIAL_HEADERS = new Set([
	...HOP_BY_HOP_HEADERS,
	'content-length',
	'host'
])

function createAppsApi ({ db, common, providers, config = {}, shell = true }) {
	function formatApp (app, opts = {}) {
		const item = common.formatUpstreamMeta(app, opts)
		if (app.type === 'share') {
			const appPolicy = parsePolicy(app.appPolicy)
			item.sharedBy = app.ownerUserId || null
			if (appPolicy !== null) item.appPolicy = appPolicy
			item.policy = parsePolicy(app.policy)
		} else {
			item.policy = parsePolicy(app.policy)
			const shares = opts.sharesByAppId?.get(app.id)
			if (shares) item.shares = shares
		}
		return item
	}

	function requireValidProviderId (rawProvider) {
		const provider = requireNonEmptyString(rawProvider, 'provider').toLowerCase()
		if (!isValidProviderId(provider)) {
			const msg = RESERVED_PROVIDERS.has(provider)
				? `provider cannot be "${provider}"`
				: 'provider must contain only letters, digits, underscores, or hyphens'
			throw httpError(400, msg)
		}
		return provider
	}

	function requireAppType (rawType) {
		if (rawType === undefined || rawType === null) return null
		if (typeof rawType !== 'string' || !rawType.trim()) {
			throw httpError(400, 'type must be "oauth" or "static"')
		}
		const clean = rawType.trim().toLowerCase()
		if (clean !== 'oauth' && clean !== 'static') {
			throw httpError(400, 'type must be "oauth" or "static"')
		}
		return clean
	}

	function requireAppProtocol (rawProtocol) {
		if (rawProtocol === undefined || rawProtocol === null) return null
		if (typeof rawProtocol !== 'string' || !rawProtocol.trim()) {
			throw httpError(400, 'protocol must be "http" or "mcp"')
		}
		const clean = rawProtocol.trim().toLowerCase()
		if (clean !== 'http' && clean !== 'mcp') {
			throw httpError(400, 'protocol must be "http" or "mcp"')
		}
		return clean
	}

	function requireValidBaseUrl (rawBase, kind = 'static apps') {
		const normalized = rawBase ? validateBaseUrl(rawBase) : null
		if (!normalized) {
			throw httpError(400, `Valid https:// baseUrl is required for ${kind}`)
		}
		return normalized
	}

	function assertHeaderValue (val, label) {
		if (typeof val !== 'string' || !val.trim() || /[\r\n]/.test(val)) {
			throw httpError(400, `${label} must be a valid non-empty HTTP header value`)
		}
		try {
			new Headers().set('x-check', val)
		} catch {
			throw httpError(400, `${label} contains invalid HTTP header characters`)
		}
	}

	function normalizeBearerToken (raw, label) {
		if (typeof raw !== 'string' || !raw.trim()) {
			throw httpError(400, `${label} must be a non-empty string`)
		}
		assertHeaderValue(raw, label)
		const trimmed = raw.trim()
		if (/^Bearer(?:[ \t]+|$)/i.test(trimmed)) {
			const rest = trimmed.replace(/^Bearer/i, '').trim()
			if (!rest) throw httpError(400, `${label} must contain a non-empty token`)
			return rest
		}
		return trimmed
	}

	function normalizeCredentials (raw) {
		if (typeof raw === 'string') {
			const token = normalizeBearerToken(raw, 'credentials')
			return { headers: { authorization: `Bearer ${token}` } }
		}
		if (!isPlainObject(raw)) {
			throw httpError(400, 'credentials must be a non-empty string or object')
		}
		for (const key of Object.keys(raw)) {
			if (!ALLOWED_CREDENTIAL_KEYS.has(key)) {
				throw httpError(400, `Unknown credentials field "${key}"`)
			}
		}
		const headers = new Headers()
		let authSource = null
		if (raw.bearer !== undefined) {
			const token = normalizeBearerToken(raw.bearer, 'credentials.bearer')
			headers.set('authorization', `Bearer ${token}`)
			authSource = 'bearer'
		}
		if (raw.basic !== undefined) {
			if (typeof raw.basic !== 'string' || !raw.basic.trim()) {
				throw httpError(400, 'credentials.basic must be a non-empty "user:pass" string')
			}
			if (/[\x00-\x1f\x7f]/.test(raw.basic)) {
				throw httpError(400, 'credentials.basic must not contain control characters')
			}
			if (!raw.basic.includes(':') || raw.basic.trim() === ':') {
				throw httpError(400, 'credentials.basic must be in "user:pass" format')
			}
			if (authSource) {
				throw httpError(400, 'Conflicting Authorization credentials: specify only one of bearer, basic, or headers.authorization')
			}
			headers.set('authorization', `Basic ${Buffer.from(raw.basic).toString('base64')}`)
			authSource = 'basic'
		}
		if (raw.headers !== undefined) {
			if (!isPlainObject(raw.headers) || Object.keys(raw.headers).length === 0) {
				throw httpError(400, 'credentials.headers must be a non-empty object of header names to string values')
			}
			for (const [rawName, val] of Object.entries(raw.headers)) {
				const name = rawName.toLowerCase()
				if (DISALLOWED_CREDENTIAL_HEADERS.has(name)) {
					throw httpError(400, `Forbidden header in credentials.headers: "${name}"`)
				}
				assertHeaderValue(val, `credentials.headers["${rawName}"]`)
				let alreadySet = false
				try {
					alreadySet = headers.has(rawName)
					if (!alreadySet) headers.set(rawName, val)
				} catch {
					throw httpError(400, `Invalid HTTP header name in credentials.headers: "${rawName}"`)
				}
				if (alreadySet) {
					if (name === 'authorization' && authSource !== 'headers.authorization') {
						throw httpError(400, 'Conflicting Authorization credentials: specify only one of bearer, basic, or headers.authorization')
					}
					throw httpError(400, `Duplicate header in credentials.headers: "${name}"`)
				}
				if (name === 'authorization') {
					authSource = 'headers.authorization'
				}
			}
		}
		const query = Object.create(null)
		if (raw.query !== undefined) {
			if (!isPlainObject(raw.query) || Object.keys(raw.query).length === 0) {
				throw httpError(400, 'credentials.query must be a non-empty object of parameter names to string values')
			}
			const seenLower = new Set()
			for (const [rawParam, val] of Object.entries(raw.query)) {
				if (/[\x00-\x1f\x7f]/.test(rawParam)) {
					throw httpError(400, 'credentials.query parameter names must not contain control characters')
				}
				const param = rawParam.trim()
				if (!param) {
					throw httpError(400, 'credentials.query parameter names must be non-empty strings')
				}
				const lower = param.toLowerCase()
				if (seenLower.has(lower)) {
					throw httpError(400, `Duplicate query parameter in credentials.query: "${param}"`)
				}
				seenLower.add(lower)
				if (typeof val !== 'string' || /[\x00-\x1f\x7f]/.test(val)) {
					throw httpError(400, `credentials.query["${rawParam}"] must be a valid string`)
				}
				query[param] = val
			}
		}
		const headerMap = Object.assign(Object.create(null), Object.fromEntries(headers))
		const hasHeaders = Object.keys(headerMap).length > 0
		const hasQuery = Object.keys(query).length > 0
		if (!hasHeaders && !hasQuery) {
			throw httpError(400, 'credentials must specify at least one of bearer, basic, headers, or query')
		}
		return {
			...(hasHeaders && { headers: headerMap }),
			...(hasQuery && { query })
		}
	}

	function saveAppConnection ({ session, existingApp, createData, updateData, shouldLink }) {
		if (existingApp) {
			return db.apps.update(existingApp.id, updateData)
		}
		const created = db.apps.create(createData)
		if (shouldLink) {
			db.links.create({ sessionId: session.id, appId: created.id })
		}
		return created
	}

	function normalizeDocs (raw) {
		if (raw === undefined) return undefined
		if (raw === null) return null
		if (typeof raw !== 'string') {
			throw httpError(400, 'docs must be a string or null')
		}
		const trimmed = raw.trim()
		if (!trimmed) return null
		if (Buffer.byteLength(trimmed, 'utf8') > MAX_APP_DOCS_BYTES) {
			throw httpError(400, 'docs must be at most 256 KB')
		}
		return trimmed
	}

	function buildSharesByAppId (userId, appId) {
		const sharesByAppId = new Map()
		for (const s of db.shares.listByOwnerId(userId, appId ? { appId } : {})) {
			if (!sharesByAppId.has(s.appId)) sharesByAppId.set(s.appId, [])
			sharesByAppId.get(s.appId).push({
				userId: s.userId,
				...(shell ? { account: s.account } : {}),
				...(s.authProvider ? { provider: s.authProvider } : {}),
				policy: parsePolicy(s.policy)
			})
		}
		return sharesByAppId
	}

	function normalizeReturnUrl (raw) {
		if (raw === undefined || raw === null) return null
		if (typeof raw !== 'string') {
			throw httpError(400, 'returnUrl must be a relative path starting with /')
		}
		const trimmed = raw.trim()
		if (!trimmed) return null
		if (!/^\/(?!\/|\\)[^\x00-\x1f\x7f]*$/.test(trimmed)) {
			throw httpError(400, 'returnUrl must be a relative path starting with /')
		}
		const parsed = new URL(trimmed, 'http://localhost')
		if (parsed.origin !== 'http://localhost' || !/^\/(?!\/|\\)/.test(parsed.pathname)) {
			throw httpError(400, 'returnUrl must be a relative path starting with /')
		}
		return `${parsed.pathname}${parsed.search}${parsed.hash}`
	}

	function listProviders (token, opts = {}) {
		common.requireSession(token)
		assertKeys(opts, [])
		return {
			providers: providers.listOauthProviders('app').map(p => ({
				id: p.id,
				name: p.name
			}))
		}
	}

	function list (token, opts = {}) {
		const session = common.requireCapability(token, 'audit')
		assertKeys(opts, [])
		const ownedApps = db.apps.listByUserId(session.userId)
		const sharedApps = db.shares.listByUserId(session.userId)
		const sharesByAppId = buildSharesByAppId(session.userId)
		const apps = [
			...ownedApps.map(a => formatApp(a, { sharesByAppId })),
			...sharedApps.map(s => formatApp(s))
		]
		return { apps }
	}

	function get (token, opts = {}) {
		const session = common.requireSession(token)
		assertKeys(opts, ['appId'])
		const appId = requireNonEmptyString(opts.appId, 'appId')
		if (hasCapability(session, 'audit')) {
			const targetApp = common.requireApp(session.userId, appId)
			const sharesByAppId = targetApp.type === 'share' ? undefined : buildSharesByAppId(session.userId, targetApp.id)
			const docs = targetApp.type === 'share'
				? (targetApp.hasDocs ? db.apps.get(targetApp.appId)?.docs : null)
				: targetApp.docs
			return { app: formatApp(targetApp, { sharesByAppId, docs }) }
		}
		const link = db.links.listBySessionId(session.id).find(l => l.targetId === appId)
		if (!link) throw httpError(403, 'Access denied: requires audit capability')
		const docs = link.app.hasDocs ? db.apps.get(link.appId)?.docs : null
		return { app: common.formatLinkApp(link, { docs }) }
	}

	async function connect (token, opts = {}, appUrl) {
		const session = common.requireCapability(token, 'admin')
		assertKeys(opts, ['provider', 'protocol', 'type', 'name', 'credentials', 'baseUrl', 'appId', 'services', 'policy', 'docs', 'link', 'returnUrl'])
		let { provider, protocol, type, name, credentials, baseUrl, appId, services, policy, docs, link, returnUrl } = opts
		provider = provider === undefined || provider === null ? null : requireValidProviderId(provider)
		let appProtocol = requireAppProtocol(protocol)
		let appType = requireAppType(type)
		let existingApp = null
		if (appId !== undefined) {
			existingApp = common.requireApp(session.userId, appId, { allowShare: false })
			appId = existingApp.id
			if (provider && provider !== existingApp.provider) {
				throw httpError(400, `App ${appId} belongs to provider "${existingApp.provider}", not "${provider}"`)
			}
			if (appProtocol && appProtocol !== (existingApp.protocol || 'http')) {
				throw httpError(400, `App ${appId} has protocol "${existingApp.protocol || 'http'}", not "${appProtocol}"`)
			}
			if (appType && appType !== existingApp.type) {
				throw httpError(400, `App ${appId} has type "${existingApp.type}", not "${appType}"`)
			}
			if (name !== undefined || credentials !== undefined || baseUrl !== undefined || policy !== undefined || docs !== undefined) {
				throw httpError(400, 'Cannot pass name, credentials, baseUrl, policy, or docs with appId in connect_app; use update_app instead')
			}
			if (link !== undefined) {
				throw httpError(400, 'Cannot pass link with appId in connect_app')
			}
			provider = existingApp.provider
			appProtocol = existingApp.protocol || 'http'
			appType = existingApp.type
		}
		appProtocol ||= 'http'
		const cleanName = optionalString(name, 'name')
		const appPolicy = policy !== undefined ? common.parseValidPolicy(policy) : null
		const appDocs = docs !== undefined ? normalizeDocs(docs) : null
		const appReturnUrl = normalizeReturnUrl(returnUrl)
		const shouldLink = requireBoolean(link, 'link', true)
		const unauthenticatedMcp = appProtocol === 'mcp' && credentials === null
		const normalizedAuth = credentials !== undefined && credentials !== null ? normalizeCredentials(credentials) : null
		if (appProtocol === 'mcp') {
			if (services !== undefined) {
				throw httpError(400, 'services is not supported for MCP apps')
			}
			if (!provider) {
				throw httpError(400, 'provider is required for MCP apps')
			}
			const resolvedBaseUrl = requireValidBaseUrl(existingApp ? existingApp.baseUrl : baseUrl, 'MCP apps')
			if (normalizedAuth || unauthenticatedMcp) {
				if (appType === 'oauth') {
					throw httpError(400, 'credentials cannot be used with OAuth apps')
				}
				const providerDef = providers.getProvider(provider)
				const app = saveAppConnection({
					session,
					existingApp: null,
					shouldLink,
					createData: {
						userId: session.userId,
						provider,
						protocol: 'mcp',
						type: 'static',
						name: cleanName || providerDef.name,
						baseUrl: resolvedBaseUrl,
						credentials: normalizedAuth,
						policy: appPolicy,
						docs: appDocs
					}
				})
				return {
					connected: true,
					app: formatApp(app)
				}
			}
			const startStaticMcpSetup = () => {
				const setupCode = db.states.createState({
					mode: 'setup_static',
					protocol: 'mcp',
					sessionId: session.id,
					provider,
					reauthAppId: appId || null,
					name: existingApp ? existingApp.name : cleanName,
					baseUrl: resolvedBaseUrl,
					policy: appPolicy,
					docs: appDocs,
					returnUrl: appReturnUrl,
					...(!appId && { link: shouldLink }),
					ttl: 10 * 60 * 1000
				})
				return {
					actionRequired: 'browser_flow',
					connectUrl: `${common.resolveOrigin(appUrl)}/apps/connect?code=${encodeURIComponent(setupCode)}`
				}
			}
			if (appType === 'static') {
				return startStaticMcpSetup()
			}
			const oauthOpts = {
				timeoutMs: parsePositiveNumber(config.oauthTimeoutMs, 'OAUTH_TIMEOUT_MS', 30000),
				maxFileSizeMb: parsePositiveNumber(config.maxFileSizeMb, 'MAX_FILE_SIZE_MB', 10),
				userAgent: config.userAgent
			}
			const oauthInfo = await discoverOAuth(resolvedBaseUrl, oauthOpts)
			if (!oauthInfo) {
				if (appType === 'oauth') {
					throw httpError(400, 'No OAuth authorization metadata discovered for this MCP server')
				}
				return startStaticMcpSetup()
			}
			const existingCreds = existingApp?.credentials
			const canReuseClient = Boolean(
				existingCreds?.clientId &&
				existingCreds.tokenEndpoint === oauthInfo.tokenEndpoint &&
				(existingCreds.revocationEndpoint || null) === (oauthInfo.revocationEndpoint || null)
			)
			if (!canReuseClient && !oauthInfo.registrationEndpoint) {
				throw httpError(400, 'MCP server requires OAuth without dynamic client registration; pass type: "static" with pre-registered credentials')
			}
			const callbackUrl = `${common.resolveOrigin(appUrl)}/oauth/callback`
			const reg = canReuseClient
				? { clientId: existingCreds.clientId, clientSecret: existingCreds.clientSecret || null }
				: await registerOAuthClient(oauthInfo.registrationEndpoint, {
					clientName: APP_NAME,
					redirectUri: callbackUrl,
					...oauthOpts
				})
			const codeVerifier = randomBytes(32).toString('base64url')
			const codeChallenge = createHash('sha256').update(codeVerifier).digest('base64url')
			const stateToken = db.states.createState({
				mode: 'connect',
				protocol: 'mcp',
				sessionId: session.id,
				provider,
				reauthAppId: appId || null,
				name: existingApp ? existingApp.name : cleanName,
				baseUrl: resolvedBaseUrl,
				policy: appPolicy,
				docs: appDocs,
				returnUrl: appReturnUrl,
				...(!appId && { link: shouldLink }),
				oauthMeta: {
					tokenEndpoint: oauthInfo.tokenEndpoint,
					revocationEndpoint: oauthInfo.revocationEndpoint || null,
					clientId: reg.clientId,
					clientSecret: reg.clientSecret || null,
					codeVerifier,
					resource: oauthInfo.resource || resolvedBaseUrl
				}
			})
			const authUrl = new URL(oauthInfo.authorizationEndpoint)
			authUrl.searchParams.set('response_type', 'code')
			authUrl.searchParams.set('client_id', reg.clientId)
			authUrl.searchParams.set('redirect_uri', callbackUrl)
			authUrl.searchParams.set('code_challenge', codeChallenge)
			authUrl.searchParams.set('code_challenge_method', 'S256')
			authUrl.searchParams.set('state', stateToken)
			if (oauthInfo.scopesSupported?.length) {
				authUrl.searchParams.set('scope', oauthInfo.scopesSupported.join(' '))
			}
			if (oauthInfo.resource) {
				authUrl.searchParams.set('resource', oauthInfo.resource)
			}
			return {
				actionRequired: 'oauth_flow',
				connectUrl: authUrl.toString()
			}
		}
		if (!appType) {
			if (normalizedAuth) {
				appType = 'static'
			} else if (provider) {
				appType = providers.getProvider(provider)?.type === 'oauth' ? 'oauth' : 'static'
			} else {
				throw httpError(400, 'provider is required (or pass type: "static" for the browser setup form)')
			}
		}
		if (appType === 'oauth') {
			if (normalizedAuth) {
				throw httpError(400, 'credentials cannot be used with OAuth apps')
			}
			if (baseUrl !== undefined) {
				throw httpError(400, 'baseUrl is only supported for static apps')
			}
			if (!provider) {
				throw httpError(400, 'provider is required for OAuth apps')
			}
			const providerDef = providers.requireOauthProvider(provider, 'app')
			let resolvedServices = null
			if (services !== undefined) {
				if (!providerDef.services) {
					throw httpError(400, `Provider "${providerDef.id}" does not support service permissions`)
				}
				resolvedServices = normalizeServiceSelections(providerDef.services, services, { strict: true, providerId: providerDef.id })
				if (resolvedServices.length === 0) {
					throw httpError(400, 'services must contain at least one service')
				}
			}
			const setupCode = db.states.createState({
				mode: 'setup_connect',
				sessionId: session.id,
				provider: providerDef.id,
				reauthAppId: appId || null,
				name: cleanName,
				services: resolvedServices,
				policy: appPolicy,
				docs: appDocs,
				returnUrl: appReturnUrl,
				...(!appId && { link: shouldLink }),
				ttl: 10 * 60 * 1000
			})
			return {
				actionRequired: 'oauth_flow',
				connectUrl: `${common.resolveOrigin(appUrl)}/providers/${providerDef.id}/connect?code=${encodeURIComponent(setupCode)}`
			}
		}
		if (services !== undefined) {
			throw httpError(400, 'services is only supported for OAuth apps')
		}
		if (!normalizedAuth) {
			const cleanBaseUrl = optionalString(baseUrl, 'baseUrl')
			const validatedBase = cleanBaseUrl ? requireValidBaseUrl(cleanBaseUrl) : null
			const setupCode = db.states.createState({
				mode: 'setup_static',
				sessionId: session.id,
				provider,
				reauthAppId: appId || null,
				name: existingApp ? existingApp.name : cleanName,
				baseUrl: existingApp ? (existingApp.baseUrl || null) : validatedBase,
				policy: appPolicy,
				docs: appDocs,
				returnUrl: appReturnUrl,
				...(!appId && { link: shouldLink }),
				ttl: 10 * 60 * 1000
			})
			return {
				actionRequired: 'browser_flow',
				connectUrl: `${common.resolveOrigin(appUrl)}/apps/connect?code=${encodeURIComponent(setupCode)}`
			}
		}
		if (appReturnUrl !== null) {
			throw httpError(400, 'returnUrl is only supported for browser and OAuth connect flows')
		}
		if (!provider) {
			throw httpError(400, 'provider is required for static apps')
		}
		const providerDef = providers.getProvider(provider)
		const resolvedBaseUrl = requireValidBaseUrl(baseUrl !== undefined ? baseUrl : providerDef?.baseUrl)
		const app = saveAppConnection({
			session,
			existingApp: null,
			shouldLink,
			createData: {
				userId: session.userId,
				provider,
				type: 'static',
				name: cleanName || providerDef.name,
				baseUrl: resolvedBaseUrl,
				credentials: normalizedAuth,
				policy: appPolicy,
				docs: appDocs
			}
		})
		return {
			connected: true,
			app: formatApp(app)
		}
	}

	async function disconnect (token, opts = {}) {
		const session = common.requireCapability(token, 'admin')
		assertKeys(opts, ['appId', 'revoke'])
		const { appId, revoke } = opts
		const targetApp = common.requireApp(session.userId, appId)
		const shouldRevoke = requireBoolean(revoke, 'revoke', true)
		if (targetApp.type === 'share') {
			db.shares.remove(targetApp.id)
			return {
				disconnected: true,
				appId: targetApp.id
			}
		}
		if (shouldRevoke) {
			const providerDef = providers.getProvider(targetApp.provider)
			if (providerDef?.revokeToken) {
				await providerDef.revokeToken(targetApp)
			}
		}
		db.apps.remove(targetApp.id)
		return {
			disconnected: true,
			appId: targetApp.id
		}
	}

	function update (token, opts = {}) {
		const session = common.requireCapability(token, 'admin')
		assertKeys(opts, ['appId', 'name', 'baseUrl', 'credentials', 'policy', 'docs'])
		const { appId, name, baseUrl, credentials, policy, docs } = opts
		const targetApp = common.requireApp(session.userId, appId, { allowShare: false })
		if (name === undefined && baseUrl === undefined && credentials === undefined && policy === undefined && docs === undefined) {
			throw httpError(400, 'At least one of name, baseUrl, credentials, policy, or docs is required')
		}
		if ((baseUrl !== undefined || credentials !== undefined) && targetApp.type !== 'static') {
			throw httpError(400, 'baseUrl and credentials can only be updated on static apps')
		}
		const cleanName = name !== undefined ? optionalString(name, 'name') : undefined
		const normalizedAuth = credentials === undefined
			? undefined
			: (credentials === null && targetApp.protocol === 'mcp' ? null : normalizeCredentials(credentials))
		const normalizedBaseUrl = baseUrl !== undefined ? requireValidBaseUrl(baseUrl) : undefined
		const hasPolicy = policy !== undefined
		const nextPolicy = hasPolicy ? common.parseValidPolicy(policy) : undefined
		const hasDocs = docs !== undefined
		const nextDocs = hasDocs ? normalizeDocs(docs) : undefined
		const updated = db.apps.update(targetApp.id, {
			...(cleanName !== undefined && { name: cleanName }),
			...(normalizedBaseUrl !== undefined && { baseUrl: normalizedBaseUrl }),
			...(normalizedAuth !== undefined && { credentials: normalizedAuth }),
			...(hasPolicy && { policy: nextPolicy }),
			...(hasDocs && { docs: nextDocs })
		})
		return {
			updated: true,
			app: formatApp(updated)
		}
	}

	function share (token, opts = {}) {
		const session = common.requireCapability(token, 'admin')
		assertKeys(opts, ['appId', 'userId', 'policy'])
		const cleanAppId = requireNonEmptyString(opts.appId, 'appId')
		const cleanUserId = requireNonEmptyString(opts.userId, 'userId')
		const targetApp = common.requireApp(session.userId, cleanAppId, { allowShare: false })
		if (cleanUserId === session.userId) {
			throw httpError(400, 'Cannot share an app with yourself')
		}
		if (!db.users.get(cleanUserId)) {
			throw httpError(404, `User not found: ${cleanUserId}`)
		}
		const sharePolicy = common.parseValidPolicy(opts.policy ?? null)
		const createdShare = db.shares.upsert({
			userId: cleanUserId,
			appId: targetApp.id,
			policy: sharePolicy
		})
		return {
			shared: true,
			shareId: createdShare.id,
			appId: targetApp.id,
			userId: cleanUserId,
			policy: sharePolicy
		}
	}

	function unshare (token, opts = {}) {
		const session = common.requireCapability(token, 'admin')
		assertKeys(opts, ['appId', 'userId'])
		const cleanAppId = requireNonEmptyString(opts.appId, 'appId')
		const cleanUserId = requireNonEmptyString(opts.userId, 'userId')
		const targetApp = common.requireApp(session.userId, cleanAppId, { allowShare: false })
		const unshared = db.shares.removeByUserId({
			appId: targetApp.id,
			userId: cleanUserId
		})
		return {
			unshared,
			appId: targetApp.id,
			userId: cleanUserId
		}
	}

	function link (token, opts = {}) {
		const session = common.requireCapability(token, 'admin', 'Access denied: link administration requires admin capability')
		assertKeys(opts, ['sessionId', 'appId', 'policy'])
		const { sessionId, appId, policy = null } = opts
		const linkPolicy = common.parseValidPolicy(policy)
		const targetSession = common.requireTargetSession(session.userId, sessionId)
		const targetApp = common.requireApp(session.userId, appId)
		const created = db.links.create({
			sessionId: targetSession.id,
			appId: targetApp.appId,
			shareId: targetApp.shareId,
			policy: linkPolicy
		})
		return {
			linked: true,
			sessionId: created.sessionId,
			appId: created.targetId,
			policy: parsePolicy(created.policy)
		}
	}

	function unlink (token, opts = {}) {
		const session = common.requireCapability(token, 'admin', 'Access denied: link administration requires admin capability')
		assertKeys(opts, ['sessionId', 'appId'])
		const { sessionId, appId } = opts
		const targetSession = common.requireTargetSession(session.userId, sessionId)
		const targetApp = common.requireApp(session.userId, appId)
		const removed = db.links.remove(targetSession.id, targetApp.appId)
		return {
			unlinked: removed,
			sessionId: targetSession.id,
			appId: targetApp.id
		}
	}

	function connectLinkInit ({ setup, session, existingApp }) {
		if (existingApp) return {}
		return {
			sessionName: session.name || 'Current Session',
			link: setup.link ?? true
		}
	}

	function resolveConnectLink (rawLink, setup, existingApp) {
		if (existingApp) {
			if (rawLink !== undefined) {
				throw httpError(400, 'link cannot be used when updating an existing app')
			}
			return false
		}
		return requireBoolean(rawLink, 'link', setup.link ?? true)
	}

	function getStaticConnectInit (code = '') {
		const ctx = common.requireSetupContext(code, {
			mode: 'setup_static',
			appType: 'static',
			route: 'GET /apps/connect'
		})
		const { setup, existingApp } = ctx
		const providerId = existingApp ? existingApp.provider : (setup.provider || '')
		const providerDef = providerId ? providers.getProvider(providerId) : null
		const docs = existingApp ? (existingApp.docs || '') : (setup.docs || '')
		return {
			code,
			updateMode: Boolean(existingApp),
			protocol: existingApp ? (existingApp.protocol || 'http') : (setup.protocol || 'http'),
			provider: providerId,
			name: existingApp ? (existingApp.name || '') : (setup.name || ''),
			baseUrl: existingApp ? (existingApp.baseUrl || providerDef?.baseUrl || '') : (setup.baseUrl || providerDef?.baseUrl || ''),
			...(docs ? { docs } : {}),
			...connectLinkInit(ctx)
		}
	}

	function validateStaticSubmission (body, setup, existingApp) {
		const shouldLink = resolveConnectLink(body.link, setup, existingApp)
		const protocol = existingApp ? (existingApp.protocol || 'http') : (setup.protocol || 'http')
		const submittedProvider = optionalString(body.provider, 'provider')
		let provider
		if (existingApp) {
			if (submittedProvider) {
				const normalizedProvider = requireValidProviderId(submittedProvider)
				if (normalizedProvider !== existingApp.provider) {
					throw httpError(400, `Provider cannot be changed on an existing app (expected "${existingApp.provider}")`)
				}
			}
			provider = existingApp.provider
		} else {
			provider = requireValidProviderId(submittedProvider ?? setup.provider)
		}
		const providerDef = providers.getProvider(provider)
		const cleanName = body.name !== undefined ? optionalString(body.name, 'name') : undefined
		const cleanBaseUrl = body.baseUrl !== undefined ? optionalString(body.baseUrl, 'baseUrl') : undefined
		const rawBaseUrl = cleanBaseUrl !== undefined
			? (cleanBaseUrl || providerDef?.baseUrl || null)
			: (existingApp?.baseUrl || setup.baseUrl || providerDef?.baseUrl || null)
		const credentials = protocol === 'mcp' && body.credentials === null
			? null
			: normalizeCredentials(body.credentials)
		const baseUrl = requireValidBaseUrl(rawBaseUrl)
		const docs = body.docs !== undefined ? normalizeDocs(body.docs) : undefined
		return { providerDef, protocol, cleanName, credentials, baseUrl, docs, link: shouldLink }
	}

	function submitStaticConnect (body = {}) {
		if (!isPlainObject(body)) {
			throw httpError(400, 'JSON body must be an object')
		}
		assertKeys(body, STATIC_CONNECT_KEYS)
		const code = typeof body.code === 'string' ? body.code.trim() : ''
		const { setup, session: activeSession, existingApp: target, validated } = common.requireSetupContext(code, {
			mode: 'setup_static',
			appType: 'static',
			consume: true
		}, ctx => ({ ...ctx, validated: validateStaticSubmission(body, ctx.setup, ctx.existingApp) }))
		const { providerDef, protocol, cleanName, credentials, baseUrl, docs, link: shouldLink } = validated
		const isUpdate = Boolean(target)
		const appName = isUpdate
			? (cleanName !== undefined ? (cleanName || providerDef.name) : (target.name || providerDef.name))
			: ((cleanName !== undefined ? cleanName : setup.name) || providerDef.name)
		const saved = saveAppConnection({
			session: activeSession,
			existingApp: target,
			shouldLink,
			updateData: { name: appName, baseUrl, credentials, ...(docs !== undefined && { docs }) },
			createData: {
				userId: activeSession.userId,
				provider: providerDef.id,
				protocol,
				type: 'static',
				name: appName,
				baseUrl,
				credentials,
				policy: setup.policy ?? null,
				docs: docs !== undefined ? docs : (setup.docs ?? null)
			}
		})
		return {
			connected: true,
			updated: isUpdate,
			...(!isUpdate && { linked: shouldLink }),
			appId: saved.id,
			provider: providerDef.id,
			providerName: providerDef.name,
			appName,
			sessionName: activeSession.name || 'Current Session',
			...(setup.returnUrl ? { returnUrl: setup.returnUrl } : {})
		}
	}

	function getProviderConnectInit ({ providerName, query = {}, services = null, base }) {
		const provider = providers.getProvider(providerName)
		if (!providers.isOauthProviderAllowed(provider, 'app')) {
			throw httpError(404, 'not found')
		}
		const ctx = common.requireSetupContext(query.code || '', {
			mode: 'setup_connect',
			providerId: provider.id,
			appType: 'oauth',
			route: `GET /providers/${provider.id}/connect`,
			unauthorizedMessage: 'Access denied: unauthorized re-authentication request.'
		})
		provider.requireEnv()
		const { setup, existingApp } = ctx
		const resolvedParams = { ...query }
		delete resolvedParams.reauth_app_id
		if (existingApp) {
			resolvedParams.reauth_app_id = setup.reauthAppId
		} else if (setup.name && !resolvedParams.name && !resolvedParams.app_name) {
			resolvedParams.name = setup.name
		}
		if (query.services !== undefined) {
			const rawList = Array.isArray(services) ? services : [query.services]
			const entries = rawList.flatMap(v => String(v).split(','))
			resolvedParams.services = normalizeServiceSelections(provider.services, entries).join(',')
		} else if (Array.isArray(setup.services)) {
			resolvedParams.services = normalizeServiceSelections(provider.services, setup.services).join(',')
		} else if (existingApp?.scopes && provider.services) {
			const granted = parseGrantedServices(existingApp.scopes, provider.services)
			if (granted.length > 0) {
				resolvedParams.services = granted.flatMap(g => g.modes.map(m => `${g.id}:${m}`)).join(',')
			}
		}
		const warnMax = provider.warnAuthUrlLength
		const loginHint = existingApp?.account || null
		const maskedLoginHint = loginHint ? String(loginHint).replace(/[^\s@]/g, 'x') : null
		return {
			params: resolvedParams,
			provider: { id: provider.id, name: provider.name },
			...connectLinkInit(ctx),
			...(provider.services && {
				services: Object.values(provider.services).map(s => ({
					id: s.id,
					name: s.name,
					modes: Object.keys(s.scopes || {}),
					scopes: s.scopes
				}))
			}),
			...(provider.impliedScopes && { impliedScopes: provider.impliedScopes }),
			...(warnMax && {
				authUrlWarning: {
					maxLength: warnMax,
					templateUrl: provider.buildAuthUrl({
						state: setup.id,
						callbackUrl: `${base}/oauth/callback`,
						services: [],
						loginHint: maskedLoginHint
					}),
					baseScopes: provider.baseScopes || []
				}
			})
		}
	}

	function submitProviderConsent ({ providerName, code = null, reauthAppId: submittedReauthAppId = null, name: rawName, services = [], link: rawLink, base, ip }) {
		const provider = providers.getProvider(providerName)
		if (!providers.isOauthProviderAllowed(provider, 'app')) {
			throw httpError(404, 'not found')
		}
		const servicesList = (Array.isArray(services) ? services : [services]).filter(v => v !== undefined && v !== null).flatMap(v => String(v).split(','))
		const { setup, session, existingApp } = common.requireSetupContext(code, {
			mode: 'setup_connect',
			providerId: provider.id,
			appType: 'oauth',
			route: `POST /providers/${provider.id}/consent`,
			unauthorizedMessage: 'Access denied: unauthorized re-authentication request.',
			missingMessage: 'Access denied: admin session required.'
		}, ctx => {
			const reauthAppId = ctx.setup.reauthAppId || null
			if (submittedReauthAppId && submittedReauthAppId !== reauthAppId) {
				throw httpError(403, 'Access denied: unauthorized re-authentication request.')
			}
			provider.requireEnv()
			return ctx
		})
		const reauthAppId = setup.reauthAppId || null
		const shouldLink = resolveConnectLink(rawLink, setup, existingApp)
		const name = rawName !== undefined ? optionalString(rawName, 'name') : (setup.name || null)
		const loginHint = existingApp?.account || null
		const normalizedServices = provider.services ? normalizeServiceSelections(provider.services, servicesList) : null
		return common.beginOauthRedirect({
			provider,
			mode: 'connect',
			base,
			state: {
				sessionId: session.id,
				reauthAppId,
				setupStateId: setup.id,
				name,
				policy: setup.policy ?? null,
				docs: setup.docs ?? null,
				returnUrl: setup.returnUrl || null,
				...(!reauthAppId && { link: shouldLink }),
				ip
			},
			auth: { services: servicesList, loginHint },
			log: { reauthAppId, services: normalizedServices, loginHint }
		})
	}

	function completeConnect ({ provider, oauthState, exchanged }) {
		const { accessToken, refreshToken, expiresAt, scopes, account, baseUrl, oauthMeta } = exchanged
		const protocol = oauthState.protocol || 'http'
		const normalizedBaseUrl = baseUrl ? validateBaseUrl(baseUrl) : null
		if (baseUrl && !normalizedBaseUrl) {
			throw httpError(400, `Invalid upstream base URL returned by ${provider.name}.`)
		}
		const session = oauthState.sessionId ? db.sessions.getActive(oauthState.sessionId) : null
		if (!hasCapability(session, 'admin')) {
			throw httpError(403, 'Access denied: admin session required.', { logDetail: `GET /oauth/callback (${provider.id} connect) rejected: admin session required` })
		}
		let existingApp = null
		if (oauthState.reauthAppId) {
			existingApp = common.getOwnedApp(session, oauthState.reauthAppId, { providerId: provider.id, type: 'oauth' })
			if (!existingApp || (existingApp.protocol || 'http') !== protocol) {
				throw httpError(403, 'Access denied: unauthorized re-authentication request.', { logDetail: `GET /oauth/callback (${provider.id} connect) rejected: unauthorized re-authentication request` })
			}
			if (existingApp.baseUrl || normalizedBaseUrl) {
				const expectedBase = existingApp.baseUrl ? (validateBaseUrl(existingApp.baseUrl) || existingApp.baseUrl) : null
				if (expectedBase !== normalizedBaseUrl) {
					throw httpError(409, `Re-authentication failed: expected base URL "${existingApp.baseUrl || ''}", got "${normalizedBaseUrl || ''}".`, { logDetail: `GET /oauth/callback (${provider.id} reauth=${existingApp.id}) failed: upstream baseUrl mismatch` })
				}
			} else {
				const expectedAccount = existingApp.account
				if (expectedAccount && String(account).trim().toLowerCase() !== String(expectedAccount).trim().toLowerCase()) {
					throw httpError(409, `Re-authentication failed: expected account "${expectedAccount}", got "${account}".`, { logDetail: `GET /oauth/callback (${provider.id} reauth=${existingApp.id}) failed: upstream account mismatch` })
				}
			}
		}
		if (oauthState.setupStateId && !db.states.consumeStateById(oauthState.setupStateId)) {
			throw httpError(403, 'Access denied: invalid or expired setup code.', { logDetail: `GET /oauth/callback (${provider.id} connect) rejected: invalid or expired setup code` })
		}
		const canKeepRefresh = !(protocol === 'mcp' && oauthMeta && existingApp?.credentials?.clientId !== oauthMeta.clientId)
		const nextCredentials = {
			accessToken,
			refreshToken: refreshToken || (canKeepRefresh ? existingApp?.credentials?.refreshToken : null) || null,
			...(protocol === 'mcp' && oauthMeta ? {
				tokenEndpoint: oauthMeta.tokenEndpoint,
				revocationEndpoint: oauthMeta.revocationEndpoint || null,
				clientId: oauthMeta.clientId,
				clientSecret: oauthMeta.clientSecret || null,
				resource: oauthMeta.resource || null
			} : {})
		}
		const shouldLink = oauthState.link !== false
		saveAppConnection({
			session,
			existingApp,
			shouldLink,
			updateData: {
				credentials: nextCredentials,
				account,
				expiresAt,
				scopes: scopes || existingApp?.scopes,
				...(normalizedBaseUrl && { baseUrl: normalizedBaseUrl })
			},
			createData: {
				userId: session.userId,
				provider: provider.id,
				protocol,
				type: 'oauth',
				name: oauthState.name || provider.name,
				account,
				credentials: nextCredentials,
				expiresAt,
				scopes: scopes || null,
				...(normalizedBaseUrl && { baseUrl: normalizedBaseUrl }),
				policy: oauthState.policy ?? null,
				docs: oauthState.docs ?? null
			}
		})
		return {
			updated: Boolean(existingApp),
			providerName: oauthState.name || provider.name,
			account: account || normalizedBaseUrl || provider.id,
			linked: shouldLink,
			sessionName: session.name || 'Current Session',
			...(oauthState.returnUrl ? { returnUrl: oauthState.returnUrl } : {})
		}
	}

	return {
		listProviders,
		list,
		get,
		connect,
		disconnect,
		update,
		share,
		unshare,
		link,
		unlink,
		getStaticConnectInit,
		submitStaticConnect,
		getProviderConnectInit,
		submitProviderConsent,
		completeConnect
	}
}
