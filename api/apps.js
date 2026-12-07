import * as common from './common.js'
import * as db from '../db/index.js'
import { RESERVED_PROVIDERS, isValidProviderId, getProvider, isOauthProviderAllowed, requireOauthProvider, parseGrantedServices, normalizeServiceSelections } from '../providers/index.js'
import { resolveShareProvider } from '../sso.js'
import { parsePolicy } from '../policy.js'
import { HOP_BY_HOP_HEADERS, assertKeys, httpError, isPlainObject, optionalString, parseAccountSpec, requireBoolean, validateBaseUrl } from '../util.js'

export {
	list,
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

const STATIC_CONNECT_KEYS = ['code', 'provider', 'name', 'baseUrl', 'credentials', 'link']
const ALLOWED_CREDENTIAL_KEYS = new Set(['bearer', 'basic', 'headers', 'query'])
const DISALLOWED_CREDENTIAL_HEADERS = new Set([
	...HOP_BY_HOP_HEADERS,
	'content-length',
	'host'
])

function formatApp (app, { sharesByAppId } = {}) {
	const item = common.formatUpstreamMeta(app)
	if (app.type === 'share') {
		const appPolicy = parsePolicy(app.appPolicy)
		item.sharedBy = app.sharedBy || null
		if (appPolicy !== null) item.appPolicy = appPolicy
		item.policy = parsePolicy(app.policy)
	} else {
		item.policy = parsePolicy(app.policy)
		const shares = sharesByAppId?.get(app.id)
		if (shares) item.shares = shares
	}
	return item
}

function requireValidProviderId (rawProvider) {
	const provider = common.requireNonEmptyString(rawProvider, 'provider').toLowerCase()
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

function requireValidBaseUrl (rawBase) {
	const normalized = rawBase ? validateBaseUrl(rawBase) : null
	if (!normalized) {
		throw httpError(400, 'Valid https:// baseUrl is required for static apps')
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

function buildStaticCredentials ({ credentials, auth: normalizedAuthArg, baseUrl, providerDef }) {
	const credentialsObj = normalizedAuthArg !== undefined ? normalizedAuthArg : normalizeCredentials(credentials)
	const rawBase = baseUrl !== undefined ? baseUrl : (providerDef?.baseUrl || null)
	return {
		credentials: credentialsObj,
		baseUrl: requireValidBaseUrl(rawBase)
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

function requireShareTarget (token, opts = {}, allowedKeys = ['appId', 'account', 'provider']) {
	const session = common.requireAdmin(token)
	assertKeys(opts, allowedKeys)
	const { appId, account, provider = null } = opts
	if (!appId) {
		throw httpError(400, 'appId is required')
	}
	const { account: cleanAccount, provider: cleanProvider } = parseAccountSpec(account, provider)
	if (!cleanAccount) {
		throw httpError(400, 'Valid recipient account identifier is required')
	}
	const targetApp = common.requireApp(session.userId, appId, { allowShare: false })
	return { session, targetApp, cleanAccount, cleanProvider }
}

async function list (token, opts = {}) {
	const session = common.requireAdmin(token)
	assertKeys(opts, [])
	const ownedApps = db.apps.listByUserId(session.userId)
	const sharedApps = db.shares.listByUserId(session.userId)
	const ownedShares = db.shares.listByOwnerId(session.userId)
	const sharesByAppId = new Map()
	for (const s of ownedShares) {
		if (!sharesByAppId.has(s.appId)) sharesByAppId.set(s.appId, [])
		sharesByAppId.get(s.appId).push({
			userId: s.userId,
			account: s.account,
			...(s.authProvider ? { provider: s.authProvider } : {}),
			policy: parsePolicy(s.policy)
		})
	}
	const apps = [
		...ownedApps.map(a => formatApp(a, { sharesByAppId })),
		...sharedApps.map(s => formatApp(s))
	]
	return { apps }
}

async function connect (token, opts = {}, appUrl) {
	const session = common.requireAdmin(token)
	assertKeys(opts, ['provider', 'type', 'name', 'credentials', 'baseUrl', 'appId', 'services', 'policy', 'link'])
	let { provider, type, name, credentials, baseUrl, appId, services, policy, link } = opts || {}
	provider = provider === undefined || provider === null ? null : requireValidProviderId(provider)
	let appType = requireAppType(type)
	const cleanName = optionalString(name, 'name')
	const appPolicy = policy !== undefined ? common.parseValidPolicy(policy) : null
	const shouldLink = requireBoolean(link, 'link', true)
	let existingApp = null
	if (appId !== undefined) {
		existingApp = common.requireApp(session.userId, appId, { allowShare: false })
		appId = existingApp.id
		if (provider && provider !== existingApp.provider) {
			throw httpError(400, `App ${appId} belongs to provider "${existingApp.provider}", not "${provider}"`)
		}
		if (appType && appType !== existingApp.type) {
			throw httpError(400, `App ${appId} has type "${existingApp.type}", not "${appType}"`)
		}
		if (name !== undefined || credentials !== undefined || baseUrl !== undefined || policy !== undefined) {
			throw httpError(400, 'Cannot pass name, credentials, baseUrl, or policy with appId in connect_app; use update_app instead')
		}
		if (link !== undefined) {
			throw httpError(400, 'Cannot pass link with appId in connect_app')
		}
		provider = existingApp.provider
		appType = existingApp.type
	}
	const normalizedAuth = credentials !== undefined ? normalizeCredentials(credentials) : null
	if (!appType) {
		if (normalizedAuth) {
			appType = 'static'
		} else if (provider) {
			appType = getProvider(provider)?.type === 'oauth' ? 'oauth' : 'static'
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
		const providerDef = requireOauthProvider(provider, 'app')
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
			...(!appId && { link: shouldLink }),
			ttl: 10 * 60 * 1000
		})
		return {
			actionRequired: 'browser_flow',
			connectUrl: `${common.resolveOrigin(appUrl)}/apps/connect?code=${encodeURIComponent(setupCode)}`
		}
	}
	if (!provider) {
		throw httpError(400, 'provider is required for static apps')
	}
	const providerDef = getProvider(provider)
	const { credentials: creds, baseUrl: resolvedBaseUrl } = buildStaticCredentials({
		auth: normalizedAuth,
		baseUrl,
		providerDef
	})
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
			credentials: creds,
			policy: appPolicy
		}
	})
	return {
		connected: true,
		app: formatApp(app)
	}
}

async function disconnect (token, opts = {}) {
	const session = common.requireAdmin(token)
	assertKeys(opts, ['appId', 'revoke'])
	const { appId, revoke } = opts || {}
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
		const providerDef = getProvider(targetApp.provider)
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

async function update (token, opts = {}) {
	const session = common.requireAdmin(token)
	assertKeys(opts, ['appId', 'name', 'baseUrl', 'credentials', 'policy'])
	const { appId, name, baseUrl, credentials, policy } = opts || {}
	const targetApp = common.requireApp(session.userId, appId, { allowShare: false })
	if (name === undefined && baseUrl === undefined && credentials === undefined && policy === undefined) {
		throw httpError(400, 'At least one of name, baseUrl, credentials, or policy is required')
	}
	if ((baseUrl !== undefined || credentials !== undefined) && targetApp.type !== 'static') {
		throw httpError(400, 'baseUrl and credentials can only be updated on static apps')
	}
	const cleanName = name !== undefined ? optionalString(name, 'name') : undefined
	const normalizedAuth = credentials !== undefined ? normalizeCredentials(credentials) : undefined
	const normalizedBaseUrl = baseUrl !== undefined ? requireValidBaseUrl(baseUrl) : undefined
	const hasPolicy = policy !== undefined
	const nextPolicy = hasPolicy ? common.parseValidPolicy(policy) : undefined
	const updated = db.apps.update(targetApp.id, {
		...(cleanName !== undefined && { name: cleanName }),
		...(normalizedBaseUrl !== undefined && { baseUrl: normalizedBaseUrl }),
		...(normalizedAuth !== undefined && { credentials: normalizedAuth }),
		...(hasPolicy && { policy: nextPolicy })
	})
	return {
		updated: true,
		app: formatApp(updated)
	}
}

async function share (token, opts = {}) {
	const { session, targetApp, cleanAccount, cleanProvider } = requireShareTarget(token, opts, ['appId', 'account', 'provider', 'policy'])
	const { policy = null } = opts || {}
	const selfLogins = db.logins.listByUserId(session.userId)
	const isSelf = selfLogins.some(l => {
		const acc = (l.account || '').toLowerCase()
		return cleanProvider ? (l.provider === cleanProvider && acc === cleanAccount) : acc === cleanAccount
	}) || (!selfLogins.length && !cleanProvider && cleanAccount === (session.account || '').toLowerCase())
	if (isSelf) {
		throw httpError(400, 'Cannot share an app with yourself')
	}
	const sharePolicy = common.parseValidPolicy(policy)
	const effectiveProvider = resolveShareProvider(selfLogins, cleanAccount, cleanProvider)
	if (effectiveProvider) {
		requireOauthProvider(effectiveProvider, 'auth')
	}
	const recipient = db.logins.findUserByAccount(cleanAccount, effectiveProvider)
	if (recipient && recipient.id === session.userId) {
		throw httpError(400, 'Cannot share an app with yourself')
	}
	if (!recipient && !effectiveProvider && !cleanAccount.includes('@')) {
		throw httpError(400, `Provider is required when sharing with bare account handle "${cleanAccount}" (e.g. provider: "github" or "github:${cleanAccount}")`)
	}
	const userId = recipient ? recipient.id : null
	const createdShare = db.shares.upsert({
		userId,
		account: cleanAccount,
		authProvider: effectiveProvider,
		appId: targetApp.id,
		policy: sharePolicy
	})
	const resolvedProvider = createdShare.authProvider || effectiveProvider
	return {
		shared: true,
		shareId: createdShare.id,
		appId: targetApp.id,
		userId,
		account: cleanAccount,
		...(resolvedProvider ? { provider: resolvedProvider } : {}),
		policy: sharePolicy
	}
}

async function unshare (token, opts = {}) {
	const { targetApp, cleanAccount, cleanProvider } = requireShareTarget(token, opts)
	const unshared = db.shares.removeByTarget({
		appId: targetApp.id,
		account: cleanAccount,
		provider: cleanProvider
	})
	return {
		unshared,
		appId: targetApp.id,
		account: cleanAccount
	}
}

async function link (token, opts = {}) {
	const session = common.requireAdmin(token, 'Access denied: link administration requires admin privileges')
	assertKeys(opts, ['sessionId', 'appId', 'policy'])
	const { sessionId, appId, policy = null } = opts || {}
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

async function unlink (token, opts = {}) {
	const session = common.requireAdmin(token, 'Access denied: link administration requires admin privileges')
	assertKeys(opts, ['sessionId', 'appId'])
	const { sessionId, appId } = opts || {}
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
	const ctx = common.loadSetupContext(code, { mode: 'setup_static', appType: 'static' })
	if (!ctx) {
		throw httpError(403, 'Access denied: invalid or expired setup code.', { logDetail: 'GET /apps/connect rejected: invalid or expired setup code' })
	}
	if (ctx.unauthorizedApp) {
		throw httpError(403, 'Access denied: unauthorized update request.', { logDetail: 'GET /apps/connect rejected: unauthorized update request' })
	}
	const { setup, existingApp } = ctx
	const providerId = existingApp ? existingApp.provider : (setup.provider || '')
	const providerDef = providerId ? getProvider(providerId) : null
	return {
		code,
		updateMode: Boolean(existingApp),
		provider: providerId,
		name: existingApp ? (existingApp.name || '') : (setup.name || ''),
		baseUrl: existingApp ? (existingApp.baseUrl || providerDef?.baseUrl || '') : (setup.baseUrl || providerDef?.baseUrl || ''),
		...connectLinkInit(ctx)
	}
}

function validateStaticSubmission (body, setup, existingApp) {
	const shouldLink = resolveConnectLink(body.link, setup, existingApp)
	let provider
	if (existingApp) {
		if (body.provider !== undefined && body.provider !== null && String(body.provider).trim()) {
			const submitted = requireValidProviderId(body.provider)
			if (submitted !== existingApp.provider) {
				throw httpError(400, `Provider cannot be changed on an existing app (expected "${existingApp.provider}")`)
			}
		}
		provider = existingApp.provider
	} else {
		const rawProvider = body.provider !== undefined && body.provider !== null ? body.provider : setup.provider
		provider = requireValidProviderId(rawProvider)
	}
	const providerDef = getProvider(provider)
	const cleanName = body.name !== undefined ? optionalString(body.name, 'name') : undefined
	const cleanBaseUrl = body.baseUrl !== undefined ? optionalString(body.baseUrl, 'baseUrl') : undefined
	const rawBaseUrl = cleanBaseUrl !== undefined
		? (cleanBaseUrl || providerDef?.baseUrl || null)
		: (existingApp?.baseUrl || setup.baseUrl || providerDef?.baseUrl || null)
	const { credentials, baseUrl } = buildStaticCredentials({
		credentials: body.credentials,
		baseUrl: rawBaseUrl,
		providerDef
	})
	return { providerDef, cleanName, credentials, baseUrl, link: shouldLink }
}

function submitStaticConnect (body = {}) {
	if (!isPlainObject(body)) {
		throw httpError(400, 'JSON body must be an object')
	}
	assertKeys(body, STATIC_CONNECT_KEYS)
	const code = typeof body.code === 'string' ? body.code.trim() : ''
	const consumed = common.consumeSetupContext(code, { mode: 'setup_static', appType: 'static' }, ctx => {
		if (ctx.unauthorizedApp) {
			throw httpError(403, 'Access denied: unauthorized update request.')
		}
		return { ...ctx, validated: validateStaticSubmission(body, ctx.setup, ctx.existingApp) }
	})
	if (!consumed) {
		throw httpError(403, 'Access denied: invalid or expired setup code.')
	}
	const { setup, session: activeSession, existingApp: target, validated } = consumed
	const { providerDef, cleanName, credentials, baseUrl, link: shouldLink } = validated
	const isUpdate = Boolean(target)
	const appName = isUpdate
		? (cleanName !== undefined ? (cleanName || providerDef.name) : (target.name || providerDef.name))
		: ((cleanName !== undefined ? cleanName : setup.name) || providerDef.name)
	const saved = saveAppConnection({
		session: activeSession,
		existingApp: target,
		shouldLink,
		updateData: { name: appName, baseUrl, credentials },
		createData: {
			userId: activeSession.userId,
			provider: providerDef.id,
			type: 'static',
			name: appName,
			baseUrl,
			credentials,
			policy: setup.policy ?? null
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
		sessionName: activeSession.name || 'Current Session'
	}
}

function getProviderConnectInit ({ providerName = 'google', query, servicesValues = null, base }) {
	const provider = getProvider(providerName)
	if (!isOauthProviderAllowed(provider, 'app')) {
		throw httpError(404, 'not found')
	}
	const ctx = common.loadSetupContext(query.code || '', { mode: 'setup_connect', providerId: provider.id, appType: 'oauth' })
	if (!ctx) {
		throw httpError(403, 'Access denied: invalid or expired setup code.', { logDetail: `GET /providers/${provider.id}/connect rejected: invalid or expired setup code` })
	}
	if (ctx.unauthorizedApp) {
		throw httpError(403, 'Access denied: unauthorized re-authentication request.', { logDetail: `GET /providers/${provider.id}/connect rejected: unauthorized re-authentication request` })
	}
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
		const rawList = Array.isArray(servicesValues) ? servicesValues : [query.services]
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

function submitProviderConsent ({ providerName = 'google', code = null, reauthAppId: submittedReauthAppId = null, name: rawName, services = [], link: rawLink, base, ip }) {
	const provider = getProvider(providerName)
	if (!isOauthProviderAllowed(provider, 'app')) {
		throw httpError(404, 'not found')
	}
	const servicesList = (Array.isArray(services) ? services : [services]).filter(v => v !== undefined && v !== null).flatMap(v => String(v).split(','))
	let loaded
	try {
		loaded = common.loadSetupContext(code, { mode: 'setup_connect', providerId: provider.id, appType: 'oauth' }, ctx => {
			const reauthAppId = ctx.setup.reauthAppId || null
			if (submittedReauthAppId && submittedReauthAppId !== reauthAppId) {
				throw httpError(403, 'Access denied: unauthorized re-authentication request.')
			}
			if (ctx.unauthorizedApp) {
				throw httpError(403, 'Access denied: unauthorized re-authentication request.')
			}
			provider.requireEnv()
			return ctx
		})
	} catch (err) {
		if (err.status === 403) {
			throw httpError(403, err.message, { logDetail: `POST /providers/${provider.id}/consent rejected: ${err.message}` })
		}
		throw err
	}
	if (!loaded) {
		throw httpError(403, 'Access denied: admin session required.', { logDetail: `POST /providers/${provider.id}/consent rejected: invalid or expired setup code` })
	}
	const { setup, session, existingApp } = loaded
	const reauthAppId = setup.reauthAppId || null
	const shouldLink = resolveConnectLink(rawLink, setup, existingApp)
	const rawAppName = rawName !== undefined ? rawName : (setup.name || '')
	const name = rawAppName ? String(rawAppName).trim() : null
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
			...(!reauthAppId && { link: shouldLink }),
			ip
		},
		auth: { services: servicesList, loginHint },
		log: { reauthAppId, services: normalizedServices, loginHint }
	})
}

function completeConnect ({ provider, oauthState, exchanged }) {
	const { accessToken, refreshToken, expiresAt, scopes, account } = exchanged
	const session = oauthState.sessionId ? db.sessions.getActive(oauthState.sessionId) : null
	if (!session || !session.admin) {
		throw httpError(403, 'Access denied: admin session required.', { logDetail: `GET /oauth/callback (${provider.id} connect) rejected: admin session required` })
	}
	let existingApp = null
	if (oauthState.reauthAppId) {
		existingApp = common.getOwnedApp(session, oauthState.reauthAppId, { providerId: provider.id, type: 'oauth' })
		if (!existingApp) {
			throw httpError(403, 'Access denied: unauthorized re-authentication request.', { logDetail: `GET /oauth/callback (${provider.id} connect) rejected: unauthorized re-authentication request` })
		}
		const expectedAccount = existingApp.account
		if (expectedAccount && String(account).trim().toLowerCase() !== String(expectedAccount).trim().toLowerCase()) {
			throw httpError(409, `Re-authentication failed: expected account "${expectedAccount}", got "${account}".`, { logDetail: `GET /oauth/callback (${provider.id} reauth=${existingApp.id}) failed: upstream account mismatch` })
		}
	}
	if (oauthState.setupStateId && !db.states.consumeStateById(oauthState.setupStateId)) {
		throw httpError(403, 'Access denied: invalid or expired setup code.', { logDetail: `GET /oauth/callback (${provider.id} connect) rejected: invalid or expired setup code` })
	}
	const shouldLink = oauthState.link !== false
	saveAppConnection({
		session,
		existingApp,
		shouldLink,
		updateData: {
			credentials: {
				accessToken,
				refreshToken: refreshToken || existingApp?.credentials?.refreshToken || null
			},
			account,
			expiresAt,
			scopes: scopes || existingApp?.scopes
		},
		createData: {
			userId: session.userId,
			provider: provider.id,
			type: 'oauth',
			name: oauthState.name || provider.name,
			account,
			credentials: {
				accessToken,
				refreshToken: refreshToken || null
			},
			expiresAt,
			scopes: scopes || null,
			policy: oauthState.policy ?? null
		}
	})
	return {
		updated: Boolean(existingApp),
		providerName: provider.name,
		account,
		linked: shouldLink,
		sessionName: session.name || 'Current Session'
	}
}
