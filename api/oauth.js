import { createHash, timingSafeEqual, randomUUID } from 'node:crypto'
import * as common from './common.js'
import * as db from '../db/index.js'
import { getProvider, isOauthProviderAllowed, listOauthProviders, requireOauthProvider, summarizeScopes } from '../providers/index.js'
import { assertSsoLogin, assertSsoLink, shouldClaimUnscoped } from '../sso.js'
import { httpError, isPlainObject, isLoopbackHost } from '../util.js'

export {
	isAllowedRedirectUri,
	deriveClientName,
	getProtectedResourceMetadata,
	getAuthServerMetadata,
	registerClient,
	prepareAuthorize,
	submitAuthorizeConsent,
	getVerifyContext,
	submitVerify,
	exchangeUpstreamCallback,
	completeUpstreamAuth,
	completeUpstreamLogin,
	exchangeToken,
	revokeToken
}

const KNOWN_CLIENT_NAMES = {
	'antigravity.google': 'Google Antigravity',
	'claude.ai': 'Claude',
	'claude.com': 'Claude',
	'anthropic.com': 'Anthropic',
	'chatgpt.com': 'ChatGPT',
	'chat.openai.com': 'ChatGPT',
	'openai.com': 'OpenAI',
	'cursor.sh': 'Cursor',
	'cursor.com': 'Cursor',
	'windsurf.com': 'Windsurf',
	'codeium.com': 'Codeium',
	'vscode.dev': 'VS Code',
	'github.dev': 'GitHub'
}

const DISALLOWED_REDIRECT_SCHEMES = new Set([
	'javascript:',
	'data:',
	'vbscript:',
	'file:',
	'blob:',
	'about:'
])

function encodeClientLabel (name) {
	if (typeof name !== 'string') return ''
	const clean = name.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 64)
	if (!clean || clean === 'MCP Client') return ''
	return Buffer.from(clean, 'utf8').toString('base64url')
}

function decodeClientLabel (clientId) {
	const match = clientId.match(/^client_(?:bearer_)?[0-9a-f-]{36}_([A-Za-z0-9_-]{1,256})$/i)
	if (!match) return null
	try {
		const decoded = Buffer.from(match[1], 'base64url').toString('utf8').replace(/[\x00-\x1f\x7f]/g, '').trim()
		return decoded || null
	} catch {
		return null
	}
}

function deriveClientName (clientId, explicitName) {
	if (explicitName && typeof explicitName === 'string' && explicitName.trim()) {
		return explicitName.trim()
	}
	if (!clientId || typeof clientId !== 'string') return null
	if (clientId.startsWith('https://')) {
		let parsed
		try {
			parsed = new URL(clientId)
		} catch {
			return null
		}
		const host = parsed.hostname.toLowerCase()
		for (const [domain, label] of Object.entries(KNOWN_CLIENT_NAMES)) {
			if (host === domain || host.endsWith(`.${domain}`)) {
				return label
			}
		}
		return host
	}
	if (clientId.startsWith('client_')) return decodeClientLabel(clientId)
	return clientId.trim() || null
}

function verifyCodeChallenge (verifier, challenge, method) {
	if (typeof verifier !== 'string' || typeof challenge !== 'string') return false
	if (method === 'S256') {
		const hash = createHash('sha256').update(verifier).digest('base64url')
		const bufHash = Buffer.from(hash)
		const bufChallenge = Buffer.from(challenge)
		if (bufHash.byteLength !== bufChallenge.byteLength) return false
		return timingSafeEqual(bufHash, bufChallenge)
	}
	return false
}

function isAllowedRedirectUri (redirectUri) {
	if (!redirectUri || typeof redirectUri !== 'string') return false
	let url
	try {
		url = new URL(redirectUri)
	} catch {
		return false
	}
	if (url.hash || url.username || url.password) return false
	const protocol = url.protocol.toLowerCase()
	if (DISALLOWED_REDIRECT_SCHEMES.has(protocol)) return false
	const hostname = url.hostname.toLowerCase()
	const isLoopback = isLoopbackHost(hostname)
	if (protocol === 'http:') {
		return isLoopback
	}
	if (protocol === 'https:' && isLoopback) {
		return true
	}
	const envDomains = process.env.ALLOWED_REDIRECT_DOMAINS || ''
	const allowedDomains = envDomains.split(',').map(d => d.trim().toLowerCase()).filter(Boolean)
	if (protocol !== 'https:') {
		const scheme = protocol.replace(/:$/, '')
		return allowedDomains.includes(scheme) || allowedDomains.includes(`${scheme}:`)
	}
	return allowedDomains.some(domain => {
		if (domain.startsWith('*.')) {
			const root = domain.slice(2)
			return hostname === root || hostname.endsWith(`.${root}`)
		}
		return hostname === domain
	})
}

function enforceSso (fn) {
	try {
		fn()
	} catch (err) {
		if (err.status === 403) {
			throw httpError(403, `${err.message}.`, { logDetail: `SSO rejected: ${err.message}` })
		}
		throw err
	}
}

function getProtectedResourceMetadata (base, pathname = '') {
	const prefix = '/.well-known/oauth-protected-resource'
	const suffix = pathname.startsWith(`${prefix}/`) ? pathname.slice(prefix.length) : '/mcp'
	return {
		resource: `${base}${suffix}`,
		authorization_servers: [base],
		bearer_methods_supported: ['header'],
		scopes_supported: ['mcp']
	}
}

function getAuthServerMetadata (base) {
	return {
		issuer: base,
		authorization_endpoint: `${base}/oauth/authorize`,
		token_endpoint: `${base}/oauth/token`,
		registration_endpoint: `${base}/oauth/register`,
		revocation_endpoint: `${base}/oauth/revoke`,
		response_types_supported: ['code'],
		response_modes_supported: ['query'],
		grant_types_supported: ['authorization_code', 'refresh_token'],
		token_endpoint_auth_methods_supported: ['none'],
		revocation_endpoint_auth_methods_supported: ['none'],
		code_challenge_methods_supported: ['S256'],
		scopes_supported: ['mcp', 'offline_access', 'openid', 'profile', 'email'],
		client_id_metadata_document_supported: true
	}
}

function registerClient (body = {}) {
	if (!isPlainObject(body)) {
		throw httpError(400, 'JSON body must be an object', { code: 'invalid_client_metadata' })
	}
	const rawRedirects = body.redirect_uris
	const redirectUris = Array.isArray(rawRedirects) ? rawRedirects : (rawRedirects ? [rawRedirects] : [])
	if (redirectUris.length === 0) {
		throw httpError(400, 'redirect_uris is required', { code: 'invalid_client_metadata' })
	}
	for (const uri of redirectUris) {
		if (!isAllowedRedirectUri(uri)) {
			throw httpError(400, `redirect_uri is not allowed: ${uri}`, { code: 'invalid_redirect_uri' })
		}
	}
	const grantTypes = (Array.isArray(body.grant_types) && body.grant_types.length > 0 && body.grant_types.every(x => typeof x === 'string'))
		? body.grant_types
		: ['authorization_code', 'refresh_token']
	const clientPrefix = grantTypes.includes('refresh_token') ? 'client_' : 'client_bearer_'
	const encodedLabel = encodeClientLabel(body.client_name)
	const clientId = `${clientPrefix}${randomUUID()}${encodedLabel ? `_${encodedLabel}` : ''}`
	return {
		client_id: clientId,
		client_id_issued_at: Math.floor(Date.now() / 1000),
		client_name: body.client_name || 'MCP Client',
		redirect_uris: redirectUris,
		grant_types: grantTypes,
		response_types: body.response_types || ['code'],
		token_endpoint_auth_method: 'none'
	}
}

function validateAuthorizeParams (query) {
	if (query.redirect_uri) {
		if (!isAllowedRedirectUri(query.redirect_uri)) {
			console.warn(`[oauth] Unauthorized redirect_uri: "${query.redirect_uri}". Add domain to ALLOWED_REDIRECT_DOMAINS to allow.`)
			throw httpError(400, `redirect_uri is not allowed: ${query.redirect_uri}`, { code: 'invalid_request' })
		}
		if (!query.code_challenge) {
			throw httpError(400, 'code_challenge required when redirect_uri is provided', { code: 'invalid_request' })
		}
	}
	if (query.code_challenge_method && !query.code_challenge) {
		throw httpError(400, 'code_challenge_method provided without code_challenge', { code: 'invalid_request' })
	}
	const codeChallenge = query.code_challenge || null
	const codeChallengeMethod = query.code_challenge_method || (codeChallenge ? 'S256' : null)
	if (codeChallengeMethod && codeChallengeMethod !== 'S256') {
		throw httpError(400, 'unsupported code_challenge_method', { code: 'invalid_request' })
	}
	return { codeChallenge, codeChallengeMethod }
}

function prepareAuthorize (query) {
	validateAuthorizeParams(query)
	let linkMode = false
	let linkAccount = null
	let linkLogins = null
	let mergeMode = false
	let resolvedParams = query
	if (query.code !== undefined) {
		const ctx = common.loadSetupContext(query.code, { mode: 'setup_link' })
		if (!ctx) {
			throw httpError(403, 'Access denied: invalid or expired setup code.', { logDetail: 'GET /oauth/authorize rejected: invalid or expired setup code' })
		}
		const { setup, session } = ctx
		linkLogins = db.logins.listByUserId(session.userId)
		if (setup.provider) {
			enforceSso(() => assertSsoLink(linkLogins, setup.provider))
		}
		linkMode = true
		linkAccount = db.logins.getAccountByUserId(session.userId)
		mergeMode = Boolean(setup.merge)
		resolvedParams = { ...query, ...(setup.provider && { provider: setup.provider }) }
	}
	const clientName = deriveClientName(query.client_id, query.client_name)
	let authProviders = listOauthProviders('auth').map(p => ({ id: p.id, name: p.name }))
	if (linkMode && !resolvedParams.provider && linkLogins) {
		authProviders = authProviders.filter(p => {
			try {
				assertSsoLink(linkLogins, p.id)
				return true
			} catch (err) {
				if (err.status === 403) return false
				throw err
			}
		})
	}
	return {
		params: resolvedParams,
		providers: authProviders,
		localAuth: !linkMode && authProviders.length === 0,
		...(linkMode && { linkMode: true, linkAccount, ...(mergeMode && { mergeMode: true }) }),
		...(clientName && { clientName })
	}
}

function completeLogin ({ user, clientId, clientRedirectUri, clientState, codeChallenge, codeChallengeMethod, name: rawName, admin, ip, ua, appIds = [] }) {
	const name = rawName || (admin ? 'Admin Session' : 'Default Session')
	if (clientRedirectUri) {
		const authCode = db.states.createAuthCode({
			userId: user.id,
			name,
			admin: admin ? 1 : 0,
			ip,
			ua,
			appIds: common.filterValidTargets(user.id, appIds).map(t => t.targetId),
			clientId,
			clientRedirectUri,
			codeChallenge,
			codeChallengeMethod
		})
		const target = new URL(clientRedirectUri)
		target.searchParams.set('code', authCode)
		if (clientState) target.searchParams.set('state', clientState)
		return { kind: 'redirect', url: target.toString() }
	}
	const session = db.sessions.create({
		userId: user.id,
		name,
		admin: admin ? 1 : 0,
		ip,
		ua
	})
	common.linkSessionApps(session.id, user.id, appIds)
	return {
		kind: 'token',
		account: db.logins.getAccountByUserId(user.id),
		token: session.token
	}
}

function redirectToVerifyOrComplete (base, opts) {
	const userApps = common.listUserApps(opts.user.id)
	if (userApps.length === 0) {
		return completeLogin(opts)
	}
	const verifyCode = db.states.createState({
		mode: 'verify',
		userId: opts.user.id,
		provider: opts.provider || null,
		clientId: opts.clientId,
		clientRedirectUri: opts.clientRedirectUri,
		clientState: opts.clientState,
		codeChallenge: opts.codeChallenge,
		codeChallengeMethod: opts.codeChallengeMethod,
		name: opts.name,
		admin: opts.admin,
		ip: opts.ip
	})
	return { kind: 'redirect', url: `${base}/oauth/verify?code=${verifyCode}` }
}

function submitAuthorizeConsent (fields = {}, { base, ip, ua }) {
	const query = Object.create(null)
	let providerName = null
	let localToken = null
	let sessionName = null
	let setupCode = null
	let admin = 0
	for (const [key, rawValue] of Object.entries(fields)) {
		const value = rawValue === undefined || rawValue === null ? '' : String(rawValue)
		if (key === 'provider') {
			providerName = value.trim().toLowerCase() || null
		} else if (key === 'token') {
			localToken = value.trim() || null
		} else if (key === 'session_name') {
			sessionName = value.trim() || null
		} else if (key === 'code') {
			setupCode = value.trim() || null
		} else if (key === 'admin') {
			admin = value === 'true' || value === '1' || value === 'on' ? 1 : 0
		} else {
			query[key] = value
		}
	}
	const { codeChallenge, codeChallengeMethod } = validateAuthorizeParams(query)
	const clientId = query.client_id || null
	const clientRedirectUri = query.redirect_uri || null
	const clientState = query.state || null
	const derivedName = deriveClientName(query.client_id, query.client_name)
	const name = sessionName || derivedName || null
	if (!setupCode && localToken && !providerName) {
		if (listOauthProviders('auth').length > 0) {
			throw httpError(403, 'Access denied: local token sign-in is disabled when OAuth providers are configured.', { logDetail: 'POST /oauth/authorize/consent rejected: local token sign-in disabled' })
		}
		const adminSession = db.sessions.getByToken(localToken)
		const user = adminSession?.admin ? db.users.get(adminSession.userId) : null
		if (!user) {
			throw httpError(403, 'Access denied: valid admin bearer token required.', { logDetail: 'POST /oauth/authorize/consent rejected: valid admin bearer token required' })
		}
		return redirectToVerifyOrComplete(base, {
			user,
			clientId,
			clientRedirectUri,
			clientState,
			codeChallenge,
			codeChallengeMethod,
			name,
			admin,
			ip,
			ua
		})
	}
	let linkSession = null
	let linkMerge = false
	let linkSetupStateId = null
	let provider
	if (setupCode) {
		let loaded
		try {
			loaded = common.loadSetupContext(setupCode, { mode: 'setup_link' }, ctx => {
				if (ctx.setup.provider && providerName && providerName !== ctx.setup.provider) {
					throw httpError(403, 'Access denied: provider mismatch for setup code.')
				}
				const targetProvider = ctx.setup.provider || providerName
				if (!targetProvider) {
					throw httpError(400, 'OAuth provider or admin token is required', { code: 'invalid_request' })
				}
				provider = requireOauthProvider(targetProvider, 'auth')
				assertSsoLink(db.logins.listByUserId(ctx.session.userId), provider.id)
				return ctx
			})
		} catch (err) {
			if (err.status === 400) {
				throw httpError(400, err.message, { code: 'invalid_request' })
			}
			if (err.status === 403) {
				const msg = err.message.endsWith('.') ? err.message : `${err.message}.`
				throw httpError(403, msg, { logDetail: `POST /oauth/authorize/consent rejected: ${msg}` })
			}
			throw err
		}
		if (!loaded) {
			throw httpError(403, 'Access denied: invalid or expired setup code.', { logDetail: 'POST /oauth/authorize/consent rejected: invalid or expired setup code' })
		}
		linkSession = loaded.session
		linkMerge = Boolean(loaded.setup.merge)
		linkSetupStateId = loaded.setup.id
	} else {
		if (!providerName) {
			throw httpError(400, 'OAuth provider or admin token is required', { code: 'invalid_request' })
		}
		try {
			provider = requireOauthProvider(providerName, 'auth')
		} catch (err) {
			if (err.status !== 400) throw err
			throw httpError(400, err.message, { code: 'invalid_request' })
		}
	}
	return {
		kind: 'redirect',
		url: common.beginOauthRedirect({
			provider,
			mode: linkSession ? 'auth' : 'login',
			base,
			state: {
				clientId,
				clientRedirectUri,
				clientState,
				codeChallenge,
				codeChallengeMethod,
				name,
				admin,
				merge: linkMerge,
				setupStateId: linkSetupStateId,
				sessionId: linkSession ? linkSession.id : null,
				ip
			},
			auth: { login: true }
		})
	}
}

function appIdentityKey (app) {
	return app.type === 'share' ? `share:${app.appId}` : `app:${app.id}`
}

function validateVerifyState (state) {
	const user = state?.mode === 'verify' && state.userId ? db.users.get(state.userId) : null
	if (!user) return null
	if (!state.sessionId) return { state, user, targetSession: null }
	const targetSession = db.sessions.getActive(state.sessionId)
	if (!targetSession || targetSession.userId !== user.id) return null
	return { state, user, targetSession }
}

function getVerifyContext (code) {
	if (!code || !/^[a-zA-Z0-9_-]+$/.test(code)) {
		throw httpError(400, 'Invalid or expired verification code', { logDetail: 'GET /oauth/verify rejected: missing or malformed verification code' })
	}
	const ctx = validateVerifyState(db.states.getState(code))
	if (!ctx) {
		throw httpError(400, 'Invalid or expired verification code', { logDetail: 'GET /oauth/verify rejected: invalid or expired verification code' })
	}
	const { state, user: existingUser, targetSession } = ctx
	const userApps = common.listUserApps(existingUser.id)
	const linkedTargetIds = targetSession ? new Set(db.links.listBySessionId(targetSession.id).map(l => l.targetId)) : null
	const newIds = targetSession ? new Set(state.newAppIds || []) : null
	const apps = userApps.map(app => {
		const provider = getProvider(app.provider)
		const account = app.type === 'share' ? (app.appAccount || '') : (app.account || '')
		const scopeSummary = summarizeScopes(app.scopes, provider?.services)
		const baseName = app.name || provider?.name || `${app.provider} app`
		const label = scopeSummary ? `${baseName} · ${scopeSummary}` : baseName
		const checked = targetSession
			? (linkedTargetIds.has(app.id) || (Boolean(state.admin) && newIds.has(app.id)))
			: Boolean(state.admin)
		return { id: app.id, label, account, checked }
	})
	return {
		code,
		displayAccount: db.logins.getAccountByUserId(existingUser.id),
		actionVerb: targetSession ? 'Update' : 'Activate',
		apps
	}
}

function submitVerify ({ code, appIds, ip, ua }) {
	if (!code) {
		throw httpError(400, 'Missing verification code.', { logDetail: 'POST /oauth/verify rejected: missing verification code' })
	}
	const ctx = db.states.consumeState(code, validateVerifyState)
	if (!ctx) {
		throw httpError(400, 'Invalid or expired verification code', { logDetail: 'POST /oauth/verify rejected: invalid or expired verification code' })
	}
	const { state, user, targetSession } = ctx
	if (targetSession) {
		const selectedTargets = common.filterValidTargets(user.id, appIds)
		const selectedAppIds = new Set(selectedTargets.map(t => t.appId))
		const existingLinkedAppIds = new Set(db.links.listBySessionId(targetSession.id).map(l => l.appId))
		for (const target of selectedTargets) {
			if (!existingLinkedAppIds.has(target.appId)) {
				db.links.create({ sessionId: targetSession.id, appId: target.appId, shareId: target.shareId })
			}
		}
		for (const appId of existingLinkedAppIds) {
			if (!selectedAppIds.has(appId)) {
				db.links.remove(targetSession.id, appId)
			}
		}
		return {
			kind: 'linked',
			merged: state.merge,
			account: state.name || db.logins.getAccountByUserId(user.id)
		}
	}
	return completeLogin({
		user,
		clientId: state.clientId,
		clientRedirectUri: state.clientRedirectUri,
		clientState: state.clientState,
		codeChallenge: state.codeChallenge,
		codeChallengeMethod: state.codeChallengeMethod,
		name: state.name,
		admin: state.admin,
		ip: state.ip || ip,
		ua,
		appIds
	})
}

async function exchangeUpstreamCallback ({ code, error, errorDescription, state: rawState, base }) {
	if (!code) {
		const errorName = error || 'no code'
		const detail = errorDescription ? `${errorName} (${String(errorDescription).slice(0, 200)})` : errorName
		throw httpError(400, `OAuth Error: ${errorName}`, { logDetail: `GET /oauth/callback failed: upstream error=${detail}` })
	}
	const oauthState = db.states.consumeState(rawState)
	if (!oauthState || (oauthState.mode !== null && oauthState.mode !== 'connect' && oauthState.mode !== 'auth' && oauthState.mode !== 'login')) {
		throw httpError(403, 'Invalid or expired OAuth state (CSRF verification failed). Please try connecting again.', { logDetail: 'GET /oauth/callback rejected: invalid or expired OAuth state' })
	}
	const provider = getProvider(oauthState.provider || 'google')
	const callbackRole = (oauthState.mode === 'login' || oauthState.mode === 'auth') ? 'auth' : 'app'
	if (!isOauthProviderAllowed(provider, callbackRole)) {
		throw httpError(403, `Access denied: OAuth provider "${provider.id}" is disabled for ${callbackRole}.`, { logDetail: `GET /oauth/callback rejected: provider=${provider.id} disabled for ${callbackRole}` })
	}
	const callbackUrl = `${base}/oauth/callback`
	let exchanged
	try {
		exchanged = await provider.exchangeCode({ code, callbackUrl })
	} catch (err) {
		if (!err.status || err.status === 500) throw err
		console.error(`${provider.name} token exchange failed:`, err.data || err.message)
		throw httpError(err.status, err.message)
	}
	return { provider, oauthState, exchanged }
}

function completeUpstreamAuth ({ provider, oauthState, exchanged, base }) {
	const { account } = exchanged
	const session = oauthState.sessionId ? db.sessions.getActive(oauthState.sessionId) : null
	if (!session || !session.admin) {
		throw httpError(403, 'Access denied: admin session required.', { logDetail: `GET /oauth/callback (${provider.id} auth) rejected: admin session required` })
	}
	const cleanAccount = String(account).trim().toLowerCase()
	const selfLogins = db.logins.listByUserId(session.userId)
	const existingOwner = db.logins.findUserByAccount(cleanAccount, provider.id)
	const willMerge = Boolean(existingOwner && existingOwner.id !== session.userId && oauthState.merge)
	enforceSso(() => {
		assertSsoLink(selfLogins, provider.id, cleanAccount)
		if (willMerge) {
			const combined = [...selfLogins, ...db.logins.listByUserId(existingOwner.id)]
			for (let i = 0; i < combined.length; i++) {
				assertSsoLink(combined.filter((_, j) => j !== i), combined[i].provider, combined[i].account)
			}
		}
	})
	const allowUnscoped = shouldClaimUnscoped(provider.id, cleanAccount, { verifiedEmail: provider.verifiedEmail })
	const beforeAppKeys = new Set(common.listUserApps(session.userId).map(appIdentityKey))
	try {
		db.transaction(() => {
			if (oauthState.setupStateId && !db.states.consumeStateById(oauthState.setupStateId)) {
				throw httpError(403, 'Access denied: invalid or expired setup code.')
			}
			db.logins.upsert({
				userId: session.userId,
				provider: provider.id,
				account: cleanAccount,
				allowUnscoped,
				merge: oauthState.merge
			})
		})
	} catch (err) {
		if (err.status === 403) {
			throw httpError(403, err.message, { logDetail: `GET /oauth/callback (${provider.id} auth) rejected: invalid or expired setup code` })
		}
		if (err.status === 409) {
			throw httpError(409, `${err.message}.`, { logDetail: `GET /oauth/callback (${provider.id} auth) conflict: account already registered to another user` })
		}
		throw err
	}
	const updatedSession = db.sessions.getActive(session.id)
	const afterApps = updatedSession ? common.listUserApps(updatedSession.userId) : []
	const newAppIds = afterApps.filter(a => !beforeAppKeys.has(appIdentityKey(a))).map(a => a.id)
	if (updatedSession && newAppIds.length > 0) {
		const verifyCode = db.states.createState({
			mode: 'verify',
			userId: updatedSession.userId,
			sessionId: updatedSession.id,
			provider: provider.id,
			name: cleanAccount,
			admin: updatedSession.admin ? 1 : 0,
			merge: willMerge,
			newAppIds,
			ip: oauthState.ip
		})
		return { kind: 'redirect', url: `${base}/oauth/verify?code=${verifyCode}` }
	}
	return { kind: 'linked', merged: willMerge, account: cleanAccount }
}

function completeUpstreamLogin ({ provider, oauthState, exchanged, base, ua }) {
	const cleanAccount = String(exchanged.account).trim().toLowerCase()
	enforceSso(() => assertSsoLogin(provider.id, cleanAccount))
	const allowUnscoped = shouldClaimUnscoped(provider.id, cleanAccount, { verifiedEmail: provider.verifiedEmail })
	const user = db.logins.resolveUser(provider.id, cleanAccount, { allowUnscoped })
	return redirectToVerifyOrComplete(base, {
		user,
		provider: provider.id,
		clientId: oauthState.clientId,
		clientRedirectUri: oauthState.clientRedirectUri,
		clientState: oauthState.clientState,
		codeChallenge: oauthState.codeChallenge,
		codeChallengeMethod: oauthState.codeChallengeMethod,
		name: oauthState.name,
		admin: oauthState.admin,
		ip: oauthState.ip,
		ua
	})
}

function exchangeToken (params = {}, { ip, ua } = {}) {
	if (!isPlainObject(params)) {
		throw httpError(400, 'Invalid request body', { code: 'invalid_request' })
	}
	const grantType = params.grant_type || 'authorization_code'
	if (grantType !== 'authorization_code' && grantType !== 'refresh_token') {
		throw httpError(400, `Unsupported grant_type: ${grantType}`, { code: 'unsupported_grant_type' })
	}
	if (grantType === 'refresh_token') {
		const refreshToken = params.refresh_token
		if (!refreshToken) {
			throw httpError(400, 'Missing refresh_token', { code: 'invalid_request', logDetail: 'Token refresh failed: Missing refresh_token' })
		}
		const session = db.sessions.refresh(refreshToken)
		if (!session) {
			throw httpError(400, 'Invalid or expired refresh token', { code: 'invalid_grant', logDetail: 'Token refresh failed: Invalid or expired refresh token' })
		}
		const expiresIn = session.expiresAt ? Math.max(1, Math.ceil((session.expiresAt - Date.now()) / 1000)) : 3600
		return {
			access_token: session.token,
			refresh_token: session.refreshToken,
			token_type: 'Bearer',
			expires_in: expiresIn,
			scope: 'mcp'
		}
	}
	const code = params.code
	const redirectUri = params.redirect_uri
	const codeVerifier = params.code_verifier
	if (!code) {
		throw httpError(400, 'Missing code', { code: 'invalid_request', logDetail: 'Token exchange failed: Missing code' })
	}
	const authCode = db.states.consumeAuthCode(code)
	if (!authCode) {
		throw httpError(400, 'Invalid or expired authorization code', { code: 'invalid_grant', logDetail: 'Token exchange failed: Invalid or expired authorization code' })
	}
	if (authCode.clientRedirectUri && authCode.clientRedirectUri !== redirectUri) {
		throw httpError(400, 'redirect_uri mismatch', { code: 'invalid_grant', logDetail: `Token exchange failed: redirect_uri mismatch (expected "${authCode.clientRedirectUri}", got "${redirectUri}")` })
	}
	if (authCode.clientId && authCode.clientId !== params.client_id) {
		throw httpError(400, 'client_id mismatch', { code: 'invalid_grant', logDetail: `Token exchange failed: client_id mismatch (expected "${authCode.clientId}", got "${params.client_id || '(missing)'}")` })
	}
	if (authCode.codeChallenge) {
		if (!codeVerifier) {
			throw httpError(400, 'Missing code_verifier', { code: 'invalid_grant', logDetail: 'Token exchange failed: Missing code_verifier' })
		}
		if (typeof codeVerifier !== 'string' || codeVerifier.length < 43 || codeVerifier.length > 128) {
			throw httpError(400, 'Invalid code_verifier', { code: 'invalid_grant', logDetail: `Token exchange failed: code_verifier length invalid (${codeVerifier?.length})` })
		}
		if (!verifyCodeChallenge(codeVerifier, authCode.codeChallenge, authCode.codeChallengeMethod)) {
			throw httpError(400, 'Invalid code_verifier', { code: 'invalid_grant', logDetail: 'Token exchange failed: PKCE verification failed' })
		}
	}
	const user = authCode.userId ? db.users.get(authCode.userId) : null
	if (!user) {
		throw httpError(400, 'User not found', { code: 'invalid_grant', logDetail: 'Token exchange failed: User not found' })
	}
	const withRefresh = !authCode.clientId?.startsWith('client_bearer_')
	const session = db.sessions.create({
		userId: user.id,
		name: authCode.name || (authCode.admin ? 'Admin Session' : 'Default Session'),
		refreshToken: withRefresh ? randomUUID() : null,
		expiresAt: withRefresh ? Date.now() + 3600 * 1000 : null,
		admin: authCode.admin ? 1 : 0,
		ip: authCode.ip || ip,
		ua: ua || authCode.ua || null
	})
	common.linkSessionApps(session.id, user.id, authCode.appIds)
	if (!withRefresh) {
		return {
			access_token: session.token,
			token_type: 'Bearer',
			scope: 'mcp'
		}
	}
	return {
		access_token: session.token,
		refresh_token: session.refreshToken,
		token_type: 'Bearer',
		expires_in: 3600,
		scope: 'mcp'
	}
}

function revokeToken (params = {}) {
	if (!isPlainObject(params)) {
		throw httpError(400, 'Invalid request body', { code: 'invalid_request' })
	}
	const token = typeof params.token === 'string' ? params.token.trim() : ''
	if (!token) {
		throw httpError(400, 'Missing token parameter', { code: 'invalid_request' })
	}
	const session = db.sessions.findRevocable(token)
	if (session) {
		db.sessions.remove(session.id)
	}
	return { status: 'ok' }
}
