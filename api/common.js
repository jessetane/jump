import { logOauthRedirect } from '../providers/index.js'
import { parsePolicy, validatePolicy } from '../policy.js'
import { getBaseUrl } from '../net.js'
import { exchangeMcpOAuthCode } from '../upstream-mcp.js'
import { hasCapability, httpError, parsePositiveNumber, requireNonEmptyString } from '../util.js'

export { createCommon }

function parseValidPolicy (policy) {
	const policyCheck = validatePolicy(policy)
	if (!policyCheck.valid) {
		throw httpError(400, policyCheck.error)
	}
	return policyCheck.policy
}

function formatUpstreamMeta (app, opts = {}) {
	const isShare = app.type === 'share'
	const appType = isShare ? app.appType : app.type
	const account = isShare ? app.appAccount : app.account
	const protocol = app.protocol || 'http'
	const docsFields = 'docs' in opts ? { docs: opts.docs ?? null } : app.hasDocs ? { hasDocs: true } : {}
	return {
		id: app.id,
		provider: app.provider,
		...(protocol !== 'http' ? { protocol } : {}),
		type: app.type,
		name: app.name,
		...(appType !== 'static' ? { account: account || null } : {}),
		...(app.baseUrl ? { baseUrl: app.baseUrl } : {}),
		...docsFields,
		scopes: app.scopes,
		expiresAt: app.expiresAt,
		created: app.created,
		updated: app.updated
	}
}

function formatLinkApp (link, opts = {}) {
	const appPolicy = parsePolicy(link.app.policy)
	const linkPolicy = parsePolicy(link.policy)
	const ceilings = link.ceilings.length ? { ceilings: link.ceilings } : {}
	if (link.share) {
		const sharePolicy = parsePolicy(link.share.policy)
		return {
			...formatUpstreamMeta({
				id: link.share.id,
				provider: link.app.provider,
				protocol: link.app.protocol,
				type: 'share',
				appType: link.app.type,
				name: link.app.name,
				appAccount: link.app.account,
				baseUrl: link.app.baseUrl,
				hasDocs: link.app.hasDocs,
				scopes: link.app.scopes,
				expiresAt: link.app.expiresAt,
				created: link.share.created,
				updated: link.share.updated
			}, opts),
			sharedBy: link.share.ownerUserId || null,
			...(appPolicy !== null ? { appPolicy } : {}),
			...(sharePolicy !== null ? { sharePolicy } : {}),
			...ceilings,
			policy: linkPolicy
		}
	}
	return {
		...formatUpstreamMeta(link.app, opts),
		...(appPolicy !== null ? { appPolicy } : {}),
		...ceilings,
		policy: linkPolicy
	}
}

function createCommon ({ db, providers, config = {} }) {
	function resolveOrigin (appUrl) {
		return appUrl ? appUrl.replace(/\/+$/, '') : getBaseUrl(null, config.appUrl)
	}

	function requireSession (token) {
		const session = db.sessions.resolve(token)
		if (!session) {
			throw httpError(401, 'Authentication required')
		}
		return session
	}

	function requireCapability (token, cap, message = `Access denied: requires ${cap} capability`) {
		const session = requireSession(token)
		if (!hasCapability(session, cap)) {
			throw httpError(403, message)
		}
		return session
	}

	function requireTargetSession (userId, sessionId) {
		sessionId = requireNonEmptyString(sessionId, 'sessionId')
		const targetSession = db.sessions.getActive(sessionId)
		if (!targetSession || targetSession.userId !== userId) {
			throw httpError(404, `Session not found: ${sessionId}`)
		}
		return targetSession
	}

	function requireApp (userId, appId, { allowShare = true } = {}) {
		appId = requireNonEmptyString(appId, 'appId')
		const app = db.apps.get(appId)
		if (app && app.userId === userId) {
			return { ...app, appId: app.id, shareId: null }
		}
		if (allowShare) {
			const share = db.shares.get(appId)
			if (share && share.userId === userId) {
				return { ...share, shareId: share.id }
			}
		}
		throw httpError(404, `App not found: ${appId}`)
	}

	function getOwnedApp (session, appId, { providerId = null, type = null } = {}) {
		if (!hasCapability(session, 'admin') || !appId) return null
		const app = db.apps.get(appId)
		if (!app || app.userId !== session.userId) return null
		if (providerId && app.provider !== providerId) return null
		if (type && app.type !== type) return null
		return app
	}

	function listUserApps (userId) {
		return [
			...db.apps.listByUserId(userId),
			...db.shares.listByUserId(userId)
		]
	}

	function filterValidTargets (userId, appIds = []) {
		const valid = []
		for (const id of appIds) {
			const app = db.apps.get(id)
			if (app && app.userId === userId) {
				valid.push({ targetId: app.id, appId: app.id, shareId: null })
				continue
			}
			const share = db.shares.get(id)
			if (share && share.userId === userId) {
				valid.push({ targetId: share.id, appId: share.appId, shareId: share.id })
			}
		}
		return valid
	}

	function linkSessionApps (sessionId, userId, appIds = []) {
		for (const target of filterValidTargets(userId, appIds)) {
			db.links.create({
				sessionId,
				appId: target.appId,
				shareId: target.shareId
			})
		}
	}

	function resolveSetup (setup, { mode, providerId = null, appType = null, route = null, unauthorizedMessage = 'Access denied: unauthorized update request.' }, validate) {
		if (!setup || setup.mode !== mode) return null
		if (providerId && setup.provider && setup.provider !== providerId) return null
		const session = setup.sessionId ? db.sessions.getActive(setup.sessionId) : null
		if (!hasCapability(session, 'admin')) return null
		let existingApp = null
		if (setup.reauthAppId) {
			existingApp = getOwnedApp(session, setup.reauthAppId, { providerId: setup.provider || providerId, type: appType })
			if (!existingApp) {
				throw httpError(403, unauthorizedMessage, route ? { logDetail: `${route} rejected: ${unauthorizedMessage}` } : undefined)
			}
		}
		const ctx = { setup, session, existingApp }
		return validate ? validate(ctx) : ctx
	}

	function requireSetupContext (code, opts = {}, validate = null) {
		const { consume = false, route = null, missingMessage = 'Access denied: invalid or expired setup code.' } = opts
		const result = code
			? (consume
				? db.states.consumeState(code, setup => resolveSetup(setup, opts, validate))
				: resolveSetup(db.states.getState(code), opts, validate))
			: null
		if (!result) {
			throw httpError(403, missingMessage, route ? { logDetail: `${route} rejected: invalid or expired setup code` } : undefined)
		}
		return result
	}

	function beginOauthRedirect ({ provider, mode, base, state = {}, auth = {}, log = {} }) {
		const callbackUrl = `${base}/oauth/callback`
		const stateToken = db.states.createState({
			mode,
			provider: provider.id,
			...state
		})
		const authUrl = provider.buildAuthUrl({
			state: stateToken,
			callbackUrl,
			...auth
		})
		logOauthRedirect(provider, mode, authUrl, { callbackUrl, ...log })
		return authUrl
	}

	async function exchangeUpstreamCallback ({ code, error, errorDescription, state: rawState, base, query = null, allowedModes = ['connect', 'auth', 'login'] }) {
		const oauthState = db.states.consumeState(rawState, s => {
			const modeAllowed = s.mode === null ? allowedModes.includes('connect') : allowedModes.includes(s.mode)
			return s.provider && modeAllowed ? s : null
		})
		if (!oauthState) {
			throw httpError(403, 'Invalid or expired OAuth state (CSRF verification failed). Please try connecting again.', { logDetail: 'GET /oauth/callback rejected: invalid or expired OAuth state' })
		}
		if (!code) {
			const errorName = error || 'no code'
			const detail = errorDescription ? `${errorName} (${String(errorDescription).slice(0, 200)})` : errorName
			const logDetail = `GET /oauth/callback failed: upstream error=${detail}`
			if ((oauthState.mode === 'connect' || oauthState.mode === null) && oauthState.returnUrl) {
				console.warn(`[oauth] ${logDetail}`)
				const target = new URL(oauthState.returnUrl, 'http://localhost')
				target.searchParams.set('error', errorName)
				return { returnUrl: `${target.pathname}${target.search}${target.hash}` }
			}
			throw httpError(400, `OAuth Error: ${errorName}`, { logDetail })
		}
		const callbackUrl = `${base}/oauth/callback`
		if (oauthState.protocol === 'mcp') {
			if (oauthState.mode !== 'connect' && oauthState.mode !== null) {
				throw httpError(403, 'Invalid OAuth state for MCP connect.', { logDetail: 'GET /oauth/callback rejected: invalid MCP state mode' })
			}
			const meta = oauthState.oauthMeta
			if (!meta?.tokenEndpoint || !meta?.codeVerifier) {
				throw httpError(403, 'Invalid or incomplete MCP OAuth state.', { logDetail: 'GET /oauth/callback rejected: incomplete MCP oauthMeta' })
			}
			let tokenData
			try {
				tokenData = await exchangeMcpOAuthCode({
					tokenEndpoint: meta.tokenEndpoint,
					code,
					redirectUri: callbackUrl,
					codeVerifier: meta.codeVerifier,
					clientId: meta.clientId,
					clientSecret: meta.clientSecret || null,
					resource: meta.resource || null,
					timeoutMs: parsePositiveNumber(config.oauthTimeoutMs, 'OAUTH_TIMEOUT_MS', 30000),
					maxFileSizeMb: parsePositiveNumber(config.maxFileSizeMb, 'MAX_FILE_SIZE_MB', 10),
					userAgent: config.userAgent
				})
			} catch (err) {
				if (!err.status || err.status === 500) throw err
				console.error(`${oauthState.provider} MCP token exchange failed:`, err.message)
				throw httpError(err.status === 504 ? 504 : 502, err.message)
			}
			const provider = { id: oauthState.provider, name: oauthState.name || oauthState.provider }
			return {
				provider,
				oauthState,
				exchanged: {
					accessToken: tokenData.access_token,
					refreshToken: tokenData.refresh_token || null,
					expiresAt: tokenData.expires_in ? Date.now() + (tokenData.expires_in * 1000) : null,
					scopes: tokenData.scope || null,
					account: null,
					baseUrl: oauthState.baseUrl,
					oauthMeta: {
						tokenEndpoint: meta.tokenEndpoint,
						revocationEndpoint: meta.revocationEndpoint || null,
						clientId: meta.clientId,
						clientSecret: meta.clientSecret || null,
						resource: meta.resource || null
					}
				}
			}
		}
		const provider = providers.getProvider(oauthState.provider)
		const callbackRole = (oauthState.mode === 'login' || oauthState.mode === 'auth') ? 'auth' : 'app'
		if (!providers.isOauthProviderAllowed(provider, callbackRole)) {
			throw httpError(403, `Access denied: OAuth provider "${provider.id}" is disabled for ${callbackRole}.`, { logDetail: `GET /oauth/callback rejected: provider=${provider.id} disabled for ${callbackRole}` })
		}
		let exchanged
		try {
			exchanged = await provider.exchangeCode({ code, callbackUrl, query })
		} catch (err) {
			if (!err.status || err.status === 500) throw err
			console.error(`${provider.name} token exchange failed:`, err.data || err.message)
			throw httpError(err.status, err.message)
		}
		return { provider, oauthState, exchanged }
	}

	return {
		resolveOrigin,
		parseValidPolicy,
		requireSession,
		requireCapability,
		requireTargetSession,
		requireApp,
		getOwnedApp,
		listUserApps,
		filterValidTargets,
		linkSessionApps,
		formatUpstreamMeta,
		formatLinkApp,
		requireSetupContext,
		beginOauthRedirect,
		exchangeUpstreamCallback
	}
}
