import * as db from '../db/index.js'
import { logOauthRedirect } from '../providers/index.js'
import { parsePolicy, validatePolicy } from '../policy.js'
import { getBaseUrl, httpError } from '../util.js'

export {
	resolveOrigin,
	requireNonEmptyString,
	parseValidPolicy,
	requireSession,
	requireAdmin,
	requireTargetSession,
	requireApp,
	getOwnedApp,
	listUserApps,
	filterValidTargets,
	linkSessionApps,
	formatUpstreamMeta,
	formatLinkApp,
	formatLinkedApps,
	requireSetupContext,
	beginOauthRedirect
}

function resolveOrigin (appUrl) {
	return appUrl ? appUrl.replace(/\/+$/, '') : getBaseUrl()
}

function requireNonEmptyString (val, label) {
	if (typeof val !== 'string' || !val.trim()) {
		throw httpError(400, `${label} must be a non-empty string`)
	}
	return val.trim()
}

function parseValidPolicy (policy) {
	const policyCheck = validatePolicy(policy)
	if (!policyCheck.valid) {
		throw httpError(400, policyCheck.error)
	}
	return policyCheck.policy
}

function requireSession (token) {
	const session = db.sessions.resolve(token)
	if (!session) {
		throw httpError(401, 'Authentication required')
	}
	return session
}

function requireAdmin (token, message = 'Access denied: app administration requires admin privileges') {
	const session = requireSession(token)
	if (!session.admin) {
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
	if (!session?.admin || !appId) return null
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

function formatUpstreamMeta (app) {
	const isShare = app.type === 'share'
	const appType = isShare ? app.appType : app.type
	const account = isShare ? app.appAccount : app.account
	return {
		id: app.id,
		provider: app.provider,
		type: app.type,
		name: app.name,
		...(appType !== 'static' ? { account: account || null } : {}),
		...(app.baseUrl ? { baseUrl: app.baseUrl } : {}),
		scopes: app.scopes,
		expiresAt: app.expiresAt,
		created: app.created,
		updated: app.updated
	}
}

function formatLinkApp (link) {
	const appPolicy = parsePolicy(link.app.policy)
	const linkPolicy = parsePolicy(link.policy)
	if (link.share) {
		const sharePolicy = parsePolicy(link.share.policy)
		return {
			...formatUpstreamMeta({
				id: link.share.id,
				provider: link.app.provider,
				type: 'share',
				appType: link.app.type,
				name: link.app.name,
				appAccount: link.app.account,
				baseUrl: link.app.baseUrl,
				scopes: link.app.scopes,
				expiresAt: link.app.expiresAt,
				created: link.share.created,
				updated: link.share.updated
			}),
			sharedBy: link.share.sharedBy || null,
			...(appPolicy !== null ? { appPolicy } : {}),
			...(sharePolicy !== null ? { sharePolicy } : {}),
			policy: linkPolicy
		}
	}
	return {
		...formatUpstreamMeta(link.app),
		...(appPolicy !== null ? { appPolicy } : {}),
		policy: linkPolicy
	}
}

function formatLinkedApps (providerLinks, provider, { includeBaseUrl = false } = {}) {
	return providerLinks.map(l => {
		const name = l.app?.name || ''
		const acc = l.app?.account || ''
		const id = l.targetId || ''
		const label = name && acc ? `${name} (${acc})` : (name || acc || id)
		if (!label) return ''
		const meta = []
		if (id && label !== id) meta.push(`id=${id}`)
		const base = includeBaseUrl ? (l.app?.baseUrl || provider.baseUrl) : null
		if (base) meta.push(base)
		return meta.length > 0 ? `${label} [${meta.join(', ')}]` : label
	}).filter(Boolean)
}

function resolveSetupState (setup, expectedMode, expectedProvider = null) {
	if (!setup || setup.mode !== expectedMode) return null
	if (expectedProvider && setup.provider && setup.provider !== expectedProvider) return null
	const session = setup.sessionId ? db.sessions.getActive(setup.sessionId) : null
	if (!session || !session.admin) return null
	return session
}

function buildSetupContext (setup, { mode, providerId = null, appType = null } = {}) {
	const session = resolveSetupState(setup, mode, providerId)
	if (!session) return null
	if (!setup.reauthAppId) {
		return { setup, session, existingApp: null, unauthorizedApp: false }
	}
	const existingApp = getOwnedApp(session, setup.reauthAppId, { providerId: setup.provider || providerId, type: appType })
	return { setup, session, existingApp, unauthorizedApp: !existingApp }
}

function requireSetupContext (code, opts = {}, validate = null) {
	const {
		mode,
		providerId = null,
		appType = null,
		route = null,
		consume = false,
		missingMessage = 'Access denied: invalid or expired setup code.',
		unauthorizedMessage = 'Access denied: unauthorized update request.'
	} = opts
	const logPrefix = route ? `${route} rejected: ` : ''
	const check = ctx => {
		if (!ctx) return null
		if (ctx.unauthorizedApp) {
			const detail = unauthorizedMessage.replace(/^Access denied:\s*|\.$/g, '')
			throw httpError(403, unauthorizedMessage, logPrefix ? { logDetail: `${logPrefix}${detail}` } : undefined)
		}
		if (!validate) return ctx
		try {
			return validate(ctx)
		} catch (err) {
			if (logPrefix && err.status === 403 && !err.logDetail) {
				err.logDetail = `${logPrefix}${err.message}`
			}
			throw err
		}
	}
	const result = code
		? (consume
			? db.states.consumeState(code, setup => check(buildSetupContext(setup, { mode, providerId, appType })))
			: check(buildSetupContext(db.states.getState(code), { mode, providerId, appType })))
		: null
	if (!result) {
		throw httpError(403, missingMessage, logPrefix ? { logDetail: `${logPrefix}invalid or expired setup code` } : undefined)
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
