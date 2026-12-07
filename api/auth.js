import * as common from './common.js'
import * as db from '../db/index.js'
import { listOauthProviders, requireOauthProvider } from '../providers/index.js'
import { assertSsoLink } from '../sso.js'
import { assertKeys, httpError, parseAccountSpec, requireBoolean, optionalString } from '../util.js'

export {
	whoami,
	listSessions,
	getSession,
	createSession,
	updateSession,
	revokeSession,
	linkLogin,
	unlinkLogin
}

function formatLogin (login) {
	return {
		id: login.id,
		provider: login.provider,
		account: login.account
	}
}

function formatSession (s, currentSessionId) {
	const links = db.links.listBySessionId(s.id)
	return {
		id: s.id,
		userId: s.userId,
		name: s.name,
		admin: Boolean(s.admin),
		expiresAt: s.expiresAt,
		ip: s.ip,
		ua: s.ua,
		created: s.created,
		updated: s.updated,
		...(currentSessionId !== undefined ? { isCurrent: s.id === currentSessionId } : {}),
		apps: links.map(common.formatLinkApp)
	}
}

async function whoami (token, opts = {}, appUrl) {
	assertKeys(opts, [])
	const session = db.sessions.resolve(token)
	if (!session) {
		return {
			authenticated: false,
			signInUrl: `${common.resolveOrigin(appUrl)}/oauth/authorize`,
			message: 'Missing or expired Bearer token.'
		}
	}
	const logins = db.logins.listByUserId(session.userId)
	return {
		authenticated: true,
		user: {
			id: session.userId,
			account: session.account,
			logins: logins.map(formatLogin)
		},
		session: formatSession(session)
	}
}

async function listSessions (token, opts = {}) {
	const session = common.requireAdmin(token, 'Access denied: session administration requires admin privileges')
	assertKeys(opts, [])
	const rawSessions = db.sessions.listByUserId(session.userId)
	return { sessions: rawSessions.map(s => formatSession(s, session.id)) }
}

async function getSession (token, opts = {}) {
	const session = common.requireSession(token)
	assertKeys(opts, ['sessionId'])
	const sessionId = common.requireNonEmptyString(opts.sessionId, 'sessionId')
	if (!session.admin && sessionId !== session.id) {
		throw httpError(403, 'Access denied: session administration requires admin privileges')
	}
	const targetSession = common.requireTargetSession(session.userId, sessionId)
	return { session: formatSession(targetSession, session.id) }
}

function parseSessionTtl (ttl) {
	if (ttl === undefined || ttl === null) return null
	if (typeof ttl !== 'number' || !Number.isFinite(ttl) || ttl <= 0) {
		throw httpError(400, 'ttl must be a positive number of seconds')
	}
	const ms = Math.round(ttl * 1000)
	const expiresAt = Date.now() + ms
	if (ms < 1 || !Number.isSafeInteger(expiresAt) || expiresAt > 8640000000000000) {
		throw httpError(400, 'ttl must be a positive number of seconds')
	}
	return expiresAt
}

async function createSession (token, opts = {}) {
	const session = common.requireAdmin(token, 'Access denied: session administration requires admin privileges')
	assertKeys(opts, ['name', 'admin', 'linkAppIds', 'policy', 'ttl'])
	const { name, admin, linkAppIds = [], policy = null, ttl = null } = opts
	const cleanName = optionalString(name, 'name')
	const isAdmin = requireBoolean(admin, 'admin', false)
	const expiresAt = parseSessionTtl(ttl)
	if (!Array.isArray(linkAppIds)) {
		throw httpError(400, 'linkAppIds must be an array')
	}
	const linkPolicy = common.parseValidPolicy(policy)
	if (linkPolicy !== null && linkAppIds.length === 0) {
		throw httpError(400, 'policy requires at least one appId in linkAppIds')
	}
	const appsToLink = []
	for (const appId of linkAppIds) {
		appsToLink.push(common.requireApp(session.userId, appId))
	}
	const newSession = db.sessions.create({
		userId: session.userId,
		name: cleanName,
		expiresAt,
		admin: isAdmin ? 1 : 0
	})
	for (const app of appsToLink) {
		db.links.create({
			sessionId: newSession.id,
			appId: app.appId,
			shareId: app.shareId,
			policy: linkPolicy
		})
	}
	return {
		created: true,
		session: {
			id: newSession.id,
			name: newSession.name,
			admin: Boolean(newSession.admin),
			expiresAt: newSession.expiresAt,
			token: newSession.token,
			created: newSession.created
		}
	}
}

async function updateSession (token, opts = {}) {
	const session = common.requireSession(token)
	assertKeys(opts, ['sessionId', 'name', 'admin', 'rotateToken'])
	const { sessionId, name, admin, rotateToken } = opts || {}
	if (sessionId !== undefined) common.requireNonEmptyString(sessionId, 'sessionId')
	const targetId = sessionId || session.id
	if (!session.admin && targetId !== session.id) {
		throw httpError(403, 'Access denied: session administration requires admin privileges')
	}
	if (admin !== undefined && !session.admin) {
		throw httpError(403, 'Access denied: changing admin privileges requires admin privileges')
	}
	if (name === undefined && admin === undefined && rotateToken === undefined) {
		throw httpError(400, 'At least one of name, admin, or rotateToken is required')
	}
	const cleanName = name !== undefined ? optionalString(name, 'name') : undefined
	const parsedAdmin = requireBoolean(admin, 'admin')
	const shouldRotate = requireBoolean(rotateToken, 'rotateToken', false)
	common.requireTargetSession(session.userId, targetId)
	const updated = db.sessions.update(targetId, {
		name: cleanName,
		admin: parsedAdmin,
		rotateToken: shouldRotate
	})
	return {
		updated: true,
		session: {
			...formatSession(updated, session.id),
			...(shouldRotate && updated?.token ? { token: updated.token } : {})
		}
	}
}

async function revokeSession (token, opts = {}) {
	assertKeys(opts, ['sessionId', 'allOthers'])
	const { sessionId, allOthers } = opts || {}
	const session = common.requireSession(token)
	if (sessionId !== undefined) common.requireNonEmptyString(sessionId, 'sessionId')
	const shouldRevokeAllOthers = requireBoolean(allOthers, 'allOthers', false)
	if (shouldRevokeAllOthers) {
		if (!session.admin) {
			throw httpError(403, 'Access denied: revoking other sessions requires admin privileges')
		}
		const userSessions = db.sessions.listByUserId(session.userId)
		const others = userSessions.filter(s => s.id !== session.id)
		for (const s of others) {
			db.sessions.remove(s.id)
		}
		return {
			revoked: true,
			count: others.length,
			message: `Revoked ${others.length} other session(s).`
		}
	}
	if (sessionId && sessionId !== session.id) {
		if (!session.admin) {
			throw httpError(403, 'Access denied: revoking other sessions requires admin privileges')
		}
		const targetSession = common.requireTargetSession(session.userId, sessionId)
		db.sessions.remove(targetSession.id)
		return {
			revoked: true,
			sessionId: targetSession.id,
			isCurrent: false,
			message: 'Session revoked.'
		}
	}
	db.sessions.remove(session.id)
	return {
		revoked: true,
		sessionId: session.id,
		isCurrent: true,
		message: 'Current session revoked.'
	}
}

async function linkLogin (token, opts = {}, appUrl) {
	const session = common.requireAdmin(token, 'Access denied: login administration requires admin privileges')
	assertKeys(opts, ['provider', 'merge'])
	const { provider, merge } = opts || {}
	const cleanProvider = optionalString(provider, 'provider')
	const shouldMerge = requireBoolean(merge, 'merge', false)
	const existingLogins = db.logins.listByUserId(session.userId)
	let resolvedProvider = null
	if (cleanProvider) {
		const providerDef = requireOauthProvider(cleanProvider, 'auth')
		assertSsoLink(existingLogins, providerDef.id)
		resolvedProvider = providerDef.id
	} else if (listOauthProviders('auth').length === 0) {
		throw httpError(400, 'No OAuth sign-in providers are configured')
	}
	const setupCode = db.states.createState({
		mode: 'setup_link',
		sessionId: session.id,
		provider: resolvedProvider,
		merge: shouldMerge,
		ttl: 10 * 60 * 1000
	})
	return {
		actionRequired: 'oauth_flow',
		connectUrl: `${common.resolveOrigin(appUrl)}/oauth/authorize?code=${encodeURIComponent(setupCode)}`
	}
}

async function unlinkLogin (token, opts = {}) {
	const session = common.requireAdmin(token, 'Access denied: login administration requires admin privileges')
	assertKeys(opts, ['loginId', 'provider', 'account'])
	const { loginId = null, provider = null, account = null } = opts || {}
	const { account: cleanAccount, provider: cleanProvider } = parseAccountSpec(account, provider)
	if (!loginId && !cleanProvider && !cleanAccount) {
		throw httpError(400, 'loginId, provider, or account is required to unlink a login key')
	}
	const { removed, remaining } = db.transaction(() => {
		const allLogins = db.logins.listByUserId(session.userId)
		const matches = allLogins.filter(l =>
			(!loginId || l.id === loginId) &&
			(!cleanProvider || l.provider === cleanProvider) &&
			(!cleanAccount || l.account === cleanAccount)
		)
		if (matches.length === 0) {
			throw httpError(404, 'Login key not found')
		}
		if (matches.length > 1) {
			throw httpError(400, 'Multiple login keys match; specify account')
		}
		if (allLogins.length <= 1) {
			throw httpError(400, 'Cannot unlink your only login key')
		}
		const target = matches[0]
		db.logins.remove(target.id, session.userId)
		return {
			removed: target,
			remaining: allLogins.filter(l => l.id !== target.id)
		}
	})
	return {
		unlinked: true,
		login: formatLogin(removed),
		logins: remaining.map(formatLogin)
	}
}
