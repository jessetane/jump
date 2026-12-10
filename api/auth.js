import * as common from './common.js'
import * as db from '../db/index.js'
import { listOauthProviders, requireOauthProvider } from '../providers/index.js'
import { parsePolicy } from '../policy.js'
import { assertSsoLink } from '../sso.js'
import { assertKeys, hasCapability, httpError, optionalString, parseAccountSpec, parseCapabilities, requireBoolean, requireNonEmptyString } from '../util.js'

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
		...(s.parentId ? { parentId: s.parentId } : {}),
		name: s.name,
		capabilities: s.capabilities || [],
		expiresAt: s.expiresAt,
		ip: s.ip,
		ua: s.ua,
		created: s.created,
		updated: s.updated,
		...(currentSessionId !== undefined ? { isCurrent: s.id === currentSessionId } : {}),
		apps: links.map(common.formatLinkApp)
	}
}

function whoami (token, opts = {}, appUrl) {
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

function listSessions (token, opts = {}) {
	const session = common.requireSession(token)
	assertKeys(opts, [])
	const rawSessions = hasCapability(session, 'audit')
		? db.sessions.listByUserId(session.userId)
		: [session, ...db.sessions.listByParentId(session.id)]
	return { sessions: rawSessions.map(s => formatSession(s, session.id)) }
}

function getSession (token, opts = {}) {
	const session = common.requireSession(token)
	assertKeys(opts, ['sessionId'])
	const sessionId = requireNonEmptyString(opts.sessionId, 'sessionId')
	if (!hasCapability(session, 'audit') && sessionId !== session.id) {
		const target = db.sessions.getActive(sessionId)
		if (!target || target.userId !== session.userId || target.parentId !== session.id) {
			throw httpError(403, 'Access denied: requires audit capability')
		}
		return { session: formatSession(target, session.id) }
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

function createSession (token, opts = {}) {
	const session = common.requireSession(token)
	assertKeys(opts, ['name', 'capabilities', 'linkAppIds', 'policy', 'ttl'])
	const { name, capabilities, linkAppIds = [], policy = null, ttl = null } = opts
	const cleanName = optionalString(name, 'name')
	const parsedCaps = parseCapabilities(capabilities, [])
	for (const cap of parsedCaps) {
		if (!hasCapability(session, cap)) {
			throw httpError(403, `Access denied: granting "${cap}" requires ${cap} capability`)
		}
	}
	const isAdmin = hasCapability(session, 'admin')
	let expiresAt = parseSessionTtl(ttl)
	if (!isAdmin && session.expiresAt !== null) {
		expiresAt = expiresAt === null ? session.expiresAt : Math.min(expiresAt, session.expiresAt)
	}
	if (!Array.isArray(linkAppIds)) {
		throw httpError(400, 'linkAppIds must be an array')
	}
	const linkPolicy = common.parseValidPolicy(policy)
	if (linkPolicy !== null && linkAppIds.length === 0) {
		throw httpError(400, 'policy requires at least one appId in linkAppIds')
	}
	const linksToCreate = []
	if (isAdmin) {
		for (const appId of linkAppIds) {
			const app = common.requireApp(session.userId, appId)
			linksToCreate.push({ appId: app.appId, shareId: app.shareId, ceilings: [] })
		}
	} else {
		const callerLinks = db.links.listBySessionId(session.id)
		for (const appId of linkAppIds) {
			const cleanId = requireNonEmptyString(appId, 'appId')
			const parentLink = callerLinks.find(l => l.targetId === cleanId)
			if (!parentLink) {
				throw httpError(403, `Access denied: app ${cleanId} is not linked to this session`)
			}
			const parentPolicy = parsePolicy(parentLink.policy)
			const ceilings = [
				...parentLink.ceilings,
				...(parentPolicy ? [parentPolicy] : [])
			]
			linksToCreate.push({ appId: parentLink.appId, shareId: parentLink.shareId, ceilings })
		}
	}
	const newSession = db.sessions.create({
		userId: session.userId,
		parentId: isAdmin ? null : session.id,
		name: cleanName,
		expiresAt,
		capabilities: parsedCaps
	})
	for (const link of linksToCreate) {
		db.links.create({
			sessionId: newSession.id,
			appId: link.appId,
			shareId: link.shareId,
			policy: linkPolicy,
			ceilings: link.ceilings
		})
	}
	return {
		created: true,
		session: {
			id: newSession.id,
			parentId: newSession.parentId,
			name: newSession.name,
			capabilities: newSession.capabilities,
			expiresAt: newSession.expiresAt,
			token: newSession.token,
			created: newSession.created
		}
	}
}

function updateSession (token, opts = {}) {
	const session = common.requireSession(token)
	assertKeys(opts, ['sessionId', 'name', 'capabilities', 'rotateToken'])
	const { sessionId, name, capabilities, rotateToken } = opts
	if (sessionId !== undefined) requireNonEmptyString(sessionId, 'sessionId')
	const targetId = sessionId || session.id
	const isAdmin = hasCapability(session, 'admin')
	if (!isAdmin && targetId !== session.id) {
		throw httpError(403, 'Access denied: requires admin capability')
	}
	if (capabilities !== undefined && !isAdmin) {
		throw httpError(403, 'Access denied: changing capabilities requires admin capability')
	}
	if (name === undefined && capabilities === undefined && rotateToken === undefined) {
		throw httpError(400, 'At least one of name, capabilities, or rotateToken is required')
	}
	const cleanName = name !== undefined ? optionalString(name, 'name') : undefined
	const parsedCaps = parseCapabilities(capabilities)
	const shouldRotate = requireBoolean(rotateToken, 'rotateToken', false)
	common.requireTargetSession(session.userId, targetId)
	const updated = db.sessions.update(targetId, {
		name: cleanName,
		capabilities: parsedCaps,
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

function revokeSession (token, opts = {}) {
	const session = common.requireSession(token)
	assertKeys(opts, ['sessionId', 'allOthers'])
	const { sessionId, allOthers } = opts
	if (sessionId !== undefined) requireNonEmptyString(sessionId, 'sessionId')
	const shouldRevokeAllOthers = requireBoolean(allOthers, 'allOthers', false)
	const isAdmin = hasCapability(session, 'admin')
	if (shouldRevokeAllOthers) {
		if (!isAdmin) {
			throw httpError(403, 'Access denied: revoking other sessions requires admin capability')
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
		if (!isAdmin) {
			const target = db.sessions.getActive(sessionId)
			if (!target || target.userId !== session.userId || target.parentId !== session.id) {
				throw httpError(403, 'Access denied: revoking other sessions requires admin capability')
			}
			db.sessions.remove(target.id)
			return {
				revoked: true,
				sessionId: target.id,
				isCurrent: false,
				message: 'Session revoked.'
			}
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

function linkLogin (token, opts = {}, appUrl) {
	const session = common.requireCapability(token, 'admin', 'Access denied: login administration requires admin capability')
	assertKeys(opts, ['provider', 'merge'])
	const { provider, merge } = opts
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

function unlinkLogin (token, opts = {}) {
	const session = common.requireCapability(token, 'admin', 'Access denied: login administration requires admin capability')
	assertKeys(opts, ['loginId', 'provider', 'account'])
	const { loginId = null, provider = null, account = null } = opts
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
