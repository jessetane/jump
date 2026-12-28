import { parsePolicy } from '../policy.js'
import { assertKeys, hasCapability, httpError, optionalString, parseCapabilities, requireBoolean, requireNonEmptyString } from '../util.js'

export { createAuthApi }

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

function createAuthApi ({ db, common }) {
	function formatSession (s, currentSessionId) {
		const links = db.links.listBySessionId(s.id)
		return {
			id: s.id,
			userId: s.userId,
			...(s.parentId ? { parentId: s.parentId } : {}),
			name: s.name,
			capabilities: s.capabilities,
			expiresAt: s.expiresAt,
			ip: s.ip,
			ua: s.ua,
			created: s.created,
			updated: s.updated,
			...(currentSessionId !== undefined ? { isCurrent: s.id === currentSessionId } : {}),
			apps: links.map(l => common.formatLinkApp(l))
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

	function resolveTargetSession (session, sessionId, cap, deniedMessage) {
		if (sessionId === session.id || hasCapability(session, cap)) {
			return common.requireTargetSession(session.userId, sessionId)
		}
		const target = db.sessions.getActive(sessionId)
		if (!target || target.userId !== session.userId || target.parentId !== session.id) {
			throw httpError(403, deniedMessage)
		}
		return target
	}

	function getSession (token, opts = {}) {
		const session = common.requireSession(token)
		assertKeys(opts, ['sessionId'])
		const sessionId = requireNonEmptyString(opts.sessionId, 'sessionId')
		const target = resolveTargetSession(session, sessionId, 'audit', 'Access denied: requires audit capability')
		return { session: formatSession(target, session.id) }
	}

	function createSessionForUser (userId, opts = {}, parentSession = null) {
		assertKeys(opts, ['name', 'capabilities', 'linkAppIds', 'policy', 'ttl'])
		const { name, capabilities, linkAppIds = [], policy = null, ttl = null } = opts
		const cleanName = optionalString(name, 'name')
		const parsedCaps = parseCapabilities(capabilities, [])
		if (parentSession) {
			for (const cap of parsedCaps) {
				if (!hasCapability(parentSession, cap)) {
					throw httpError(403, `Access denied: granting "${cap}" requires ${cap} capability`)
				}
			}
		}
		const isAdmin = !parentSession || hasCapability(parentSession, 'admin')
		let expiresAt = parseSessionTtl(ttl)
		if (!isAdmin && parentSession.expiresAt !== null) {
			expiresAt = expiresAt === null ? parentSession.expiresAt : Math.min(expiresAt, parentSession.expiresAt)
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
				const app = common.requireApp(userId, appId)
				linksToCreate.push({ appId: app.appId, shareId: app.shareId, ceilings: [] })
			}
		} else {
			const callerLinks = db.links.listBySessionId(parentSession.id)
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
			userId,
			parentId: isAdmin ? null : parentSession.id,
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
				...(newSession.parentId ? { parentId: newSession.parentId } : {}),
				name: newSession.name,
				capabilities: newSession.capabilities,
				expiresAt: newSession.expiresAt,
				token: newSession.token,
				created: newSession.created
			}
		}
	}

	function createSession (token, opts = {}) {
		const session = common.requireSession(token)
		return createSessionForUser(session.userId, opts, session)
	}

	function updateSession (token, opts = {}) {
		const session = common.requireSession(token)
		assertKeys(opts, ['sessionId', 'name', 'capabilities', 'rotateToken'])
		const { sessionId, name, capabilities, rotateToken } = opts
		const targetId = sessionId !== undefined ? requireNonEmptyString(sessionId, 'sessionId') : session.id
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
		const targetSessionId = sessionId !== undefined ? requireNonEmptyString(sessionId, 'sessionId') : null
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
		if (targetSessionId && targetSessionId !== session.id) {
			const target = resolveTargetSession(session, targetSessionId, 'admin', 'Access denied: revoking other sessions requires admin capability')
			db.sessions.remove(target.id)
			return {
				revoked: true,
				sessionId: target.id,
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

	return {
		formatSession,
		listSessions,
		getSession,
		createSession,
		createSessionForUser,
		updateSession,
		revokeSession
	}
}
