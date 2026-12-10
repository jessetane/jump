import { randomUUID } from 'node:crypto'
import { sqlite, transaction } from './index.js'
import { userAccountSql } from './users.js'
import { hashSecret } from '../crypto.js'

export {
	init,
	create,
	get,
	getActive,
	hasActiveAdmin,
	getByToken,
	resolve,
	findRevocable,
	refresh,
	listByUserId,
	listByParentId,
	update,
	remove,
	prune
}

const CREATE_SESSIONS_SQL = `
	CREATE TABLE IF NOT EXISTS sessions (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL,
		parent_id TEXT,
		name TEXT,
		token_hash TEXT UNIQUE NOT NULL,
		refresh_hash TEXT,
		expires_at INTEGER,
		capabilities TEXT NOT NULL DEFAULT '[]',
		ip TEXT,
		ua TEXT,
		created TEXT NOT NULL,
		updated TEXT NOT NULL,
		FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
		FOREIGN KEY(parent_id) REFERENCES sessions(id) ON DELETE CASCADE
	);
	CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
	CREATE INDEX IF NOT EXISTS idx_sessions_refresh ON sessions(refresh_hash);
	CREATE INDEX IF NOT EXISTS idx_sessions_updated ON sessions(updated);
`

const DORMANT_MS = 30 * 24 * 60 * 60 * 1000
const REFRESH_DEDUP_MS = 60 * 1000
const recentRefreshes = new Map()
const SESSION_SELECT = `
	SELECT sessions.*, ${userAccountSql('sessions.user_id')} AS account
	FROM sessions
`
const LIVE_SESSION_SQL = '(sessions.expires_at IS NULL OR (sessions.expires_at > ? AND sessions.updated >= ?))'

function dormantCutoff (now = Date.now(), maxAgeMs = DORMANT_MS) {
	return new Date(now - maxAgeMs).toISOString()
}

function staleSessionSql (prefix = '') {
	return `(${prefix}expires_at IS NOT NULL AND (${prefix}updated < ? OR (${prefix}expires_at <= ? AND ${prefix}refresh_hash IS NULL)))`
}

function pruneRecentRefreshes (now = Date.now()) {
	for (const [sid, entry] of recentRefreshes) {
		if (entry.dedupUntil <= now) recentRefreshes.delete(sid)
	}
}

function format (row) {
	if (!row) return null
	return {
		id: row.id,
		userId: row.user_id,
		parentId: row.parent_id || null,
		name: row.name,
		token: null,
		hasRefresh: Boolean(row.refresh_hash),
		expiresAt: row.expires_at ?? null,
		capabilities: row.capabilities ? JSON.parse(row.capabilities) : [],
		ip: row.ip || null,
		ua: row.ua || null,
		created: row.created,
		updated: row.updated,
		account: row.account || null
	}
}

function init () {
	sqlite.exec(CREATE_SESSIONS_SQL)
	const cols = sqlite.prepare("PRAGMA table_info('sessions')").all().map(c => c.name)
	if (!cols.includes('parent_id')) {
		sqlite.exec('ALTER TABLE sessions ADD COLUMN parent_id TEXT REFERENCES sessions(id) ON DELETE CASCADE')
	}
	if (!cols.includes('capabilities') || cols.includes('admin')) {
		transaction(() => {
			if (!cols.includes('capabilities')) {
				sqlite.exec("ALTER TABLE sessions ADD COLUMN capabilities TEXT NOT NULL DEFAULT '[]'")
				if (cols.includes('admin')) {
					sqlite.exec(`UPDATE sessions SET capabilities = '["admin"]' WHERE admin = 1`)
				}
			}
			if (cols.includes('admin')) {
				sqlite.exec('ALTER TABLE sessions DROP COLUMN admin')
			}
		})
	}
	sqlite.exec('CREATE INDEX IF NOT EXISTS idx_sessions_parent ON sessions(parent_id)')
}

function create (opts = {}) {
	const {
		id = randomUUID(),
		userId,
		parentId = null,
		name = null,
		refreshToken = null,
		expiresAt = null,
		capabilities = [],
		ip = null,
		ua = null
	} = opts
	const rawToken = opts.token || randomUUID()
	const tokenHash = hashSecret(rawToken)
	const refreshHash = refreshToken ? hashSecret(refreshToken) : null
	const capsJson = JSON.stringify(capabilities)
	const now = new Date().toISOString()
	sqlite.prepare(`
		INSERT INTO sessions (id, user_id, parent_id, name, token_hash, refresh_hash, expires_at, capabilities, ip, ua, created, updated)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`).run(id, userId, parentId, name, tokenHash, refreshHash, expiresAt, capsJson, ip, ua, now, now)
	const created = get(id)
	if (!created) return null
	return {
		...created,
		token: rawToken,
		...(refreshToken ? { refreshToken } : {})
	}
}

function get (id) {
	if (!id) return null
	const row = sqlite.prepare(`
		${SESSION_SELECT}
		WHERE sessions.id = ?
	`).get(id)
	return format(row)
}

function getActive (id) {
	if (!id) return null
	const now = Date.now()
	const row = sqlite.prepare(`
		${SESSION_SELECT}
		WHERE sessions.id = ?
			AND NOT ${staleSessionSql('sessions.')}
	`).get(id, dormantCutoff(now), now)
	return format(row)
}

function hasActiveAdmin () {
	const now = Date.now()
	const row = sqlite.prepare(`
		SELECT 1
		FROM sessions
		WHERE EXISTS (SELECT 1 FROM json_each(sessions.capabilities) WHERE value = 'admin')
			AND ${LIVE_SESSION_SQL}
		LIMIT 1
	`).get(now, dormantCutoff(now))
	return Boolean(row)
}

function touch (id) {
	if (!id) return false
	const now = new Date().toISOString()
	const cutoff = dormantCutoff(Date.now(), 60000)
	const res = sqlite.prepare('UPDATE sessions SET updated = ? WHERE id = ? AND updated < ?').run(now, id, cutoff)
	return res.changes > 0
}

function getByToken (token) {
	const tokenHash = hashSecret(token)
	if (!tokenHash) return null
	const now = Date.now()
	const row = sqlite.prepare(`
		${SESSION_SELECT}
		WHERE sessions.token_hash = ?
			AND ${LIVE_SESSION_SQL}
	`).get(tokenHash, now, dormantCutoff(now))
	if (!row) return null
	if (touch(row.id)) {
		row.updated = new Date().toISOString()
	}
	return format(row)
}

function resolve (auth) {
	if (!auth) return null
	return typeof auth === 'object' ? auth : getByToken(auth)
}

function findRevocable (token) {
	const tokenHash = hashSecret(token)
	if (!tokenHash) return null
	const row = sqlite.prepare(`
		${SESSION_SELECT}
		WHERE token_hash = ? OR refresh_hash = ?
	`).get(tokenHash, tokenHash)
	return format(row)
}

function refresh (refreshToken) {
	const refreshHash = hashSecret(refreshToken)
	if (!refreshHash) return null
	const now = Date.now()
	pruneRecentRefreshes(now)
	const row = sqlite.prepare(`
		${SESSION_SELECT}
		WHERE sessions.refresh_hash = ?
			AND (sessions.expires_at IS NULL OR sessions.updated >= ?)
	`).get(refreshHash, dormantCutoff(now))
	const session = format(row)
	if (!session) return null
	const cached = recentRefreshes.get(session.id)
	const isFresh = Boolean(cached && cached.dedupUntil > now && cached.tokenHash === row.token_hash && cached.expiresAt === session.expiresAt)
	let accessToken
	if (isFresh) {
		accessToken = cached.token
		touch(session.id)
	} else {
		accessToken = randomUUID()
		const tokenHash = hashSecret(accessToken)
		const expiresAt = now + 3600 * 1000
		const nowIso = new Date(now).toISOString()
		sqlite.prepare(`
			UPDATE sessions
			SET token_hash = ?, expires_at = ?, updated = ?
			WHERE id = ?
		`).run(tokenHash, expiresAt, nowIso, session.id)
		recentRefreshes.set(session.id, {
			token: accessToken,
			tokenHash,
			expiresAt,
			dedupUntil: now + REFRESH_DEDUP_MS
		})
	}
	const updated = get(session.id)
	if (!updated) return null
	return {
		...updated,
		token: accessToken,
		refreshToken
	}
}

function listByUserId (userId) {
	if (!userId) return []
	const now = Date.now()
	const rows = sqlite.prepare(`
		${SESSION_SELECT}
		WHERE sessions.user_id = ?
			AND NOT ${staleSessionSql('sessions.')}
		ORDER BY sessions.created DESC, sessions.rowid DESC
	`).all(userId, dormantCutoff(now), now)
	return rows.map(format)
}

function listByParentId (parentId) {
	if (!parentId) return []
	const now = Date.now()
	const rows = sqlite.prepare(`
		${SESSION_SELECT}
		WHERE sessions.parent_id = ?
			AND NOT ${staleSessionSql('sessions.')}
		ORDER BY sessions.created DESC, sessions.rowid DESC
	`).all(parentId, dormantCutoff(now), now)
	return rows.map(format)
}

function update (id, { name, capabilities, rotateToken = false } = {}) {
	if (!id) return null
	const nowMs = Date.now()
	const now = new Date(nowMs).toISOString()
	const sets = []
	const params = []
	let rotatedToken = null
	if (name !== undefined) {
		sets.push('name = ?')
		params.push(name ? String(name).trim() : null)
	}
	if (capabilities !== undefined) {
		sets.push('capabilities = ?')
		params.push(JSON.stringify(capabilities))
		if (capabilities.includes('admin')) sets.push('parent_id = NULL')
	}
	if (rotateToken) {
		rotatedToken = randomUUID()
		recentRefreshes.delete(id)
		sets.push('token_hash = ?')
		params.push(hashSecret(rotatedToken))
		sets.push('expires_at = CASE WHEN expires_at IS NOT NULL AND refresh_hash IS NOT NULL THEN ? ELSE expires_at END')
		params.push(nowMs + 3600 * 1000)
	}
	if (sets.length > 0) {
		sets.push('updated = ?')
		params.push(now, id)
		sqlite.prepare(`UPDATE sessions SET ${sets.join(', ')} WHERE id = ?`).run(...params)
	}
	const updated = get(id)
	if (!updated || !rotatedToken) return updated
	return { ...updated, token: rotatedToken }
}

function remove (id) {
	if (!id) return false
	const ids = sqlite.prepare(`
		WITH RECURSIVE tree(id) AS (
			SELECT ?
			UNION ALL
			SELECT s.id FROM sessions s JOIN tree t ON s.parent_id = t.id
		)
		DELETE FROM sessions WHERE id IN (SELECT id FROM tree) RETURNING id
	`).all(id)
	for (const row of ids) recentRefreshes.delete(row.id)
	return ids.length > 0
}

function prune (maxAgeMs = DORMANT_MS) {
	const now = Date.now()
	pruneRecentRefreshes(now)
	sqlite.prepare(`DELETE FROM sessions WHERE ${staleSessionSql()}`).run(dormantCutoff(now, maxAgeMs), now)
}
