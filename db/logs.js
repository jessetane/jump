import { randomUUID } from 'node:crypto'

export { createLogs }

const RETENTION_MS = 30 * 24 * 60 * 60 * 1000
const MAX_URL_LEN = 2048
const MAX_ERROR_LEN = 2048
const MAX_REQUEST_ID_LEN = 256

function truncate (str, maxLen) {
	if (typeof str !== 'string') return null
	return str.length > maxLen ? `${str.slice(0, maxLen)}…` : str
}

function format (row) {
	if (!row) return null
	return {
		id: row.id,
		userId: row.user_id,
		...(row.account ? { account: row.account } : {}),
		sessionId: row.session_id,
		appId: row.resolved_app_id !== undefined ? row.resolved_app_id : row.app_id,
		provider: row.provider,
		method: row.method,
		url: row.url,
		allowed: Boolean(row.allowed),
		status: row.status,
		duration: row.duration,
		error: row.error,
		...(row.request_id ? { requestId: row.request_id } : {}),
		created: row.created
	}
}

function createLogs ({ sqlite, shell = true }) {
	function init () {
		sqlite.exec(`
			CREATE TABLE IF NOT EXISTS logs (
				id TEXT PRIMARY KEY,
				user_id TEXT NOT NULL,
				session_id TEXT,
				app_id TEXT,
				provider TEXT NOT NULL,
				method TEXT NOT NULL,
				url TEXT NOT NULL,
				allowed INTEGER NOT NULL,
				status INTEGER,
				duration INTEGER,
				error TEXT,
				request_id TEXT,
				created TEXT NOT NULL,
				FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
			);
			CREATE INDEX IF NOT EXISTS idx_logs_created ON logs(created);
			CREATE INDEX IF NOT EXISTS idx_logs_user_created ON logs(user_id, created DESC);
			CREATE INDEX IF NOT EXISTS idx_logs_session_created ON logs(session_id, created DESC);
		`)
		const cols = sqlite.prepare("PRAGMA table_info('logs')").all()
		if (!cols.some(c => c.name === 'request_id')) {
			sqlite.exec('ALTER TABLE logs ADD COLUMN request_id TEXT;')
		}
	}

	function prune (maxAgeMs = RETENTION_MS) {
		const minDate = new Date(Date.now() - maxAgeMs).toISOString()
		sqlite.prepare('DELETE FROM logs WHERE created < ?').run(minDate)
	}

	function create (opts = {}) {
		const {
			id = randomUUID(),
			userId,
			sessionId = null,
			appId = null,
			provider,
			method,
			url,
			allowed,
			status = null,
			duration = null,
			error = null,
			requestId = null
		} = opts
		const created = new Date().toISOString()
		const allowedInt = allowed ? 1 : 0
		const safeUrl = truncate(String(url || ''), MAX_URL_LEN)
		const safeError = error ? truncate(String(error), MAX_ERROR_LEN) : null
		const safeRequestId = requestId ? truncate(String(requestId), MAX_REQUEST_ID_LEN) : null
		sqlite.prepare(`
			INSERT INTO logs (id, user_id, session_id, app_id, provider, method, url, allowed, status, duration, error, request_id, created)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`).run(id, userId, sessionId, appId, provider, method, safeUrl, allowedInt, status, duration, safeError, safeRequestId, created)
		return format({
			id,
			user_id: userId,
			session_id: sessionId,
			app_id: appId,
			provider,
			method,
			url: safeUrl,
			allowed: allowedInt,
			status,
			duration,
			error: safeError,
			request_id: safeRequestId,
			created
		})
	}

	function listByUserId (userId, opts = {}) {
		if (!userId) return []
		const { sessionId = null, appId = null, provider = null, allowed, limit = 100 } = opts
		const minDate = new Date(Date.now() - RETENTION_MS).toISOString()
		const accountSelect = shell
			? `CASE
					WHEN logs.user_id = ? THEN NULL
					ELSE (
						SELECT rs.account
						FROM shares AS rs
						WHERE rs.user_id = logs.user_id
							AND rs.app_id = logs.app_id
						LIMIT 1
					)
				END AS account,`
			: ''
		let query = `
			SELECT logs.*,
				${accountSelect}
				COALESCE(owned.id, share.id) AS resolved_app_id
			FROM logs
			JOIN users ON logs.user_id = users.id
			LEFT JOIN apps AS owned ON owned.id = logs.app_id AND owned.user_id = ?
			LEFT JOIN shares AS share ON share.user_id = ? AND share.app_id = logs.app_id
			WHERE (logs.user_id = ? OR owned.id IS NOT NULL)
				AND logs.created >= ?
		`
		const params = shell ? [userId, userId, userId, userId, minDate] : [userId, userId, userId, minDate]
		if (sessionId) {
			query += ' AND logs.session_id = ?'
			params.push(sessionId)
		}
		if (appId) {
			query += ' AND COALESCE(owned.id, share.id) = ?'
			params.push(appId)
		}
		if (provider) {
			query += ' AND logs.provider = ?'
			params.push(provider)
		}
		if (allowed !== undefined) {
			query += ' AND logs.allowed = ?'
			params.push(allowed ? 1 : 0)
		}
		query += ' ORDER BY logs.created DESC, logs.rowid DESC LIMIT ?'
		params.push(limit)
		const rows = sqlite.prepare(query).all(...params)
		return rows.map(format)
	}

	return {
		init,
		create,
		listByUserId,
		prune
	}
}
