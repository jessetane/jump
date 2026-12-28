import { randomUUID } from 'node:crypto'
import { secretContext } from '../crypto.js'
import { serializePolicy } from '../policy.js'
import { isPlainObject } from '../util.js'

export {
	createApps,
	hasDocsSql
}

const CREATE_APPS_SQL = `
	CREATE TABLE IF NOT EXISTS apps (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL,
		provider TEXT NOT NULL,
		protocol TEXT NOT NULL DEFAULT 'http',
		type TEXT NOT NULL,
		name TEXT,
		account TEXT,
		base_url TEXT,
		credentials TEXT,
		scopes TEXT,
		expires_at INTEGER,
		policy TEXT,
		docs TEXT,
		created TEXT NOT NULL,
		updated TEXT NOT NULL,
		FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
	);
	CREATE INDEX IF NOT EXISTS idx_apps_user_provider ON apps(user_id, provider);
`

function hasDocsSql (column = 'docs') {
	return `(${column} IS NOT NULL AND ${column} != '')`
}

const APP_SUMMARY_SELECT = `
	id, user_id, provider, protocol, type, name, account, base_url, credentials,
	scopes, expires_at, policy, ${hasDocsSql('docs')} AS has_docs,
	created, updated
`

function createApps ({ sqlite, transaction, keyring }) {
	function serializeCredentials (credentials, { id, provider, type }) {
		if (!isPlainObject(credentials) || Object.keys(credentials).length === 0) return null
		return keyring.encryptSecret(JSON.stringify(credentials), secretContext(id, provider, type))
	}

	function decryptCredentials (secret, { id, provider, type }) {
		if (!secret) return null
		return JSON.parse(keyring.decryptSecret(secret, secretContext(id, provider, type)))
	}

	function format (row) {
		if (!row) return null
		const hasDocs = 'has_docs' in row ? Boolean(row.has_docs) : Boolean(row.docs)
		return {
			id: row.id,
			userId: row.user_id,
			provider: row.provider,
			protocol: row.protocol || 'http',
			type: row.type,
			name: row.name,
			account: row.account || null,
			baseUrl: row.base_url || null,
			credentials: decryptCredentials(row.credentials, row),
			scopes: row.scopes || null,
			expiresAt: row.expires_at ?? null,
			policy: row.policy ?? null,
			hasDocs,
			...('docs' in row ? { docs: row.docs ?? null } : {}),
			created: row.created,
			updated: row.updated
		}
	}

	function init () {
		sqlite.exec(CREATE_APPS_SQL)
		const cols = sqlite.prepare("PRAGMA table_info('apps')").all()
		if (!cols.some(c => c.name === 'docs')) {
			sqlite.exec('ALTER TABLE apps ADD COLUMN docs TEXT;')
		}
		if (!cols.some(c => c.name === 'protocol')) {
			sqlite.exec("ALTER TABLE apps ADD COLUMN protocol TEXT NOT NULL DEFAULT 'http';")
		}
	}

	function create (opts = {}) {
		const {
			id = randomUUID(),
			userId,
			provider,
			protocol = 'http',
			type,
			name = null,
			account = null,
			baseUrl = null,
			credentials = null,
			scopes = null,
			expiresAt = null,
			policy = null,
			docs = null
		} = opts
		const encryptedCreds = serializeCredentials(credentials, { id, provider, type })
		const now = new Date().toISOString()
		sqlite.prepare(`
			INSERT INTO apps (id, user_id, provider, protocol, type, name, account, base_url, credentials, scopes, expires_at, policy, docs, created, updated)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`).run(id, userId, provider, protocol, type, name, account, baseUrl, encryptedCreds, scopes, expiresAt, serializePolicy(policy), docs, now, now)
		return get(id)
	}

	function get (id) {
		if (!id) return null
		const row = sqlite.prepare('SELECT * FROM apps WHERE id = ?').get(id)
		return format(row)
	}

	function listByUserId (userId, opts = {}) {
		if (!userId) return []
		let query = `SELECT ${APP_SUMMARY_SELECT} FROM apps WHERE user_id = ?`
		const params = [userId]
		if (opts.provider) {
			query += ' AND provider = ?'
			params.push(opts.provider)
		}
		query += ' ORDER BY created DESC, rowid DESC'
		return sqlite.prepare(query).all(...params).map(format)
	}

	function update (id, opts = {}) {
		const sets = []
		const params = []
		if (opts.credentials !== undefined) {
			const meta = opts.credentials ? sqlite.prepare('SELECT provider, type FROM apps WHERE id = ?').get(id) : null
			sets.push('credentials = ?')
			params.push(meta ? serializeCredentials(opts.credentials, { id, provider: meta.provider, type: meta.type }) : null)
		}
		if (opts.name !== undefined) {
			sets.push('name = ?')
			params.push(opts.name)
		}
		if (opts.account !== undefined) {
			sets.push('account = ?')
			params.push(opts.account)
		}
		if (opts.baseUrl !== undefined) {
			sets.push('base_url = ?')
			params.push(opts.baseUrl)
		}
		if (opts.expiresAt !== undefined) {
			sets.push('expires_at = ?')
			params.push(opts.expiresAt)
		}
		if (opts.scopes !== undefined) {
			sets.push('scopes = ?')
			params.push(opts.scopes)
		}
		if (opts.policy !== undefined) {
			sets.push('policy = ?')
			params.push(serializePolicy(opts.policy))
		}
		if (opts.docs !== undefined) {
			sets.push('docs = ?')
			params.push(opts.docs)
		}
		sets.push('updated = ?')
		params.push(new Date().toISOString(), id)
		sqlite.prepare(`UPDATE apps SET ${sets.join(', ')} WHERE id = ?`).run(...params)
		return get(id)
	}

	function remove (id) {
		if (!id) return false
		const res = sqlite.prepare('DELETE FROM apps WHERE id = ?').run(id)
		return res.changes > 0
	}

	return {
		init,
		format,
		create,
		get,
		listByUserId,
		update,
		remove
	}
}
