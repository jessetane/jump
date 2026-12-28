import { randomUUID } from 'node:crypto'
import { httpError } from '../util.js'

export { createLogins }

const CREATE_LOGINS_SQL = `
	CREATE TABLE IF NOT EXISTS logins (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL,
		provider TEXT NOT NULL,
		account TEXT NOT NULL,
		created TEXT NOT NULL,
		UNIQUE(provider, account),
		FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
	);
	CREATE INDEX IF NOT EXISTS idx_logins_user ON logins(user_id);
	CREATE INDEX IF NOT EXISTS idx_logins_account ON logins(account);
`

function formatLogin (row) {
	if (!row) return null
	return {
		id: row.id,
		userId: row.user_id,
		provider: row.provider,
		account: row.account,
		created: row.created
	}
}

function createLogins ({ sqlite, transaction, users, shares }) {
	function init () {
		sqlite.exec(CREATE_LOGINS_SQL)
	}

	function get (id) {
		if (!id) return null
		return formatLogin(sqlite.prepare('SELECT * FROM logins WHERE id = ?').get(id))
	}

	function listByUserId (userId) {
		if (!userId) return []
		const rows = sqlite.prepare(`
			SELECT * FROM logins
			WHERE user_id = ?
			ORDER BY created ASC, rowid ASC
		`).all(userId)
		return rows.map(formatLogin)
	}

	function getAccountByUserId (userId) {
		if (!userId) return null
		const row = sqlite.prepare(`
			SELECT account FROM logins
			WHERE user_id = ?
			ORDER BY created ASC, rowid ASC
			LIMIT 1
		`).get(userId)
		return row?.account || 'localhost'
	}

	function getProviderByUserAndAccount (userId, account) {
		if (!userId || !account) return null
		const cleanAccount = String(account).trim().toLowerCase()
		const row = sqlite.prepare(`
			SELECT provider FROM logins
			WHERE user_id = ? AND account = ?
			ORDER BY created ASC, rowid ASC
			LIMIT 1
		`).get(userId, cleanAccount)
		return row?.provider || null
	}

	function findUserByAccount (account, provider = null) {
		const cleanAccount = account ? String(account).trim().toLowerCase() : null
		const cleanProvider = provider ? String(provider).trim().toLowerCase() : null
		if (!cleanAccount) return null
		if (cleanProvider) {
			const row = sqlite.prepare('SELECT user_id FROM logins WHERE provider = ? AND account = ?').get(cleanProvider, cleanAccount)
			return row ? users.get(row.user_id) : null
		}
		const rows = sqlite.prepare('SELECT DISTINCT user_id FROM logins WHERE account = ?').all(cleanAccount)
		if (rows.length > 1) {
			throw httpError(400, `Ambiguous account "${cleanAccount}" matches multiple users across providers; specify provider`)
		}
		return rows.length === 1 ? users.get(rows[0].user_id) : null
	}

	function upsert ({ id = randomUUID(), userId, provider, account, allowUnscoped = false, merge = false }) {
		const cleanProvider = String(provider).trim().toLowerCase()
		const cleanAccount = String(account).trim().toLowerCase()
		return transaction(() => {
			const existing = sqlite.prepare('SELECT * FROM logins WHERE provider = ? AND account = ?').get(cleanProvider, cleanAccount)
			if (existing) {
				if (existing.user_id !== userId) {
					if (!merge) {
						throw httpError(409, `Account ${cleanAccount} is already registered to another user. Re-run link_login with merge: true to merge both accounts`)
					}
					const survivingId = users.merge(userId, existing.user_id, (surviving, absorbed) => {
						sqlite.prepare('UPDATE logins SET user_id = ? WHERE user_id = ?').run(surviving, absorbed)
					})
					shares.claimPending({ userId: survivingId, provider: cleanProvider, account: cleanAccount, allowUnscoped })
					return get(existing.id)
				}
				shares.claimPending({ userId, provider: cleanProvider, account: cleanAccount, allowUnscoped })
				return formatLogin(existing)
			}
			const now = new Date().toISOString()
			sqlite.prepare(`
				INSERT INTO logins (id, user_id, provider, account, created)
				VALUES (?, ?, ?, ?, ?)
			`).run(id, userId, cleanProvider, cleanAccount, now)
			shares.claimPending({ userId, provider: cleanProvider, account: cleanAccount, allowUnscoped })
			return get(id)
		})
	}

	function remove (id, userId) {
		if (!id || !userId) return false
		const res = sqlite.prepare('DELETE FROM logins WHERE id = ? AND user_id = ?').run(id, userId)
		return res.changes > 0
	}

	function resolveUser (provider, account, { createIfMissing = true, allowUnscoped = false } = {}) {
		if (!provider || !account) return null
		const cleanProvider = String(provider).trim().toLowerCase()
		const cleanAccount = String(account).trim().toLowerCase()
		return transaction(() => {
			const row = sqlite.prepare('SELECT user_id FROM logins WHERE provider = ? AND account = ?').get(cleanProvider, cleanAccount)
			if (row) {
				shares.claimPending({ userId: row.user_id, provider: cleanProvider, account: cleanAccount, allowUnscoped })
				return users.get(row.user_id)
			}
			if (!createIfMissing) return null
			const user = users.create()
			upsert({ userId: user.id, provider: cleanProvider, account: cleanAccount, allowUnscoped })
			return user
		})
	}

	return {
		init,
		listByUserId,
		getAccountByUserId,
		getProviderByUserAndAccount,
		findUserByAccount,
		upsert,
		remove,
		resolveUser
	}
}
