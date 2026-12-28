import { randomUUID } from 'node:crypto'
import { httpError } from '../util.js'

export { createUsers }

const CREATE_USERS_SQL = `
	CREATE TABLE IF NOT EXISTS users (
		id TEXT PRIMARY KEY,
		created TEXT NOT NULL,
		updated TEXT NOT NULL
	);
`

function createUsers ({ sqlite, transaction }) {
	function init () {
		sqlite.exec(CREATE_USERS_SQL)
	}

	function get (id) {
		if (!id) return null
		return sqlite.prepare('SELECT * FROM users WHERE id = ?').get(id) || null
	}

	function create (opts = {}) {
		const { id = randomUUID() } = opts
		const now = new Date().toISOString()
		sqlite.prepare(`
			INSERT INTO users (id, created, updated)
			VALUES (?, ?, ?)
		`).run(id, now, now)
		return get(id)
	}

	function remove (id) {
		if (!id) return false
		const res = sqlite.prepare('DELETE FROM users WHERE id = ?').run(id)
		return res.changes > 0
	}

	function merge (userIdA, userIdB, onMerge = null) {
		return transaction(() => {
			const uA = get(userIdA)
			const uB = get(userIdB)
			if (!uA || !uB) throw httpError(404, 'User not found')
			if (uA.id === uB.id) return uA.id
			const [surviving, absorbed] = uB.created < uA.created ? [uB, uA] : [uA, uB]
			sqlite.prepare('UPDATE apps SET user_id = ? WHERE user_id = ?').run(surviving.id, absorbed.id)
			sqlite.prepare('UPDATE sessions SET user_id = ? WHERE user_id = ?').run(surviving.id, absorbed.id)
			sqlite.prepare('UPDATE shares SET user_id = ? WHERE user_id = ?').run(surviving.id, absorbed.id)
			sqlite.prepare('UPDATE states SET user_id = ? WHERE user_id = ?').run(surviving.id, absorbed.id)
			sqlite.prepare('UPDATE logs SET user_id = ? WHERE user_id = ?').run(surviving.id, absorbed.id)
			sqlite.prepare(`
				DELETE FROM shares
				WHERE user_id = ?
					AND EXISTS (SELECT 1 FROM apps WHERE apps.id = shares.app_id AND apps.user_id = ?)
			`).run(surviving.id, surviving.id)
			const dupShares = sqlite.prepare(`
				SELECT id, app_id, policy
				FROM shares
				WHERE user_id = ?
				ORDER BY created ASC, rowid ASC
			`).all(surviving.id)
			const seenApps = new Map()
			for (const s of dupShares) {
				const kept = seenApps.get(s.app_id)
				if (kept) {
					if ((kept.policy ?? null) === (s.policy ?? null)) {
						sqlite.prepare('UPDATE links SET share_id = ? WHERE share_id = ?').run(kept.id, s.id)
					}
					sqlite.prepare('DELETE FROM shares WHERE id = ?').run(s.id)
				} else {
					seenApps.set(s.app_id, { id: s.id, policy: s.policy ?? null })
				}
			}
			if (onMerge) onMerge(surviving.id, absorbed.id)
			sqlite.prepare('DELETE FROM users WHERE id = ?').run(absorbed.id)
			return surviving.id
		})
	}

	return {
		init,
		create,
		get,
		remove,
		merge
	}
}
