import { assertKeys, httpError, requireNonEmptyString } from '../util.js'

export { createUsersApi }

function createUsersApi ({ db, auth }) {
	function create (opts = {}) {
		assertKeys(opts, ['id'])
		const id = opts.id !== undefined ? requireNonEmptyString(opts.id, 'id') : undefined
		if (id && db.users.get(id)) {
			throw httpError(409, `User already exists: ${id}`)
		}
		const user = db.users.create(id ? { id } : {})
		return { created: true, user }
	}

	function remove (opts = {}) {
		assertKeys(opts, ['userId'])
		const userId = requireNonEmptyString(opts.userId, 'userId')
		if (!db.users.remove(userId)) {
			throw httpError(404, `User not found: ${userId}`)
		}
		return { deleted: true, userId }
	}

	function createSession (opts = {}) {
		const { userId, ...sessionOpts } = opts
		const cleanUserId = requireNonEmptyString(userId, 'userId')
		const user = db.users.get(cleanUserId)
		if (!user) {
			throw httpError(404, `User not found: ${cleanUserId}`)
		}
		return auth.createSessionForUser(user.id, sessionOpts)
	}

	return {
		create,
		remove,
		createSession
	}
}
