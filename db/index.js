import { DatabaseSync } from 'node:sqlite'
import { createKeyring } from '../crypto.js'
import { tightenFileMode } from '../util.js'
import { createUsers } from './users.js'
import { createApps } from './apps.js'
import { createSessions } from './sessions.js'
import { createShares } from './shares.js'
import { createLinks } from './links.js'
import { createStates } from './states.js'
import { createLogs } from './logs.js'

export { createDb }

const PRUNE_INTERVAL_MS = 15 * 60 * 1000

function createDb (config = {}, { initDb = null } = {}) {
	const dbPath = config.dbPath || './data.db'
	const keyring = createKeyring(config)
	let sqlite
	try {
		const prevUmask = process.umask(0o077)
		try {
			if (dbPath !== ':memory:') tightenFileMode(dbPath)
			sqlite = new DatabaseSync(dbPath)
			sqlite.exec('PRAGMA journal_mode = WAL;')
			sqlite.exec('PRAGMA secure_delete = ON;')
			sqlite.exec('PRAGMA foreign_keys = ON;')
			sqlite.exec('PRAGMA recursive_triggers = ON;')
			sqlite.exec('PRAGMA busy_timeout = 5000;')
		} finally {
			process.umask(prevUmask)
		}
		function transaction (fn, targetDb = sqlite) {
			if (targetDb.isTransaction) return fn()
			targetDb.exec('BEGIN IMMEDIATE;')
			try {
				const result = fn()
				targetDb.exec('COMMIT;')
				return result
			} catch (err) {
				try {
					targetDb.exec('ROLLBACK;')
				} catch {}
				throw err
			}
		}
		const users = createUsers({ sqlite, transaction })
		const apps = createApps({ sqlite, transaction, keyring, config })
		const sessions = createSessions({ sqlite })
		const shares = createShares({ sqlite })
		const links = createLinks({ sqlite, formatApp: apps.format })
		const states = createStates({ sqlite, transaction })
		const logs = createLogs({ sqlite })
		function init () {
			users.init()
			apps.init()
			sessions.init()
			shares.init()
			links.init()
			states.init()
			logs.init()
		}
		function prune () {
			sessions.prune()
			states.prune()
			logs.prune()
		}
		function close () {
			clearInterval(pruneTimer)
			sqlite.close()
		}
		const db = {
			sqlite,
			keyring,
			init,
			prune,
			transaction,
			close,
			users,
			apps,
			sessions,
			shares,
			links,
			states,
			logs
		}
		const initUmask = process.umask(0o077)
		try {
			init()
			if (initDb) initDb(db)
			if (dbPath !== ':memory:') {
				for (const ext of ['', '-wal', '-shm']) {
					tightenFileMode(`${dbPath}${ext}`)
				}
			}
		} finally {
			process.umask(initUmask)
		}
		prune()
		const pruneTimer = setInterval(prune, PRUNE_INTERVAL_MS)
		pruneTimer.unref()
		return db
	} catch (err) {
		if (sqlite) sqlite.close()
		throw err
	}
}
