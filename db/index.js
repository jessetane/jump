import { DatabaseSync } from 'node:sqlite'
import { createKeyring, secretContext } from '../crypto.js'
import { tightenFileMode } from '../util.js'
import { createUsers } from './users.js'
import { createLogins } from './logins.js'
import { createApps } from './apps.js'
import { createSessions } from './sessions.js'
import { createShares } from './shares.js'
import { createLinks } from './links.js'
import { createStates, stateOauthContext } from './states.js'
import { createLogs } from './logs.js'

export { createDb }

const PRUNE_INTERVAL_MS = 15 * 60 * 1000

function vacuumDatabase (targetDb) {
	if (targetDb.isTransaction) return
	const prevUmask = process.umask(0o077)
	try {
		targetDb.exec('VACUUM;')
		targetDb.exec('PRAGMA wal_checkpoint(TRUNCATE);')
	} finally {
		process.umask(prevUmask)
	}
}

function createDb (config = {}, { shell = config.shell !== false } = {}) {
	const dbPath = config.dbPath || './data.db'
	const keyring = createKeyring(config)
	const prevUmask = process.umask(0o077)
	let sqlite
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
	const apps = createApps({ sqlite, transaction, keyring })
	const sessions = createSessions({ sqlite })
	const shares = createShares({ sqlite })
	const links = createLinks({ sqlite, formatApp: apps.format })
	const states = createStates({ sqlite, transaction, keyring })
	const logs = createLogs({ sqlite, shell })
	const logins = createLogins({ sqlite, transaction, users, shares })
	function initKeys (targetDb = sqlite) {
		const dbList = targetDb.prepare('PRAGMA database_list').get()
		const dbPath = dbList && 'file' in dbList ? (dbList.file || ':memory:') : (config.dbPath || './data.db')
		const appRows = targetDb.prepare(`
			SELECT id, provider, type, credentials
			FROM apps
			WHERE credentials IS NOT NULL
		`).all()
		const stateRows = targetDb.prepare(`
			SELECT id, payload
			FROM states
			WHERE type = 'state' AND payload LIKE '%"oauthMeta"%'
		`).all()
		const stateEntries = []
		for (const row of stateRows) {
			const meta = row.payload ? JSON.parse(row.payload) : {}
			if (meta.oauthMeta) stateEntries.push({ id: row.id, meta })
		}
		const keys = keyring.loadKeys({ dbPath, encrypted: appRows.length > 0 || stateEntries.length > 0 })
		const appUpdates = []
		for (const row of appRows) {
			const context = secretContext(row.id, row.provider, row.type)
			const { plaintext, keyIndex } = keyring.openSecret(row.credentials, context, keys)
			if (keyIndex > 0) {
				appUpdates.push({ id: row.id, credentials: keyring.encryptSecret(plaintext, context, keys) })
			}
		}
		const stateUpdates = []
		for (const { id, meta } of stateEntries) {
			const context = stateOauthContext(id, meta.provider)
			const { plaintext, keyIndex } = keyring.openSecret(meta.oauthMeta, context, keys)
			if (keyIndex > 0) {
				const nextMeta = { ...meta, oauthMeta: keyring.encryptSecret(plaintext, context, keys) }
				stateUpdates.push({ id, payload: JSON.stringify(nextMeta) })
			}
		}
		if (appUpdates.length === 0 && stateUpdates.length === 0) return
		transaction(() => {
			if (appUpdates.length > 0) {
				const stmt = targetDb.prepare('UPDATE apps SET credentials = ? WHERE id = ?')
				for (const u of appUpdates) stmt.run(u.credentials, u.id)
			}
			if (stateUpdates.length > 0) {
				const stmt = targetDb.prepare('UPDATE states SET payload = ? WHERE id = ?')
				for (const u of stateUpdates) stmt.run(u.payload, u.id)
			}
		}, targetDb)
		vacuumDatabase(targetDb)
	}
	function init (opts = {}) {
		const includeShell = opts.shell ?? shell
		users.init()
		if (includeShell) logins.init()
		apps.init()
		sessions.init()
		shares.init()
		links.init()
		states.init()
		logs.init()
		initKeys(sqlite)
	}
	function prune () {
		sessions.prune()
		states.prune()
		logs.prune()
	}
	const initUmask = process.umask(0o077)
	try {
		init({ shell })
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
	function close () {
		clearInterval(pruneTimer)
		sqlite.close()
	}
	return {
		sqlite,
		keyring,
		init,
		initKeys,
		prune,
		transaction,
		close,
		users,
		logins,
		apps,
		sessions,
		shares,
		links,
		states,
		logs
	}
}
