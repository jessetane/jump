import { assertSsoLink, resolveShareProvider } from '../sso.js'
import { assertKeys, httpError, optionalString, parseAccountSpec, requireBoolean, requireNonEmptyString } from '../util.js'

export { createShellApi }

function formatLogin (login) {
	return {
		id: login.id,
		provider: login.provider,
		account: login.account
	}
}

function createShellApi ({ db, common, providers, apps, auth, proxy, config = {} }) {
	function makeAccountLookup () {
		const cache = new Map()
		return userId => {
			if (!userId) return null
			if (!cache.has(userId)) cache.set(userId, db.logins.getAccountByUserId(userId))
			return cache.get(userId)
		}
	}

	function enrichApp (app, accountFor) {
		if (!app) return app
		if (app.type === 'share' && app.sharedBy) {
			return { ...app, sharedBy: accountFor(app.sharedBy) }
		}
		return app
	}

	function enrichSession (session, accountFor) {
		if (!session?.apps?.length) return session
		return { ...session, apps: session.apps.map(app => enrichApp(app, accountFor)) }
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
		const accountFor = makeAccountLookup()
		const logins = db.logins.listByUserId(session.userId)
		return {
			authenticated: true,
			user: {
				id: session.userId,
				account: accountFor(session.userId),
				logins: logins.map(formatLogin)
			},
			session: enrichSession(auth.formatSession(session), accountFor)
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
			const providerDef = providers.requireOauthProvider(cleanProvider, 'auth')
			assertSsoLink(existingLogins, providerDef.id, null, config.ssoDomains)
			resolvedProvider = providerDef.id
		} else if (providers.listOauthProviders('auth').length === 0) {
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

	function requireShareTarget (token, opts = {}, allowedKeys = ['appId', 'account', 'provider']) {
		const session = common.requireCapability(token, 'admin')
		assertKeys(opts, allowedKeys)
		const { appId, account, provider = null } = opts
		const cleanAppId = requireNonEmptyString(appId, 'appId')
		const { account: cleanAccount, provider: cleanProvider } = parseAccountSpec(account, provider)
		if (!cleanAccount) {
			throw httpError(400, 'Valid recipient account identifier is required')
		}
		const targetApp = common.requireApp(session.userId, cleanAppId, { allowShare: false })
		return { session, targetApp, cleanAccount, cleanProvider }
	}

	function share (token, opts = {}) {
		const { session, targetApp, cleanAccount, cleanProvider } = requireShareTarget(token, opts, ['appId', 'account', 'provider', 'policy'])
		const { policy = null } = opts
		const selfLogins = db.logins.listByUserId(session.userId)
		const selfAccount = db.logins.getAccountByUserId(session.userId)
		const isSelf = selfLogins.some(l => {
			const acc = (l.account || '').toLowerCase()
			return cleanProvider ? (l.provider === cleanProvider && acc === cleanAccount) : acc === cleanAccount
		}) || (!selfLogins.length && !cleanProvider && cleanAccount === (selfAccount || '').toLowerCase())
		if (isSelf) {
			throw httpError(400, 'Cannot share an app with yourself')
		}
		const sharePolicy = common.parseValidPolicy(policy)
		const effectiveProvider = resolveShareProvider(selfLogins, cleanAccount, cleanProvider, config.ssoDomains)
		if (effectiveProvider) {
			providers.requireOauthProvider(effectiveProvider, 'auth')
		}
		const recipient = db.logins.findUserByAccount(cleanAccount, effectiveProvider)
		if (!recipient && !effectiveProvider && !cleanAccount.includes('@')) {
			throw httpError(400, `Provider is required when sharing with bare account handle "${cleanAccount}" (e.g. provider: "github" or "github:${cleanAccount}")`)
		}
		const userId = recipient ? recipient.id : null
		const authProvider = effectiveProvider || (recipient ? db.logins.getProviderByUserAndAccount(recipient.id, cleanAccount) : null)
		const createdShare = db.shares.upsert({
			userId,
			account: cleanAccount,
			authProvider,
			appId: targetApp.id,
			policy: sharePolicy
		})
		const resolvedProvider = createdShare.authProvider || effectiveProvider
		return {
			shared: true,
			shareId: createdShare.id,
			appId: targetApp.id,
			userId,
			account: cleanAccount,
			...(resolvedProvider ? { provider: resolvedProvider } : {}),
			policy: sharePolicy
		}
	}

	function unshare (token, opts = {}) {
		const { targetApp, cleanAccount, cleanProvider } = requireShareTarget(token, opts)
		const unshared = db.shares.removeByTarget({
			appId: targetApp.id,
			account: cleanAccount,
			provider: cleanProvider
		})
		return {
			unshared,
			appId: targetApp.id,
			account: cleanAccount
		}
	}

	function listSessions (token, opts = {}) {
		const res = auth.listSessions(token, opts)
		const accountFor = makeAccountLookup()
		return { sessions: res.sessions.map(s => enrichSession(s, accountFor)) }
	}

	function getSession (token, opts = {}) {
		const res = auth.getSession(token, opts)
		return { session: enrichSession(res.session, makeAccountLookup()) }
	}

	function updateSession (token, opts = {}) {
		const res = auth.updateSession(token, opts)
		return { ...res, session: enrichSession(res.session, makeAccountLookup()) }
	}

	function listApps (token, opts = {}) {
		const res = apps.list(token, opts)
		const accountFor = makeAccountLookup()
		return { apps: res.apps.map(app => enrichApp(app, accountFor)) }
	}

	function getApp (token, opts = {}) {
		const res = apps.get(token, opts)
		return { app: enrichApp(res.app, makeAccountLookup()) }
	}

	function listLogs (token, opts = {}) {
		const session = common.requireSession(token)
		const res = proxy.listLogs(session, opts)
		const selfAccount = db.logins.getAccountByUserId(session.userId)
		let shareAccountByKey = null
		if (res.logs.some(log => log.userId !== session.userId)) {
			shareAccountByKey = new Map()
			for (const s of db.shares.listByOwnerId(session.userId)) {
				const key = `${s.appId}:${s.userId}`
				if (!shareAccountByKey.has(key)) shareAccountByKey.set(key, s.account)
			}
		}
		return {
			logs: res.logs.map(log => {
				const account = log.userId === session.userId ? selfAccount : shareAccountByKey?.get(`${log.appId}:${log.userId}`)
				return account ? { ...log, account } : log
			})
		}
	}

	return {
		whoami,
		linkLogin,
		unlinkLogin,
		share,
		unshare,
		listSessions,
		getSession,
		updateSession,
		listApps,
		getApp,
		listLogs
	}
}
