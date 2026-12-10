import test from 'node:test'
import assert from 'node:assert/strict'
import { useServer, createTestSession, withMockFetch, withEnv, db, providers } from './helpers.js'

useServer()

test('provider-specific hooks: google and github buildAuthUrl, extractAccount, and revokeToken', async () => {
	const googleConnectUrl = new URL(providers.google.buildAuthUrl({ state: 'st-g', callbackUrl: 'https://jump.test/oauth/callback', services: ['gmail'], loginHint: 'Alice@Example.com' }))
	assert.equal(googleConnectUrl.searchParams.get('access_type'), 'offline')
	assert.equal(googleConnectUrl.searchParams.get('prompt'), 'consent')
	assert.equal(googleConnectUrl.searchParams.get('login_hint'), 'Alice@Example.com')
	assert.deepEqual(googleConnectUrl.searchParams.get('scope').split(' '), ['https://www.googleapis.com/auth/userinfo.email', 'https://www.googleapis.com/auth/userinfo.profile', 'https://www.googleapis.com/auth/gmail.readonly'])
	const googleLoginUrl = new URL(providers.google.buildAuthUrl({ state: 'st-g2', callbackUrl: 'https://jump.test/oauth/callback', login: true }))
	assert.equal(googleLoginUrl.searchParams.get('access_type'), null)
	assert.equal(googleLoginUrl.searchParams.get('prompt'), null)
	await withEnv({ GITHUB_CLIENT_ID: 'gh_id', GITHUB_CLIENT_SECRET: 'gh_sec' }, async () => {
		const ghAuthUrl = new URL(providers.github.buildAuthUrl({ state: 'st-gh', callbackUrl: 'https://jump.test/oauth/callback', services: ['repo:write', 'org:admin', 'workflow'], loginHint: 'octocat' }))
		assert.equal(ghAuthUrl.searchParams.get('login'), 'octocat')
		assert.deepEqual(ghAuthUrl.searchParams.get('scope').split(' '), ['read:user', 'repo', 'admin:org', 'workflow'])
	})
	const { session } = createTestSession({ account: 'provider-hooks@example.com', capabilities: ['admin'] })
	const googleApp = db.apps.create({ userId: session.userId, provider: 'google', type: 'oauth', account: 'provider-hooks@example.com', credentials: { accessToken: 'ya29.rev', refreshToken: '1//rev' } })
	const ghApp = db.apps.create({ userId: session.userId, provider: 'github', type: 'oauth', account: 'octo', credentials: { accessToken: 'gho_rev' } })
	let googleRevokeReq = null
	const ghRevokeReqs = []
	let ghMissingLogin = true
	await withMockFetch((input, init, origFetch) => {
		const u = typeof input === 'string' ? input : input.url
		if (u === 'https://github.com/login/oauth/access_token') {
			return Response.json({ access_token: 'gho_cb', token_type: 'bearer' })
		}
		if (u === 'https://api.github.com/user') {
			return Response.json(ghMissingLogin ? { id: 1 } : { login: 'OctoCat' })
		}
		if (u === 'https://oauth2.googleapis.com/revoke') {
			googleRevokeReq = { method: init?.method, ua: init?.headers?.['user-agent'], contentType: init?.headers?.['content-type'], body: init?.body }
			return new Response(null, { status: 200 })
		}
		if (u.startsWith('https://api.github.com/applications/')) {
			ghRevokeReqs.push({ url: u, method: init?.method, auth: init?.headers?.authorization, ua: init?.headers?.['user-agent'], body: init?.body })
			if (ghRevokeReqs.length > 1) return Promise.reject(new Error('network down'))
			return new Response(null, { status: 204 })
		}
		return origFetch(input, init)
	}, async () => {
		await withEnv({ GITHUB_CLIENT_ID: undefined, GITHUB_CLIENT_SECRET: undefined }, async () => {
			await providers.github.revokeToken(ghApp)
		})
		assert.equal(ghRevokeReqs.length, 0, 'GitHub revoke is a no-op without client credentials')
		await withEnv({ GITHUB_CLIENT_ID: 'gh_id', GITHUB_CLIENT_SECRET: 'gh_sec' }, async () => {
			await assert.rejects(() => providers.github.exchangeCode({ code: 'gh-code', callbackUrl: 'https://jump.test/oauth/callback' }), /Could not retrieve account identifier/)
			ghMissingLogin = false
			const ghExchanged = await providers.github.exchangeCode({ code: 'gh-code', callbackUrl: 'https://jump.test/oauth/callback' })
			assert.equal(ghExchanged.account, 'OctoCat')
			await providers.github.revokeToken(ghApp)
			assert.equal(ghRevokeReqs.length, 1)
			assert.equal(ghRevokeReqs[0].url, 'https://api.github.com/applications/gh_id/token')
			assert.equal(ghRevokeReqs[0].method, 'DELETE')
			assert.equal(ghRevokeReqs[0].ua, 'jump-test')
			assert.equal(ghRevokeReqs[0].auth, `Basic ${Buffer.from('gh_id:gh_sec').toString('base64')}`)
			assert.deepEqual(JSON.parse(ghRevokeReqs[0].body), { access_token: 'gho_rev' })
			await providers.github.revokeToken(ghApp)
			assert.equal(ghRevokeReqs.length, 2, 'GitHub revoke swallows upstream errors without throwing')
		})
		await providers.google.revokeToken(googleApp)
		assert.equal(googleRevokeReq?.method, 'POST')
		assert.equal(googleRevokeReq?.ua, 'jump-test')
		assert.equal(googleRevokeReq?.contentType, 'application/x-www-form-urlencoded')
		assert.equal(new URLSearchParams(googleRevokeReq?.body).get('token'), '1//rev')
	})
})

test('fetchOauth and fetchOauthJson normalize mixed-case and Headers overrides without colliding', async () => {
	const seen = []
	await withMockFetch((input, init) => {
		seen.push({ method: init.method, headers: init.headers, body: init.body })
		return Response.json({ ok: true })
	}, async () => {
		await providers.fetchOauth('https://oauth.example/token', {
			headers: { 'User-Agent': 'custom-ua', 'Content-Type': 'text/plain; charset=utf-8' },
			form: { a: '1' }
		})
		await providers.fetchOauthJson('https://oauth.example/info', {
			headers: new Headers({ Accept: 'application/vnd.github+json', 'X-Extra': 'yes' })
		})
	})
	assert.equal(seen[0].method, 'POST')
	assert.deepEqual(seen[0].headers, {
		'user-agent': 'custom-ua',
		'content-type': 'text/plain; charset=utf-8'
	})
	assert.equal(seen[0].body, 'a=1')
	assert.equal(seen[1].method, 'GET')
	assert.deepEqual(seen[1].headers, {
		accept: 'application/vnd.github+json',
		'x-extra': 'yes',
		'user-agent': 'jump-test'
	})
})

test('provider capability inference and parseOauthProviders validation', () => {
	const okta = providers.createProvider({
		id: 'okta',
		name: 'Okta',
		oauth: {
			authUrl: 'https://okta.example/authorize',
			tokenUrl: 'https://okta.example/token',
			userInfoUrl: 'https://okta.example/userinfo',
			extractAccount: u => u.email || null,
			baseScopes: ['openid', 'email']
		}
	})
	const customStatic = providers.createProvider('stripe')
	assert.equal(providers.google.supportsAuth, true)
	assert.equal(providers.google.supportsApp, true)
	assert.equal(okta.supportsAuth, true)
	assert.equal(okta.supportsApp, false)
	assert.equal(customStatic.supportsAuth, false)
	assert.equal(customStatic.supportsApp, true)
	const registry = { google: providers.google, github: providers.github, okta, stripe: customStatic }
	assert.equal(providers.parseOauthProviders('', registry), null)
	assert.equal(providers.parseOauthProviders('   ', registry), null)
	const parsed = providers.parseOauthProviders('google, github:app, okta', registry)
	assert.deepEqual(parsed.get('google'), { auth: true, app: true })
	assert.deepEqual(parsed.get('github'), { auth: false, app: true })
	assert.deepEqual(parsed.get('okta'), { auth: true, app: false })
	assert.throws(() => providers.parseOauthProviders('okta:app', registry), /does not support "app"/)
	assert.throws(() => providers.parseOauthProviders('stripe', registry), /Invalid OAUTH_PROVIDERS provider/)
	assert.throws(() => providers.parseOauthProviders('google:login', registry), /Invalid OAUTH_PROVIDERS role/)
	assert.throws(() => providers.parseOauthProviders('google,google:auth', registry), /Duplicate provider/)
	assert.throws(() => providers.parseOauthProviders('google:auth:extra', registry), /Invalid OAUTH_PROVIDERS entry/)
	assert.throws(() => providers.parseOauthProviders('google:', registry), /Invalid OAUTH_PROVIDERS role/)
	assert.throws(() => providers.parseOauthProviders(':auth', registry), /Invalid OAUTH_PROVIDERS provider/)
	assert.throws(() => providers.parseOauthProviders('google,,github', registry), /Invalid OAUTH_PROVIDERS entry/)
	assert.throws(() => providers.parseOauthProviders(',', registry), /Invalid OAUTH_PROVIDERS entry/)
	assert.throws(() => providers.parseOauthProviders(123, registry), /Invalid OAUTH_PROVIDERS value/)
	assert.throws(() => providers.isOauthProviderAllowed(providers.google, 'bogus'), /Invalid OAuth role/)
	assert.throws(() => providers.listOauthProviders('bogus'), /Invalid OAuth role/)
	assert.throws(() => providers.requireOauthProvider('google', 'bogus'), /Invalid OAuth role/)
	assert.deepEqual(providers.normalizeServiceSelections(providers.google.services, ['  GMAIL:Write  ', 'calendar:write', 'books', 'gmail:read']), ['gmail:write', 'calendar:write', 'books:write', 'gmail:read'])
	assert.deepEqual(providers.normalizeServiceSelections(providers.google.services, null), [])
	assert.deepEqual(providers.normalizeServiceSelections(providers.google.services, [123, 'gmail:', ':read']), [])
	const ambiguousSvc = { chat: { name: 'Chat', scopes: { history: ['channels:history'], post: ['chat:write'] } } }
	assert.throws(() => providers.normalizeServiceSelections(ambiguousSvc, ['chat'], { strict: true }), /requires an explicit mode/)
	assert.throws(() => providers.normalizeServiceSelections(providers.google.services, null, { strict: true }), /services must be an array/)
	assert.throws(() => providers.normalizeServiceSelections(providers.google.services, [123], { strict: true }), /services entries must be strings/)
	assert.throws(() => providers.normalizeServiceSelections(providers.google.services, ['gmail:'], { strict: true }), /Invalid service specification/)
	assert.throws(() => providers.normalizeServiceSelections(providers.google.services, [':read'], { strict: true }), /Invalid service specification/)
	assert.throws(() => providers.normalizeServiceSelections(providers.github.services, ['notifications:write'], { strict: true, providerId: 'github' }), /Unknown mode "write"/)
	assert.throws(() => providers.normalizeServiceSelections(providers.google.services, ['bad:read:extra'], { strict: true, providerId: 'google' }), /Invalid service specification/)
	assert.throws(() => providers.normalizeServiceSelections(providers.google.services, ['bogus'], { strict: true, providerId: 'google' }), /Unknown service "bogus"/)
	assert.deepEqual(providers.google.traceHeaders, ['x-request-id', 'request-id'])
	assert.deepEqual(providers.github.traceHeaders, ['x-github-request-id', 'x-request-id', 'request-id'])
	const customTrace = providers.createProvider({
		id: 'custom_trace',
		traceHeaders: [' X-Trace-Id ', 'x-request-id']
	})
	assert.deepEqual(customTrace.traceHeaders, ['x-trace-id', 'x-request-id', 'request-id'])
	assert.throws(() => providers.createProvider({
		id: 'bad-empty',
		name: 'Bad Empty',
		oauth: {
			authUrl: 'https://bad.example/auth',
			tokenUrl: 'https://bad.example/tok',
			userInfoUrl: 'https://bad.example/me',
			extractAccount: u => u.id,
			services: { broken: { name: 'Broken', scopes: { read: [] } } }
		}
	}), /must define at least one non-empty mode/)
})

test('QuickBooks provider metadata, URL pinning, defaultHeaders, and generic basic-auth / fetchAccount hooks', async () => {
	assert.equal(providers.quickbooks.id, 'quickbooks')
	assert.equal(providers.quickbooks.supportsAuth, false)
	assert.equal(providers.quickbooks.supportsApp, true)
	assert.deepEqual(providers.quickbooks.traceHeaders, ['intuit_tid', 'x-request-id', 'request-id'])
	assert.deepEqual({ ...providers.quickbooks.defaultHeaders }, { accept: 'application/json' })
	await withEnv({ QUICKBOOKS_CLIENT_ID: 'qb-id', QUICKBOOKS_CLIENT_SECRET: 'qb-sec', OAUTH_PROVIDERS: undefined }, async () => {
		assert.equal(providers.isOauthProviderAllowed(providers.quickbooks, 'app'), true)
		assert.equal(providers.isOauthProviderAllowed(providers.quickbooks, 'auth'), false)
		assert.throws(() => providers.parseOauthProviders('quickbooks:auth'), /does not support "auth"/)
		const authUrl = new URL(providers.quickbooks.buildAuthUrl({
			state: 'qb-state',
			callbackUrl: 'http://localhost:8080/oauth/callback'
		}))
		assert.equal(authUrl.origin + authUrl.pathname, 'https://appcenter.intuit.com/connect/oauth2')
		assert.equal(authUrl.searchParams.get('client_id'), 'qb-id')
		assert.equal(authUrl.searchParams.get('redirect_uri'), 'http://localhost:8080/oauth/callback')
		assert.equal(authUrl.searchParams.get('response_type'), 'code')
		assert.equal(authUrl.searchParams.get('scope'), 'com.intuit.quickbooks.accounting')
		assert.equal(authUrl.searchParams.get('state'), 'qb-state')
	})
	const prodApp = { baseUrl: 'https://quickbooks.api.intuit.com/v3/company/913035' }
	const resolvedRel = providers.quickbooks.normalizeTargetUrl('query?query=SELECT * FROM Invoice', prodApp)
	assert.equal(resolvedRel, 'https://quickbooks.api.intuit.com/v3/company/913035/query?query=SELECT * FROM Invoice')
	assert.equal(providers.quickbooks.isAllowedUrl(resolvedRel, prodApp).allowed, true)
	assert.equal(providers.quickbooks.isAllowedUrl('https://quickbooks.api.intuit.com/v3/company/999999/companyinfo/999999', prodApp).allowed, false)
	assert.equal(providers.quickbooks.isAllowedUrl('https://quickbooks.api.intuit.com/v3/company/9130350/query', prodApp).allowed, false)
	assert.equal(providers.quickbooks.isAllowedUrl('https://sandbox-quickbooks.api.intuit.com/v3/company/913035/query', prodApp).allowed, false)
	assert.equal(providers.quickbooks.isAllowedUrl('https://evil.example.com/v3/company/913035/query', prodApp).allowed, false)
	assert.equal(providers.quickbooks.isAllowedUrl('https://quickbooks.api.intuit.com/v3/company/913035/query', {}).allowed, false)
	const customBasic = providers.createProvider({
		id: 'custom_basic',
		defaultHeaders: { Accept: 'application/json', 'X-Custom': '1' },
		oauth: {
			authUrl: 'https://auth.example.test/authorize',
			tokenUrl: 'https://auth.example.test/token',
			tokenAuthMethod: 'basic',
			async fetchAccount ({ query }) {
				return {
					account: `tenant:${query?.tenant}`,
					baseUrl: `https://api.example.test/v1/${query?.tenant}`
				}
			}
		}
	})
	assert.equal(customBasic.supportsApp, true)
	assert.equal(customBasic.supportsAuth, false)
	assert.deepEqual({ ...customBasic.defaultHeaders }, { accept: 'application/json', 'x-custom': '1' })
	await withEnv({ CUSTOM_BASIC_CLIENT_ID: 'cid', CUSTOM_BASIC_CLIENT_SECRET: 'csec' }, async () => {
		const tokenRequests = []
		await withMockFetch(async (input, init) => {
			tokenRequests.push({
				url: String(input),
				headers: init.headers,
				body: init.body
			})
			return Response.json({
				access_token: 'tok_new',
				refresh_token: 'ref_rotated',
				expires_in: 3600
			})
		}, async () => {
			const exchanged = await customBasic.exchangeCode({
				code: 'auth_code',
				callbackUrl: 'http://localhost:8080/oauth/callback',
				query: { tenant: 'acme' }
			})
			assert.equal(exchanged.account, 'tenant:acme')
			assert.equal(exchanged.baseUrl, 'https://api.example.test/v1/acme')
			assert.equal(exchanged.refreshToken, 'ref_rotated')
			assert.equal(tokenRequests[0].headers.authorization, `Basic ${Buffer.from('cid:csec').toString('base64')}`)
			const form = new URLSearchParams(tokenRequests[0].body)
			assert.equal(form.get('grant_type'), 'authorization_code')
			assert.equal(form.get('client_id'), null)
			assert.equal(form.get('client_secret'), null)
			const ref = await customBasic.resolveCredentials({
				id: 'missing-row',
				type: 'oauth',
				expiresAt: Date.now() - 1000,
				credentials: { accessToken: 'tok_old', refreshToken: 'ref_old' }
			})
			assert.equal(ref.headers.authorization, 'Bearer tok_new')
			assert.equal(tokenRequests[1].headers.authorization, `Basic ${Buffer.from('cid:csec').toString('base64')}`)
			assert.equal(new URLSearchParams(tokenRequests[1].body).get('client_secret'), null)
		})
	})
})
