import { parseBoolean } from './util.js'

export {
	loadConfigFromEnv,
	parseOauthRateLimit,
	parseRootToken
}

function parseOauthRateLimit (raw) {
	if (raw === undefined || raw === null || String(raw).trim() === '') return 60
	const n = Number(raw)
	if (!Number.isFinite(n)) {
		throw new Error(`Invalid OAUTH_RATE_LIMIT: ${raw}`)
	}
	return n
}

function parseRootToken (raw) {
	if (raw === undefined || raw === null || String(raw).trim() === '') return null
	const trimmed = String(raw).trim()
	if (/\s/.test(trimmed)) {
		throw new Error('Invalid ROOT_TOKEN')
	}
	return trimmed
}

function loadOauthFromEnv (env) {
	const oauth = Object.create(null)
	for (const key of Object.keys(env)) {
		const match = key.match(/^([A-Z0-9_]+)_(CLIENT_ID|CLIENT_SECRET)$/)
		if (!match) continue
		const id = match[1].toLowerCase()
		const field = match[2] === 'CLIENT_ID' ? 'clientId' : 'clientSecret'
		if (!oauth[id]) oauth[id] = { clientId: undefined, clientSecret: undefined }
		oauth[id][field] = env[key]
	}
	return oauth
}

function loadConfigFromEnv (env = process.env) {
	return {
		dbPath: env.DB_PATH || './data.db',
		encryptionKey: env.ENCRYPTION_KEY,
		credentialsDirectory: env.CREDENTIALS_DIRECTORY,
		appUrl: env.APP_URL,
		corsOrigin: env.CORS_ORIGIN,
		userAgent: env.USER_AGENT,
		upstreamTimeoutMs: env.UPSTREAM_TIMEOUT_MS,
		oauthTimeoutMs: env.OAUTH_TIMEOUT_MS,
		maxFileSizeMb: env.MAX_FILE_SIZE_MB,
		oauthRateLimit: env.OAUTH_RATE_LIMIT,
		oauthProviders: env.OAUTH_PROVIDERS,
		oauth: loadOauthFromEnv(env),
		quickbooksEnv: env.QUICKBOOKS_ENV,
		ssoDomains: env.SSO_DOMAINS,
		allowedRedirectDomains: env.ALLOWED_REDIRECT_DOMAINS,
		rootToken: env.ROOT_TOKEN,
		shell: !parseBoolean(env.HEADLESS, 'HEADLESS')
	}
}
