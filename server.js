import http from 'node:http'
import fs from 'node:fs'
import { renderHeadMeta, renderIconPng, renderIconSvg, renderIco } from './icon.js'
import { handleHttp } from './http.js'
import { handleMcp } from './mcp.js'
import { listOauthProviders, parseOauthProviders } from './providers/index.js'
import * as db from './db/index.js'
import { parseSsoDomains } from './sso.js'
import { getBaseUrl, getClientIp, parseAppUrl } from './net.js'
import { APP_DESCRIPTION, APP_NAME, escapeHtml, getUserAgent, httpError, parseBoolean, positiveNumberEnv, searchParamsToObject, sendJson, sendHtml } from './util.js'

export { server, bootstrapLocalAdmin }

const INDEX_HTML = fs.readFileSync(new URL('./public/index.html', import.meta.url), 'utf8')
const STYLE_CSS = fs.readFileSync(new URL('./public/style.css', import.meta.url), 'utf8')
const OAUTH_SCOPES_JS = fs.readFileSync(new URL('./public/oauth-scopes.js', import.meta.url), 'utf8')
const ICON_16_PNG = renderIconPng(16, { halo: 0.05 })
const ICON_32_PNG = renderIconPng(32, { halo: 0.05 })
const ICON_180_PNG = renderIconPng(180, { bg: [0xff, 0xff, 0xff] })
const ICON_512_PNG = renderIconPng(512, { bg: [0xff, 0xff, 0xff] })
const ICON_SVG = renderIconSvg()
const ICON_ICO = renderIco([
	{ size: 16, png: ICON_16_PNG },
	{ size: 32, png: ICON_32_PNG }
])
const STATIC_ASSETS = new Map([
	['/style.css', { type: 'text/css; charset=utf-8', body: STYLE_CSS }],
	['/oauth-scopes.js', { type: 'application/javascript; charset=utf-8', body: OAUTH_SCOPES_JS }],
	['/favicon.svg', { type: 'image/svg+xml; charset=utf-8', body: ICON_SVG }],
	['/favicon.ico', { type: 'image/x-icon', body: ICON_ICO }],
	['/favicon.png', { type: 'image/png', body: ICON_32_PNG }],
	['/apple-touch-icon.png', { type: 'image/png', body: ICON_180_PNG }],
	['/icon.png', { type: 'image/png', body: ICON_512_PNG }]
])
const corsOrigin = process.env.CORS_ORIGIN || '*'

const CORS_OAUTH_PATHS = new Set(['/oauth/token', '/oauth/register', '/oauth/revoke'])
const RATE_WINDOW_MS = 60000
const MAX_RATE_BUCKETS = 10000
const oauthRateBuckets = new Map()

function parseOauthRateLimit () {
	const raw = process.env.OAUTH_RATE_LIMIT
	if (raw === undefined || raw.trim() === '') return 60
	const n = Number(raw)
	if (!Number.isFinite(n)) {
		throw new Error(`Invalid OAUTH_RATE_LIMIT: ${raw}`)
	}
	return n
}

function checkOauthRateLimit (req, res) {
	const limit = parseOauthRateLimit()
	if (limit <= 0) return true
	const ip = getClientIp(req) || 'unknown'
	const now = Date.now()
	let entry = oauthRateBuckets.get(ip)
	if (!entry || entry.resetAt <= now) {
		if (!entry && oauthRateBuckets.size >= MAX_RATE_BUCKETS) {
			for (const [k, v] of oauthRateBuckets) {
				if (v.resetAt <= now) oauthRateBuckets.delete(k)
			}
			if (oauthRateBuckets.size >= MAX_RATE_BUCKETS) {
				oauthRateBuckets.delete(oauthRateBuckets.keys().next().value)
			}
		}
		entry = { count: 0, resetAt: now + RATE_WINDOW_MS }
		oauthRateBuckets.set(ip, entry)
	}
	entry.count++
	if (entry.count <= limit) return true
	const retryAfter = Math.max(1, Math.ceil((entry.resetAt - now) / 1000))
	sendJson(res, { error: 'Too many requests' }, 429, { 'retry-after': String(retryAfter) })
	return false
}

function parseRootToken (raw = process.env.ROOT_TOKEN) {
	if (raw === undefined || raw === '') return null
	const trimmed = String(raw).trim()
	if (!trimmed || /\s/.test(trimmed)) {
		throw new Error('Invalid ROOT_TOKEN')
	}
	return trimmed
}

const headless = parseBoolean(process.env.HEADLESS, 'HEADLESS')
const shell = !headless
const rootToken = parseRootToken()

function isCorsRoute (pathname, method) {
	if (pathname === '/') return method === 'POST' || method === 'OPTIONS'
	if (pathname === '/mcp' || pathname.startsWith('/mcp/')) return true
	if (pathname.startsWith('/api/')) return true
	if (shell && pathname.startsWith('/.well-known/')) return true
	return shell && CORS_OAUTH_PATHS.has(pathname)
}

function resolveToken (req) {
	const auth = req.headers.authorization || ''
	return auth.replace(/^Bearer\s+/i, '').trim() || req.headers['x-api-key'] || null
}

const server = http.createServer(async (req, res) => {
	const start = Date.now()
	let rawPathname = '(invalid)'
	res.setHeader('x-content-type-options', 'nosniff')
	res.on('finish', () => {
		const duration = Date.now() - start
		console.log(`[${res.statusCode}] ${req.method} ${rawPathname} (${duration}ms)`)
	})
	try {
		let url
		try {
			url = new URL(req.url, 'http://localhost')
		} catch {
			throw httpError(400, 'Invalid request URL')
		}
		rawPathname = url.pathname
		const pathname = rawPathname.replace(/\/+$/, '') || '/'
		const query = searchParamsToObject(url.searchParams)
		const token = resolveToken(req)
		const isProxyOptions = req.method === 'OPTIONS' && pathname.startsWith('/api/') && Boolean(token) && !req.headers['access-control-request-method']
		if (isCorsRoute(pathname, req.method)) {
			res.setHeader('access-control-allow-origin', corsOrigin)
			res.setHeader('access-control-allow-methods', 'GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS')
			res.setHeader('access-control-allow-headers', 'authorization, content-type, mcp-session-id, mcp-protocol-version, last-event-id, x-api-key, x-upstream-app, accept')
			res.setHeader('access-control-expose-headers', 'WWW-Authenticate, Mcp-Session-Id, MCP-Protocol-Version')
			if (req.method === 'OPTIONS' && !isProxyOptions) {
				res.statusCode = 204
				res.end()
				return
			}
		}
		if (pathname === '/') {
			if (req.method === 'POST') {
				await handleMcp(req, res, token, pathname, { shell })
				return
			}
			if (shell && (req.method === 'GET' || req.method === 'HEAD')) {
				const baseUrl = getBaseUrl(req)
				sendHtml(res, INDEX_HTML
					.replaceAll('{{APP_NAME}}', () => escapeHtml(APP_NAME))
					.replaceAll('{{APP_URL}}', () => escapeHtml(baseUrl))
					.replace('{{HEAD_META}}', () => renderHeadMeta({ baseUrl, title: APP_NAME, description: APP_DESCRIPTION })))
				return
			}
			throw httpError(shell ? 405 : 404, shell ? 'Method Not Allowed' : 'not found')
		}
		const staticAsset = STATIC_ASSETS.get(pathname)
		if (staticAsset && (req.method === 'GET' || req.method === 'HEAD')) {
			res.statusCode = 200
			res.setHeader('content-type', staticAsset.type)
			res.end(req.method === 'HEAD' ? undefined : staticAsset.body)
			return
		}
		if (pathname.startsWith('/api/') || (shell && pathname.startsWith('/.well-known/'))) {
			await handleHttp(req, res, { pathname, rawPathname, url, query, token, shell, rootToken })
			return
		}
		if (pathname === '/mcp' || pathname.startsWith('/mcp/')) {
			await handleMcp(req, res, token, pathname, { shell })
			return
		}
		if ((shell && pathname.startsWith('/oauth/')) || pathname === '/oauth/callback' || pathname.startsWith('/providers/') || pathname === '/apps/connect') {
			if (!checkOauthRateLimit(req, res)) return
			await handleHttp(req, res, { pathname, rawPathname, url, query, token, shell, rootToken })
			return
		}
		throw httpError(404, 'not found')
	} catch (err) {
		const statusCode = err.status || 500
		let message = err.message
		if (statusCode >= 500) {
			console.error(err)
			message = 'Internal Server Error'
		}
		if (!res.headersSent && !res.writableEnded && !res.destroyed) {
			const headers = statusCode === 401 && message === 'Authentication required'
				? { 'www-authenticate': shell ? `Bearer authorization_uri="${getBaseUrl(req)}/oauth/authorize"` : 'Bearer' }
				: {}
			if (!req.readableEnded) {
				headers.connection = 'close'
			}
			sendJson(res, { error: message }, statusCode, headers)
		}
	}
})
const upstreamTimeoutMs = positiveNumberEnv('UPSTREAM_TIMEOUT_MS', 60000)
positiveNumberEnv('OAUTH_TIMEOUT_MS', 30000)
positiveNumberEnv('MAX_FILE_SIZE_MB', 10)
parseAppUrl(process.env.APP_URL)
parseOauthRateLimit()
if (shell) parseSsoDomains()
parseOauthProviders()
getUserAgent()
server.headersTimeout = 15000
server.requestTimeout = 0
server.timeout = Math.max(60000, upstreamTimeoutMs + 15000)
server.keepAliveTimeout = 125000

function bootstrapLocalAdmin () {
	if (headless) return null
	if (listOauthProviders('auth').length > 0) return null
	if (db.sessions.hasActiveAdmin()) return null
	const user = db.users.create()
	const session = db.sessions.create({
		userId: user.id,
		name: 'Local Admin',
		capabilities: ['admin']
	})
	return session
}
