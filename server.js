import http from 'node:http'
import fs from 'node:fs'
import { createApi } from './api/index.js'
import { parseOauthRateLimit, parseRootToken } from './config.js'
import { createDb } from './db/index.js'
import { createHttp } from './http.js'
import { renderIconPng, renderIconSvg, renderIco } from './icon.js'
import { createMcp } from './mcp.js'
import { getBaseUrl, getClientIp, parseAppUrl } from './net.js'
import { createProviders } from './providers/index.js'
import { createShell } from './shell.js'
import { httpError, parsePositiveNumber, parseUserAgent, searchParamsToObject, sendJson } from './util.js'

export { createApp }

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
const RATE_WINDOW_MS = 60000
const MAX_RATE_BUCKETS = 10000

function resolveToken (req) {
	const auth = req.headers.authorization || ''
	return auth.replace(/^Bearer\s+/i, '').trim() || req.headers['x-api-key'] || null
}

function createApp (config = {}, { shell = config.shell !== false } = {}) {
	const ext = shell ? createShell() : null
	const corsOrigin = config.corsOrigin || '*'
	const rootToken = parseRootToken(config.rootToken)
	const upstreamTimeoutMs = parsePositiveNumber(config.upstreamTimeoutMs, 'UPSTREAM_TIMEOUT_MS', 60000)
	parsePositiveNumber(config.oauthTimeoutMs, 'OAUTH_TIMEOUT_MS', 30000)
	parsePositiveNumber(config.maxFileSizeMb, 'MAX_FILE_SIZE_MB', 10)
	parseAppUrl(config.appUrl)
	parseOauthRateLimit(config.oauthRateLimit)
	if (ext?.validateConfig) ext.validateConfig(config)
	parseUserAgent(config.userAgent)
	const db = createDb(config, { initDb: ext?.initDb })
	let providers
	let api
	let mcp
	let httpApi
	try {
		providers = createProviders({ db, config })
		providers.parseOauthProviders()
		api = createApi({ db, providers, config, formatShare: ext?.formatShare })
		if (ext?.extendApi) ext.extendApi({ db, providers, config, api })
		mcp = createMcp({ db, api, providers, config, ext })
		httpApi = createHttp({ api, config, ext })
	} catch (err) {
		db.close()
		throw err
	}
	const oauthRateBuckets = new Map()

	function checkOauthRateLimit (req, res) {
		const limit = parseOauthRateLimit(config.oauthRateLimit)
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

	function isCorsRoute (pathname, method) {
		if (pathname === '/') return method === 'POST' || method === 'OPTIONS'
		if (pathname === '/mcp' || pathname.startsWith('/mcp/')) return true
		if (pathname.startsWith('/api/')) return true
		return Boolean(ext?.isCorsRoute?.(pathname, method))
	}

	const server = http.createServer(async (req, res) => {
		const start = Date.now()
		let rawPathname = '(invalid)'
		let pathname = ''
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
			pathname = rawPathname.replace(/\/+$/, '') || '/'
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
					await mcp.handleMcp(req, res, token, pathname)
					return
				}
				if (ext?.handleRoot) {
					ext.handleRoot(req, res, { baseUrl: getBaseUrl(req, config.appUrl) })
					return
				}
				throw httpError(404, 'not found')
			}
			const staticAsset = STATIC_ASSETS.get(pathname)
			if (staticAsset && (req.method === 'GET' || req.method === 'HEAD')) {
				res.statusCode = 200
				res.setHeader('content-type', staticAsset.type)
				res.end(req.method === 'HEAD' ? undefined : staticAsset.body)
				return
			}
			if (pathname.startsWith('/api/') || ext?.isApiRoute?.(pathname)) {
				await httpApi.handleHttp(req, res, { pathname, rawPathname, url, query, token, rootToken })
				return
			}
			if (pathname === '/mcp' || pathname.startsWith('/mcp/')) {
				await mcp.handleMcp(req, res, token, pathname)
				return
			}
			if (ext?.isRateLimitedRoute?.(pathname) || pathname === '/oauth/callback' || pathname.startsWith('/providers/') || pathname === '/apps/connect') {
				if (!checkOauthRateLimit(req, res)) return
				await httpApi.handleHttp(req, res, { pathname, rawPathname, url, query, token, rootToken })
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
				const isUsersRoute = pathname === '/api/users' || pathname.startsWith('/api/users/')
				const headers = statusCode === 401 && message === 'Authentication required'
					? { 'www-authenticate': !isUsersRoute && ext?.wwwAuthenticate ? ext.wwwAuthenticate(getBaseUrl(req, config.appUrl)) : 'Bearer' }
					: {}
				if (!req.readableEnded) {
					headers.connection = 'close'
				}
				sendJson(res, { error: message }, statusCode, headers)
			}
		}
	})
	server.headersTimeout = 15000
	server.requestTimeout = 0
	server.timeout = Math.max(60000, upstreamTimeoutMs + 15000)
	server.keepAliveTimeout = 125000

	let closePromise = null
	function close () {
		if (closePromise) return closePromise
		closePromise = (async () => {
			if (server.listening) {
				await new Promise(resolve => {
					server.close(() => resolve())
					server.closeIdleConnections()
				})
			}
			db.close()
		})()
		return closePromise
	}

	const app = {
		server,
		db,
		providers,
		api,
		mcp,
		http: httpApi,
		close
	}
	if (ext?.attachApp) ext.attachApp(app, { db, providers })
	return app
}
