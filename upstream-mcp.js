import { Writable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import {
	attachAuth,
	buildDecompressTransforms,
	drainSilently,
	executeBufferedUpstream,
	extractRequestId,
	fileTooLargeError,
	isTextBodyMime,
	normalizeUpstreamError,
	readResponseBody,
	redactCredentialText,
	resolveRedirectTarget,
	sendUpstreamHop,
	toAuthEntries
} from './upstream.js'
import { validateBaseUrl } from './net.js'
import { APP_NAME, APP_VERSION, httpError, isJsonMime, parseMimeType, parseUserAgent } from './util.js'

export {
	parseSseJsonRpc,
	parseWwwAuthenticate,
	discoverOAuth,
	registerOAuthClient,
	exchangeMcpOAuthCode,
	refreshMcpOAuthToken,
	revokeMcpOAuthToken,
	callUpstreamMcp
}

const DEFAULT_TIMEOUT_MS = 60000
const DEFAULT_MAX_FILE_SIZE_MB = 10
const MCP_PROTOCOL_VERSION = '2025-03-26'
const PRESERVE_POST_REDIRECT_STATUSES = new Set([307, 308])

function normalizeOriginUrl (rawUrl, label = 'upstream URL') {
	let parsed
	try {
		parsed = new URL(String(rawUrl || '').trim())
	} catch {
		throw httpError(400, `Invalid ${label}: ${rawUrl}`)
	}
	if (parsed.username || parsed.password) {
		throw httpError(400, `Invalid ${label}: embedded credentials are not permitted`)
	}
	if (!validateBaseUrl(parsed.origin)) {
		throw httpError(403, `Blocked unsafe upstream host: ${parsed.hostname}`)
	}
	return parsed
}

function parseWwwAuthenticate (header) {
	if (!header || typeof header !== 'string') return {}
	const matchResource = header.match(/resource_metadata="([^"]+)"/i) || header.match(/resource_metadata=([^, ]+)/i)
	const matchAuthUri = header.match(/authorization_uri="([^"]+)"/i) || header.match(/authorization_uri=([^, ]+)/i)
	const matchScope = header.match(/scope="([^"]+)"/i) || header.match(/scope=([^, ]+)/i)
	return {
		resourceMetadata: matchResource ? matchResource[1] : null,
		authorizationUri: matchAuthUri ? matchAuthUri[1] : null,
		scope: matchScope ? matchScope[1] : null
	}
}

function parseSseBlock (block, expectedId) {
	const dataLines = []
	for (const line of block.split('\n')) {
		if (line.startsWith('data:')) {
			dataLines.push(line.slice(5).trimStart())
		}
	}
	if (dataLines.length === 0) return null
	const payload = dataLines.join('\n').trim()
	if (!payload || payload === '[DONE]') return null
	try {
		const parsed = JSON.parse(payload)
		if (expectedId === null || expectedId === undefined || parsed?.id === expectedId) {
			return parsed
		}
	} catch {}
	return null
}

function parseSseJsonRpc (rawText, expectedId) {
	if (!rawText || typeof rawText !== 'string') return null
	const blocks = rawText.replace(/\r\n|\r/g, '\n').split('\n\n')
	for (const block of blocks) {
		const parsed = parseSseBlock(block, expectedId)
		if (parsed !== null) return parsed
	}
	return null
}

async function readSseJsonRpc (source, expectedId, maxBytes) {
	const transforms = buildDecompressTransforms(source)
	const done = new Error('Matched SSE event')
	let totalBytes = 0
	let pending = ''
	let matched = null
	let sawTrailingCr = false
	const decoder = new TextDecoder('utf-8')
	const sink = new Writable({
		write (chunk, _enc, cb) {
			const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
			totalBytes += buf.byteLength
			if (totalBytes > maxBytes) {
				cb(fileTooLargeError(totalBytes, maxBytes))
				return
			}
			let text = decoder.decode(buf, { stream: true })
			if (sawTrailingCr) {
				text = text.startsWith('\n') ? text.slice(1) : text
				sawTrailingCr = false
			}
			const endsWithCr = text.endsWith('\r')
			if (endsWithCr) {
				sawTrailingCr = true
				text = text.slice(0, -1)
			}
			pending += text.replace(/\r\n|\r/g, '\n')
			if (endsWithCr) pending += '\n'
			let sep
			while ((sep = pending.indexOf('\n\n')) !== -1) {
				const block = pending.slice(0, sep)
				pending = pending.slice(sep + 2)
				const parsed = parseSseBlock(block, expectedId)
				if (parsed !== null) {
					matched = parsed
					cb(done)
					return
				}
			}
			cb()
		},
		final (cb) {
			pending += decoder.decode()
			if (pending.trim()) {
				matched = parseSseBlock(pending, expectedId)
			}
			cb()
		}
	})
	try {
		await pipeline(source, ...transforms, sink)
	} catch (err) {
		if (err === done) return matched
		throw normalizeUpstreamError(err)
	}
	return matched
}

async function fetchMetadataJson (url, { timeoutMs = DEFAULT_TIMEOUT_MS, maxFileSizeMb = DEFAULT_MAX_FILE_SIZE_MB, userAgent } = {}) {
	const parsed = normalizeOriginUrl(url)
	const res = await sendUpstreamHop(parsed.toString(), {
		method: 'GET',
		headers: {
			accept: 'application/json, application/jwt',
			'user-agent': parseUserAgent(userAgent)
		},
		timeoutMs
	})
	const status = res.statusCode || 502
	if (status < 200 || status >= 300) {
		drainSilently(res)
		return null
	}
	const mime = parseMimeType(res.headers['content-type'] || '')
	if (mime && !isJsonMime(mime) && mime !== 'application/jwt') {
		drainSilently(res)
		return null
	}
	const buf = await readResponseBody(res, maxFileSizeMb * 1024 * 1024)
	try {
		return JSON.parse(buf.toString('utf8'))
	} catch {
		return null
	}
}

async function fetchAuthServerMetadata (authServerUrl, opts) {
	const parsed = normalizeOriginUrl(authServerUrl)
	const origin = parsed.origin
	const pathname = parsed.pathname.replace(/\/+$/, '')
	const candidates = []
	if (pathname) {
		candidates.push(`${origin}/.well-known/oauth-authorization-server${pathname}`)
		candidates.push(`${origin}/.well-known/openid-configuration${pathname}`)
		candidates.push(`${origin}${pathname}/.well-known/oauth-authorization-server`)
		candidates.push(`${origin}${pathname}/.well-known/openid-configuration`)
	}
	candidates.push(`${origin}/.well-known/oauth-authorization-server`)
	candidates.push(`${origin}/.well-known/openid-configuration`)
	for (const candidate of candidates) {
		const data = await fetchMetadataJson(candidate, opts)
		if (data && (data.authorization_endpoint || data.token_endpoint)) {
			return data
		}
	}
	return null
}

function validateOptionalEndpoint (url, label) {
	if (!url) return null
	return normalizeOriginUrl(url, `OAuth ${label}`).toString()
}

function buildDiscoveredMeta (source, origin, fallbackResource, headerScope, extra = {}) {
	const authorizationEndpoint = validateOptionalEndpoint(source.authorization_endpoint, 'authorization_endpoint')
	if (!authorizationEndpoint) return null
	const tokenEndpoint = validateOptionalEndpoint(source.token_endpoint || `${origin}/oauth/token`, 'token_endpoint')
	const registrationEndpoint = validateOptionalEndpoint(source.registration_endpoint || extra.registrationEndpoint, 'registration_endpoint')
	const revocationEndpoint = validateOptionalEndpoint(source.revocation_endpoint || extra.revocationEndpoint, 'revocation_endpoint')
	const scopesSupported = Array.isArray(extra.scopesSupported) && extra.scopesSupported.length > 0
		? extra.scopesSupported
		: Array.isArray(source.scopes_supported) && source.scopes_supported.length > 0
			? source.scopes_supported
			: (headerScope ? headerScope.split(/\s+/).filter(Boolean) : [])
	return {
		authorizationEndpoint,
		tokenEndpoint,
		registrationEndpoint,
		revocationEndpoint,
		scopesSupported,
		resource: extra.resource || fallbackResource
	}
}

async function discoverOAuth (serverUrl, opts = {}) {
	const timeoutMs = opts.timeoutMs || DEFAULT_TIMEOUT_MS
	const maxFileSizeMb = opts.maxFileSizeMb || DEFAULT_MAX_FILE_SIZE_MB
	const userAgent = parseUserAgent(opts.userAgent)
	const parsedUrl = normalizeOriginUrl(serverUrl)
	const origin = parsedUrl.origin
	const pathname = parsedUrl.pathname.replace(/\/+$/, '')
	let probeRes = await sendUpstreamHop(parsedUrl.toString(), {
		method: 'GET',
		headers: {
			accept: 'application/json, text/event-stream',
			'user-agent': userAgent
		},
		timeoutMs
	})
	drainSilently(probeRes)
	if (probeRes.statusCode === 405) {
		const payload = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }), 'utf8')
		probeRes = await sendUpstreamHop(parsedUrl.toString(), {
			method: 'POST',
			headers: {
				'content-type': 'application/json',
				accept: 'application/json, text/event-stream',
				'content-length': String(payload.byteLength),
				'user-agent': userAgent
			},
			body: payload,
			timeoutMs
		})
		drainSilently(probeRes)
	}
	const wwwAuth = parseWwwAuthenticate(probeRes.headers?.['www-authenticate'])
	const prmEndpoints = []
	if (wwwAuth.resourceMetadata) prmEndpoints.push(wwwAuth.resourceMetadata)
	if (pathname) {
		prmEndpoints.push(`${origin}/.well-known/oauth-protected-resource${pathname}`)
		prmEndpoints.push(`${origin}${pathname}/.well-known/oauth-protected-resource`)
	}
	prmEndpoints.push(`${origin}/.well-known/oauth-protected-resource`)
	let prmData = null
	for (const url of prmEndpoints) {
		const data = await fetchMetadataJson(url, { timeoutMs, maxFileSizeMb, userAgent })
		if (data && (data.authorization_servers || data.authorization_endpoint || data.resource)) {
			prmData = data
			break
		}
	}
	if (prmData) {
		if (prmData.authorization_endpoint) {
			return buildDiscoveredMeta(prmData, origin, serverUrl, wwwAuth.scope, { resource: prmData.resource || serverUrl })
		}
		if (Array.isArray(prmData.authorization_servers)) {
			for (const authServer of prmData.authorization_servers) {
				const authMeta = await fetchAuthServerMetadata(authServer, { timeoutMs, maxFileSizeMb, userAgent })
				if (authMeta?.authorization_endpoint) {
					const authOrigin = normalizeOriginUrl(authServer).origin
					return buildDiscoveredMeta(authMeta, authOrigin, serverUrl, wwwAuth.scope, {
						revocationEndpoint: prmData.revocation_endpoint || null,
						scopesSupported: prmData.scopes_supported,
						resource: prmData.resource || serverUrl
					})
				}
			}
		}
	}
	const authMeta = await fetchAuthServerMetadata(serverUrl, { timeoutMs, maxFileSizeMb, userAgent })
	if (authMeta?.authorization_endpoint) {
		return buildDiscoveredMeta(authMeta, origin, serverUrl, wwwAuth.scope)
	}
	if (wwwAuth.authorizationUri) {
		return buildDiscoveredMeta({ authorization_endpoint: wwwAuth.authorizationUri }, origin, serverUrl, wwwAuth.scope)
	}
	return null
}

function buildOauthTokenCredentials (clientId, clientSecret) {
	if (!clientSecret) return null
	const basic = Buffer.from(`${clientId}:${clientSecret}`).toString('base64')
	return { headers: { authorization: `Basic ${basic}` } }
}

function redactOauthError (err, secrets) {
	if (!err || typeof err.message !== 'string') return err
	const literals = new Set()
	for (const raw of secrets) {
		if (typeof raw !== 'string' || raw.length < 6) continue
		literals.add(raw)
		literals.add(encodeURIComponent(raw))
		const formVal = new URLSearchParams([['x', raw]]).toString().slice(2)
		if (formVal.length >= 6) literals.add(formVal)
	}
	let msg = err.message
	for (const secret of Array.from(literals).sort((a, b) => b.length - a.length)) {
		msg = msg.replaceAll(secret, '[REDACTED]')
	}
	err.message = msg
	return err
}

async function registerOAuthClient (registrationEndpoint, { clientName = APP_NAME, redirectUri, timeoutMs = DEFAULT_TIMEOUT_MS, maxFileSizeMb = DEFAULT_MAX_FILE_SIZE_MB, userAgent } = {}) {
	const targetUrl = validateOptionalEndpoint(registrationEndpoint, 'registration_endpoint')
	const data = await executeBufferedUpstream({
		credentials: null,
		url: targetUrl,
		method: 'POST',
		body: {
			client_name: clientName,
			redirect_uris: [redirectUri],
			grant_types: ['authorization_code', 'refresh_token'],
			response_types: ['code'],
			token_endpoint_auth_method: 'none'
		},
		baseHeaders: {
			accept: 'application/json',
			'user-agent': parseUserAgent(userAgent)
		},
		timeoutMs,
		maxFileSizeMb
	})
	if (!data || typeof data !== 'object' || typeof data.client_id !== 'string' || !data.client_id.trim()) {
		throw httpError(502, 'Dynamic client registration response missing client_id')
	}
	return {
		clientId: data.client_id.trim(),
		clientSecret: typeof data.client_secret === 'string' && data.client_secret.trim() ? data.client_secret.trim() : null
	}
}

async function exchangeMcpOAuthCode ({ tokenEndpoint, code, redirectUri, codeVerifier, clientId, clientSecret = null, resource = null, timeoutMs = DEFAULT_TIMEOUT_MS, maxFileSizeMb = DEFAULT_MAX_FILE_SIZE_MB, userAgent }) {
	const targetUrl = validateOptionalEndpoint(tokenEndpoint, 'token_endpoint')
	const form = {
		grant_type: 'authorization_code',
		code,
		redirect_uri: redirectUri,
		code_verifier: codeVerifier,
		...(!clientSecret && clientId ? { client_id: clientId } : {}),
		...(resource ? { resource } : {})
	}
	let data
	try {
		data = await executeBufferedUpstream({
			credentials: buildOauthTokenCredentials(clientId, clientSecret),
			url: targetUrl,
			method: 'POST',
			body: form,
			baseHeaders: {
				'content-type': 'application/x-www-form-urlencoded',
				accept: 'application/json',
				'user-agent': parseUserAgent(userAgent)
			},
			timeoutMs,
			maxFileSizeMb
		})
	} catch (err) {
		throw redactOauthError(err, [clientSecret, code, codeVerifier])
	}
	if (!data || typeof data !== 'object' || typeof data.access_token !== 'string' || !data.access_token.trim()) {
		throw httpError(502, 'OAuth token response missing access_token')
	}
	return data
}

async function refreshMcpOAuthToken ({ tokenEndpoint, refreshToken, clientId, clientSecret = null, resource = null, timeoutMs = DEFAULT_TIMEOUT_MS, maxFileSizeMb = DEFAULT_MAX_FILE_SIZE_MB, userAgent }) {
	const targetUrl = validateOptionalEndpoint(tokenEndpoint, 'token_endpoint')
	const form = {
		grant_type: 'refresh_token',
		refresh_token: refreshToken,
		...(!clientSecret && clientId ? { client_id: clientId } : {}),
		...(resource ? { resource } : {})
	}
	let data
	try {
		data = await executeBufferedUpstream({
			credentials: buildOauthTokenCredentials(clientId, clientSecret),
			url: targetUrl,
			method: 'POST',
			body: form,
			baseHeaders: {
				'content-type': 'application/x-www-form-urlencoded',
				accept: 'application/json',
				'user-agent': parseUserAgent(userAgent)
			},
			timeoutMs,
			maxFileSizeMb
		})
	} catch (err) {
		throw redactOauthError(err, [clientSecret, refreshToken])
	}
	if (!data || typeof data !== 'object' || typeof data.access_token !== 'string' || !data.access_token.trim()) {
		throw httpError(502, 'OAuth refresh response missing access_token')
	}
	return data
}

async function revokeMcpOAuthToken ({ revocationEndpoint, token, clientId = null, clientSecret = null, timeoutMs = DEFAULT_TIMEOUT_MS, maxFileSizeMb = DEFAULT_MAX_FILE_SIZE_MB, userAgent }) {
	if (!revocationEndpoint || !token) return false
	const targetUrl = validateOptionalEndpoint(revocationEndpoint, 'revocation_endpoint')
	const form = {
		token,
		...(!clientSecret && clientId ? { client_id: clientId } : {})
	}
	try {
		await executeBufferedUpstream({
			credentials: buildOauthTokenCredentials(clientId, clientSecret),
			url: targetUrl,
			method: 'POST',
			body: form,
			baseHeaders: {
				'content-type': 'application/x-www-form-urlencoded',
				accept: 'application/json',
				'user-agent': parseUserAgent(userAgent)
			},
			timeoutMs,
			maxFileSizeMb
		})
	} catch (err) {
		throw redactOauthError(err, [clientSecret, token])
	}
	return true
}

function needsMcpSessionInit (status, message) {
	if (status === 400 || status === 404 || status === 406) {
		return /session|initialize|mcp-session-id/i.test(String(message || ''))
	}
	return false
}

async function sendMcpJsonRpc ({ url, credentials, id, method, params, sessionId = null, timeoutMs, maxFileSizeMb, userAgent, traceHeaders, onResponse, onSameOriginRedirect, notification = false }) {
	const parsed = normalizeOriginUrl(url)
	const { authHeaders, queryEntries } = toAuthEntries(credentials)
	const payload = notification
		? { jsonrpc: '2.0', method, ...(params !== undefined && { params }) }
		: { jsonrpc: '2.0', id, method, params: params ?? {} }
	const body = Buffer.from(JSON.stringify(payload), 'utf8')
	const baseHeaders = {
		'content-type': 'application/json',
		accept: 'application/json, text/event-stream',
		'content-length': String(body.byteLength),
		'user-agent': parseUserAgent(userAgent),
		...(sessionId ? { 'mcp-session-id': sessionId } : {})
	}
	let authOrigin = parsed.origin
	let curUrl = parsed.toString()
	let res
	for (let hop = 0; ; hop++) {
		const hopUrl = new URL(curUrl)
		const hopReq = hopUrl.origin === authOrigin
			? attachAuth(hopUrl, baseHeaders, authHeaders, queryEntries)
			: { url: curUrl, headers: { ...baseHeaders } }
		res = await sendUpstreamHop(hopReq.url, {
			method: 'POST',
			headers: hopReq.headers,
			body,
			timeoutMs
		})
		const location = PRESERVE_POST_REDIRECT_STATUSES.has(res.statusCode) ? res.headers?.location : null
		if (!location) break
		res.destroy()
		const nextParsed = resolveRedirectTarget(location, curUrl, hop, queryEntries)
		curUrl = nextParsed.toString()
		if (nextParsed.origin !== authOrigin) {
			authOrigin = null
		} else if (onSameOriginRedirect) {
			onSameOriginRedirect({ url: curUrl, method: 'POST', hasBody: true })
		}
	}
	const status = res.statusCode || 502
	const returnedSessionId = res.headers?.['mcp-session-id'] ? String(res.headers['mcp-session-id']) : null
	if (onResponse) {
		onResponse({ status, headers: res.headers, requestId: extractRequestId(res.headers, traceHeaders) })
	}
	if (notification && (status === 202 || status === 204 || (status >= 200 && status < 300))) {
		drainSilently(res)
		return { sessionId: returnedSessionId, result: null }
	}
	const rawContentType = res.headers?.['content-type'] || ''
	const mime = parseMimeType(rawContentType)
	const maxBytes = maxFileSizeMb * 1024 * 1024
	if (status < 200 || status >= 300) {
		const buf = await readResponseBody(res, maxBytes)
		const msg = redactCredentialText(buf.toString('utf8') || `HTTP ${status}`, credentials)
		throw httpError(status, msg, { upstream: true })
	}
	let rpc
	if (mime === 'text/event-stream') {
		rpc = await readSseJsonRpc(res, id, maxBytes)
		if (!rpc) {
			throw httpError(502, 'Upstream MCP SSE response did not contain a matching JSON-RPC message', { upstream: true })
		}
	} else if (!mime || isJsonMime(mime) || isTextBodyMime(mime)) {
		const buf = await readResponseBody(res, maxBytes)
		const rawText = buf.toString('utf8')
		try {
			rpc = rawText ? JSON.parse(rawText) : null
		} catch {
			throw httpError(502, 'Upstream MCP server returned invalid JSON', { upstream: true })
		}
	} else {
		res.destroy()
		throw httpError(502, `Unexpected upstream MCP content-type: ${mime}`, { upstream: true })
	}
	if (!rpc || typeof rpc !== 'object' || Array.isArray(rpc)) {
		throw httpError(502, 'Upstream MCP server returned an empty or invalid response', { upstream: true })
	}
	if (rpc.error) {
		const errMsg = redactCredentialText(rpc.error.message || `MCP RPC error ${rpc.error.code}`, credentials)
		const err = httpError(502, errMsg, { upstream: true })
		err.rpcCode = rpc.error.code
		throw err
	}
	if (!Object.hasOwn(rpc, 'result')) {
		throw httpError(502, 'Upstream MCP server returned a JSON-RPC response missing result and error', { upstream: true })
	}
	return { sessionId: returnedSessionId, result: rpc.result }
}

async function closeMcpSession ({ url, credentials, sessionId, timeoutMs, userAgent }) {
	if (!sessionId) return
	try {
		const parsed = normalizeOriginUrl(url)
		const { authHeaders, queryEntries } = toAuthEntries(credentials)
		const hopReq = attachAuth(parsed, {
			'mcp-session-id': sessionId,
			'user-agent': parseUserAgent(userAgent)
		}, authHeaders, queryEntries)
		const res = await sendUpstreamHop(hopReq.url, {
			method: 'DELETE',
			headers: hopReq.headers,
			timeoutMs: Math.min(timeoutMs, 5000)
		})
		drainSilently(res)
	} catch {}
}

async function callUpstreamMcp ({
	url,
	credentials = null,
	method,
	params = {},
	timeoutMs = DEFAULT_TIMEOUT_MS,
	maxFileSizeMb = DEFAULT_MAX_FILE_SIZE_MB,
	userAgent,
	traceHeaders,
	onResponse,
	onSameOriginRedirect
}) {
	const baseOpts = { url, credentials, timeoutMs, maxFileSizeMb, userAgent, traceHeaders, onSameOriginRedirect }
	try {
		const direct = await sendMcpJsonRpc({ ...baseOpts, id: 1, method, params, onResponse })
		return direct.result
	} catch (err) {
		if (!needsMcpSessionInit(err.status, err.message)) {
			throw err
		}
	}
	const initRes = await sendMcpJsonRpc({
		...baseOpts,
		id: 1,
		method: 'initialize',
		params: {
			protocolVersion: MCP_PROTOCOL_VERSION,
			capabilities: {},
			clientInfo: { name: APP_NAME, version: APP_VERSION }
		}
	})
	const sessionId = initRes.sessionId
	try {
		await sendMcpJsonRpc({
			...baseOpts,
			method: 'notifications/initialized',
			params: {},
			sessionId,
			notification: true
		}).catch(() => {})
		const callRes = await sendMcpJsonRpc({
			...baseOpts,
			id: 2,
			method,
			params,
			sessionId,
			onResponse
		})
		return callRes.result
	} finally {
		await closeMcpSession({ url, credentials, sessionId, timeoutMs, userAgent })
	}
}
