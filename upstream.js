import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import { Transform, Writable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import zlib from 'node:zlib'
import { blockedHostError, isAllowedUpstreamHost, isAllowedUpstreamProtocol, lookupUpstreamHost, stripTrailingDot, validateBaseUrl } from './net.js'
import { DEFAULT_TRACE_HEADERS } from './providers/index.js'
import { HOP_BY_HOP_HEADERS, httpError, isJsonMime, parseMimeType, serializeFormBody, streamAbortError } from './util.js'

export {
	BODILESS_STATUSES,
	STRIPPED_RESPONSE_HEADERS,
	reqMethodAllowsBody,
	drainSilently,
	normalizeUpstreamError,
	parseContentCodings,
	isTextBodyMime,
	isFormContentType,
	readResponseBody,
	buildDecompressTransforms,
	fileTooLargeError,
	sanitizeCallerHeaders,
	extractRequestId,
	resolveRedirectTarget,
	stripLocationAuth,
	toAuthEntries,
	attachAuth,
	redactCredentialText,
	sendUpstreamHop,
	executeBufferedUpstream
}

const MAX_REDIRECT_HOPS = 5
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308])
const BODILESS_STATUSES = new Set([204, 205, 304])
const SUPPORTED_ENCODINGS = 'gzip, br, zstd'

const STRIPPED_REQUEST_HEADERS = new Set([
	...HOP_BY_HOP_HEADERS,
	'content-length',
	'host',
	'authorization',
	'proxy-authorization',
	'cookie'
])

const STRIPPED_RESPONSE_HEADERS = new Set([
	...HOP_BY_HOP_HEADERS,
	'set-cookie',
	'content-security-policy',
	'x-content-type-options',
	'access-control-allow-origin',
	'access-control-allow-methods',
	'access-control-allow-headers',
	'access-control-expose-headers',
	'access-control-allow-credentials'
])

function reqMethodAllowsBody (method) {
	return method !== 'GET' && method !== 'HEAD'
}

function drainSilently (stream) {
	stream.on('error', () => {})
	stream.resume()
}

function fileTooLargeError (totalBytes, maxBytes) {
	const sizeMb = (totalBytes / (1024 * 1024)).toFixed(1)
	const limitMb = (maxBytes / (1024 * 1024)).toFixed(0)
	return httpError(413, `File too large: size (${sizeMb} MB) exceeds server limit of ${limitMb} MB. Consider exporting specific sheets, ranges, or text sections instead.`)
}

function timeoutError (timeoutMs) {
	return httpError(504, `Upstream request timed out after ${timeoutMs}ms of inactivity`)
}

function normalizeUpstreamError (err) {
	if (err && typeof err === 'object' && !err.status) {
		err.status = 502
	}
	return err
}

function createDecompressor (encoding) {
	if (encoding === 'gzip' || encoding === 'x-gzip' || encoding === 'deflate') return zlib.createUnzip()
	if (encoding === 'br') return zlib.createBrotliDecompress()
	if (encoding === 'zstd') return zlib.createZstdDecompress()
	return null
}

function createDecompressTransform (encoding) {
	let decoder = null
	return new Transform({
		transform (chunk, _enc, cb) {
			if (chunk.byteLength === 0) {
				cb()
				return
			}
			if (!decoder) {
				decoder = createDecompressor(encoding)
				decoder.on('data', out => this.push(out))
				decoder.on('error', err => this.destroy(normalizeUpstreamError(err)))
			}
			if (!decoder.write(chunk)) {
				decoder.once('drain', cb)
			} else {
				cb()
			}
		},
		flush (cb) {
			if (!decoder) {
				cb()
				return
			}
			decoder.once('end', cb)
			decoder.end()
		},
		destroy (err, cb) {
			decoder?.destroy()
			cb(err)
		}
	})
}

function parseContentCodings (headers) {
	const rawEncoding = headers?.['content-encoding']
	return (Array.isArray(rawEncoding) ? rawEncoding.join(',') : typeof rawEncoding === 'string' ? rawEncoding : '')
		.split(',')
		.map(s => s.trim().toLowerCase())
		.filter(s => s && s !== 'identity')
}

function isTextBodyMime (contentType) {
	return contentType.startsWith('text/') ||
		contentType === 'application/xml' ||
		contentType.endsWith('+xml') ||
		contentType === 'application/x-www-form-urlencoded'
}

function isFormContentType (contentType) {
	return parseMimeType(contentType) === 'application/x-www-form-urlencoded'
}

function buildDecompressTransforms (source) {
	const codings = parseContentCodings(source.headers)
	for (const coding of codings) {
		if (!createDecompressor(coding)) {
			source.destroy()
			throw httpError(502, `Unsupported upstream Content-Encoding: ${coding}`)
		}
	}
	return codings.reverse().map(c => createDecompressTransform(c))
}

async function readResponseBody (source, maxBytes) {
	if (!source) return Buffer.alloc(0)
	const transforms = buildDecompressTransforms(source)
	const chunks = []
	let totalBytes = 0
	const collector = new Writable({
		write (chunk, _enc, cb) {
			const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
			totalBytes += buf.byteLength
			if (totalBytes > maxBytes) {
				cb(fileTooLargeError(totalBytes, maxBytes))
				return
			}
			chunks.push(buf)
			cb()
		}
	})
	try {
		await pipeline(source, ...transforms, collector)
	} catch (err) {
		throw normalizeUpstreamError(err)
	}
	return Buffer.concat(chunks)
}

function sanitizeCallerHeaders (headers, extraStrip = null) {
	const clean = Object.create(null)
	if (!headers || typeof headers !== 'object' || Array.isArray(headers)) return clean
	for (const [k, v] of Object.entries(headers)) {
		if (v === undefined || v === null) continue
		const lower = k.toLowerCase()
		if (STRIPPED_REQUEST_HEADERS.has(lower) || extraStrip?.has(lower)) continue
		const val = Array.isArray(v) ? v.join(', ') : String(v)
		try {
			http.validateHeaderName(lower)
			http.validateHeaderValue(lower, val)
		} catch (err) {
			err.status = 400
			throw err
		}
		clean[lower] = val
	}
	return clean
}

function stripQueryAuth (parsed, queryEntries) {
	if (queryEntries.length === 0) return false
	const secretKeysLower = new Set(queryEntries.map(([k]) => k.toLowerCase()))
	let removed = false
	for (const existingKey of Array.from(parsed.searchParams.keys())) {
		if (secretKeysLower.has(existingKey.toLowerCase())) {
			parsed.searchParams.delete(existingKey)
			removed = true
		}
	}
	return removed
}

function stripLocationAuth (rawLocation, baseUrl, queryEntries) {
	if (queryEntries.length === 0) return rawLocation
	let parsed
	try {
		parsed = new URL(rawLocation, baseUrl)
	} catch {
		throw httpError(502, 'Invalid upstream redirect Location')
	}
	if (!stripQueryAuth(parsed, queryEntries)) return rawLocation
	const trimmed = rawLocation.trim()
	if (/^[a-zA-Z][a-zA-Z\d+.-]*:/.test(trimmed)) return parsed.toString()
	if (trimmed.startsWith('//')) return `//${parsed.host}${parsed.pathname}${parsed.search}${parsed.hash}`
	return `${parsed.pathname}${parsed.search}${parsed.hash}`
}

function toAuthEntries (credentials) {
	const authHeaders = credentials?.headers && typeof credentials.headers === 'object'
		? Object.entries(credentials.headers).map(([k, v]) => [k.toLowerCase(), String(v)])
		: []
	const queryEntries = credentials?.query && typeof credentials.query === 'object'
		? Object.entries(credentials.query).map(([k, v]) => [k, String(v)])
		: []
	return { authHeaders, queryEntries }
}

function attachAuth (hopUrl, baseHeaders, authHeaders, queryEntries) {
	const hopHeaders = Object.assign(Object.create(null), baseHeaders)
	for (const [k, v] of authHeaders) {
		hopHeaders[k] = v
	}
	if (queryEntries.length === 0) {
		return { url: hopUrl.toString(), headers: hopHeaders }
	}
	stripQueryAuth(hopUrl, queryEntries)
	for (const [k, v] of queryEntries) {
		hopUrl.searchParams.append(k, v)
	}
	return { url: hopUrl.toString(), headers: hopHeaders }
}

function escapeRegex (str) {
	return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function addCookieSecrets (literalSecrets, headerVal) {
	for (const part of headerVal.split(';')) {
		const pair = part.trim()
		if (pair.length >= 6) literalSecrets.add(pair)
		const eq = pair.indexOf('=')
		if (eq === -1) continue
		const val = pair.slice(eq + 1).trim()
		const candidates = [val]
		if (val.length >= 2 && val.startsWith('"') && val.endsWith('"')) {
			candidates.push(val.slice(1, -1))
		}
		for (const candidate of candidates) {
			if (candidate.length >= 6) literalSecrets.add(candidate)
			const encoded = encodeURIComponent(candidate)
			if (encoded.length >= 6) literalSecrets.add(encoded)
			if (candidate.includes('%')) {
				try {
					const decoded = decodeURIComponent(candidate)
					if (decoded.length >= 6) literalSecrets.add(decoded)
				} catch {}
			}
		}
	}
}

function redactCredentialText (text, credentials) {
	if (typeof text !== 'string' || !text || !credentials) return text
	let scrubbed = text
	const { authHeaders, queryEntries } = toAuthEntries(credentials)
	const literalSecrets = new Set()
	for (const [k, v] of queryEntries) {
		for (const keyForm of new Set([k, encodeURIComponent(k)])) {
			if (!keyForm) continue
			scrubbed = scrubbed.replace(new RegExp(`([?&]${escapeRegex(keyForm)}=)[^&\\s"'<>\\\\)]+`, 'g'), '$1[REDACTED]')
		}
		if (v.length >= 6) {
			literalSecrets.add(v)
			literalSecrets.add(encodeURIComponent(v))
			const formVal = new URLSearchParams([[k, v]]).toString().split('=')[1]
			if (formVal && formVal.length >= 6) literalSecrets.add(formVal)
		}
	}
	for (const [k, v] of authHeaders) {
		if (v.length >= 6) literalSecrets.add(v)
		if (k === 'cookie') {
			addCookieSecrets(literalSecrets, v)
		} else {
			const stripped = v.replace(/^(?:Bearer|Basic)\s+/i, '')
			if (stripped.length >= 6) literalSecrets.add(stripped)
		}
	}
	for (const secret of Array.from(literalSecrets).sort((a, b) => b.length - a.length)) {
		scrubbed = scrubbed.replaceAll(secret, '[REDACTED]')
	}
	return scrubbed
}

function extractRequestId (headers, traceHeaders = DEFAULT_TRACE_HEADERS) {
	if (!headers || typeof headers !== 'object') return null
	const getter = typeof headers.get === 'function' ? name => headers.get(name) : name => headers[name]
	for (const name of traceHeaders) {
		const raw = getter(name)
		if (raw === undefined || raw === null) continue
		const val = (Array.isArray(raw) ? raw[0] : String(raw)).replace(/[\x00-\x1f\x7f]+/g, ' ').trim()
		if (val) return val
	}
	return null
}

function sendUpstreamHop (targetUrl, { method, headers, body, bodyStream, timeoutMs }) {
	const abortErr = streamAbortError(bodyStream, 'Client upload aborted')
	if (abortErr) return Promise.reject(abortErr)
	const parsed = new URL(targetUrl)
	if (!isAllowedUpstreamProtocol(parsed)) {
		return Promise.reject(httpError(400, `Unsupported upstream protocol: ${parsed.protocol}`))
	}
	if (!isAllowedUpstreamHost(parsed.hostname)) {
		return Promise.reject(blockedHostError(parsed.hostname))
	}
	const isHttps = parsed.protocol === 'https:'
	const transport = isHttps ? https : http
	const cleanHost = stripTrailingDot(parsed.hostname)
	const servername = isHttps && cleanHost && !net.isIP(cleanHost) ? cleanHost : undefined
	return new Promise((resolve, reject) => {
		let settled = false
		const fail = err => {
			if (settled) return
			settled = true
			reject(normalizeUpstreamError(err))
		}
		let req
		try {
			req = transport.request(parsed, {
				method,
				headers,
				lookup: lookupUpstreamHost,
				...(servername && { servername })
			}, res => {
				settled = true
				req.setTimeout(0)
				res.setTimeout(timeoutMs, () => res.destroy(timeoutError(timeoutMs)))
				resolve(res)
			})
		} catch (err) {
			fail(err)
			return
		}
		req.setTimeout(timeoutMs, () => req.destroy(timeoutError(timeoutMs)))
		req.on('upgrade', (_res, socket) => {
			socket.destroy()
			fail(new Error('Upstream protocol upgrade is not supported'))
		})
		req.on('connect', (_res, socket) => {
			socket.destroy()
			fail(new Error('Upstream CONNECT tunnel is not supported'))
		})
		req.on('error', fail)
		req.on('close', () => {
			if (!settled) fail(new Error('Upstream connection closed before response'))
		})
		if (bodyStream) {
			const onStreamErr = err => {
				if (err && typeof err === 'object' && !err.status) err.status = 400
				req.destroy(err)
			}
			const onStreamClose = () => {
				if (!bodyStream.readableEnded) {
					req.destroy(httpError(400, 'Client upload aborted'))
				}
			}
			bodyStream.on('error', onStreamErr)
			bodyStream.on('close', onStreamClose)
			req.on('close', () => {
				bodyStream.off('error', onStreamErr)
				bodyStream.off('close', onStreamClose)
				bodyStream.unpipe(req)
				if (!bodyStream.readableEnded) bodyStream.pause()
			})
			bodyStream.pipe(req)
			return
		}
		if (body !== undefined) req.write(body)
		req.end()
	})
}

function resolveRedirectTarget (location, curUrl, hop, queryEntries = []) {
	if (hop >= MAX_REDIRECT_HOPS) {
		throw httpError(502, `Too many upstream redirects (exceeded ${MAX_REDIRECT_HOPS})`)
	}
	let nextParsed
	try {
		nextParsed = new URL(location, curUrl)
	} catch {
		throw httpError(502, 'Invalid upstream redirect Location')
	}
	if (nextParsed.username || nextParsed.password || !validateBaseUrl(nextParsed.origin)) {
		throw httpError(403, `Blocked unsafe upstream redirect target: ${nextParsed.origin}`)
	}
	if (queryEntries.length > 0) {
		stripQueryAuth(nextParsed, queryEntries)
	}
	return nextParsed
}

async function executeBufferedUpstream ({ credentials, url, method, body, baseHeaders, timeoutMs, maxFileSizeMb = 10, onResponse, onSameOriginRedirect }) {
	baseHeaders['accept-encoding'] = SUPPORTED_ENCODINGS
	let curMethod = method
	const allowsBody = reqMethodAllowsBody(curMethod)
	let reqBody
	if (allowsBody && body !== undefined && body !== null) {
		if (ArrayBuffer.isView(body)) {
			if (body.byteLength > 0) {
				reqBody = Buffer.from(body.buffer, body.byteOffset, body.byteLength)
			}
		} else if (typeof body === 'object') {
			if (isFormContentType(baseHeaders['content-type'])) {
				reqBody = Buffer.from(serializeFormBody(body), 'utf8')
			} else {
				baseHeaders['content-type'] ||= 'application/json'
				reqBody = Buffer.from(JSON.stringify(body), 'utf8')
			}
		} else {
			const str = String(body)
			if (str.length > 0) {
				reqBody = Buffer.from(str, 'utf8')
			}
		}
	}
	const { authHeaders, queryEntries } = toAuthEntries(credentials)
	let authOrigin = new URL(url).origin
	let curUrl = url
	let curBody = reqBody
	let res
	for (let hop = 0; ; hop++) {
		const hopUrl = new URL(curUrl)
		const hopReq = hopUrl.origin === authOrigin
			? attachAuth(hopUrl, baseHeaders, authHeaders, queryEntries)
			: { url: curUrl, headers: { ...baseHeaders } }
		if (curBody !== undefined) {
			hopReq.headers['content-length'] = String(curBody.byteLength)
		} else {
			delete hopReq.headers['content-length']
		}
		res = await sendUpstreamHop(hopReq.url, {
			method: curMethod,
			headers: hopReq.headers,
			body: curBody,
			timeoutMs
		})
		const location = REDIRECT_STATUSES.has(res.statusCode) ? res.headers.location : null
		if (!location) break
		res.destroy()
		const nextParsed = resolveRedirectTarget(location, curUrl, hop, queryEntries)
		if ((res.statusCode === 303 && curMethod !== 'HEAD') || ((res.statusCode === 301 || res.statusCode === 302) && curMethod === 'POST')) {
			curMethod = 'GET'
			curBody = undefined
			delete baseHeaders['content-type']
		}
		curUrl = nextParsed.toString()
		if (nextParsed.origin !== authOrigin) {
			authOrigin = null
		} else if (onSameOriginRedirect) {
			onSameOriginRedirect({ url: curUrl, method: curMethod, hasBody: curBody !== undefined })
		}
	}
	const status = res.statusCode || 502
	if (onResponse) onResponse({ status, headers: res.headers })
	const maxFileSizeBytes = maxFileSizeMb * 1024 * 1024
	const contentLength = res.headers['content-length']
	const skipBody = curMethod === 'HEAD' || BODILESS_STATUSES.has(status)
	if (!skipBody && contentLength && Number(contentLength) > maxFileSizeBytes) {
		res.destroy()
		throw fileTooLargeError(Number(contentLength), maxFileSizeBytes)
	}
	const rawContentType = res.headers['content-type'] || ''
	const buf = skipBody ? (drainSilently(res), Buffer.alloc(0)) : await readResponseBody(res, maxFileSizeBytes)
	const contentType = parseMimeType(rawContentType)
	const charsetMatch = rawContentType.match(/charset=([^;]+)/i)
	const charset = charsetMatch ? charsetMatch[1].trim().replace(/^["']|["']$/g, '') : undefined
	let result
	if (isJsonMime(contentType)) {
		const str = buf.toString('utf8')
		try {
			result = str ? JSON.parse(str) : {}
		} catch {
			result = str
		}
	} else if (isTextBodyMime(contentType)) {
		try {
			result = new TextDecoder(charset || 'utf-8').decode(buf)
		} catch {
			result = buf.toString('utf8')
		}
	} else {
		result = { binary: true, mimeType: contentType, ...(charset && { charset }), data: buf.toString('base64') }
	}
	if (status < 200 || status >= 300) {
		const msg = result?.binary ? `Binary error response (${contentType})`
			: typeof result === 'object' ? JSON.stringify(result)
			: result
		throw httpError(status, redactCredentialText(msg, credentials), { upstream: true })
	}
	return result
}
