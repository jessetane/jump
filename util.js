import fs from 'node:fs'

export {
	APP_NAME,
	APP_VERSION,
	APP_DESCRIPTION,
	CAPABILITIES,
	HOP_BY_HOP_HEADERS,
	getRawBody,
	getBody,
	parseMimeType,
	isJsonMime,
	parseJsonObject,
	searchParamsToObject,
	positiveNumberEnv,
	parseBoolean,
	getUserAgent,
	serializeFormBody,
	escapeHtml,
	sendJson,
	sendText,
	sendHtml,
	redirect,
	parseAccountSpec,
	isPlainObject,
	httpError,
	assertKeys,
	tightenFileMode,
	requireBoolean,
	hasCapability,
	parseCapabilities,
	optionalString,
	requireNonEmptyString,
	streamAbortError
}

const { name: APP_NAME, version: APP_VERSION, description: APP_DESCRIPTION } = JSON.parse(fs.readFileSync(new URL('./package.json', import.meta.url), 'utf8'))

const CAPABILITIES = ['audit', 'admin']

const HOP_BY_HOP_HEADERS = [
	'connection',
	'keep-alive',
	'transfer-encoding',
	'te',
	'trailer',
	'upgrade'
]

function serializeFormBody (body) {
	const params = new URLSearchParams()
	for (const [k, v] of Object.entries(body)) {
		if (v === undefined || v === null) continue
		if (Array.isArray(v)) {
			for (const item of v) {
				if (item !== undefined && item !== null) {
					params.append(k, typeof item === 'object' ? JSON.stringify(item) : String(item))
				}
			}
		} else {
			params.append(k, typeof v === 'object' ? JSON.stringify(v) : String(v))
		}
	}
	return params.toString()
}

function isPlainObject (val) {
	if (!val || typeof val !== 'object' || Array.isArray(val) || ArrayBuffer.isView(val)) return false
	const proto = Object.getPrototypeOf(val)
	return proto === Object.prototype || proto === null
}

function httpError (status, message, props) {
	return Object.assign(new Error(message), { status, ...props })
}

function assertKeys (opts, allowed) {
	if (opts === undefined) return
	if (!isPlainObject(opts)) {
		throw httpError(400, 'Options must be a JSON object')
	}
	for (const key of Object.keys(opts)) {
		if (opts[key] !== undefined && !allowed.includes(key)) {
			throw httpError(400, `Unknown parameter "${key}"`)
		}
	}
}

function tightenFileMode (filePath) {
	if (fs.existsSync(filePath) && (fs.statSync(filePath).mode & 0o077) !== 0) {
		fs.chmodSync(filePath, 0o600)
	}
}

function requireBoolean (val, name, defaultValue = undefined) {
	if (val === undefined) return defaultValue
	if (typeof val === 'boolean') return val
	if (val === 1) return true
	if (val === 0) return false
	if (typeof val === 'string') {
		const lower = val.trim().toLowerCase()
		if (lower === 'true' || lower === '1') return true
		if (lower === 'false' || lower === '0') return false
	}
	throw httpError(400, `${name} must be a boolean`)
}

function hasCapability (session, cap) {
	const caps = session?.capabilities
	if (!Array.isArray(caps)) return false
	return caps.includes('admin') || caps.includes(cap)
}

function parseCapabilities (val, defaultValue = undefined) {
	if (val === undefined) return defaultValue
	if (val === null) return []
	if (!Array.isArray(val)) {
		throw httpError(400, 'capabilities must be an array of strings')
	}
	const out = []
	for (const entry of val) {
		if (typeof entry !== 'string') {
			throw httpError(400, 'capabilities entries must be strings')
		}
		const clean = entry.trim()
		if (!CAPABILITIES.includes(clean)) {
			throw httpError(400, `Unknown capability: ${clean}`)
		}
		if (!out.includes(clean)) out.push(clean)
	}
	return out
}

function optionalString (val, label) {
	if (val === undefined || val === null) return null
	if (typeof val !== 'string') {
		throw httpError(400, `${label} must be a string`)
	}
	return val.trim() || null
}

function requireNonEmptyString (val, label) {
	if (typeof val !== 'string' || !val.trim()) {
		throw httpError(400, `${label} must be a non-empty string`)
	}
	return val.trim()
}

function parseAccountSpec (rawAccount, rawProvider = null) {
	const hasAccount = rawAccount !== undefined && rawAccount !== null && String(rawAccount).trim() !== ''
	const hasProvider = rawProvider !== undefined && rawProvider !== null && String(rawProvider).trim() !== ''
	let cleanProvider = hasProvider ? String(rawProvider).trim().toLowerCase() : null
	if (cleanProvider && cleanProvider.includes(':')) {
		throw httpError(400, `Invalid provider identifier: ${rawProvider}`)
	}
	if (!hasAccount) {
		return { account: null, provider: cleanProvider }
	}
	if (typeof rawAccount !== 'string') {
		throw httpError(400, 'Account identifier must be a string')
	}
	const trimmed = rawAccount.trim().toLowerCase()
	if (!trimmed.includes(':')) {
		return { account: trimmed, provider: cleanProvider }
	}
	const parts = trimmed.split(':')
	if (parts.length !== 2 || !parts[0].trim() || !parts[1].trim() || /\s/.test(parts[0]) || /\s/.test(parts[1])) {
		throw httpError(400, `Malformed account identifier "${rawAccount}"; expected "provider:account"`)
	}
	const prefixProvider = parts[0]
	const cleanAccount = parts[1]
	if (cleanProvider && cleanProvider !== prefixProvider) {
		throw httpError(400, `Conflicting provider "${cleanProvider}" and account prefix "${prefixProvider}:${cleanAccount}"`)
	}
	return { account: cleanAccount, provider: prefixProvider }
}

function sendJson (res, data, status = 200, headers = null) {
	res.statusCode = status
	if (headers) {
		for (const [k, v] of Object.entries(headers)) {
			res.setHeader(k, v)
		}
	}
	res.setHeader('content-type', 'application/json; charset=utf-8')
	res.end(typeof data === 'string' ? data : JSON.stringify(data, null, '\t'))
}

function sendText (res, text, status = 200) {
	res.statusCode = status
	res.setHeader('content-type', 'text/plain; charset=utf-8')
	res.end(text)
}

function sendHtml (res, html, status = 200) {
	res.statusCode = status
	res.setHeader('content-type', 'text/html; charset=utf-8')
	res.setHeader('cache-control', 'no-store')
	res.setHeader('content-security-policy', "frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
	res.setHeader('referrer-policy', 'same-origin')
	res.setHeader('x-frame-options', 'DENY')
	res.end(html)
}

function redirect (res, location, status = 302) {
	res.statusCode = status
	res.setHeader('location', location)
	res.end()
}

function positiveNumberEnv (name, fallback) {
	const raw = process.env[name]
	if (raw === undefined || String(raw).trim() === '') return fallback
	const n = Number(raw)
	if (!Number.isFinite(n) || n <= 0) {
		throw new Error(`Invalid ${name}: ${raw}`)
	}
	return n
}

function parseBoolean (raw, name, fallback = false) {
	if (raw === undefined || raw === null || String(raw).trim() === '') return fallback
	const lower = String(raw).trim().toLowerCase()
	if (lower === 'true' || lower === '1') return true
	if (lower === 'false' || lower === '0') return false
	throw new Error(`Invalid ${name}: ${raw}`)
}

function getUserAgent () {
	const raw = process.env.USER_AGENT
	if (raw === undefined || String(raw).trim() === '') return APP_NAME
	const trimmed = String(raw).trim()
	if (/[\r\n\0]/.test(trimmed)) {
		throw new Error('USER_AGENT must be a single-line string')
	}
	return trimmed
}

function streamAbortError (stream, closedMsg) {
	if (stream?.errored) {
		const err = stream.errored
		if (typeof err === 'object' && !err.status) err.status = 400
		return err
	}
	if (stream?.destroyed && !stream.readableEnded) {
		return httpError(400, closedMsg)
	}
	return null
}

function getRawBody (req, maxBytes = 1024 * 1024) {
	const abortErr = streamAbortError(req, 'Request stream closed prematurely')
	if (abortErr) return Promise.reject(abortErr)
	return new Promise((resolve, reject) => {
		let size = 0
		let settled = false
		const buffers = []
		const fail = err => {
			if (settled) return
			settled = true
			reject(err)
		}
		req.on('data', chunk => {
			if (settled) return
			size += chunk.length
			if (size > maxBytes) {
				req.pause()
				fail(httpError(413, 'Payload Too Large'))
				return
			}
			buffers.push(chunk)
		})
		req.on('error', fail)
		req.on('end', () => {
			if (settled) return
			settled = true
			resolve(Buffer.concat(buffers))
		})
		req.on('close', () => {
			if (!settled && !req.readableEnded) {
				fail(httpError(400, 'Request stream closed prematurely'))
			}
		})
	})
}

async function getBody (req, maxBytes = 1024 * 1024) {
	return (await getRawBody(req, maxBytes)).toString('utf8')
}

function parseMimeType (contentType) {
	return typeof contentType === 'string' ? contentType.split(';')[0].trim().toLowerCase() : ''
}

function isJsonMime (contentType) {
	const mime = parseMimeType(contentType)
	return mime === 'application/json' || mime.endsWith('+json')
}

function searchParamsToObject (searchParams) {
	const out = Object.create(null)
	for (const [k, v] of searchParams.entries()) {
		out[k] = v
	}
	return out
}

function escapeHtml (str) {
	return String(str || '')
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;')
}

function parseJsonObject (rawBody, { objectError = 'JSON body must be an object' } = {}) {
	if (!rawBody || !rawBody.trim()) return {}
	let parsed
	try {
		parsed = JSON.parse(rawBody)
	} catch {
		throw httpError(400, 'Invalid JSON body')
	}
	if (!isPlainObject(parsed)) {
		throw httpError(400, objectError)
	}
	return parsed
}
