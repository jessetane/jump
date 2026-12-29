import { once } from 'node:events'
import { ALLOWED_MCP_METHODS, evaluateRules, validatePolicy } from '../policy.js'
import {
	BODILESS_STATUSES,
	STRIPPED_RESPONSE_HEADERS,
	attachAuth,
	drainSilently,
	executeBufferedUpstream,
	extractRequestId,
	isFormContentType,
	isTextBodyMime,
	normalizeUpstreamError,
	parseContentCodings,
	redactCredentialText,
	reqMethodAllowsBody,
	sanitizeCallerHeaders,
	sendUpstreamHop,
	stripLocationAuth,
	toAuthEntries
} from '../upstream.js'
import { callUpstreamMcp } from '../upstream-mcp.js'
import { assertKeys, getRawBody, hasCapability, httpError, isJsonMime, isPlainObject, optionalString, parseMimeType, parsePositiveNumber, parseUserAgent, requireBoolean, requireNonEmptyString } from '../util.js'

export {
	createProxyApi,
	formatLinkedApps
}

const DEFAULT_TIMEOUT_MS = 60000
const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'])
const PROXY_REQUEST_KEYS = ['provider', 'url', 'method', 'body', 'headers', 'app']
const PROXY_MCP_KEYS = ['provider', 'method', 'params', 'app']
const STREAM_EXTRA_STRIPPED_HEADERS = new Set(['x-api-key', 'x-upstream-app'])

function formatLinkedApps (providerLinks, provider, { includeBaseUrl = false, includeDocs = false } = {}) {
	return providerLinks.map(l => {
		const name = l.app?.name || ''
		const acc = l.app?.account || ''
		const id = l.targetId || ''
		const label = name && acc ? `${name} (${acc})` : (name || acc || id)
		if (!label) return ''
		const meta = []
		if (id && label !== id) meta.push(`id=${id}`)
		const base = includeBaseUrl ? (l.app?.baseUrl || provider.baseUrl) : null
		if (base) meta.push(base)
		if (includeDocs && l.app?.hasDocs) meta.push('hasDocs')
		return meta.length > 0 ? `${label} [${meta.join(', ')}]` : label
	}).filter(Boolean)
}

function resolveTargetLink (providerLinks, rawApp, provider, protocol = 'http') {
	if (rawApp === undefined || rawApp === null) {
		if (providerLinks.length === 1) return providerLinks[0]
		const labels = formatLinkedApps(providerLinks, provider).join(', ')
		throw httpError(400, `Multiple ${provider.name}${protocol === 'mcp' ? ' MCP' : ''} apps linked to session (${labels}); specify app`)
	}
	const id = requireNonEmptyString(rawApp, 'app')
	const target = providerLinks.find(l => l.targetId === id)
	if (!target) {
		throw httpError(404, `App not linked to session or not found: ${id}`)
	}
	return target
}

function normalizeMethod (method) {
	const upper = String(method || 'GET').trim().toUpperCase()
	if (!ALLOWED_METHODS.has(upper)) {
		throw httpError(400, `Unsupported HTTP method: ${upper}`)
	}
	return upper
}

function createProxyApi ({ db, common, providers, config = {} }) {
	function collectPolicies (targetLink, upstreamApp) {
		const policies = []
		for (const [rawPolicy, fallbackMsg] of [
			[upstreamApp.policy || null, 'Operation not permitted by app policy'],
			[targetLink.share?.policy || null, 'Operation not permitted by shared app policy'],
			...targetLink.ceilings.map(p => [p, 'Operation not permitted by parent session policy']),
			[targetLink.policy, 'Operation not permitted by session policy']
		]) {
			if (!rawPolicy) continue
			const check = validatePolicy(rawPolicy)
			if (!check.valid) {
				policies.push({ error: check.error || fallbackMsg })
			} else if (check.policy) {
				policies.push({ rules: check.policy, fallbackMsg })
			}
		}
		return policies
	}

	function resolveUpstreamContext (session, provider, rawApp, url, baseHeaders, protocol = 'http') {
	const links = db.links.listBySessionId(session.id)
	const providerLinks = links.filter(l => l.app?.provider === provider.id && (l.app?.protocol || 'http') === protocol)
	if (providerLinks.length === 0) {
		const hint = hasCapability(session, 'admin')
			? 'Use connect_app or link_app to attach one.'
			: 'Ask an admin to link one.'
		throw httpError(403, `No ${provider.name}${protocol === 'mcp' ? ' MCP' : ''} app linked to session. ${hint}`)
	}
	const targetLink = resolveTargetLink(providerLinks, rawApp, provider, protocol)
	const targetAppId = targetLink.appId || null
	const upstreamApp = targetLink.app
	const resolvedUrl = protocol === 'mcp' ? (upstreamApp.baseUrl || '') : provider.normalizeTargetUrl(url, upstreamApp)
	const contentType = baseHeaders['content-type'] || ''
	const objectFormat = isFormContentType(contentType) ? 'form' : 'json'
	const policies = collectPolicies(targetLink, upstreamApp)
	const inspectsBody = policies.some(p => p.rules?.some(r => r.body !== undefined))
	const checkTargetPolicy = (targetUrl, targetMethod, targetBody, targetContentType, extra = {}) => {
		const urlCheck = provider.isAllowedUrl(targetUrl, upstreamApp)
		if (!urlCheck.allowed) {
			throw httpError(403, urlCheck.reason)
		}
		let filterTools = false
		for (const p of policies) {
			if (p.error) {
				throw httpError(403, `Policy violation: ${p.error}`)
			}
			const check = evaluateRules(p.rules, {
				url: targetUrl,
				method: targetMethod,
				body: targetBody,
				objectFormat,
				contentType: targetContentType,
				...('params' in extra ? { params: extra.params } : {}),
				...(extra.ignoreArguments ? { ignoreArguments: true } : {})
			})
			if (!check.allowed) {
				throw httpError(403, `Policy violation: ${check.reason || p.fallbackMsg}`)
			}
			if (check.filter === true) filterTools = true
		}
		return { filterTools }
	}
	return { targetLink, targetAppId, upstreamApp, resolvedUrl, contentType, inspectsBody, checkTargetPolicy }
}

async function resolveUpstreamCredentials (session, provider, targetLink, upstreamApp) {
	let resolvedCreds = null
	try {
		resolvedCreds = await provider.resolveCredentials(upstreamApp)
	} catch (err) {
		if (err.status !== 400 && err.status !== 401) {
			throw err
		}
		const hint = targetLink.share
			? 'Ask the app owner to re-authenticate.'
			: hasCapability(session, 'admin')
				? `Use connect_app with appId "${upstreamApp.id}" to re-authenticate.`
				: 'Ask an admin to re-authenticate.'
		throw httpError(401, `Failed to refresh ${provider.name} access token: ${err.message}. ${hint}`)
	}
	if (!resolvedCreds?.headers && !resolvedCreds?.query) {
		throw httpError(401, 'Missing upstream credentials')
	}
	return resolvedCreds
}

async function withProxyLog ({ session, provider, method, resolvedUrl }, fn) {
	const start = Date.now()
	const logState = {
		targetAppId: null,
		resolvedUrl,
		allowed: false,
		credentials: null,
		requestId: null
	}
	const recordLog = (status, error = null) => {
		const safeError = typeof error === 'string' ? redactCredentialText(error, logState.credentials) : error
		const safeRequestId = typeof logState.requestId === 'string' ? redactCredentialText(logState.requestId, logState.credentials) : null
		db.logs.create({
			userId: session.userId,
			sessionId: session.id,
			appId: logState.targetAppId,
			provider: provider.id,
			method,
			url: logState.resolvedUrl,
			allowed: logState.allowed,
			status,
			duration: Date.now() - start,
			error: safeError,
			requestId: safeRequestId
		})
	}
	try {
		return await fn({ logState, recordLog })
	} catch (err) {
		recordLog(err.status || 502, err.message)
		throw err
	}
}

async function runProxyCall ({ auth, providerName, url, method, app, headers, extraStrip = null }, fn) {
	const session = common.requireSession(auth)
	if (!providerName) {
		throw httpError(400, 'provider is required')
	}
	if (!url) {
		throw httpError(400, 'URL is required')
	}
	const normalizedMethod = normalizeMethod(method)
	const baseHeaders = sanitizeCallerHeaders(headers, extraStrip)
	const provider = providers.getProvider(providerName)
	for (const [k, v] of Object.entries(provider.defaultHeaders || {})) {
		if (!baseHeaders[k] || (k === 'accept' && baseHeaders[k].trim() === '*/*')) {
			baseHeaders[k] = v
		}
	}
	baseHeaders['user-agent'] ||= parseUserAgent(config.userAgent)
	const timeoutMs = parsePositiveNumber(config.upstreamTimeoutMs, 'UPSTREAM_TIMEOUT_MS', DEFAULT_TIMEOUT_MS)
	return withProxyLog({ session, provider, method: normalizedMethod, resolvedUrl: String(url) }, async ({ logState, recordLog }) => {
		const ctx = resolveUpstreamContext(session, provider, app, url, baseHeaders)
		logState.targetAppId = ctx.targetAppId
		logState.resolvedUrl = ctx.resolvedUrl
		return await fn({ session, provider, normalizedMethod, baseHeaders, timeoutMs, ctx, logState, recordLog })
	})
}

async function request (opts = {}, auth) {
	assertKeys(opts, PROXY_REQUEST_KEYS)
	const { provider: providerName, url, method = 'GET', body, headers, app } = opts
	return runProxyCall({ auth, providerName, url, method, app, headers }, async ({ session, provider, normalizedMethod, baseHeaders, timeoutMs, ctx, logState, recordLog }) => {
		ctx.checkTargetPolicy(ctx.resolvedUrl, normalizedMethod, body, ctx.contentType)
		logState.allowed = true
		if (typeof body === 'string' && body.length > 0 && reqMethodAllowsBody(normalizedMethod) && !parseMimeType(ctx.contentType)) {
			throw httpError(400, 'Pass JSON request bodies as an object, or set headers["content-type"] for raw string bodies')
		}
		const credentials = await resolveUpstreamCredentials(session, provider, ctx.targetLink, ctx.upstreamApp)
		logState.credentials = credentials
		let upstreamStatus = 200
		const result = await executeBufferedUpstream({
			credentials,
			url: ctx.resolvedUrl,
			method: normalizedMethod,
			body,
			baseHeaders,
			timeoutMs,
			maxFileSizeMb: parsePositiveNumber(config.maxFileSizeMb, 'MAX_FILE_SIZE_MB', 10),
			onResponse: ({ status, headers: resHeaders }) => {
				upstreamStatus = status
				logState.requestId = extractRequestId(resHeaders, provider.traceHeaders)
			},
			onSameOriginRedirect: ({ url: nextUrl, method: nextMethod, hasBody }) => {
				logState.allowed = false
				logState.resolvedUrl = nextUrl
				ctx.checkTargetPolicy(nextUrl, nextMethod, hasBody ? body : undefined, hasBody ? ctx.contentType : '')
				logState.allowed = true
			}
		})
		recordLog(upstreamStatus, null)
		return result
	})
}

async function stream (opts = {}, auth, req, res) {
	const { provider: providerName, url, app } = opts
	return runProxyCall({ auth, providerName, url, method: req.method, app, headers: req.headers, extraStrip: STREAM_EXTRA_STRIPPED_HEADERS }, async ({ session, provider, normalizedMethod, baseHeaders, timeoutMs, ctx, logState, recordLog }) => {
		const allowsBody = reqMethodAllowsBody(normalizedMethod)
		let bufferedBody = undefined
		let bodyStream = null
		if (allowsBody) {
			if (ctx.inspectsBody) {
				if (String(req.headers['content-encoding'] || '').trim()) {
					throw httpError(415, 'Content-Encoding is not supported when a policy inspects the request body')
				}
				const rawBuf = await getRawBody(req)
				if (rawBuf.byteLength > 0) bufferedBody = rawBuf
			} else {
				bodyStream = req
			}
		}
		ctx.checkTargetPolicy(ctx.resolvedUrl, normalizedMethod, bufferedBody, ctx.contentType)
		logState.allowed = true
		const credentials = await resolveUpstreamCredentials(session, provider, ctx.targetLink, ctx.upstreamApp)
		logState.credentials = credentials
		if (allowsBody && !bodyStream) {
			if (bufferedBody !== undefined) {
				baseHeaders['content-length'] = String(bufferedBody.byteLength)
			}
		} else if (bodyStream && req.headers['content-length'] !== undefined) {
			baseHeaders['content-length'] = String(req.headers['content-length'])
		}
		const { authHeaders, queryEntries } = toAuthEntries(credentials)
		const hopReq = attachAuth(new URL(ctx.resolvedUrl), baseHeaders, authHeaders, queryEntries)
		const upstreamRes = await sendUpstreamHop(hopReq.url, {
			method: normalizedMethod,
			headers: hopReq.headers,
			body: bufferedBody,
			bodyStream,
			timeoutMs
		})
		const status = upstreamRes.statusCode || 502
		logState.requestId = extractRequestId(upstreamRes.headers, provider.traceHeaders)
		const rawLocation = upstreamRes.headers.location
		let cleanedLocation = null
		if (rawLocation !== undefined) {
			try {
				cleanedLocation = stripLocationAuth(rawLocation, ctx.resolvedUrl, queryEntries)
			} catch (err) {
				upstreamRes.destroy()
				throw err
			}
		}
		const incompleteUpload = Boolean(bodyStream && !bodyStream.readableEnded)
		if (incompleteUpload) {
			bodyStream.unpipe(upstreamRes.req)
			bodyStream.pause()
		}
		let headersCommitted = false
		const commitHeaders = () => {
			if (headersCommitted) return
			headersCommitted = true
			res.statusCode = status
			const rawHeaders = upstreamRes.rawHeaders || []
			for (let i = 0; i < rawHeaders.length; i += 2) {
				const name = rawHeaders[i]
				const lower = name.toLowerCase()
				if (STRIPPED_RESPONSE_HEADERS.has(lower) || lower === 'location') continue
				res.appendHeader(name, rawHeaders[i + 1])
			}
			if (cleanedLocation !== null) {
				res.setHeader('location', cleanedLocation)
			}
			if (incompleteUpload) {
				res.setHeader('connection', 'close')
			}
			res.setHeader('content-security-policy', 'sandbox')
		}
		const errorChunks = []
		let errorBytes = 0
		const upstreamMime = parseMimeType(upstreamRes.headers['content-type'] || '')
		const captureErrorBody = status >= 400 &&
			parseContentCodings(upstreamRes.headers).length === 0 &&
			(!upstreamMime || isJsonMime(upstreamMime) || isTextBodyMime(upstreamMime))
		const drainAbort = new AbortController()
		const onResClose = () => {
			if (!upstreamRes.readableEnded) upstreamRes.destroy()
			drainAbort.abort()
		}
		res.once('close', onResClose)
		try {
			if (normalizedMethod === 'HEAD' || BODILESS_STATUSES.has(status)) {
				commitHeaders()
				drainSilently(upstreamRes)
				res.end()
				recordLog(status, status >= 400 ? `HTTP ${status}` : null)
				return
			}
			for await (const chunk of upstreamRes) {
				if (chunk.byteLength === 0) continue
				if (drainAbort.signal.aborted) break
				commitHeaders()
				if (captureErrorBody && errorBytes < 512) {
					const slice = chunk.subarray(0, 512 - errorBytes)
					errorChunks.push(Buffer.from(slice))
					errorBytes += slice.byteLength
				}
				if (!res.write(chunk)) {
					await once(res, 'drain', { signal: drainAbort.signal })
				}
			}
			if (drainAbort.signal.aborted) {
				throw new Error('Downstream client disconnected')
			}
			commitHeaders()
			res.end()
		} catch (err) {
			if (drainAbort.signal.aborted) {
				res.destroy()
				recordLog(status, 'Downstream client disconnected')
				return
			}
			normalizeUpstreamError(err)
			if (!res.headersSent) throw err
			res.destroy(err)
			recordLog(status, err.message)
			return
		} finally {
			res.off('close', onResClose)
			if (incompleteUpload && upstreamRes.req && !upstreamRes.req.writableFinished) {
				upstreamRes.req.destroy()
			}
		}
		const errText = status >= 400
			? (errorBytes > 0 ? Buffer.concat(errorChunks).toString('utf8') : `HTTP ${status}`)
			: null
		recordLog(status, errText)
	})
}

async function mcp (opts = {}, auth) {
	const session = common.requireSession(auth)
	assertKeys(opts, PROXY_MCP_KEYS)
	const providerName = requireNonEmptyString(opts.provider, 'provider')
	const rpcMethod = requireNonEmptyString(opts.method, 'method')
	if (!ALLOWED_MCP_METHODS.has(rpcMethod)) {
		throw httpError(400, `Unsupported MCP method: ${rpcMethod}`)
	}
	const params = opts.params === undefined ? {} : opts.params
	if (!isPlainObject(params)) {
		throw httpError(400, 'params must be an object')
	}
	let toolName = null
	if (rpcMethod === 'tools/call') {
		toolName = requireNonEmptyString(params.name, 'params.name')
		if (params.arguments !== undefined && !isPlainObject(params.arguments)) {
			throw httpError(400, 'params.arguments must be an object')
		}
	}
	const provider = providers.getProvider(providerName)
	const timeoutMs = parsePositiveNumber(config.upstreamTimeoutMs, 'UPSTREAM_TIMEOUT_MS', DEFAULT_TIMEOUT_MS)
	return withProxyLog({ session, provider, method: 'MCP', resolvedUrl: rpcMethod }, async ({ logState, recordLog }) => {
		const ctx = resolveUpstreamContext(session, provider, opts.app, '', {}, 'mcp')
		let effectiveUrl = ctx.resolvedUrl
		const formatLogUrl = targetUrl => `${targetUrl}#${toolName || rpcMethod}`
		logState.targetAppId = ctx.targetAppId
		logState.resolvedUrl = formatLogUrl(effectiveUrl)
		let policyCheck = ctx.checkTargetPolicy(effectiveUrl, rpcMethod, undefined, '', { params })
		logState.allowed = true
		const credentials = await resolveUpstreamCredentials(session, provider, ctx.targetLink, ctx.upstreamApp)
		logState.credentials = credentials
		let upstreamStatus = 200
		const result = await callUpstreamMcp({
			url: effectiveUrl,
			credentials,
			method: rpcMethod,
			params,
			timeoutMs,
			maxFileSizeMb: parsePositiveNumber(config.maxFileSizeMb, 'MAX_FILE_SIZE_MB', 10),
			userAgent: config.userAgent,
			traceHeaders: provider.traceHeaders,
			onResponse: ({ status, requestId }) => {
				upstreamStatus = status
				logState.requestId = requestId
			},
			onSameOriginRedirect: ({ url: nextUrl }) => {
				effectiveUrl = nextUrl
				logState.allowed = false
				logState.resolvedUrl = formatLogUrl(nextUrl)
				policyCheck = ctx.checkTargetPolicy(nextUrl, rpcMethod, undefined, '', { params })
				logState.allowed = true
			}
		})
		if (rpcMethod === 'tools/list' && policyCheck.filterTools && Array.isArray(result?.tools)) {
			result.tools = result.tools.filter(entry => {
				if (!entry || typeof entry.name !== 'string' || !entry.name) return false
				try {
					ctx.checkTargetPolicy(effectiveUrl, 'tools/call', undefined, '', {
						params: { name: entry.name },
						ignoreArguments: true
					})
					return true
				} catch (err) {
					if (err.status === 403) return false
					throw err
				}
			})
		}
		recordLog(upstreamStatus, null)
		return result
	})
}

function parseLogLimit (limit) {
	if (limit === undefined) return 100
	if (typeof limit === 'string' && !limit.trim()) {
		throw httpError(400, 'limit must be an integer between 1 and 1000')
	}
	const n = typeof limit === 'number' || typeof limit === 'string' ? Number(limit) : NaN
	if (!Number.isInteger(n) || n < 1 || n > 1000) {
		throw httpError(400, 'limit must be an integer between 1 and 1000')
	}
	return n
}

function listLogs (token, opts = {}) {
	const session = common.requireSession(token)
	assertKeys(opts, ['sessionId', 'appId', 'provider', 'allowed', 'limit'])
	const { sessionId, appId, provider, allowed, limit } = opts
	const cleanSessionId = optionalString(sessionId, 'sessionId')
	const canAudit = hasCapability(session, 'audit')
	if (!canAudit && cleanSessionId && cleanSessionId !== session.id) {
		throw httpError(403, 'Access denied: requires audit capability')
	}
		const logs = db.logs.listByUserId(session.userId, {
			sessionId: canAudit ? cleanSessionId : session.id,
			appId: optionalString(appId, 'appId'),
			provider: optionalString(provider, 'provider'),
			allowed: requireBoolean(allowed, 'allowed'),
			limit: parseLogLimit(limit)
		})
		return { logs }
	}

	return {
		formatLinkedApps,
		request,
		stream,
		mcp,
		listLogs
	}
}
