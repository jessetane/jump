import fs from 'node:fs'
import * as api from './api/index.js'
import { isValidProviderId, RESERVED_PROVIDERS } from './providers/index.js'
import { APP_NAME, assertKeys, escapeHtml, getBody, getBaseUrl, getClientIp, httpError, isJsonMime, parseJsonObject, redirect, requireBoolean, searchParamsToObject, sendHtml, sendJson, sendText } from './util.js'

export {
	handleHttp
}

const AUTHORIZE_HTML = fs.readFileSync(new URL('./public/authorize.html', import.meta.url), 'utf8')
const CONNECT_HTML = fs.readFileSync(new URL('./public/connect.html', import.meta.url), 'utf8')
const STATIC_CONNECT_HTML = fs.readFileSync(new URL('./public/connect-static.html', import.meta.url), 'utf8')

function assertNoBody (req) {
	const len = Number(req.headers['content-length'])
	if (len > 0 || req.headers['transfer-encoding'] !== undefined) {
		throw httpError(400, `${req.method} requests do not accept a request body`)
	}
}

async function parseJsonBody (req) {
	return parseJsonObject(await getBody(req))
}

async function parseOauthBody (req) {
	const rawBody = await getBody(req)
	if (!rawBody || !rawBody.trim()) return {}
	const trimmed = rawBody.trim()
	if (isJsonMime(req.headers['content-type']) || trimmed.startsWith('{')) {
		try {
			return parseJsonObject(trimmed, { objectError: 'Invalid JSON body' })
		} catch (err) {
			if (err.status !== 400) throw err
			throw httpError(400, err.message, { code: 'invalid_request' })
		}
	}
	return searchParamsToObject(new URLSearchParams(rawBody))
}

function decodePathParam (raw) {
	try {
		return decodeURIComponent(raw)
	} catch {
		throw httpError(400, 'Malformed URI path parameter')
	}
}

async function handleProviderProxy (req, res, provider, targetPath, url, token) {
	if (!targetPath) {
		throw httpError(404, 'not found')
	}
	const search = url?.search || ''
	await api.proxy.stream({
		provider,
		url: `${targetPath}${search}`,
		app: req.headers['x-upstream-app']
	}, token, req, res)
}

const restResources = Object.assign(Object.create(null), {
	health: {
		GET (req, res, { query }) {
			assertKeys(query, [])
			sendText(res, 'ok\n')
		},
		HEAD (req, res, { query }) {
			assertKeys(query, [])
			sendText(res, '')
		}
	},
	whoami: {
		async GET (req, res, { token, query }) {
			sendJson(res, await api.auth.whoami(token, query, getBaseUrl(req)))
		}
	},
	logins: {
		async POST (req, res, { token, body }) {
			sendJson(res, await api.auth.linkLogin(token, body, getBaseUrl(req)), 201)
		},
		item: {
			idKey: 'loginId',
			async DELETE (req, res, { token, query, id }) {
				assertKeys(query, [])
				sendJson(res, await api.auth.unlinkLogin(token, { loginId: id }))
			}
		}
	},
	sessions: {
		async GET (req, res, { token, query }) {
			sendJson(res, await api.auth.listSessions(token, query))
		},
		async POST (req, res, { token, body }) {
			sendJson(res, await api.auth.createSession(token, body), 201)
		},
		async DELETE (req, res, { token, query }) {
			assertKeys(query, ['allOthers'])
			if (requireBoolean(query.allOthers, 'allOthers') !== true) {
				throw httpError(400, 'allOthers=true is required on DELETE /api/sessions; use DELETE /api/sessions/:id to revoke a specific session')
			}
			sendJson(res, await api.auth.revokeSession(token, { allOthers: true }))
		},
		item: {
			idKey: 'sessionId',
			async GET (req, res, { token, query, id }) {
				assertKeys(query, [])
				sendJson(res, await api.auth.getSession(token, { sessionId: id }))
			},
			async PATCH (req, res, { token, body, id }) {
				sendJson(res, await api.auth.updateSession(token, { ...body, sessionId: id }))
			},
			async DELETE (req, res, { token, query, id }) {
				assertKeys(query, [])
				sendJson(res, await api.auth.revokeSession(token, { sessionId: id }))
			}
		}
	},
	apps: {
		async GET (req, res, { token, query }) {
			sendJson(res, await api.apps.list(token, query))
		},
		async POST (req, res, { token, body }) {
			sendJson(res, await api.apps.connect(token, body, getBaseUrl(req)), 201)
		},
		item: {
			idKey: 'appId',
			async PATCH (req, res, { token, body, id }) {
				sendJson(res, await api.apps.update(token, { ...body, appId: id }))
			},
			async DELETE (req, res, { token, query, id }) {
				assertKeys(query, ['revoke'])
				sendJson(res, await api.apps.disconnect(token, { appId: id, revoke: query.revoke }))
			}
		}
	},
	links: {
		async POST (req, res, { token, body }) {
			sendJson(res, await api.apps.link(token, body), 201)
		},
		async DELETE (req, res, { token, query }) {
			assertKeys(query, ['sessionId', 'appId'])
			sendJson(res, await api.apps.unlink(token, query))
		}
	},
	shares: {
		async POST (req, res, { token, body }) {
			sendJson(res, await api.apps.share(token, body), 201)
		},
		async DELETE (req, res, { token, query }) {
			assertKeys(query, ['appId', 'account', 'provider'])
			sendJson(res, await api.apps.unshare(token, query))
		}
	},
	logs: {
		async GET (req, res, { token, query }) {
			sendJson(res, await api.proxy.listLogs(token, query))
		}
	}
})

async function dispatchRest (req, res, handlerTable, { token, query, id, idKey }) {
	const handler = Object.hasOwn(handlerTable, req.method) && typeof handlerTable[req.method] === 'function'
		? handlerTable[req.method]
		: null
	if (!handler) {
		throw httpError(405, 'Method Not Allowed')
	}
	if (req.method === 'POST' || req.method === 'PATCH') {
		assertKeys(query, [])
		const body = await parseJsonBody(req)
		if (idKey && Object.hasOwn(body, idKey)) {
			throw httpError(400, `${idKey} must be passed in the URL path, not the request body`)
		}
		await handler(req, res, { token, query, body, id })
		return
	}
	assertNoBody(req)
	await handler(req, res, { token, query, id })
}

async function handleRest (req, res, { pathname, url, query, token }) {
	const match = pathname.match(/^\/api\/([^/]+)(?:\/([^/]+))?$/)
	if (match) {
		const [, resourceName, encodedId] = match
		const resource = restResources[resourceName]
		if (resource) {
			if (encodedId !== undefined) {
				if (!resource.item) {
					throw httpError(404, 'not found')
				}
				const id = decodePathParam(encodedId)
				await dispatchRest(req, res, resource.item, { token, query, id, idKey: resource.item.idKey })
				return
			}
			await dispatchRest(req, res, resource, { token, query })
			return
		}
		if (RESERVED_PROVIDERS.has(resourceName.toLowerCase())) {
			throw httpError(404, 'not found')
		}
	}
	const proxyMatch = pathname.match(/^\/api\/([^/]+)\/(.+)$/)
	if (proxyMatch) {
		const provider = proxyMatch[1].toLowerCase()
		if (!isValidProviderId(provider)) {
			throw httpError(404, 'not found')
		}
		await handleProviderProxy(req, res, provider, proxyMatch[2], url, token)
		return
	}
	throw httpError(404, 'not found')
}

function sendInitHtml (res, template, initData) {
	const html = template
		.replaceAll('{{APP_NAME}}', () => escapeHtml(APP_NAME))
		.replace('{{INIT_DATA}}', () => JSON.stringify(initData).replace(/</g, '\\u003c'))
	sendHtml(res, html)
}

function renderCardPage (title, subtitle, bodyHtml) {
	return `<!DOCTYPE html>
<html>
	<head>
		<meta charset=utf-8>
		<meta name="viewport" content="width=device-width,initial-scale=1">
		<title>${escapeHtml(title)}</title>
		<link rel="stylesheet" href="/style.css">
	</head>
	<body class=column>
		<div class="view column">
			<h1>${escapeHtml(APP_NAME)}</h1>
			<p class="subtitle">${subtitle}</p>
			${bodyHtml}
		</div>
	</body>
</html>`
}

function warnSendText (res, message, status = 403, logDetail = message) {
	console.warn(`[oauth] ${logDetail}`)
	sendText(res, message, status)
}

function checkFormOrigin (req, res) {
	const origin = req.headers.origin
	if (!origin) return true
	if (origin === 'null' || origin.toLowerCase() !== getBaseUrl(req).toLowerCase()) {
		warnSendText(res, 'Forbidden: cross-origin form submission.', 403, `${req.method} ${req.url?.split('?')[0] || ''} rejected: cross-origin form submission`)
		return false
	}
	return true
}

async function readFormParams (req, res) {
	if (req.method !== 'POST') {
		sendText(res, 'Method Not Allowed', 405)
		return null
	}
	if (!checkFormOrigin(req, res)) return null
	return new URLSearchParams(await getBody(req))
}

function handleBrowserError (res, err) {
	if (!err.status || err.status >= 500) throw err
	if (err.code) {
		sendJson(res, { error: err.code, error_description: err.message }, err.status)
		return
	}
	if (err.logDetail) {
		warnSendText(res, err.message, err.status, err.logDetail)
		return
	}
	sendText(res, err.message, err.status)
}

function handleOauthJsonError (res, err, logWarn = false) {
	if (!err.status || err.status >= 500) throw err
	if (logWarn && err.logDetail) {
		console.warn(`[oauth] ${err.logDetail}`)
	}
	sendJson(res, { error: err.code || 'invalid_request', error_description: err.message }, err.status)
}

function renderAuthResult (res, merged, account) {
	sendHtml(res, renderCardPage(
		merged ? 'Accounts Merged' : 'Login Linked',
		merged ? `Merged <strong>${escapeHtml(account)}</strong>` : `Linked <strong>${escapeHtml(account)}</strong>`,
		`<p class="subtitle">You can close this window and return to your agent.</p>`
	))
}

function sendLoginResult (res, result) {
	if (result.kind === 'redirect') {
		redirect(res, result.url)
		return
	}
	if (result.kind === 'linked') {
		renderAuthResult(res, result.merged, result.account)
		return
	}
	res.setHeader('cache-control', 'no-store')
	sendText(res, `user: ${result.account}\ntoken: ${result.token}\n\nheader:\nAuthorization: Bearer ${result.token}\n`)
}

function renderVerifyPage (res, { code, displayAccount, actionVerb, apps }) {
	let appsHtml = ''
	if (apps.length > 0) {
		const items = apps.map(app => {
			const checkedAttr = app.checked ? ' checked' : ''
			return `<label class="app-item"><input type="checkbox" name="app_id" value="${escapeHtml(app.id)}"${checkedAttr}><span>${escapeHtml(app.label)}</span>${app.account ? `<span class="app-meta">${escapeHtml(app.account)}</span>` : ''}</label>`
		}).join('')
		appsHtml = `<div class="app-list"><div class="app-list-title">Link connected apps</div>${items}</div>`
	}
	sendHtml(res, renderCardPage(
		`${APP_NAME} verify`,
		`${actionVerb} session for <strong>${escapeHtml(displayAccount)}</strong>`,
		`<form method="POST" action="/oauth/verify"><input type="hidden" name="code" value="${escapeHtml(code)}">${appsHtml}<button type="submit">${actionVerb} Session</button></form>`
	))
}

function formatConnectCopy ({ updated, providerName, subject, linked, sessionName, html = false, staticMode = false }) {
	const wrapSubject = html ? `<strong>${escapeHtml(subject)}</strong>` : subject
	const wrapSession = html ? `<strong>${escapeHtml(sessionName)}</strong>` : `"${sessionName}"`
	if (updated) {
		return {
			title: `${providerName} Updated`,
			subtitle: `${staticMode ? wrapSubject : (html ? escapeHtml(providerName) : providerName)} credentials updated`,
			detail: staticMode ? 'Linked sessions will use the updated credentials automatically.' : 'Linked sessions will resume automatically.'
		}
	}
	return {
		title: `${providerName} Connected`,
		subtitle: `Connected ${wrapSubject}`,
		detail: linked
			? `Linked to ${wrapSession}. You can close this window and return to your agent.`
			: 'Saved without linking to your current session. You can close this window and return to your agent.'
	}
}

function renderConnectResult (res, { updated, providerName, account, linked, sessionName }) {
	const copy = formatConnectCopy({ updated, providerName, subject: account, linked, sessionName, html: true })
	sendHtml(res, renderCardPage(copy.title, copy.subtitle, `<p class="subtitle">${copy.detail}</p>`))
}

async function handleRegister (req, res) {
	if (req.method !== 'POST') {
		sendJson(res, { error: 'method_not_allowed' }, 405)
		return
	}
	try {
		let body
		try {
			body = await parseJsonBody(req)
		} catch (err) {
			if (err.status !== 400) throw err
			throw httpError(400, err.message, { code: 'invalid_client_metadata' })
		}
		sendJson(res, api.oauth.registerClient(body), 201)
	} catch (err) {
		handleOauthJsonError(res, err)
	}
}

async function handleAuthorize (req, res, query) {
	try {
		const initData = api.oauth.prepareAuthorize(query)
		sendInitHtml(res, AUTHORIZE_HTML, initData)
	} catch (err) {
		handleBrowserError(res, err)
	}
}

async function handleAuthorizeConsent (req, res) {
	const params = await readFormParams(req, res)
	if (!params) return
	try {
		const result = api.oauth.submitAuthorizeConsent(searchParamsToObject(params), {
			base: getBaseUrl(req),
			ip: getClientIp(req),
			ua: req.headers['user-agent'] || null
		})
		sendLoginResult(res, result)
	} catch (err) {
		handleBrowserError(res, err)
	}
}

async function handleVerify (req, res, query) {
	if (req.method === 'GET') {
		try {
			renderVerifyPage(res, api.oauth.getVerifyContext(query.code))
		} catch (err) {
			handleBrowserError(res, err)
		}
		return
	}
	const params = await readFormParams(req, res)
	if (!params) return
	try {
		const result = api.oauth.submitVerify({
			code: params.get('code') || query.code,
			appIds: params.getAll('app_id'),
			ip: getClientIp(req),
			ua: req.headers['user-agent'] || null
		})
		sendLoginResult(res, result)
	} catch (err) {
		handleBrowserError(res, err)
	}
}

async function handleCallback (req, res, query) {
	const base = getBaseUrl(req)
	try {
		const { provider, oauthState, exchanged } = await api.oauth.exchangeUpstreamCallback({
			code: query.code,
			error: query.error,
			errorDescription: query.error_description,
			state: query.state,
			base
		})
		if (oauthState.mode === 'auth') {
			sendLoginResult(res, api.oauth.completeUpstreamAuth({ provider, oauthState, exchanged, base }))
			return
		}
		if (oauthState.mode === 'login') {
			sendLoginResult(res, api.oauth.completeUpstreamLogin({
				provider,
				oauthState,
				exchanged,
				base,
				ua: req.headers['user-agent'] || null
			}))
			return
		}
		renderConnectResult(res, api.apps.completeConnect({ provider, oauthState, exchanged }))
	} catch (err) {
		handleBrowserError(res, err)
	}
}

async function handleToken (req, res) {
	if (req.method !== 'POST') {
		sendText(res, 'Method Not Allowed', 405)
		return
	}
	try {
		const params = await parseOauthBody(req)
		const tokenData = api.oauth.exchangeToken(params, {
			ip: getClientIp(req),
			ua: req.headers['user-agent'] || null
		})
		sendJson(res, tokenData, 200, { 'cache-control': 'no-store', pragma: 'no-cache' })
	} catch (err) {
		handleOauthJsonError(res, err, true)
	}
}

async function handleRevoke (req, res) {
	if (req.method !== 'POST') {
		sendJson(res, { error: 'method_not_allowed' }, 405)
		return
	}
	try {
		const params = await parseOauthBody(req)
		sendJson(res, api.oauth.revokeToken(params))
	} catch (err) {
		handleOauthJsonError(res, err)
	}
}

async function handleStaticConnect (req, res, query) {
	if (req.method === 'GET') {
		try {
			sendInitHtml(res, STATIC_CONNECT_HTML, api.apps.getStaticConnectInit(query.code || ''))
		} catch (err) {
			handleBrowserError(res, err)
		}
		return
	}
	if (req.method !== 'POST') {
		sendText(res, 'Method Not Allowed', 405)
		return
	}
	if (!checkFormOrigin(req, res)) return
	res.setHeader('cache-control', 'no-store')
	try {
		if (!isJsonMime(req.headers['content-type'])) {
			throw httpError(415, 'Content-Type must be application/json')
		}
		const result = api.apps.submitStaticConnect(await parseJsonBody(req))
		const copy = formatConnectCopy({
			updated: result.updated,
			providerName: result.providerName,
			subject: result.appName,
			linked: result.linked,
			sessionName: result.sessionName,
			staticMode: true
		})
		sendJson(res, {
			connected: result.connected,
			updated: result.updated,
			...(result.linked !== undefined && { linked: result.linked }),
			appId: result.appId,
			provider: result.provider,
			...copy
		})
	} catch (err) {
		if (!err.status || err.status >= 500) throw err
		sendJson(res, { error: err.message }, err.status)
	}
}

async function handleProviderConnect (req, res, query, providerName, url) {
	try {
		const initData = api.apps.getProviderConnectInit({
			providerName,
			query,
			servicesValues: url?.searchParams ? url.searchParams.getAll('services') : null,
			base: getBaseUrl(req)
		})
		sendInitHtml(res, CONNECT_HTML, initData)
	} catch (err) {
		handleBrowserError(res, err)
	}
}

async function handleProviderConsent (req, res, providerName) {
	const params = await readFormParams(req, res)
	if (!params) return
	try {
		const authUrl = api.apps.submitProviderConsent({
			providerName,
			code: params.get('code') || null,
			reauthAppId: params.get('reauth_app_id') || null,
			name: params.has('app_name') ? params.get('app_name') : (params.has('name') ? params.get('name') : undefined),
			services: params.getAll('services'),
			link: params.has('link') ? params.getAll('link').at(-1) : undefined,
			base: getBaseUrl(req),
			ip: getClientIp(req)
		})
		redirect(res, authUrl)
	} catch (err) {
		handleBrowserError(res, err)
	}
}

const exactRoutes = Object.assign(Object.create(null), {
	'/apps/connect': (req, res, { query }) => handleStaticConnect(req, res, query),
	'/oauth/register': (req, res) => handleRegister(req, res),
	'/oauth/authorize': (req, res, { query }) => handleAuthorize(req, res, query),
	'/oauth/authorize/consent': (req, res) => handleAuthorizeConsent(req, res),
	'/oauth/verify': (req, res, { query }) => handleVerify(req, res, query),
	'/oauth/callback': (req, res, { query }) => handleCallback(req, res, query),
	'/oauth/token': (req, res) => handleToken(req, res),
	'/oauth/revoke': (req, res) => handleRevoke(req, res)
})

async function handleHttp (req, res, { pathname, rawPathname, url, query, token }) {
	if (pathname.startsWith('/api/')) {
		await handleRest(req, res, { pathname: rawPathname || pathname, url, query, token })
		return
	}
	if (pathname === '/.well-known/oauth-protected-resource' || pathname.startsWith('/.well-known/oauth-protected-resource/')) {
		sendJson(res, api.oauth.getProtectedResourceMetadata(getBaseUrl(req), pathname))
		return
	}
	if (
		pathname === '/.well-known/oauth-authorization-server' ||
		pathname.startsWith('/.well-known/oauth-authorization-server/') ||
		pathname === '/.well-known/openid-configuration' ||
		pathname.startsWith('/.well-known/openid-configuration/')
	) {
		sendJson(res, api.oauth.getAuthServerMetadata(getBaseUrl(req)))
		return
	}
	const handler = exactRoutes[pathname]
	if (handler) {
		await handler(req, res, { query })
		return
	}
	const providerMatch = pathname.match(/^\/providers\/([^/]+)\/(connect|consent)$/i)
	if (providerMatch && isValidProviderId(providerMatch[1].toLowerCase())) {
		const [, providerName, action] = providerMatch
		const id = providerName.toLowerCase()
		if (action === 'connect') {
			await handleProviderConnect(req, res, query, id, url)
			return
		}
		if (action === 'consent') {
			await handleProviderConsent(req, res, id)
			return
		}
	}
	throw httpError(404, 'not found')
}
