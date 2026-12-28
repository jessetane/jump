import { timingSafeEqual } from 'node:crypto'
import fs from 'node:fs'
import { renderHeadMeta } from './icon.js'
import { parseRootToken } from './config.js'
import { hashSecret } from './crypto.js'
import { isValidProviderId, RESERVED_PROVIDERS } from './providers/index.js'
import { getBaseUrl, getClientIp } from './net.js'
import { APP_DESCRIPTION, APP_NAME, assertKeys, escapeHtml, getBody, httpError, isJsonMime, parseJsonObject, redirect, requireBoolean, sendHtml, sendJson, sendText } from './util.js'

export { createHttp }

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

function decodePathParam (raw) {
	try {
		return decodeURIComponent(raw)
	} catch {
		throw httpError(400, 'Malformed URI path parameter')
	}
}

function requireRootToken (token, rootToken) {
	if (!rootToken) {
		throw httpError(404, 'not found')
	}
	const provided = hashSecret(token)
	const expected = hashSecret(rootToken)
	if (!provided || !expected || !timingSafeEqual(Buffer.from(provided), Buffer.from(expected))) {
		throw httpError(401, 'Authentication required')
	}
}

function createHttp ({ api, config = {}, ext = null }) {
	function baseUrl (req) {
		return getBaseUrl(req, config.appUrl)
	}

	function revokeAllOthers (req, res, { token, query }) {
		assertKeys(query, ['allOthers'])
		if (requireBoolean(query.allOthers, 'allOthers') !== true) {
			throw httpError(400, 'allOthers=true is required on DELETE /api/sessions; use DELETE /api/sessions/:id to revoke a specific session')
		}
		sendJson(res, api.auth.revokeSession(token, { allOthers: true }))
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

	async function handleUsersRest (req, res, { pathname, query, token, rootToken }) {
		if (pathname === '/api/users') {
			requireRootToken(token, rootToken)
			if (req.method !== 'POST') throw httpError(405, 'Method Not Allowed')
			assertKeys(query, [])
			sendJson(res, api.users.create(await parseJsonBody(req)), 201)
			return
		}
		const userMatch = pathname.match(/^\/api\/users\/([^/]+)$/)
		if (userMatch) {
			requireRootToken(token, rootToken)
			if (req.method !== 'DELETE') throw httpError(405, 'Method Not Allowed')
			assertKeys(query, [])
			assertNoBody(req)
			sendJson(res, api.users.remove({ userId: decodePathParam(userMatch[1]) }))
			return
		}
		const sessionsMatch = pathname.match(/^\/api\/users\/([^/]+)\/sessions$/)
		if (sessionsMatch) {
			requireRootToken(token, rootToken)
			if (req.method !== 'POST') throw httpError(405, 'Method Not Allowed')
			assertKeys(query, [])
			const body = await parseJsonBody(req)
			if (Object.hasOwn(body, 'userId')) {
				throw httpError(400, 'userId must be passed in the URL path, not the request body')
			}
			sendJson(res, api.users.createSession({ ...body, userId: decodePathParam(sessionsMatch[1]) }), 201)
			return
		}
		throw httpError(404, 'not found')
	}

	const coreRestResources = {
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
		sessions: {
			GET (req, res, { token, query }) {
				sendJson(res, api.auth.listSessions(token, query))
			},
			POST (req, res, { token, body }) {
				sendJson(res, api.auth.createSession(token, body), 201)
			},
			DELETE: revokeAllOthers,
			item: {
				idKey: 'sessionId',
				GET (req, res, { token, query, id }) {
					assertKeys(query, [])
					sendJson(res, api.auth.getSession(token, { sessionId: id }))
				},
				PATCH (req, res, { token, body, id }) {
					sendJson(res, api.auth.updateSession(token, { ...body, sessionId: id }))
				},
				DELETE (req, res, { token, query, id }) {
					assertKeys(query, [])
					sendJson(res, api.auth.revokeSession(token, { sessionId: id }))
				}
			}
		},
		providers: {
			GET (req, res, { token, query }) {
				sendJson(res, api.apps.listProviders(token, query))
			}
		},
		apps: {
			GET (req, res, { token, query }) {
				sendJson(res, api.apps.list(token, query))
			},
			POST (req, res, { token, body }) {
				sendJson(res, api.apps.connect(token, body, baseUrl(req)), 201)
			},
			item: {
				idKey: 'appId',
				GET (req, res, { token, query, id }) {
					assertKeys(query, [])
					sendJson(res, api.apps.get(token, { appId: id }))
				},
				PATCH (req, res, { token, body, id }) {
					sendJson(res, api.apps.update(token, { ...body, appId: id }))
				},
				async DELETE (req, res, { token, query, id }) {
					assertKeys(query, ['revoke'])
					sendJson(res, await api.apps.disconnect(token, { appId: id, revoke: query.revoke }))
				}
			}
		},
		links: {
			POST (req, res, { token, body }) {
				sendJson(res, api.apps.link(token, body), 201)
			},
			DELETE (req, res, { token, query }) {
				assertKeys(query, ['sessionId', 'appId'])
				sendJson(res, api.apps.unlink(token, query))
			}
		},
		shares: {
			POST (req, res, { token, body }) {
				sendJson(res, api.apps.share(token, body), 201)
			},
			DELETE (req, res, { token, query }) {
				assertKeys(query, ['appId', 'userId'])
				sendJson(res, api.apps.unshare(token, query))
			}
		},
		logs: {
			GET (req, res, { token, query }) {
				sendJson(res, api.proxy.listLogs(token, query))
			}
		}
	}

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

	async function handleRest (req, res, { pathname, url, query, token, rootToken }) {
		if (pathname === '/api/users' || pathname.startsWith('/api/users/')) {
			await handleUsersRest(req, res, { pathname, query, token, rootToken })
			return
		}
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

	function sendInitHtml (res, req, template, initData, title) {
		const html = template
			.replaceAll('{{APP_NAME}}', () => escapeHtml(APP_NAME))
			.replace('{{HEAD_META}}', () => renderHeadMeta({ baseUrl: baseUrl(req), title, description: APP_DESCRIPTION }))
			.replace('{{INIT_DATA}}', () => JSON.stringify(initData).replace(/</g, '\\u003c'))
		sendHtml(res, html)
	}

	function renderCardPage (req, title, subtitle, bodyHtml) {
		return `<!DOCTYPE html>
<html>
	<head>
		<meta charset=utf-8>
		<meta name="viewport" content="width=device-width,initial-scale=1">
		<title>${escapeHtml(title)}</title>
		${renderHeadMeta({ baseUrl: baseUrl(req), title, description: APP_DESCRIPTION })}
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

	function checkFormOrigin (req) {
		const origin = req.headers.origin
		if (!origin) return
		if (origin === 'null' || origin.toLowerCase() !== baseUrl(req).toLowerCase()) {
			const path = req.url?.split('?')[0] || ''
			throw httpError(403, 'Forbidden: cross-origin form submission.', {
				logDetail: `${req.method} ${path} rejected: cross-origin form submission`
			})
		}
	}

	async function readFormParams (req) {
		if (req.method !== 'POST') {
			throw httpError(405, 'Method Not Allowed')
		}
		checkFormOrigin(req)
		return new URLSearchParams(await getBody(req))
	}

	function handleBrowserError (req, res, err) {
		if (!err.status || err.status >= 500) throw err
		if (err.code) {
			sendJson(res, { error: err.code, error_description: err.message }, err.status)
			return
		}
		if (err.logDetail) {
			console.warn(`[oauth] ${err.logDetail}`)
		} else if (err.status === 403) {
			console.warn(`[oauth] ${req.method} ${req.url?.split('?')[0] || ''} rejected: ${err.message}`)
		}
		sendText(res, err.message, err.status)
	}

	function renderConnectResult (req, res, { updated, providerName, account, linked, sessionName }) {
		if (updated) {
			sendHtml(res, renderCardPage(
				req,
				`${providerName} Updated`,
				`${escapeHtml(providerName)} credentials updated`,
				'<p class="subtitle">Linked sessions will resume automatically.</p>'
			))
			return
		}
		const detail = linked
			? `Linked to <strong>${escapeHtml(sessionName)}</strong>. You can close this window and return to your agent.`
			: 'Saved without linking to your current session. You can close this window and return to your agent.'
		sendHtml(res, renderCardPage(
			req,
			`${providerName} Connected`,
			`Connected <strong>${escapeHtml(account)}</strong>`,
			`<p class="subtitle">${detail}</p>`
		))
	}

	function formatStaticConnectResult (result) {
		const { updated, providerName, appName, linked, sessionName } = result
		const copy = updated
			? {
				title: `${providerName} Updated`,
				subtitle: `${appName} credentials updated`,
				detail: 'Linked sessions will use the updated credentials automatically.'
			}
			: {
				title: `${providerName} Connected`,
				subtitle: `Connected ${appName}`,
				detail: linked
					? `Linked to "${sessionName}". You can close this window and return to your agent.`
					: 'Saved without linking to your current session. You can close this window and return to your agent.'
			}
		return {
			connected: result.connected,
			updated,
			...(linked !== undefined && { linked }),
			appId: result.appId,
			provider: result.provider,
			...(result.returnUrl ? { returnUrl: result.returnUrl } : {}),
			...copy
		}
	}

	async function handleCallback (req, res, query) {
		const base = baseUrl(req)
		const { provider, oauthState, exchanged, returnUrl } = await api.common.exchangeUpstreamCallback({
			code: query.code,
			error: query.error,
			errorDescription: query.error_description,
			state: query.state,
			base,
			query,
			allowedModes: ['connect', ...Object.keys(callbackModes)]
		})
		if (returnUrl) {
			redirect(res, returnUrl)
			return
		}
		const modeHandler = callbackModes[oauthState.mode]
		if (modeHandler) {
			modeHandler({ req, res, provider, oauthState, exchanged, base })
			return
		}
		const connectResult = api.apps.completeConnect({ provider, oauthState, exchanged })
		if (connectResult.returnUrl) {
			redirect(res, connectResult.returnUrl)
			return
		}
		renderConnectResult(req, res, connectResult)
	}

	function handleStaticConnect (req, res, query) {
		if (req.method !== 'GET') {
			throw httpError(405, 'Method Not Allowed')
		}
		sendInitHtml(res, req, STATIC_CONNECT_HTML, api.apps.getStaticConnectInit(query.code || ''), `${APP_NAME} connect`)
	}

	async function handleStaticConnectSubmit (req, res) {
		checkFormOrigin(req)
		res.setHeader('cache-control', 'no-store')
		if (!isJsonMime(req.headers['content-type'])) {
			throw httpError(415, 'Content-Type must be application/json')
		}
		sendJson(res, formatStaticConnectResult(api.apps.submitStaticConnect(await parseJsonBody(req))))
	}

	function handleProviderConnect (req, res, query, providerName, url) {
		const initData = api.apps.getProviderConnectInit({
			providerName,
			query,
			services: url?.searchParams ? url.searchParams.getAll('services') : null,
			base: baseUrl(req)
		})
		sendInitHtml(res, req, CONNECT_HTML, initData, `${APP_NAME} connect`)
	}

	async function handleProviderConsent (req, res, providerName) {
		const params = await readFormParams(req)
		const authUrl = api.apps.submitProviderConsent({
			providerName,
			code: params.get('code') || null,
			reauthAppId: params.get('reauth_app_id') || null,
			name: params.has('app_name') ? params.get('app_name') : (params.has('name') ? params.get('name') : undefined),
			services: params.getAll('services'),
			link: params.has('link') ? params.getAll('link').at(-1) : undefined,
			base: baseUrl(req),
			ip: getClientIp(req)
		})
		redirect(res, authUrl)
	}

	const httpExt = ext?.createHttp
		? ext.createHttp({ api, helpers: { baseUrl, sendInitHtml, renderCardPage, readFormParams, parseJsonBody, getBody, revokeAllOthers } })
		: null
	const restResources = Object.assign(Object.create(null), coreRestResources, httpExt?.restResources)
	const callbackModes = Object.assign(Object.create(null), httpExt?.callbackModes)
	const browserRoutes = Object.assign(Object.create(null), {
		'/apps/connect': (req, res, { query }) => handleStaticConnect(req, res, query),
		'/oauth/callback': (req, res, { query }) => handleCallback(req, res, query)
	}, httpExt?.browserRoutes)

	const defaultRootToken = parseRootToken(config.rootToken)
	async function handleHttp (req, res, { pathname, rawPathname, url, query, token, rootToken = defaultRootToken }) {
		if (pathname.startsWith('/api/')) {
			await handleRest(req, res, { pathname: rawPathname || pathname, url, query, token, rootToken })
			return
		}
		if (httpExt?.handleExtra && await httpExt.handleExtra(req, res, { pathname })) {
			return
		}
		if (pathname === '/apps/connect' && req.method === 'POST') {
			await handleStaticConnectSubmit(req, res)
			return
		}
		try {
			const browserHandler = browserRoutes[pathname]
			if (browserHandler) {
				await browserHandler(req, res, { query })
				return
			}
			const providerMatch = pathname.match(/^\/providers\/([^/]+)\/(connect|consent)$/i)
			if (providerMatch && isValidProviderId(providerMatch[1].toLowerCase())) {
				const [, providerName, action] = providerMatch
				const id = providerName.toLowerCase()
				if (action === 'connect') {
					handleProviderConnect(req, res, query, id, url)
					return
				}
				if (action === 'consent') {
					await handleProviderConsent(req, res, id)
					return
				}
			}
		} catch (err) {
			handleBrowserError(req, res, err)
			return
		}
		throw httpError(404, 'not found')
	}

	return { handleHttp }
}
