import fs from 'node:fs'
import { createOauthApi } from './api/oauth.js'
import { createShellApi } from './api/shell.js'
import { createLogins } from './db/logins.js'
import { renderHeadMeta } from './icon.js'
import { getClientIp } from './net.js'
import { parseSsoDomains } from './sso.js'
import { APP_DESCRIPTION, APP_NAME, assertKeys, escapeHtml, hasCapability, httpError, isJsonMime, parseJsonObject, redirect, searchParamsToObject, sendHtml, sendJson, sendText } from './util.js'

export { createShell }

const INDEX_HTML = fs.readFileSync(new URL('./public/index.html', import.meta.url), 'utf8')
const AUTHORIZE_HTML = fs.readFileSync(new URL('./public/authorize.html', import.meta.url), 'utf8')
const CORS_OAUTH_PATHS = new Set(['/oauth/token', '/oauth/register', '/oauth/revoke'])

async function parseOauthBody (req, getBody) {
	const rawBody = await getBody(req)
	if (!rawBody || !rawBody.trim()) return {}
	const trimmed = rawBody.trim()
	if (isJsonMime(req.headers['content-type']) || trimmed.startsWith('{')) {
		return parseJsonObject(trimmed, { objectError: 'Invalid JSON body' })
	}
	return searchParamsToObject(new URLSearchParams(rawBody))
}

function handleOauthJsonError (res, err, logWarn = false) {
	if (!err.status || err.status >= 500) throw err
	if (logWarn && err.logDetail) console.warn(`[oauth] ${err.logDetail}`)
	sendJson(res, { error: err.code || 'invalid_request', error_description: err.message }, err.status)
}

function renderAuthResult (req, res, merged, account, renderCardPage) {
	sendHtml(res, renderCardPage(
		req,
		merged ? 'Accounts Merged' : 'Login Linked',
		merged ? `Merged <strong>${escapeHtml(account)}</strong>` : `Linked <strong>${escapeHtml(account)}</strong>`,
		`<p class="subtitle">You can close this window and return to your agent.</p>`
	))
}

function sendLoginResult (req, res, result, renderCardPage) {
	if (result.kind === 'redirect') {
		redirect(res, result.url)
		return
	}
	if (result.kind === 'linked') {
		renderAuthResult(req, res, result.merged, result.account, renderCardPage)
		return
	}
	res.setHeader('cache-control', 'no-store')
	sendText(res, `user: ${result.account}\ntoken: ${result.token}\n\nheader:\nAuthorization: Bearer ${result.token}\n`)
}

function renderVerifyPage (req, res, { code, displayAccount, actionVerb, apps }, renderCardPage) {
	let appsHtml = ''
	if (apps.length > 0) {
		const items = apps.map(app => {
			const checkedAttr = app.checked ? ' checked' : ''
			return `<label class="app-item"><input type="checkbox" name="app_id" value="${escapeHtml(app.id)}"${checkedAttr}><span>${escapeHtml(app.label)}</span>${app.account ? `<span class="app-meta">${escapeHtml(app.account)}</span>` : ''}</label>`
		}).join('')
		appsHtml = `<div class="app-list"><div class="app-list-title">Link connected apps</div>${items}</div>`
	}
	sendHtml(res, renderCardPage(
		req,
		`${APP_NAME} verify`,
		`${actionVerb} session for <strong>${escapeHtml(displayAccount)}</strong>`,
		`<form method="POST" action="/oauth/verify"><input type="hidden" name="code" value="${escapeHtml(code)}">${appsHtml}<button type="submit">${actionVerb} Session</button></form>`
	))
}

function createShell () {
	return {
		validateConfig (config) {
			parseSsoDomains(config.ssoDomains)
		},
		initDb (db) {
			db.logins = createLogins({ sqlite: db.sqlite, transaction: db.transaction, users: db.users, shares: db.shares })
			db.logins.init()
		},
		extendApi ({ db, providers, config, api }) {
			api.oauth = createOauthApi({ db, common: api.common, providers, config })
			api.shell = createShellApi({ db, common: api.common, providers, apps: api.apps, auth: api.auth, proxy: api.proxy, config })
		},
		formatShare (share, base) {
			return {
				userId: base.userId,
				account: share.account,
				...(share.authProvider ? { provider: share.authProvider } : {}),
				policy: base.policy
			}
		},
		isCorsRoute (pathname) {
			return pathname.startsWith('/.well-known/') || CORS_OAUTH_PATHS.has(pathname)
		},
		isApiRoute (pathname) {
			return pathname.startsWith('/.well-known/')
		},
		isRateLimitedRoute (pathname) {
			return pathname.startsWith('/oauth/')
		},
		handleRoot (req, res, { baseUrl }) {
			if (req.method === 'GET' || req.method === 'HEAD') {
				sendHtml(res, INDEX_HTML
					.replaceAll('{{APP_NAME}}', () => escapeHtml(APP_NAME))
					.replaceAll('{{APP_URL}}', () => escapeHtml(baseUrl))
					.replace('{{HEAD_META}}', () => renderHeadMeta({ baseUrl, title: APP_NAME, description: APP_DESCRIPTION })))
				return
			}
			throw httpError(405, 'Method Not Allowed')
		},
		wwwAuthenticate (baseUrl) {
			return `Bearer authorization_uri="${baseUrl}/oauth/authorize"`
		},
		createHttp ({ api, helpers }) {
			const { baseUrl, sendInitHtml, renderCardPage, readFormParams, parseJsonBody, getBody } = helpers
			async function handleRegister (req, res) {
				let body
				try {
					body = await parseJsonBody(req)
				} catch (err) {
					if (err.status !== 400) throw err
					throw httpError(400, err.message, { code: 'invalid_client_metadata' })
				}
				sendJson(res, api.oauth.registerClient(body), 201)
			}
			function handleAuthorize (req, res, query) {
				sendInitHtml(res, req, AUTHORIZE_HTML, api.oauth.prepareAuthorize(query), `${APP_NAME} sign in`)
			}
			async function handleAuthorizeConsent (req, res) {
				const params = await readFormParams(req)
				sendLoginResult(req, res, api.oauth.submitAuthorizeConsent({
					...searchParamsToObject(params),
					capabilities: params.getAll('capabilities')
				}, {
					base: baseUrl(req),
					ip: getClientIp(req),
					ua: req.headers['user-agent'] || null
				}), renderCardPage)
			}
			async function handleVerify (req, res, query) {
				if (req.method === 'GET') {
					renderVerifyPage(req, res, api.oauth.getVerifyContext(query.code), renderCardPage)
					return
				}
				const params = await readFormParams(req)
				sendLoginResult(req, res, api.oauth.submitVerify({
					code: params.get('code') || query.code,
					appIds: params.getAll('app_id'),
					ip: getClientIp(req),
					ua: req.headers['user-agent'] || null
				}), renderCardPage)
			}
			async function handleToken (req, res) {
				const params = await parseOauthBody(req, getBody)
				const tokenData = api.oauth.exchangeToken(params, {
					ip: getClientIp(req),
					ua: req.headers['user-agent'] || null
				})
				sendJson(res, tokenData, 200, { 'cache-control': 'no-store', pragma: 'no-cache' })
			}
			async function handleRevoke (req, res) {
				sendJson(res, api.oauth.revokeToken(await parseOauthBody(req, getBody)))
			}
			const oauthRoutes = Object.assign(Object.create(null), {
				'/oauth/register': { handler: handleRegister, logWarn: false },
				'/oauth/token': { handler: handleToken, logWarn: true },
				'/oauth/revoke': { handler: handleRevoke, logWarn: false }
			})
			return {
				restResources: {
					whoami: {
						GET (req, res, { token, query }) {
							sendJson(res, api.shell.whoami(token, query, baseUrl(req)))
						}
					},
					logins: {
						POST (req, res, { token, body }) {
							sendJson(res, api.shell.linkLogin(token, body, baseUrl(req)), 201)
						},
						item: {
							idKey: 'loginId',
							DELETE (req, res, { token, query, id }) {
								assertKeys(query, [])
								sendJson(res, api.shell.unlinkLogin(token, { loginId: id }))
							}
						}
					},
					sessions: {
						GET (req, res, { token, query }) {
							sendJson(res, api.shell.listSessions(token, query))
						},
						POST (req, res, { token, body }) {
							sendJson(res, api.auth.createSession(token, body), 201)
						},
						DELETE: helpers.revokeAllOthers,
						item: {
							idKey: 'sessionId',
							GET (req, res, { token, query, id }) {
								assertKeys(query, [])
								sendJson(res, api.shell.getSession(token, { sessionId: id }))
							},
							PATCH (req, res, { token, body, id }) {
								sendJson(res, api.shell.updateSession(token, { ...body, sessionId: id }))
							},
							DELETE (req, res, { token, query, id }) {
								assertKeys(query, [])
								sendJson(res, api.auth.revokeSession(token, { sessionId: id }))
							}
						}
					},
					apps: {
						GET (req, res, { token, query }) {
							sendJson(res, api.shell.listApps(token, query))
						},
						POST (req, res, { token, body }) {
							sendJson(res, api.apps.connect(token, body, baseUrl(req)), 201)
						},
						item: {
							idKey: 'appId',
							GET (req, res, { token, query, id }) {
								assertKeys(query, [])
								sendJson(res, api.shell.getApp(token, { appId: id }))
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
					shares: {
						POST (req, res, { token, body }) {
							sendJson(res, api.shell.share(token, body), 201)
						},
						DELETE (req, res, { token, query }) {
							assertKeys(query, ['appId', 'account', 'provider'])
							sendJson(res, api.shell.unshare(token, query))
						}
					},
					logs: {
						GET (req, res, { token, query }) {
							sendJson(res, api.shell.listLogs(token, query))
						}
					}
				},
				callbackModes: {
					auth ({ req, res, provider, oauthState, exchanged, base }) {
						sendLoginResult(req, res, api.oauth.completeUpstreamAuth({ provider, oauthState, exchanged, base }), renderCardPage)
					},
					login ({ req, res, provider, oauthState, exchanged, base }) {
						sendLoginResult(req, res, api.oauth.completeUpstreamLogin({
							provider,
							oauthState,
							exchanged,
							base,
							ua: req.headers['user-agent'] || null
						}), renderCardPage)
					}
				},
				browserRoutes: {
					'/oauth/authorize': (req, res, { query }) => handleAuthorize(req, res, query),
					'/oauth/authorize/consent': (req, res) => handleAuthorizeConsent(req, res),
					'/oauth/verify': (req, res, { query }) => handleVerify(req, res, query)
				},
				async handleExtra (req, res, { pathname }) {
					if (pathname === '/.well-known/oauth-protected-resource' || pathname.startsWith('/.well-known/oauth-protected-resource/')) {
						sendJson(res, api.oauth.getProtectedResourceMetadata(baseUrl(req), pathname))
						return true
					}
					if (
						pathname === '/.well-known/oauth-authorization-server' ||
						pathname.startsWith('/.well-known/oauth-authorization-server/') ||
						pathname === '/.well-known/openid-configuration' ||
						pathname.startsWith('/.well-known/openid-configuration/')
					) {
						sendJson(res, api.oauth.getAuthServerMetadata(baseUrl(req)))
						return true
					}
					const oauthRoute = oauthRoutes[pathname]
					if (!oauthRoute) return false
					try {
						if (req.method !== 'POST') {
							throw httpError(405, 'Method Not Allowed', { code: 'method_not_allowed' })
						}
						await oauthRoute.handler(req, res)
					} catch (err) {
						handleOauthJsonError(res, err, oauthRoute.logWarn)
					}
					return true
				}
			}
		},
		createMcp ({ api }) {
			return {
				defaultControlAction: 'whoami',
				controlProps: {
					loginId: { type: 'string', description: 'Target login key ID (optional for unlink_login).' },
					account: { type: 'string', description: 'Login key account or recipient user account identifier (e.g. email, username, or "provider:account").' },
					merge: { type: 'boolean', description: 'When action is link_login, set to true to merge an existing account into the current user if that login is already registered.' }
				},
				mergeControlActions (coreActions) {
					return {
						whoami: { cap: null, handle: api.shell.whoami, props: [] },
						...coreActions,
						list_sessions: { cap: null, handle: api.shell.listSessions, props: [] },
						get_session: { cap: null, handle: api.shell.getSession, props: ['sessionId'] },
						update_session: { cap: null, handle: api.shell.updateSession, props: ['sessionId', 'name', 'capabilities', 'rotateToken'] },
						list_logs: { cap: null, handle: api.shell.listLogs, props: ['sessionId', 'appId', 'provider', 'allowed', 'limit'] },
						get_app: { cap: null, handle: api.shell.getApp, props: ['appId'] },
						list_apps: { cap: 'audit', handle: api.shell.listApps, props: [] },
						share_app: { cap: 'admin', handle: api.shell.share, props: ['appId', 'account', 'provider', 'policy'] },
						unshare_app: { cap: 'admin', handle: api.shell.unshare, props: ['appId', 'account', 'provider'] },
						link_login: { cap: 'admin', handle: api.shell.linkLogin, props: ['provider', 'merge'] },
						unlink_login: { cap: 'admin', handle: api.shell.unlinkLogin, props: ['loginId', 'provider', 'account'] }
					}
				},
				decorateControlTool (tool, session) {
					if (!hasCapability(session, 'admin')) return tool
					tool.description = tool.description.replace('routing policies and usage logs.', 'routing policies, login keys, and usage logs.')
					if (tool.inputSchema?.properties?.provider) {
						tool.inputSchema.properties.provider.description = 'Upstream provider namespace / tool slug (e.g. "google", "stripe", "github"; exposes <provider>_api), sign-in OAuth provider (for share_app, unshare_app, link_login, unlink_login), or log filter (for list_logs).'
					}
					return tool
				},
				wwwAuthenticate (base, resourceSuffix) {
					return `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource${resourceSuffix}", authorization_uri="${base}/oauth/authorize"`
				}
			}
		},
		attachApp (app, { db, providers }) {
			app.bootstrapLocalAdmin = () => {
				if (providers.listOauthProviders('auth').length > 0) return null
				if (db.sessions.hasActiveAdmin()) return null
				const user = db.users.create()
				return db.sessions.create({
					userId: user.id,
					name: 'Local Admin',
					capabilities: ['admin']
				})
			}
		}
	}
}
