# jump
MCP & HTTP proxy for agents.

## Why
Giving agents access to APIs usually means installing or writing bespoke scripts or MCP servers, burning context on dozens of incomplete tool schemas and embedding raw API keys or OAuth tokens. Models already speak HTTP: `jump` turns any HTTP API into an MCP tool on the fly without wrapper code, handing out revocable, policy-scoped access to trusted or untrusted agents, scripts, and teammates without exposing upstream credentials.

## How

* **Client sessions** - Sign in from an MCP client via OAuth (or a local bootstrap token). Mint revocable / non-admin sessions for other agents and scripts.
* **Upstream apps** - Each linked provider exposes `<provider>_http` (for HTTP APIs) and/or `<provider>_mcp` (for upstream MCP servers):
	* **OAuth** - Ships with built-in configs in [`providers/`](providers); adding a new one is trivial (patches welcome).
	* **Static credentials** - Any HTTPS API at runtime using `Bearer`, `Basic`, custom HTTP `headers`, or `query` parameters.
* **Code mode** - Agents reach for scripts automatically on loops, bulk queries, and large payloads. `jump` enables the handoff with its streaming proxy and short-lived, policy-scoped bearer tokens.
* **Linking & sharing** - Link multiple apps to one session, fan one app across many sessions, or share apps with other users without exposing secrets.
* **Request policies** - Attach ordered `allow`/`deny` rules matching HTTP method, origin, path, query and body — or MCP method, origin, path and params — to any app, share or session link.

## Install
```sh
$ git clone https://github.com/jessetane/jump.git
$ cd jump
$ npm i
$ cp .env.example .env
```

For any OAuth provider in [`providers/`](providers), register `https://<host>/oauth/callback` as the redirect URI in the provider's developer console and set `<PROVIDER>_CLIENT_ID` and `<PROVIDER>_CLIENT_SECRET` in `.env`. If no OAuth providers are configured, `jump` bootstraps a `localhost` admin bearer token on first startup and prints it to stdout.

On first run, `jump` auto-generates `<DB_PATH>.key` alongside the database unless an encryption key is configured; see [Security](#security) before deploying to production.

## Usage
Point an OAuth-capable MCP client at `https://<host>/mcp` and sign in as an admin:

```json
{
	"mcpServers": {
		"jump": {
			"serverUrl": "https://<host>/mcp"
		}
	}
}
```

From an admin session, use the `control` tool to connect upstream apps, create scoped sessions and attach policies:

```javascript
// connect an OAuth provider (returns an interactive authorization URL; optional services pre-check permissions)
control({ action: 'connect_app', provider: 'google', name: 'Work Google', services: ['gmail', 'calendar:read', 'calendar:write'] })

// or connect a static HTTP API via browser form (keeps API keys out of agent context)
control({ action: 'connect_app', provider: 'stripe', name: 'Stripe', baseUrl: 'https://api.stripe.com' })

// or inline with Bearer shorthand or structured { bearer?, basic?, headers?, query? } credentials
control({
	action: 'connect_app',
	provider: 'stripe',
	name: 'Stripe',
	credentials: 'sk_live_...',
	baseUrl: 'https://api.stripe.com'
})

// or connect an upstream MCP server (oauth with discovery/DCR, static credentials, or credentials: null)
control({
	action: 'connect_app',
	provider: 'docs',
	protocol: 'mcp',
	name: 'Docs MCP',
	baseUrl: 'https://mcp.example.com/mcp',
	credentials: null,
	policy: [
		{ action: 'allow', methods: ['ping', 'tools/list'] },
		{ action: 'allow', methods: ['tools/call'], params: { name: ['list_*', 'get_*'] } },
		{ action: 'allow', methods: ['tools/call'], params: { name: 'search', arguments: { scope: 'public' } } }
	]
})

// create a non-admin session for an embedded/untrusted agent (returns a bearer token)
control({ action: 'create_session', name: 'Untrusted Agent' })

// link an app to that session with an origin/method/path/query policy
control({
	action: 'link_app',
	sessionId: '<session_id>',
	appId: '<app_id>',
	policy: [
		{
			action: 'allow',
			methods: ['GET'],
			origin: 'https://www.googleapis.com',
			path: '/calendar/v3/calendars/team@group.calendar.google.com'
		},
		{
			action: 'allow',
			origin: 'https://www.googleapis.com',
			path: '/calendar/v3/calendars/team@group.calendar.google.com/events/**',
			query: {
				sendUpdates: ['none', null]
			}
		}
	]
})

// share an app with another user under an optional ceiling policy
control({
	action: 'share_app',
	appId: '<app_id>',
	account: 'teammate@example.com',
	policy: [{ action: 'allow', methods: ['GET'], path: '/v1/customers/**' }]
})
```

For headless or embedded installations, pass a bearer token (from `create_session` or `https://<host>/oauth/authorize`) in `headers`:

```json
{
	"mcpServers": {
		"jump": {
			"serverUrl": "https://<host>/mcp",
			"headers": {
				"Authorization": "Bearer <token>"
			}
		}
	}
}
```

### Headless & Embedded Core
Set `HEADLESS=1` to disable the Shell surface (client OAuth/discovery, `/oauth/authorize`, `/oauth/verify`, `/api/whoami`, `/api/logins`, `whoami`/`link_login`/`unlink_login`, and account-based sharing). In headless mode, `share_app`, `unshare_app`, and `/api/shares` take `userId` instead of `account`/`provider`, and setting `ROOT_TOKEN` enables the `/api/users` lifecycle endpoints (`POST /api/users`, `DELETE /api/users/:id`, `POST /api/users/:id/sessions`) for provisioning users and sessions.

To embed `jump` directly in another Node process without the Shell surface:

```javascript
import { createCore } from 'jump/core'

const core = createCore({
	dbPath: './jump.db',
	encryptionKey: process.env.ENCRYPTION_KEY,
	appUrl: 'https://app.example.com',
	oauth: {
		google: { clientId: process.env.GOOGLE_CLIENT_ID, clientSecret: process.env.GOOGLE_CLIENT_SECRET }
	}
})

// core exposes { server, db, providers, api, handleHttp, handleMcp, close }
const { user } = core.api.users.create({ id: 'agent_1' })
const { session } = core.api.users.createSession({ userId: user.id, name: 'Runtime', capabilities: [] })
```

## API

### MCP

* `<provider>_http({ url, method?, body?, headers?, app? })` - Proxies an HTTP request to a linked upstream app.
* `<provider>_mcp({ method, params?, app? })` - Proxies a JSON-RPC request (`tools/list`, `tools/call`, `resources/*`, `prompts/*`, `ping`) to a linked upstream MCP server (`protocol: "mcp"`). Policy rules match `methods` (case-sensitive MCP methods or `tools/*`/`resources/*`/`prompts/*`) and `params` (field map mirroring JSON-RPC params, or `null` for empty params; empty `tools/call` `arguments: {}` matches `arguments: null`), skipping `query`/`body` predicates. `tools/list` is allowed explicitly and filters out uncallable tools by default across policy layers (relaxing `params.arguments` at list time); set `filter: false` on a `tools/list` allow rule to opt out on that layer.
* `control({ action, ... })` - Manages sessions, apps, shares, links, logins and usage logs. Actions are filtered by session capabilities (`[]` default worker for self/child session management and code mode, `["audit"]` for read-only visibility into sessions, apps and logs, `["admin"]` for full control):
	* `whoami` - Current user, linked logins, session info and linked apps (shell-only).
	* `list_sessions` - List active sessions (all sessions with `audit`/`admin`, or own + child sessions otherwise).
	* `get_session` - Get a session and its linked apps and policies.
	* `create_session` - Mint a new bearer session (with optional `capabilities`, `ttl` in seconds, linked apps, and `policy`).
	* `update_session` - Rename a session, update `capabilities`, or rotate its token.
	* `revoke_session` - Revoke the current session, a specific session, or `allOthers`.
	* `list_apps` - List connected and shared apps.
	* `get_app` - Get an app (including pinned `docs`) if linked to the current session, or any owned/shared app with `audit`.
	* `connect_app` - Connect an OAuth or static-credential upstream app (`protocol`: `"http"` default or `"mcp"`) with an optional app policy, pinned `docs`, `link` flag (defaults to `true` for the calling session; returns a browser setup URL when `credentials` are omitted, accepts `credentials: null` for unauthenticated MCP servers, or re-authenticates / rotates credentials for `appId`), and `returnUrl` (for browser/OAuth flows).
	* `update_app` - Update an app's name, `baseUrl`, static credentials, policy, or pinned `docs`.
	* `disconnect_app` - Remove an app (and revoke its upstream OAuth token).
	* `share_app` - Share an owned app with another user (`account`/`provider` in shell mode, `userId` in headless mode) under an optional ceiling policy.
	* `unshare_app` - Revoke an app share from a user (`account`/`provider` in shell mode, `userId` in headless mode).
	* `link_app` - Attach an app to a session with an optional policy.
	* `unlink_app` - Detach an app from a session.
	* `link_login` - Link an additional sign-in provider to the current user (or merge an existing account with `merge: true`, shell-only).
	* `unlink_login` - Unlink a sign-in provider from the current user (shell-only).
	* `list_logs` - Query proxied request audit logs.

### HTTP

```sh
# MCP & Static
GET    /                                        # landing page
GET    /style.css                               # shared ui stylesheet
POST   /mcp                                     # json-rpc mcp endpoint (also POST / and POST /mcp/*)

# OAuth & Discovery
GET    /.well-known/oauth-protected-resource    # rfc 9728 discovery
GET    /.well-known/oauth-authorization-server  # rfc 8414 discovery
POST   /oauth/register                          # rfc 7591 dynamic client registration
GET    /oauth/authorize                         # oauth / token sign-in screen
POST   /oauth/authorize/consent                 # oauth / token sign-in submission
GET    /oauth/verify                            # session activation & app selection screen
POST   /oauth/verify                            # session activation & app linking
POST   /oauth/token                             # oauth 2.0 pkce token exchange
POST   /oauth/revoke                            # rfc 7009 token revocation
GET    /oauth/callback                          # upstream oauth callback
GET    /apps/connect                            # static app credential form
POST   /apps/connect                            # static app credential submission
GET    /providers/:provider/connect             # upstream oauth scope selection
POST   /providers/:provider/consent             # upstream oauth redirect

# System & Identity
GET    /api/health                              # health check
GET    /api/whoami                              # session & linked apps info (shell-only)
POST   /api/logins                              # link sign-in provider (admin, shell-only)
DELETE /api/logins/:id                          # unlink sign-in provider (admin, shell-only)
POST   /api/users                               # create user (ROOT_TOKEN)
DELETE /api/users/:id                           # delete user (ROOT_TOKEN)
POST   /api/users/:id/sessions                  # create session for user (ROOT_TOKEN)

# Sessions
GET    /api/sessions                            # list sessions
POST   /api/sessions                            # create session
DELETE /api/sessions?allOthers=true             # revoke all other sessions (admin)
GET    /api/sessions/:id                        # get session
PATCH  /api/sessions/:id                        # update session
DELETE /api/sessions/:id                        # revoke session

# Apps, Links & Shares
GET    /api/providers                           # list configured oauth app providers
GET    /api/apps                                # list connected apps (audit)
GET    /api/apps/:id                            # get app and pinned docs (linked or audit)
POST   /api/apps                                # connect app (admin; optional protocol, returnUrl)
PATCH  /api/apps/:id                            # update app (admin)
DELETE /api/apps/:id                            # disconnect app (admin)
POST   /api/links                               # link app to session (admin)
DELETE /api/links?sessionId=...&appId=...       # unlink app from session (admin)
POST   /api/shares                              # share app with user (admin)
DELETE /api/shares?appId=...&account=...        # unshare app from user (optional provider; userId in headless, admin)

# Audit & Upstream Proxy
GET    /api/logs                                # list usage logs (sessionId, appId, provider, allowed, limit)
ALL    /api/:provider/*                         # streaming http proxy
```

`ALL /api/:provider/*` is the streaming HTTP interface for scripting, code mode, etc. Send `Authorization: Bearer <token>` (using a session or scoped `create_session` token) and append the same relative or full `url` and query string you would pass to `<provider>_http`. Pass `X-Upstream-App: <id>` (stripped before forwarding) when multiple apps share a provider.

For browser and OAuth connect flows (not inline static `credentials`), `POST /api/apps` also accepts a relative `returnUrl` (must start with `/`, rejecting `//` and `/\`). After credential submission, `POST /apps/connect` echoes `returnUrl` in its JSON response (and the browser form navigates to it), while `GET /oauth/callback` redirects to it with `302` (appending `?error=<error>` when upstream omits `code`, e.g. on cancellation, while keeping the setup code valid for retry).

## Security

* **Storage** - Session tokens and auth codes are stored as SHA-256 digests; upstream credentials are encrypted at rest with AES-256-GCM (per-write HKDF-SHA256). Keys load from `$CREDENTIALS_DIRECTORY/<name>.key`, `ENCRYPTION_KEY`, or `<DB_PATH>.key` (`0600`), with rotation via `.old` or `<new>,<old>`.
* **Auth & isolation** - Client sign-in uses OAuth 2.1 with S256 PKCE, `ALLOWED_REDIRECT_DOMAINS`, optional `OAUTH_PROVIDERS` role filtering (`auth` / `app`), and `SSO_DOMAINS` IdP pinning. Default sessions are restricted to their linked tools and can only mint narrower child sessions (subset of apps, inherited ceilings, capped TTL); `audit` grants read-only inspection across sessions, apps, and logs, and `admin` grants full control. `ROOT_TOKEN` (when set) uses a constant-time digest check, only authorizes `/api/users` lifecycle endpoints, and returns `404` when unset.
* **Upstream proxy** - Credentials are redacted from responses and logs and stripped across cross-origin redirects. Every hop blocks private/metadata IPs at DNS resolution, and app, share, parent ceiling, and session policies are each enforced independently.
* **Deployment** - Binds to `127.0.0.1` by default and derives public URLs from `APP_URL` (or `Host` / loopback `X-Forwarded-*`). In production, set `APP_URL` or run behind a local reverse proxy that overwrites those headers, and supply the encryption key via systemd credentials or `ENCRYPTION_KEY`.

## Test
```sh
$ npm test
```

## License
MIT
