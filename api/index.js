import { createCommon } from './common.js'
import { createAppsApi } from './apps.js'
import { createAuthApi } from './auth.js'
import { createUsersApi } from './users.js'
import { createOauthApi } from './oauth.js'
import { createProxyApi } from './proxy.js'
import { createShellApi } from './shell.js'

export { createApi }

function createApi ({ db, providers, config = {}, shell: includeShell = config.shell !== false }) {
	const common = createCommon({ db, providers, config })
	const auth = createAuthApi({ db, common })
	const users = createUsersApi({ db, auth })
	const apps = createAppsApi({ db, common, providers, config, shell: includeShell })
	const proxy = createProxyApi({ db, common, providers, config })
	const oauth = includeShell ? createOauthApi({ db, common, providers, config }) : null
	const shell = includeShell ? createShellApi({ db, common, providers, apps, auth, proxy, config }) : null
	return {
		common,
		apps,
		auth,
		users,
		oauth,
		proxy,
		shell
	}
}
