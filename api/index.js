import { createCommon } from './common.js'
import { createAppsApi } from './apps.js'
import { createAuthApi } from './auth.js'
import { createUsersApi } from './users.js'
import { createProxyApi } from './proxy.js'

export { createApi }

function createApi ({ db, providers, config = {}, formatShare = null }) {
	const common = createCommon({ db, providers, config })
	const auth = createAuthApi({ db, common })
	const users = createUsersApi({ db, auth })
	const apps = createAppsApi({ db, common, providers, formatShare })
	const proxy = createProxyApi({ db, common, providers, config })
	return {
		common,
		apps,
		auth,
		users,
		proxy
	}
}
