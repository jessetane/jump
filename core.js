import { createApp } from './server.js'

export { createCore }

function createCore (config = {}) {
	const app = createApp(config, { shell: false })
	return {
		server: app.server,
		db: app.db,
		providers: app.providers,
		api: app.api,
		handleHttp: app.http.handleHttp,
		handleMcp: app.mcp.handleMcp,
		close: app.close
	}
}
