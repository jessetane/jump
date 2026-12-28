#!/usr/bin/env node

import fs from 'node:fs'
import { pathToFileURL } from 'node:url'
import { loadConfigFromEnv } from './config.js'
import { createApp } from './server.js'
import { APP_NAME } from './util.js'

export { createApp, loadConfigFromEnv }

const isMain = Boolean(process.argv[1] && fs.existsSync(process.argv[1]) && pathToFileURL(fs.realpathSync(process.argv[1])).href === import.meta.url)
if (isMain) {
	try {
		process.loadEnvFile()
	} catch (err) {
		if (err.code !== 'ENOENT') throw err
	}
	const host = process.env.HOST || '127.0.0.1'
	const port = process.env.PORT || '8080'
	const app = createApp(loadConfigFromEnv(process.env))
	if (app.bootstrapLocalAdmin) {
		const bootstrapped = app.bootstrapLocalAdmin()
		if (bootstrapped) {
			console.log(`[bootstrap] Admin session created for localhost: ${bootstrapped.token}`)
		}
	}
	app.server.listen(port, host, () => {
		console.log(`${APP_NAME} listening on ${host}:${port}`)
	})
	let shuttingDown = false
	async function shutdown () {
		if (shuttingDown) return
		shuttingDown = true
		await app.close()
		process.exit(0)
	}
	process.on('SIGINT', shutdown)
	process.on('SIGTERM', shutdown)
}
