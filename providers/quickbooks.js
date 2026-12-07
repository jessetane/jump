import { httpError } from '../util.js'

const REALM_ID_PATTERN = /^[A-Za-z0-9_-]+$/
const API_ORIGINS = Object.assign(Object.create(null), {
	production: 'https://quickbooks.api.intuit.com',
	sandbox: 'https://sandbox-quickbooks.api.intuit.com'
})

function getApiOrigin () {
	const env = (process.env.QUICKBOOKS_ENV || 'production').trim().toLowerCase()
	const origin = API_ORIGINS[env]
	if (!origin) {
		throw httpError(500, `Invalid QUICKBOOKS_ENV: ${process.env.QUICKBOOKS_ENV} (expected "production" or "sandbox")`)
	}
	return origin
}

export default {
	id: 'quickbooks',
	name: 'QuickBooks',
	traceHeaders: ['intuit_tid'],
	defaultHeaders: {
		accept: 'application/json'
	},
	toolDescription: 'Make HTTP requests to the QuickBooks Online Accounting API v3. Automatically attaches OAuth credentials and defaults Accept to application/json (override Accept e.g. application/pdf for PDF endpoints). Relative URLs resolve against the connected company base URL (/v3/company/<realmId>/).',
	urlParamDescription: "Target HTTPS URL or relative path against the connected company base URL (e.g. 'query?query=SELECT * FROM Invoice' or 'companyinfo/<realmId>').",
	oauth: {
		authUrl: 'https://appcenter.intuit.com/connect/oauth2',
		tokenUrl: 'https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer',
		tokenAuthMethod: 'basic',
		baseScopes: ['com.intuit.quickbooks.accounting'],
		async fetchAccount ({ query, fetchJson }) {
			const realmId = typeof query?.realmId === 'string' ? query.realmId.trim() : ''
			if (!REALM_ID_PATTERN.test(realmId)) {
				throw httpError(400, 'QuickBooks OAuth callback is missing a valid realmId.')
			}
			const baseUrl = `${getApiOrigin()}/v3/company/${realmId}`
			const data = await fetchJson(`${baseUrl}/companyinfo/${realmId}`, 'fetching company info', 'Failed to fetch QuickBooks company info')
			const companyName = typeof data?.CompanyInfo?.CompanyName === 'string' ? data.CompanyInfo.CompanyName.trim() : ''
			return {
				account: companyName ? `${companyName} (${realmId})` : realmId,
				baseUrl
			}
		},
		async revoke ({ token, clientId, clientSecret, fetch: fetchReq }) {
			if (!clientId || !clientSecret) return
			const auth = Buffer.from(`${clientId}:${clientSecret}`).toString('base64')
			const res = await fetchReq('https://developer.api.intuit.com/v2/oauth2/tokens/revoke', {
				method: 'POST',
				headers: {
					authorization: `Basic ${auth}`,
					accept: 'application/json',
					'content-type': 'application/json'
				},
				body: JSON.stringify({ token })
			})
			if (!res.ok) {
				throw new Error(`HTTP ${res.status}`)
			}
		}
	}
}
