import {AntifraudGatewayClient, fulfillmentRequestShape, GatewayProtectedRequestError,
  type InvoiceSettlementSelection} from './antifraud-gateway-client.js'

type AuthorizedInvoiceSelection = InvoiceSettlementSelection & Readonly<{gatewayAccessToken: string}>
type Configuration = Readonly<{
  portalOrigin: string
  gatewayEndpoint: string
  resolveSelection(cookie: string, invoiceReference: string): Promise<AuthorizedInvoiceSelection | undefined>
  allowLoopbackTest?: boolean
  fetch?: typeof fetch
}>

const respond = (body: object, status: number) => Response.json(body, {
  status, headers: {'cache-control': 'private, no-store', 'x-content-type-options': 'nosniff'},
})
const unavailable = () => respond({error: 'Invoice settlement is unavailable.'}, 404)

/** Private read-only route for an invoice selected and authorized by the hosting portal. */
export function createInvoiceSettlementRoute(config: Configuration) {
  const portal = new URL(config.portalOrigin)
  const gateway = new URL(config.gatewayEndpoint)
  const loopback = config.allowLoopbackTest === true && process.env.NODE_ENV === 'test'
  if ([portal, gateway].some(url => url.username || url.password || url.pathname !== '/' || url.search || url.hash ||
    (url.protocol !== 'https:' && !(loopback && url.protocol === 'http:' && url.hostname === '127.0.0.1')))) {
    throw new Error('Invoice settlement portal configuration is invalid.')
  }

  return async (request: Request): Promise<Response> => {
    if (request.method !== 'GET') return respond({error: 'Method unavailable.'}, 405)
    const url = new URL(request.url)
    if (url.origin !== portal.origin || request.headers.get('sec-fetch-site') !== 'same-origin') {
      return respond({error: 'This request must come from the portal.'}, 403)
    }
    const cookie = request.headers.get('cookie')
    if (!cookie) return respond({error: 'Sign in to view the invoice.'}, 401)
    const reference = url.searchParams.get('invoice')
    if (url.searchParams.size !== 1 || !reference || !fulfillmentRequestShape.test(reference)) {
      return respond({error: 'Invalid invoice reference.'}, 400)
    }
    try {
      const selected = await config.resolveSelection(cookie, reference)
      if (!selected?.gatewayAccessToken || selected.invoiceReference !== reference) return unavailable()
      const {invoiceReference, invoiceVersion, gatewayAccessToken} = selected
      const client = new AntifraudGatewayClient({baseUrl: gateway.origin, bearerCredential: async () => gatewayAccessToken,
        allowLocalTestEndpoint: loopback, ...(config.fetch ? {fetch: config.fetch} : {})})
      const result = await client.readInvoiceSettlement({invoiceReference, invoiceVersion})
      const current = await config.resolveSelection(cookie, reference)
      if (!current || current.invoiceReference !== invoiceReference || current.invoiceVersion !== invoiceVersion ||
        current.gatewayAccessToken !== gatewayAccessToken) return unavailable()
      return respond(result, 200)
    } catch (error) {
      if (error instanceof GatewayProtectedRequestError && [401, 403, 404].includes(error.status)) return unavailable()
      return respond({error: 'The invoice settlement could not be loaded.'}, 502)
    }
  }
}
