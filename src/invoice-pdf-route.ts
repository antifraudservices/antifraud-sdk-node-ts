import {isDeepStrictEqual} from 'node:util'
import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {
  AntifraudGatewayClient, fulfillmentRequestShape, GatewayProtectedRequestError,
  type DisclosedInvoiceOriginalSelection, type IndexedInvoiceOriginalSelection, type RegisteredInvoiceCommunication,
} from './antifraud-gateway-client.js'

export type AuthorizedInvoicePdfSelection = Readonly<{invoiceReference: string; gatewayAccessToken: string}> & (
  | (Readonly<{kind: 'indexed'}> & Omit<IndexedInvoiceOriginalSelection, 'representation'>)
  | (Readonly<{kind: 'disclosed'}> & Omit<DisclosedInvoiceOriginalSelection, 'representation'>)
)

type Configuration = Readonly<{
  portalOrigin: string
  gatewayEndpoint: string
  resolveSelection(cookie: string, invoiceReference: string, manifestVersion?: string): Promise<AuthorizedInvoicePdfSelection | undefined>
  resolveInvoiceCommunication?(cookie: string, selection: AuthorizedInvoicePdfSelection): Promise<RegisteredInvoiceCommunication | undefined>
  allowLoopbackTest?: boolean
  fetch?: typeof fetch
}>

const privateHeaders = {'cache-control': 'private, no-store', 'x-content-type-options': 'nosniff'}
const respond = (error: string, status: number) => Response.json({error}, {status, headers: privateHeaders})
const unavailable = () => respond('The verified invoice PDF is unavailable.', 404)

/** Serve the exact authorized invoice PDF as a private attachment from the portal's origin. */
export function createVerifiedInvoicePdfRoute(config: Configuration) {
  const portal = new URL(config.portalOrigin)
  const gateway = new URL(config.gatewayEndpoint)
  const loopback = config.allowLoopbackTest === true && process.env.NODE_ENV === 'test'
  if ([portal, gateway].some(url => url.username || url.password || url.pathname !== '/' || url.search || url.hash ||
    (url.protocol !== 'https:' && !(loopback && url.protocol === 'http:' && url.hostname === '127.0.0.1')))) {
    throw new Error('Invoice PDF portal configuration is invalid.')
  }

  return async (request: Request): Promise<Response> => {
    if (request.method !== 'GET') return respond('Method unavailable.', 405)
    const url = new URL(request.url)
    if (url.origin !== portal.origin || request.headers.get('sec-fetch-site') !== 'same-origin') {
      return respond('This request must come from the portal.', 403)
    }
    const cookie = request.headers.get('cookie')
    if (!cookie) return respond('Sign in to view the invoice.', 401)
    const reference = url.searchParams.get('invoice')
    const version = url.searchParams.get('version') ?? undefined
    if (url.searchParams.size !== (version === undefined ? 1 : 2) || !reference || !fulfillmentRequestShape.test(reference)) {
      return respond('Invalid invoice reference.', 400)
    }
    if (version !== undefined) {
      try {
        assertSha3_384EvidenceContentId(version)
      } catch {
        return respond('Invalid invoice version.', 400)
      }
    }

    try {
      const selected = structuredClone(await config.resolveSelection(cookie, reference, version))
      if (!selected?.gatewayAccessToken || selected.invoiceReference !== reference ||
        (version !== undefined && selected.manifestVersion !== version)) return unavailable()
      const invoiceCommunication = selected.kind === 'indexed' && config.resolveInvoiceCommunication
        ? await config.resolveInvoiceCommunication(cookie, selected) : undefined
      if (selected.kind === 'indexed' && config.resolveInvoiceCommunication && !invoiceCommunication) return unavailable()
      const client = new AntifraudGatewayClient({
        baseUrl: gateway.origin, bearerCredential: async () => selected.gatewayAccessToken,
        ...(invoiceCommunication ? {invoiceCommunication} : {}),
        allowLocalTestEndpoint: loopback, ...(config.fetch ? {fetch: config.fetch} : {}),
      })
      const original = selected.kind === 'indexed'
        ? await client.readVerifiedIndexedInvoiceOriginal({...selected, representation: 'invoice-pdf'})
        : await client.readVerifiedDisclosedInvoiceOriginal({...selected, representation: 'invoice-pdf'})
      if (!isDeepStrictEqual(await config.resolveSelection(cookie, reference, version), selected)) return unavailable()
      return new Response(new Uint8Array(original.bytes), {headers: {
        ...privateHeaders, 'content-type': 'application/pdf', 'content-disposition': 'attachment; filename="invoice.pdf"',
      }})
    } catch (error) {
      if (error instanceof GatewayProtectedRequestError && [401, 403, 404].includes(error.status)) return unavailable()
      return respond('The verified invoice PDF could not be loaded.', 502)
    }
  }
}
