import {createHash} from 'node:crypto'
import {isAbsolute} from 'node:path'
import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {
  AntifraudGatewayClient, fulfillmentRequestShape, GatewayProtectedRequestError, type InvoiceIssuanceReview,
} from './antifraud-gateway-client.js'
import {readDocumentPortalJson} from './document-portal-json.js'

type InvoiceSigningIntent = Omit<InvoiceIssuanceReview, 'originals'>
export type InvoiceIssuanceSession = Readonly<{
  gatewayAccessToken: string
  /** The enrolled organization wallet must authorize this exact intent and key in its own custody session. */
  signReviewedInvoice?: (intent: InvoiceSigningIntent) => Promise<string>
}>
type Configuration = Readonly<{
  portalOrigin: string
  gatewayEndpoint: string
  resolveSession(cookie: string): Promise<InvoiceIssuanceSession | undefined>
  decodeManifest: Parameters<AntifraudGatewayClient['prepareInvoiceIssuance']>[1]
  allowLoopbackTest?: boolean
  fetch?: typeof fetch
}>

const reviewDigest = /^[a-f0-9]{64}$/u

export async function serveConfiguredInvoiceIssuance(request: Request): Promise<Response> {
  const portalOrigin = process.env.ANTIFRAUD_DOCUMENT_PORTAL_ORIGIN
  const gatewayEndpoint = process.env.ANTIFRAUD_DOCUMENT_GATEWAY_ORIGIN
  const modulePath = process.env.ANTIFRAUD_DOCUMENT_SESSION_MODULE
  const unavailable = () => answer({error: 'Invoice issuance is unavailable on this portal.'}, 503)
  if (!portalOrigin || !gatewayEndpoint || !modulePath || !isAbsolute(modulePath) || !modulePath.endsWith('.cjs')) return unavailable()
  try {
    const resolve = process.getBuiltinModule('node:module')?.createRequire(modulePath)
    const trusted = resolve?.(modulePath) as {
      resolveDocumentSession?: Configuration['resolveSession']
      decodeInvoiceManifest?: Configuration['decodeManifest']
    }
    if (typeof trusted?.resolveDocumentSession !== 'function' || typeof trusted.decodeInvoiceManifest !== 'function') return unavailable()
    return await createInvoiceIssuanceRoute({portalOrigin, gatewayEndpoint, resolveSession: trusted.resolveDocumentSession,
      decodeManifest: trusted.decodeInvoiceManifest,
      allowLoopbackTest: process.env.NODE_ENV !== 'production' && process.env.ANTIFRAUD_DOCUMENT_LOOPBACK_TEST === 'true'})(request)
  } catch {
    return unavailable()
  }
}

export function createInvoiceIssuanceRoute(config: Configuration) {
  const portal = new URL(config.portalOrigin)
  const gateway = new URL(config.gatewayEndpoint)
  if ([portal, gateway].some(url => url.username || url.password || url.search || url.hash || url.pathname !== '/'
    || (url.protocol !== 'https:' && !(config.allowLoopbackTest && url.protocol === 'http:' && url.hostname === '127.0.0.1')))) {
    throw new Error('Invoice issuance configuration is invalid.')
  }

  return async (request: Request): Promise<Response> => {
    const reading = request.method === 'GET'
    if (!reading && request.method !== 'POST') return answer({error: 'Invoice action unavailable.'}, 405)
    if (reading ? request.headers.get('sec-fetch-site') !== 'same-origin' : request.headers.get('origin') !== portal.origin) {
      return answer({error: 'This request must come from the portal.'}, 403)
    }
    const query = new URL(request.url).searchParams
    const cookie = request.headers.get('cookie')
    if (!cookie) return signIn()
    try {
      const session = await config.resolveSession(cookie)
      if (!session?.gatewayAccessToken) return signIn()
      const sdk = new AntifraudGatewayClient({baseUrl: gateway.origin, allowLocalTestEndpoint: config.allowLoopbackTest === true,
        bearerCredential: async () => session.gatewayAccessToken,
        fetch: (input, init) => (config.fetch ?? fetch)(input, {...init, signal: AbortSignal.timeout(20_000)})})
      if (reading) {
        if (query.has('inbox')) {
          const after = query.get('after')
          if (query.get('inbox') !== '1' || (after !== null && !reviewDigest.test(after))
            || query.size !== (after ? 2 : 1)) return invalid()
          return answer(await sdk.listInvoiceIssuanceRequests(after ?? undefined), 200)
        }
        const id = query.get('request')
        const originalId = query.get('original')
        const binding = query.get('review')
        if (!id || !fulfillmentRequestShape.test(id) || (originalId !== null
          ? !validContentId(originalId) || !binding || !reviewDigest.test(binding) || query.size !== 3
          : binding !== null || query.size !== 1)) return invalid()
        const review = await sdk.prepareInvoiceIssuance(id, config.decodeManifest)
        const currentBinding = reviewBinding(review)
        if (originalId) {
          if (binding !== currentBinding) return refreshReview()
          const original = review.originals.find(entry => entry.contentId === originalId)
          if (!original || (original.mediaType !== 'application/pdf' && original.mediaType !== 'application/xml')) {
            return answer({error: 'Original unavailable.'}, 404)
          }
          return new Response(Buffer.from(original.original), {headers: {
            'content-type': original.mediaType, 'content-length': String(original.original.byteLength),
            'content-disposition': 'attachment; filename="invoice-original.' + (original.mediaType === 'application/pdf' ? 'pdf' : 'xml') + '"',
            'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
          }})
        }
        const {requestId, manifestVersion, issuerReference, invoiceReference, originals} = review
        return answer({requestId, manifestVersion, issuerReference, invoiceReference,
          originals: originals.map(({original, ...document}) => document),
          reviewBinding: currentBinding, walletAvailable: typeof session.signReviewedInvoice === 'function'}, 200)
      }

      const command = await readDocumentPortalJson(request)
      if (query.size || !command) return invalid()
      if (Object.keys(command).length === 1 && typeof command.invoiceReference === 'string'
        && fulfillmentRequestShape.test(command.invoiceReference)) {
        return answer(await sdk.requestInvoiceIssuance(command.invoiceReference), 201)
      }
      if (Object.keys(command).length !== 2 || typeof command.requestId !== 'string'
        || !fulfillmentRequestShape.test(command.requestId) || typeof command.reviewBinding !== 'string'
        || !reviewDigest.test(command.reviewBinding)) return invalid()
      if (typeof session.signReviewedInvoice !== 'function') return answer({error: 'An enrolled signing wallet is required.'}, 403)
      const review = await sdk.prepareInvoiceIssuance(command.requestId, config.decodeManifest)
      if (reviewBinding(review) !== command.reviewBinding) return refreshReview()
      const {originals, ...intent} = review
      const proof = await session.signReviewedInvoice(intent)
      const current = await config.resolveSession(cookie)
      if (current?.gatewayAccessToken !== session.gatewayAccessToken || typeof current.signReviewedInvoice !== 'function') return signIn()
      return answer(await sdk.submitInvoiceIssuanceProof(intent, proof), 200)
    } catch (error) {
      const status = error instanceof GatewayProtectedRequestError && [400, 401, 403, 404, 409].includes(error.status)
        ? error.status : 502
      return answer({error: 'The invoice action could not complete.'}, status)
    }
  }
}

function reviewBinding(review: InvoiceIssuanceReview): string {
  return createHash('sha256')
    .update(JSON.stringify(['invoice-portal-review-v1', review.requestId, review.manifestVersion, review.keyId]))
    .update(review.payload).digest('hex')
}

function validContentId(id: string): boolean {
  try {
    assertSha3_384EvidenceContentId(id)
    return true
  } catch {
    return false
  }
}

function signIn(): Response {
  return answer({error: 'Sign in to review the invoice.'}, 401)
}

function invalid(): Response {
  return answer({error: 'Invalid invoice approval.'}, 400)
}

function refreshReview(): Response {
  return answer({error: 'Review the current invoice again.'}, 409)
}

function answer(body: object, status: number): Response {
  return Response.json(body, {status, headers: {'cache-control': 'no-store'}})
}
