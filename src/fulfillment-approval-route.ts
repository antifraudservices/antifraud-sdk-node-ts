import {createHash} from 'node:crypto'
import {isAbsolute} from 'node:path'
import {
  AntifraudGatewayClient, fulfillmentRequestShape, GatewayProtectedRequestError, type FulfillmentReview, type RegisteredInvoiceCommunication,
} from './antifraud-gateway-client.js'
import {readDocumentPortalJson} from './document-portal-json.js'

export type FulfillmentPortalSession = Readonly<{
  gatewayAccessToken: string
  fulfillmentCommunication?: RegisteredInvoiceCommunication
  signReviewedFulfillment?: (intent: Omit<FulfillmentReview, 'original'>) => Promise<string>
}>
type Configuration = Readonly<{
  portalOrigin: string
  gatewayEndpoint: string
  resolveSession(cookie: string): Promise<FulfillmentPortalSession | undefined>
  allowLoopbackTest?: boolean
  fetch?: typeof fetch
}>

export async function serveConfiguredFulfillmentApproval(request: Request): Promise<Response> {
  const portalOrigin = process.env.ANTIFRAUD_DOCUMENT_PORTAL_ORIGIN
  const gatewayEndpoint = process.env.ANTIFRAUD_DOCUMENT_GATEWAY_ORIGIN
  const modulePath = process.env.ANTIFRAUD_DOCUMENT_SESSION_MODULE
  const unavailable = () => answer({error: 'Fulfillment approval is unavailable on this portal.'}, 503)
  if (!portalOrigin || !gatewayEndpoint || !modulePath || !isAbsolute(modulePath) || !modulePath.endsWith('.cjs')) return unavailable()
  try {
    const resolve = process.getBuiltinModule('node:module')?.createRequire(modulePath)
    const trusted = resolve?.(modulePath) as {
      resolveDocumentSession?: Configuration['resolveSession']
      resolveInvoiceCommunication?: (cookie: string, token: string) => Promise<RegisteredInvoiceCommunication | undefined>
    } | undefined
    const resolveSession = trusted?.resolveDocumentSession
    const resolveCommunication = trusted?.resolveInvoiceCommunication
    if (typeof resolveSession !== 'function' || typeof resolveCommunication !== 'function') return unavailable()
    return await createFulfillmentApprovalRoute({portalOrigin, gatewayEndpoint, async resolveSession(cookie) {
      const session = await resolveSession(cookie)
      if (!session?.gatewayAccessToken) return undefined
      const fulfillmentCommunication = await resolveCommunication(cookie, session.gatewayAccessToken)
      return fulfillmentCommunication ? {...session, fulfillmentCommunication} : undefined
    },
      allowLoopbackTest: process.env.NODE_ENV !== 'production' && process.env.ANTIFRAUD_DOCUMENT_LOOPBACK_TEST === 'true'})(request)
  } catch {
    return unavailable()
  }
}

export function createFulfillmentApprovalRoute(config: Configuration) {
  const portal = new URL(config.portalOrigin)
  const gateway = new URL(config.gatewayEndpoint)
  if ([portal, gateway].some(url => url.username || url.password || url.search || url.hash || url.pathname !== '/'
    || (url.protocol !== 'https:' && !(config.allowLoopbackTest && url.protocol === 'http:' && url.hostname === '127.0.0.1')))) {
    throw new Error('Fulfillment approval service configuration is invalid.')
  }
  return async (request: Request): Promise<Response> => {
    const query = new URL(request.url).searchParams
    const reading = request.method === 'GET'
    if (!reading && request.method !== 'POST') return answer({error: 'Fulfillment action unavailable.'}, 405)
    if (reading ? request.headers.get('sec-fetch-site') !== 'same-origin' : request.headers.get('origin') !== portal.origin) {
      return answer({error: 'This request must come from the portal.'}, 403)
    }
    const cookie = request.headers.get('cookie')
    if (!cookie) return answer({error: 'Sign in to review the receipt.'}, 401)
    try {
      const session = await config.resolveSession(cookie)
      if (!session?.gatewayAccessToken) return answer({error: 'Sign in to review the receipt.'}, 401)
      const sdk = new AntifraudGatewayClient({baseUrl: gateway.origin, allowLocalTestEndpoint: config.allowLoopbackTest === true,
        bearerCredential: async () => session.gatewayAccessToken,
        ...(session.fulfillmentCommunication && {invoiceCommunication: session.fulfillmentCommunication, registeredFulfillment: true}),
        fetch: (input, init) => (config.fetch ?? fetch)(input, {...init, signal: AbortSignal.timeout(20_000)})})
      if (reading) {
        if (query.has('inbox')) {
          const after = query.get('after')
          if (query.get('inbox') !== '1' || (after !== null && !/^[0-9a-f]{64}$/u.test(after))
            || query.size !== (after ? 2 : 1)) return invalid()
          return answer(await sdk.listFulfillmentRequests(after ?? undefined), 200)
        }
        const id = query.get('request')
        const original = query.get('original')
        if (!id || !fulfillmentRequestShape.test(id) || (original !== null && original !== '1')
          || query.size !== (original ? 2 : 1)) return invalid()
        const review = await sdk.prepareFulfillmentAcceptance(id)
        if (original) return new Response(Buffer.from(review.original), {headers: {
          'content-type': review.mediaType, 'content-length': String(review.original.byteLength),
          'content-disposition': 'attachment; filename="acceptance.' + (review.mediaType === 'application/pdf' ? 'pdf' : 'xml') + '"',
          'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
        }})
        const {requestId, contentId, documentReference, role, supplierReference, receiverReference} = review
        return answer({requestId, contentId, documentReference, role, supplierReference, receiverReference,
          walletAvailable: !!session.signReviewedFulfillment, reviewBinding: reviewBinding(review)}, 200)
      }
      const command = await readDocumentPortalJson(request)
      if (query.size || !command) return invalid()
      if (Object.keys(command).length === 1 && typeof command.orderReference === 'string'
        && fulfillmentRequestShape.test(command.orderReference)) {
        return answer(await sdk.issueFulfillmentRequest(command.orderReference), 201)
      }
      if (Object.keys(command).length !== 2 || typeof command.requestId !== 'string'
        || !fulfillmentRequestShape.test(command.requestId) || typeof command.reviewBinding !== 'string'
        || !/^[0-9a-f]{64}$/u.test(command.reviewBinding)) return invalid()
      if (!session.signReviewedFulfillment) return answer({error: 'An enrolled signing wallet is required.'}, 403)
      const review = await sdk.prepareFulfillmentAcceptance(command.requestId)
      if (reviewBinding(review) !== command.reviewBinding) return answer({error: 'Review the current signing request again.'}, 409)
      const {original, ...intent} = review
      const proof = await session.signReviewedFulfillment(intent)
      return answer(await sdk.submitFulfillmentProof(intent, proof), 200)
    } catch (error) {
      const status = error instanceof GatewayProtectedRequestError && [400, 401, 403, 404, 409].includes(error.status)
        ? error.status : 502
      return answer({error: 'The fulfillment action could not complete.'}, status)
    }
  }
}

function reviewBinding(review: FulfillmentReview): string {
  return createHash('sha256')
    .update(JSON.stringify(['fulfillment-portal-review-v1', review.requestId, review.contentId, review.mediaType, review.keyId]))
    .update(review.payload).digest('hex')
}

function invalid(): Response {
  return answer({error: 'Invalid fulfillment approval.'}, 400)
}

function answer(body: object, status: number): Response {
  return Response.json(body, {status, headers: {'cache-control': 'no-store'}})
}
