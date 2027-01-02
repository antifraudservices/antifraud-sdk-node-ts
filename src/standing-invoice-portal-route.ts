import {isAbsolute} from 'node:path'
import {AntifraudGatewayClient, GatewayProtectedRequestError} from './antifraud-gateway-client.js'
import {readDocumentPortalJson} from './document-portal-json.js'
import type {RegisteredInvoiceCommunication} from './invoice-verification-communication.js'

type Connection = Readonly<{reference: string; label: string}>
type StandingInvoicePortalSession = Readonly<{gatewayAccessToken: string; documentRecipients?: readonly Connection[]}>
type Configuration = Readonly<{
  portalOrigin: string
  gatewayEndpoint: string
  resolveSession(cookie: string): Promise<StandingInvoicePortalSession | undefined>
  resolveInvoiceCommunication(cookie: string, token: string): Promise<RegisteredInvoiceCommunication | undefined>
  allowLoopbackTest?: boolean
  fetch?: typeof fetch
}>

const invoiceId = /^z[1-9A-HJ-NP-Za-km-z]{60,79}$/u
const ruleIdShape = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u
const connectionReference = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u
const headers = {'cache-control': 'no-store'}
const invalid = () => Response.json({error: 'Invalid future invoice authorization request.'}, {status: 400, headers})
const unavailable = (status: number) => Response.json({error: 'Future invoice authorization is unavailable.'}, {status, headers})

export async function serveConfiguredStandingInvoicePortal(request: Request): Promise<Response> {
  const portalOrigin = process.env.ANTIFRAUD_DOCUMENT_PORTAL_ORIGIN
  const gatewayEndpoint = process.env.ANTIFRAUD_DOCUMENT_GATEWAY_ORIGIN
  const modulePath = process.env.ANTIFRAUD_DOCUMENT_SESSION_MODULE
  if (!portalOrigin || !gatewayEndpoint || !modulePath || !isAbsolute(modulePath) || !modulePath.endsWith('.cjs')) return unavailable(503)
  try {
    const resolve = process.getBuiltinModule('node:module')?.createRequire(modulePath)
    const source = resolve?.(modulePath) as {resolveDocumentSession?: Configuration['resolveSession']
      resolveInvoiceCommunication?: Configuration['resolveInvoiceCommunication']}
    if (typeof source?.resolveDocumentSession !== 'function'
      || typeof source.resolveInvoiceCommunication !== 'function') return unavailable(503)
    return await createStandingInvoicePortalRoute({
      portalOrigin, gatewayEndpoint, resolveSession: source.resolveDocumentSession,
      resolveInvoiceCommunication: source.resolveInvoiceCommunication,
      allowLoopbackTest: process.env.NODE_ENV !== 'production' && process.env.ANTIFRAUD_DOCUMENT_LOOPBACK_TEST === 'true',
    })(request)
  } catch {
    return unavailable(503)
  }
}

export function createStandingInvoicePortalRoute(config: Configuration) {
  const portal = new URL(config.portalOrigin)
  const gateway = new URL(config.gatewayEndpoint)
  if ([portal, gateway].some(url => url.username || url.password || url.search || url.hash || url.pathname !== '/'
    || (url.protocol !== 'https:' && !(config.allowLoopbackTest && url.protocol === 'http:' && url.hostname === '127.0.0.1')))) {
    throw new Error('Future invoice service configuration is invalid.')
  }
  return async function standingInvoices(request: Request): Promise<Response> {
    const reading = request.method === 'GET'
    if (!reading && request.method !== 'POST') return unavailable(405)
    if (reading ? request.headers.get('sec-fetch-site') !== 'same-origin' : request.headers.get('origin') !== portal.origin) {
      return unavailable(403)
    }
    const cookie = request.headers.get('cookie')
    if (!cookie) return unavailable(401)
    try {
      const session = await config.resolveSession(cookie)
      if (!session?.gatewayAccessToken) return unavailable(401)
      const invoiceCommunication = await config.resolveInvoiceCommunication(cookie, session.gatewayAccessToken)
      if (!invoiceCommunication) return unavailable(503)
      const sdk = new AntifraudGatewayClient({
        invoiceCommunication,
        baseUrl: gateway.origin, allowLocalTestEndpoint: config.allowLoopbackTest === true,
        bearerCredential: async () => session.gatewayAccessToken,
        fetch: (input, init) => (config.fetch ?? fetch)(input, {...init, cache: 'no-store', signal: AbortSignal.timeout(12_000)}),
      })
      const recipients = new Map<string, string>()
      for (const choice of (session.documentRecipients ?? []).slice(0, 30)) {
        if (choice && typeof choice.reference === 'string' && connectionReference.test(choice.reference)
          && typeof choice.label === 'string' && choice.label.trim() && choice.label.length <= 100) {
          recipients.set(choice.reference, choice.label)
        }
      }

      const query = new URL(request.url).searchParams
      if (reading) {
        const artifactId = query.get('invoice')
        if (query.size !== 1 || !artifactId || !invoiceId.test(artifactId)) return invalid()
        const rows = await sdk.listStandingInvoiceDisclosures(artifactId)
        if (rows.length > 25) return unavailable(502)
        return Response.json({
          recipients: [...recipients].map(([reference, label]) => ({reference, label})),
          entries: rows.map(({id, issuerReference, expiresAt, recipientReference}) => ({
            id, issuerReference, expiresAt, recipientLabel: recipients.get(recipientReference) ?? 'Accounting connection',
          })),
        }, {headers})
      }

      if (query.size) return invalid()
      const body = await readDocumentPortalJson(request)
      if (!body || typeof body.artifactId !== 'string' || !invoiceId.test(body.artifactId)) return invalid()
      const {artifactId} = body
      if (body.action === 'authorize') {
        const {recipientReference, durationHours} = body
        if (Object.keys(body).length !== 4 || typeof recipientReference !== 'string' || !connectionReference.test(recipientReference)
          || typeof durationHours !== 'number' || ![1, 24, 168].includes(durationHours)) return invalid()
        if (!recipients.has(recipientReference)) return unavailable(403)
        const {id, issuerReference, expiresAt} = await sdk.createStandingInvoiceDisclosure({
          artifactId, recipientReference, expiresAt: Date.now() + durationHours * 3_600_000,
        })
        return Response.json({id, issuerReference, expiresAt}, {status: 201, headers})
      }
      if (body.action === 'withdraw' && Object.keys(body).length === 3 && typeof body.ruleId === 'string' && ruleIdShape.test(body.ruleId)) {
        await sdk.revokeStandingInvoiceDisclosure(artifactId, body.ruleId)
        return new Response(null, {status: 204, headers})
      }
      return invalid()
    } catch (error) {
      return unavailable(error instanceof GatewayProtectedRequestError && [400, 401, 403, 404, 409].includes(error.status)
        ? error.status : 502)
    }
  }
}
