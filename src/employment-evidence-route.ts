import {isAbsolute} from 'node:path'
import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {AntifraudGatewayClient, GatewayProtectedRequestError} from './antifraud-gateway-client.js'
import {readDocumentPortalJson} from './document-portal-json.js'
import type {RegisteredInvoiceCommunication} from './invoice-verification-communication.js'

type EmploymentEvidencePortalConfiguration = Readonly<{
  portalOrigin: string
  gatewayEndpoint: string
  resolveSession(cookie: string): Promise<Readonly<{gatewayAccessToken: string}> | undefined>
  resolveCommunication(cookie: string, gatewayAccessToken: string): Promise<RegisteredInvoiceCommunication | undefined>
  allowLoopbackTest?: boolean
  fetch?: typeof fetch
}>

export function createConfiguredEmploymentEvidenceHandler(env: NodeJS.ProcessEnv = process.env) {
  return async (request: Request): Promise<Response> => {
    const portalOrigin = env.ANTIFRAUD_DOCUMENT_PORTAL_ORIGIN
    const gatewayEndpoint = env.ANTIFRAUD_DOCUMENT_GATEWAY_ORIGIN
    const modulePath = env.ANTIFRAUD_DOCUMENT_SESSION_MODULE
    if (!portalOrigin || !gatewayEndpoint || !modulePath || !isAbsolute(modulePath) || !modulePath.endsWith('.cjs')) {
      return unavailable()
    }
    try {
      const load = process.getBuiltinModule('node:module')?.createRequire(modulePath)
      const authority = load?.(modulePath) as {
        resolveDocumentSession?: EmploymentEvidencePortalConfiguration['resolveSession']
        resolveInvoiceCommunication?: EmploymentEvidencePortalConfiguration['resolveCommunication']
      } | undefined
      if (typeof authority?.resolveDocumentSession !== 'function' || typeof authority.resolveInvoiceCommunication !== 'function') {
        return unavailable()
      }
      return await createEmploymentEvidenceRoute({portalOrigin, gatewayEndpoint,
        resolveSession: authority.resolveDocumentSession, resolveCommunication: authority.resolveInvoiceCommunication,
        allowLoopbackTest: env.NODE_ENV !== 'production' && env.ANTIFRAUD_DOCUMENT_LOOPBACK_TEST === 'true',
      })(request)
    } catch {
      return unavailable()
    }
  }
}

export function createEmploymentEvidenceRoute(config: EmploymentEvidencePortalConfiguration) {
  const portal = new URL(config.portalOrigin)
  const gateway = new URL(config.gatewayEndpoint)
  if ([portal, gateway].some(url => url.username || url.password || url.search || url.hash || url.pathname !== '/'
    || (url.protocol !== 'https:' && !(config.allowLoopbackTest && url.protocol === 'http:' && url.hostname === '127.0.0.1')))) {
    throw new Error('Employment evidence service configuration is invalid.')
  }

  return async (request: Request): Promise<Response> => {
    if (request.method !== 'POST') return answer('Employment evidence action unavailable.', 405)
    const target = new URL(request.url)
    if (target.origin !== portal.origin || request.headers.get('origin') !== portal.origin) {
      return answer('This request must come from the portal.', 403)
    }
    const cookie = request.headers.get('cookie')
    if (!cookie) return answer('Sign in to download your employment evidence.', 401)
    const command = await readDocumentPortalJson(request)
    if (target.search || !command || Object.keys(command).some(key => key !== 'version' && key !== 'paper')
      || typeof command.version !== 'string' || (command.paper !== undefined && command.paper !== 'a4' && command.paper !== 'letter')) {
      return answer('Invalid employment evidence selection.', 400)
    }
    try {assertSha3_384EvidenceContentId(command.version)} catch {return answer('Invalid employment evidence selection.', 400)}

    try {
      const session = await config.resolveSession(cookie)
      if (!session?.gatewayAccessToken) return answer('Sign in to download your employment evidence.', 401)
      const communication = await config.resolveCommunication(cookie, session.gatewayAccessToken)
      if (!communication) return unavailable()
      const sdk = new AntifraudGatewayClient({baseUrl: gateway.origin,
        allowLocalTestEndpoint: config.allowLoopbackTest === true, bearerCredential: async () => session.gatewayAccessToken,
        invoiceCommunication: communication, fetch: (input, init) => (config.fetch ?? fetch)(input, {...init, signal: AbortSignal.timeout(30_000)}),
      })
      const {bytes, mediaType, fileName} = await sdk.readRegisteredEmploymentEvidence(command.version, command.paper)
      return new Response(Buffer.from(bytes), {headers: {'content-type': mediaType,
        'content-disposition': 'attachment; filename="' + fileName + '"', 'content-length': String(bytes.length),
        'cache-control': 'no-store', 'x-content-type-options': 'nosniff'}})
    } catch (error) {
      const status = error instanceof GatewayProtectedRequestError && [400, 401, 403, 404, 409].includes(error.status)
        ? error.status : 502
      return answer('The employment evidence request could not complete.', status)
    }
  }
}

function answer(error: string, status: number): Response {
  return Response.json({error}, {status, headers: {'cache-control': 'no-store'}})
}

function unavailable(): Response {
  return answer('Employment evidence is unavailable on this portal.', 503)
}
