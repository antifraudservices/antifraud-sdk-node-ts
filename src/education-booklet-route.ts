import {AntifraudGatewayClient, GatewayProtectedRequestError, educationBookletMediaType} from './antifraud-gateway-client.js'
import {isAbsolute} from 'node:path'
import {readProofDownloadQuery} from './proof-annex-query.js'
import {readDocumentPortalJson} from './document-portal-json.js'
import type {RegisteredInvoiceCommunication} from './invoice-verification-communication.js'

type EducationPortalConfiguration = Readonly<{
  portalOrigin: string
  gatewayEndpoint: string
  resolveSession(cookie: string): Promise<Readonly<{gatewayAccessToken: string}> | undefined>
  resolveBookletCommunication?(cookie: string): Promise<RegisteredInvoiceCommunication | undefined>
  registeredAnnex?: true
  registeredPackage?: true
  allowLoopbackTest?: boolean
  fetch?: typeof fetch
}>

const reference = /^z[1-9A-HJ-NP-Za-km-z]{60,79}$/u
const cursor = /^[0-9a-f]{64}$/u

export function createConfiguredEducationBookletHandler(env: NodeJS.ProcessEnv = process.env) {
  return async (request: Request): Promise<Response> => {
    const portalOrigin = env.ANTIFRAUD_DOCUMENT_PORTAL_ORIGIN
    const gatewayEndpoint = env.ANTIFRAUD_DOCUMENT_GATEWAY_ORIGIN
    const modulePath = env.ANTIFRAUD_DOCUMENT_SESSION_MODULE
    const unavailable = () => answer({error: 'Education booklet export is unavailable on this portal.'}, 503)
    if (!portalOrigin || !gatewayEndpoint || !modulePath || !isAbsolute(modulePath) || !modulePath.endsWith('.cjs')) return unavailable()
    try {
      const resolve = process.getBuiltinModule('node:module')?.createRequire(modulePath)
      const authority = resolve?.(modulePath) as {
        resolveDocumentSession?: EducationPortalConfiguration['resolveSession']
        resolveInvoiceCommunication?: EducationPortalConfiguration['resolveBookletCommunication']
      } | undefined
      if (typeof authority?.resolveDocumentSession !== 'function') return unavailable()
      const registered = env.ANTIFRAUD_DOCUMENT_REGISTERED_EDUCATION_BOOKLETS === 'true'
      const resolveBookletCommunication = authority.resolveInvoiceCommunication
      if (registered && typeof resolveBookletCommunication !== 'function') return unavailable()
      return await createEducationBookletRoute({
        portalOrigin, gatewayEndpoint, resolveSession: authority.resolveDocumentSession,
        ...(registered && resolveBookletCommunication ? {resolveBookletCommunication, registeredAnnex: true, registeredPackage: true} : {}),
        allowLoopbackTest: env.NODE_ENV !== 'production' && env.ANTIFRAUD_DOCUMENT_LOOPBACK_TEST === 'true',
      })(request)
    } catch {
      return unavailable()
    }
  }
}

export function createEducationBookletRoute(config: EducationPortalConfiguration) {
  const portal = new URL(config.portalOrigin)
  const gateway = new URL(config.gatewayEndpoint)
  if ([portal, gateway].some(url => url.username || url.password || url.search || url.hash || url.pathname !== '/'
    || (url.protocol !== 'https:' && !(config.allowLoopbackTest && url.protocol === 'http:' && url.hostname === '127.0.0.1')))) {
    throw new Error('Education booklet service configuration is invalid.')
  }

  return async function educationPortal(request: Request): Promise<Response> {
    const url = new URL(request.url)
    const reading = request.method === 'GET'
    if (!reading && request.method !== 'POST') return answer({error: 'Education booklet action unavailable.'}, 405)
    if (reading ? request.headers.get('sec-fetch-site') !== 'same-origin' : request.headers.get('origin') !== portal.origin) {
      return answer({error: 'This request must come from the portal.'}, 403)
    }
    const cookie = request.headers.get('cookie')
    if (!cookie) return answer({error: 'Sign in to view your education credentials.'}, 401)
    try {
      const session = await config.resolveSession(cookie)
      if (!session?.gatewayAccessToken) return answer({error: 'Sign in to view your education credentials.'}, 401)
      const registeredAnnex = !reading && config.registeredAnnex === true && url.searchParams.get('format') === 'proof-annex'
      const registeredPackage = !reading && config.registeredPackage === true && !url.searchParams.has('format')
      const registered = registeredAnnex || registeredPackage || (reading && config.resolveBookletCommunication !== undefined)
      const communication = registered ? await config.resolveBookletCommunication?.(cookie) : undefined
      if (registered && !communication) {
        return answer({error: 'Education booklet access is unavailable on this portal.'}, 503)
      }
      const sdk = new AntifraudGatewayClient({
        baseUrl: gateway.origin, allowLocalTestEndpoint: config.allowLoopbackTest === true,
        bearerCredential: async () => session.gatewayAccessToken,
        ...(communication ? {invoiceCommunication: communication} : {}),
        fetch: (input, init) => (config.fetch ?? fetch)(input, {...init, signal: AbortSignal.timeout(30_000)}),
      })
      if (reading) {
        const after = url.searchParams.get('after')
        if ([...url.searchParams].length !== (after ? 1 : 0) || (after && !cursor.test(after))) {
          return answer({error: 'Invalid education collection request.'}, 400)
        }
        return answer(await sdk.listEducationBookletItems(after ?? undefined), 200)
      }

      const options = readProofDownloadQuery(url.searchParams)
      const command = await readDocumentPortalJson(request)
      const versions = command?.credentialVersions
      if (!options || !command || Object.keys(command).length !== 1 || !Array.isArray(versions)
        || !versions.length || versions.length > 16 || new Set(versions).size !== versions.length
        || versions.some(version => typeof version !== 'string' || !reference.test(version))) {
        return answer({error: 'Invalid education booklet selection.'}, 400)
      }
      const {format: printable, paper} = options
      const original = registeredAnnex ? await sdk.readRegisteredEducationBookletAnnex(versions, paper)
        : registeredPackage ? await sdk.readRegisteredEducationBookletPackage(versions) : undefined
      const {body, size} = original
        ? {body: Buffer.from(original.bytes), size: original.bytes.byteLength}
        : await sdk.downloadEducationBooklet(versions, printable, paper)
      const filename = printable ? 'education-booklet-annex.pdf' : 'education-booklet.json'
      return new Response(body, {headers: {'content-type': printable ? 'application/pdf' : educationBookletMediaType,
        'content-disposition': 'attachment; filename="' + filename + '"', 'content-length': String(size),
        'cache-control': 'no-store', 'x-content-type-options': 'nosniff'}})
    } catch (error) {
      const status = error instanceof GatewayProtectedRequestError && [400, 401, 403, 404, 409].includes(error.status)
        ? error.status : 502
      return answer({error: 'The education booklet request could not complete.'}, status)
    }
  }
}

function answer(value: object, status: number): Response {
  return Response.json(value, {status, headers: {'cache-control': 'no-store'}})
}
