import {createHash} from 'node:crypto'
import {readProofDownloadQuery} from './proof-annex-query.js'
import {readDocumentPortalJson} from './document-portal-json.js'
import {
  AntifraudGatewayClient, GatewayProtectedRequestError, agreementOfflineMediaType, type AgreementSigningRequest, type RegisteredInvoiceCommunication,
} from './antifraud-gateway-client.js'

export type ReviewedAgreementSigningIntent = Omit<AgreementSigningRequest, 'original'>
export type AgreementPortalSession = Readonly<{
  gatewayAccessToken: string
  agreementCommunication?: RegisteredInvoiceCommunication
  /** An enrolled wallet adapter approves and signs the exact intent for this authenticated session. */
  signReviewedAgreement?: (intent: ReviewedAgreementSigningIntent) => Promise<string>
}>

type AgreementPortalConfiguration = Readonly<{
  portalOrigin: string
  gatewayEndpoint: string
  resolveSession(cookie: string): Promise<AgreementPortalSession | undefined>
  allowLoopbackTest?: boolean
  fetch?: typeof fetch
}>

const versionShape = /^z[1-9A-HJ-NP-Za-km-z]{60,79}$/u
const bindingShape = /^[a-f0-9]{64}$/u

export function createAgreementApprovalRoute(config: AgreementPortalConfiguration) {
  const portal = new URL(config.portalOrigin)
  const gateway = new URL(config.gatewayEndpoint)
  if ([portal, gateway].some(url => url.username || url.password || url.search || url.hash || url.pathname !== '/'
    || (url.protocol !== 'https:' && !(config.allowLoopbackTest && url.protocol === 'http:' && url.hostname === '127.0.0.1')))) {
    throw new Error('Agreement approval service configuration is invalid.')
  }

  return async function agreementPortal(request: Request): Promise<Response> {
    const url = new URL(request.url)
    const reading = request.method === 'GET'
    if (!reading && request.method !== 'POST') return answer({error: 'Agreement action unavailable.'}, 405)
    if (reading ? request.headers.get('sec-fetch-site') !== 'same-origin' : request.headers.get('origin') !== portal.origin) {
      return answer({error: 'This request must come from the portal.'}, 403)
    }
    const cookie = request.headers.get('cookie')
    if (!cookie) return answer({error: 'Sign in to review this agreement.'}, 401)
    try {
      const session = await config.resolveSession(cookie)
      if (!session?.gatewayAccessToken) return answer({error: 'Sign in to review this agreement.'}, 401)
      const sdk = new AntifraudGatewayClient({
        baseUrl: gateway.origin,
        allowLocalTestEndpoint: config.allowLoopbackTest === true,
        bearerCredential: async () => session.gatewayAccessToken,
        ...(session.agreementCommunication && {invoiceCommunication: session.agreementCommunication, registeredAgreementSigning: true}),
        fetch: (input, init) => (config.fetch ?? fetch)(input, {...init, signal: AbortSignal.timeout(12_000)}),
      })
      if (reading) {
        if (url.searchParams.has('inbox')) {
          const after = url.searchParams.get('after')
          if (url.searchParams.get('inbox') !== '1' || (after !== null && !bindingShape.test(after))
            || [...url.searchParams].length !== (after ? 2 : 1)) return answer({error: 'Invalid agreement invitation request.'}, 400)
          return answer(await sdk.listAgreementInvitations(after ?? undefined), 200)
        }
        const version = url.searchParams.get('version')
        if (url.searchParams.has('offline')) {
          const options = readProofDownloadQuery(url.searchParams, ['offline', 'version'])
          if (!version || !versionShape.test(version) || url.searchParams.get('offline') !== '1' || !options) {
            return answer({error: 'Invalid agreement download.'}, 400)
          }
          const {format, paper} = options
          const {body, size} = await sdk.downloadAgreementOfflinePackage(version, format, paper)
          const filename = format ? 'agreement-signature-annex.pdf' : 'agreement-offline.json'
          return new Response(body, {headers: {
            'content-type': format ? 'application/pdf' : agreementOfflineMediaType, 'content-length': String(size),
            'content-disposition': 'attachment; filename="' + filename + '"', 'cache-control': 'no-store',
            'x-content-type-options': 'nosniff',
          }})
        }
        const original = url.searchParams.get('original')
        if (!version || !versionShape.test(version) || (original !== null && original !== '1')
          || [...url.searchParams].length !== (original ? 2 : 1)) return answer({error: 'Invalid agreement review.'}, 400)
        const review = await sdk.prepareAgreementApproval(version)
        if (original) return new Response(Buffer.from(review.original), {headers: {
          'content-type': 'application/octet-stream', 'content-length': String(review.original.byteLength),
          'content-disposition': 'attachment; filename="agreement-original"', 'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        }})
        return answer({manifestVersion: review.manifestVersion, documentContentId: review.documentContentId,
          signing: review.signing, walletAvailable: !!session.signReviewedAgreement, reviewBinding: reviewBinding(review)}, 200)
      }

      if (url.search === '?action=publish-invitations') {
        const value = await readDocumentPortalJson(request)
        if (!value || Object.keys(value).length !== 1 || typeof value.manifestVersion !== 'string'
          || !versionShape.test(value.manifestVersion)) return answer({error: 'Invalid agreement invitation request.'}, 400)
        return answer(await sdk.publishAgreementInvitations(value.manifestVersion), 200)
      }
      const command = await approvalInput(request)
      if (url.search || !command) return answer({error: 'Invalid agreement approval.'}, 400)
      if (!session.signReviewedAgreement) return answer({error: 'An enrolled signing wallet is required.'}, 403)
      const review = await sdk.prepareAgreementApproval(command.manifestVersion)
      if (reviewBinding(review) !== command.reviewBinding) return answer({error: 'Review the current signing request again.'}, 409)
      const {manifestVersion, documentContentId, payload, keyId, signing} = review
      const proof = await session.signReviewedAgreement({manifestVersion, documentContentId, payload, keyId, signing})
      return answer(await sdk.submitAgreementProof(manifestVersion, proof), 200)
    } catch (error) {
      const status = error instanceof GatewayProtectedRequestError && [400, 401, 403, 404, 409].includes(error.status)
        ? error.status : 502
      return answer({error: 'The agreement action could not complete.'}, status)
    }
  }
}

function reviewBinding({manifestVersion, documentContentId, payload, keyId, signing}: AgreementSigningRequest): string {
  return createHash('sha256')
    .update(JSON.stringify(['agreement-portal-review-v1', manifestVersion, documentContentId, keyId, signing]))
    .update(payload)
    .digest('hex')
}

async function approvalInput(request: Request): Promise<{manifestVersion: string; reviewBinding: string} | undefined> {
  const value = await readDocumentPortalJson(request)
  if (!value || Object.keys(value).length !== 2 || typeof value.manifestVersion !== 'string' || !versionShape.test(value.manifestVersion)
    || typeof value.reviewBinding !== 'string' || !bindingShape.test(value.reviewBinding)) return undefined
  return {manifestVersion: value.manifestVersion, reviewBinding: value.reviewBinding}
}

function answer(body: object, status: number) {
  return Response.json(body, {status, headers: {'cache-control': 'no-store'}})
}
