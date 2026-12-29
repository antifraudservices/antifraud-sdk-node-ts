import {DocumentUploadAdmissionError, documentUploadReasonHeader} from './document-upload-feedback.js'
import {isAbsolute} from 'node:path'
import {randomUUID} from 'node:crypto'
import {
  AntifraudGatewayClient, documentSectionEntryId, documentSectionId,
  GatewayProtectedRequestError, prepareConfidentialArtifactUpload,
} from './antifraud-gateway-client.js'
import {readDocumentPortalJson} from './document-portal-json.js'
import type {RegisteredInvoiceCommunication} from './invoice-verification-communication.js'

type DocumentProviderChoice = Readonly<{reference: string; label: string}>
type PortalSession = Readonly<{
  gatewayAccessToken: string
  documentProviders?: readonly DocumentProviderChoice[]
}>
type SectionPortalConfiguration = Readonly<{
  portalOrigin: string
  gatewayEndpoint: string
  resolveSession(cookie: string): Promise<PortalSession | undefined>
  resolveSectionCommunication?(cookie: string): Promise<RegisteredInvoiceCommunication | undefined>
  allowLoopbackTest?: boolean
  fetch?: typeof fetch
}>

const maxUploadBytes = 700 * 1024
const classificationShape = /^[^\s\p{Cc}]{1,256}$/u
const referenceShape = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u
const versionShape = /^z[1-9A-HJ-NP-Za-km-z]{60,79}$/u
const mediaTypeShape = /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/u
const filenameShape = /^[A-Za-z0-9_(). -]{1,160}$/u

export async function serveConfiguredDocumentSections(request: Request): Promise<Response> {
  const portalOrigin = process.env.ANTIFRAUD_DOCUMENT_PORTAL_ORIGIN
  const gatewayEndpoint = process.env.ANTIFRAUD_DOCUMENT_GATEWAY_ORIGIN
  const modulePath = process.env.ANTIFRAUD_DOCUMENT_SESSION_MODULE
  const unavailable = () => answer({error: 'Document sections are unavailable on this portal.'}, 503)
  if (!portalOrigin || !gatewayEndpoint || !modulePath || !isAbsolute(modulePath) || !modulePath.endsWith('.cjs')) return unavailable()
  try {
    const resolve = process.getBuiltinModule('node:module')?.createRequire(modulePath)
    const source = resolve?.(modulePath) as {resolveDocumentSession?: SectionPortalConfiguration['resolveSession'];
      resolveSectionCommunication?: SectionPortalConfiguration['resolveSectionCommunication']}
    if (typeof source?.resolveDocumentSession !== 'function') return unavailable()
    const registered = process.env.ANTIFRAUD_DOCUMENT_REGISTERED_SECTION_READS === 'true'
    if (registered && typeof source.resolveSectionCommunication !== 'function') return unavailable()
    return await createDocumentSectionRoute({
      portalOrigin, gatewayEndpoint, resolveSession: source.resolveDocumentSession,
      ...(registered && source.resolveSectionCommunication ? {resolveSectionCommunication: source.resolveSectionCommunication} : {}),
      allowLoopbackTest: process.env.NODE_ENV !== 'production' && process.env.ANTIFRAUD_DOCUMENT_LOOPBACK_TEST === 'true',
    })(request)
  } catch {
    return unavailable()
  }
}

export function createDocumentSectionRoute(config: SectionPortalConfiguration) {
  const portal = new URL(config.portalOrigin)
  const gateway = new URL(config.gatewayEndpoint)
  if ([portal, gateway].some(url => url.username || url.password || url.search || url.hash || url.pathname !== '/'
    || (url.protocol !== 'https:' && !(config.allowLoopbackTest && url.protocol === 'http:' && url.hostname === '127.0.0.1')))) {
    throw new Error('Document section service configuration is invalid.')
  }

  return async function documentSections(request: Request): Promise<Response> {
    const reading = request.method === 'GET'
    if (!reading && request.method !== 'POST') return answer({error: 'Document section action unavailable.'}, 405)
    if (reading ? request.headers.get('sec-fetch-site') !== 'same-origin' : request.headers.get('origin') !== portal.origin) {
      return answer({error: 'This request must come from the portal.'}, 403)
    }
    const cookie = request.headers.get('cookie')
    if (!cookie) return answer({error: 'Sign in to open your document sections.'}, 401)
    try {
      const session = await config.resolveSession(cookie)
      if (!session?.gatewayAccessToken) return answer({error: 'Sign in to open your document sections.'}, 401)
      const params = new URL(request.url).searchParams
      const section = params.get('section')
      if (!(reading && params.size === 0)
        && (!section || !documentSectionId.test(section) || params.getAll('section').length !== 1)) return invalid()
      if (config.resolveSectionCommunication && !reading && !isLinkRequest(request)) {
        return answer({error: 'This document operation is unavailable on the registered transport.'}, 503)
      }
      const communication = await config.resolveSectionCommunication?.(cookie)
      if (config.resolveSectionCommunication && !communication) {
        return answer({error: 'Document sections are unavailable on this portal.'}, 503)
      }
      const sdk = new AntifraudGatewayClient({
        baseUrl: gateway.origin, allowLocalTestEndpoint: config.allowLoopbackTest === true,
        bearerCredential: async () => session.gatewayAccessToken,
        ...(communication ? {invoiceCommunication: communication, registeredSectionReads: true} : {}),
        fetch: (input, init) => (config.fetch ?? fetch)(input, {...init, cache: 'no-store', signal: AbortSignal.timeout(30_000)}),
      })
      if (reading && params.size === 0) {
        return answer({sections: await sdk.listDocumentSections(), providers: eligibleProviders(session)}, 200)
      }
      if (!section) return invalid()
      return reading ? await readSection(sdk, section, params) : await fileSection(sdk, session, section, params, request)
    } catch (error) {
      if (error instanceof DocumentUploadAdmissionError) {
        return Response.json({error: error.message}, {status: error.status,
          headers: {'cache-control': 'no-store', [documentUploadReasonHeader]: error.reason}})
      }
      const status = error instanceof GatewayProtectedRequestError && [400, 401, 403, 404, 409].includes(error.status)
        ? error.status : 502
      return answer({error: 'The document section request could not complete.'}, status)
    }
  }
}

async function readSection(sdk: AntifraudGatewayClient, section: string, params: URLSearchParams): Promise<Response> {
  const entry = params.get('entry')
  if (entry !== null) {
    const version = params.get('version')
    if (params.size !== 3 || !version || !versionShape.test(version) || !documentSectionEntryId.test(entry)) return invalid()
    const original = await sdk.readSectionDocument(section, entry, version)
    const filename = filenameShape.test(original.fileName) && original.fileName.trim() ? original.fileName : 'document.bin'
    return new Response(Buffer.from(original.bytes), {headers: {
      'content-type': mediaTypeShape.test(original.mediaType) ? original.mediaType : 'application/octet-stream',
      'content-disposition': `attachment; filename="${filename}"`, 'content-length': String(original.bytes.byteLength),
      'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
    }})
  }
  const cursor = params.get('cursor')
  if (params.size !== (cursor ? 2 : 1) || (cursor && !documentSectionEntryId.test(cursor))) return invalid()
  return answer(await sdk.listSectionDocuments(section, cursor ?? undefined), 200)
}

async function fileSection(sdk: AntifraudGatewayClient, session: PortalSession, section: string,
  params: URLSearchParams, request: Request,
): Promise<Response> {
  if (params.size !== 1) return invalid()
  const mediaType = request.headers.get('content-type') ?? ''
  if (isLinkRequest(request)) {
    const value = await readDocumentPortalJson(request)
    if (!value || Object.keys(value).length !== 4) return invalid()
    const {classification, documentReference, providerReference, providerDocumentReference} = value
    if (typeof classification !== 'string' || !classificationShape.test(classification)
      || typeof documentReference !== 'string' || !referenceShape.test(documentReference)
      || typeof providerReference !== 'string' || !referenceShape.test(providerReference)
      || typeof providerDocumentReference !== 'string' || !referenceShape.test(providerDocumentReference)) return invalid()
    if (!eligibleProviders(session).some(choice => choice.reference === providerReference)) {
      return answer({error: 'This provider connection is unavailable.'}, 403)
    }
    const entry = await sdk.linkSectionDocument(section, {classification, documentReference, providerReference, providerDocumentReference})
    return answer({entry}, 201)
  }

  const classification = request.headers.get('x-document-classification')
  const documentReference = request.headers.get('x-document-reference')
  if (!classification || !classificationShape.test(classification) || !documentReference || !referenceShape.test(documentReference)) {
    return invalid()
  }
  if (!mediaTypeShape.test(mediaType)) return answer({error: 'Choose a supported file.'}, 415)
  const bytes = await readFile(request)
  if (!bytes) return answer({error: 'The file is too large.'}, 413)
  if (!bytes.length || (mediaType === 'application/pdf' && !bytes.subarray(0, 5).equals(Buffer.from('%PDF-')))) {
    return answer({error: 'Choose a supported file.'}, 415)
  }
  const proposedName = request.headers.get('x-document-filename') ?? ''
  const fileName = filenameShape.test(proposedName) && proposedName.trim() ? proposedName
    : mediaType === 'application/pdf' ? 'document.pdf' : 'document.bin'
  const version = randomUUID()
  const entry = await sdk.uploadSectionDocument(section, prepareConfidentialArtifactUpload({
    bytes, mediaType, fileName, attachmentId: 'urn:uuid:' + randomUUID(),
    manifest: {id: 'urn:uuid:' + randomUUID(), name: 'Document original', additionalType: classification, version},
    document: {id: documentReference, name: fileName, additionalType: classification, version},
  }))
  return answer({entry}, 201)
}

function isLinkRequest(request: Request): boolean {
  return request.headers.get('content-type') === 'application/json' && !request.headers.has('x-document-reference')
}

function eligibleProviders(session: PortalSession): readonly DocumentProviderChoice[] {
  if (!Array.isArray(session.documentProviders)) return []
  const choices = new Map<string, DocumentProviderChoice>()
  for (const choice of session.documentProviders.slice(0, 30)) {
    if (choice && typeof choice.reference === 'string' && referenceShape.test(choice.reference)
      && typeof choice.label === 'string' && choice.label.trim() && choice.label.length <= 100) {
      choices.set(choice.reference, {reference: choice.reference, label: choice.label})
    }
  }
  return [...choices.values()]
}

async function readFile(request: Request): Promise<Buffer | undefined> {
  if (Number(request.headers.get('content-length')) > maxUploadBytes) return undefined
  const reader = request.body?.getReader()
  if (!reader) return Buffer.alloc(0)
  const chunks: Uint8Array[] = []
  let size = 0
  try {
    for (;;) {
      const part = await reader.read()
      if (part.done) return Buffer.concat(chunks, size)
      size += part.value.byteLength
      if (size > maxUploadBytes) {
        await reader.cancel().catch(() => undefined)
        return undefined
      }
      chunks.push(part.value)
    }
  } finally {
    reader.releaseLock()
  }
}

function invalid(): Response {
  return answer({error: 'Invalid document section request.'}, 400)
}

function answer(value: object, status: number): Response {
  return Response.json(value, {status, headers: {'cache-control': 'no-store'}})
}
