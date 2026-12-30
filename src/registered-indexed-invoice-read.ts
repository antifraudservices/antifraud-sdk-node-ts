import {readInvoiceIndexEntry} from './invoice-upload.js'
import {readProofDownloadQuery} from './proof-annex-query.js'
import type {InvoiceGrantCommand, InvoiceLinkSelection} from './invoice-verification-communication.js'
import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {AntifraudGatewayClient, GatewayProtectedRequestError, invoiceIndexCursorShape, type RegisteredInvoiceCommunication} from './antifraud-gateway-client.js'

type Session = Readonly<{gatewayAccessToken: string}>
type Configuration = Readonly<{
  gatewayEndpoint: string
  session: Session
  refreshSession(): Promise<Session | undefined>
  resolveInvoiceCommunication(): Promise<RegisteredInvoiceCommunication | undefined>
  allowLoopbackTest?: boolean
  fetch?: typeof fetch
}>

const headers = {'cache-control': 'private, no-store', 'x-content-type-options': 'nosniff'}
const unavailable = () => Response.json({error: 'The verified invoice is unavailable.'}, {status: 404, headers})

/** Serve a registered read after the portal has authenticated the same-origin request. */
export async function serveRegisteredIndexedInvoiceRead(query: URLSearchParams, config: Configuration): Promise<Response> {
  const cursor = query.get('cursor')
  const listPage = query.size === 0 || (query.size === 1 && cursor !== null)
  if (listPage && cursor !== null && !invoiceIndexCursorShape.test(cursor)) {
    return Response.json({error: 'Invalid invoice page.'}, {status: 400, headers})
  }
  const offline = query.has('offlineFor')
  const offlineOptions = offline ? readProofDownloadQuery(query, ['offlineFor', 'version']) : undefined
  if (offline && !offlineOptions) {
    return Response.json({error: 'Invalid offline invoice download.'}, {status: 400, headers})
  }
  const selector = ['artifactId', 'verifyFor', 'verifiedOriginalFor', 'checkoutReceiptFor', 'offlineFor'].find(name => query.has(name))
  const artifactId = selector ? query.get(selector) ?? '' : ''
  const version = query.get('version')
  const proofOnly = selector === 'verifyFor'
  const indexOriginal = selector === 'artifactId'
  const requiresVersion = !(proofOnly || indexOriginal)
  if (!listPage) {
    try {
      if (!artifactId || (!offline && query.size !== (requiresVersion ? 2 : 1)) || (requiresVersion ? !version : version !== null)) {
        throw new TypeError('The invoice query is invalid.')
      }
      assertSha3_384EvidenceContentId(artifactId)
      if (version) assertSha3_384EvidenceContentId(version)
    } catch {
      return Response.json({error: 'Invalid invoice reference or version.'}, {status: 400, headers})
    }
  }

  const token = config.session.gatewayAccessToken
  const isCurrent = async () => (await config.refreshSession())?.gatewayAccessToken === token
  try {
    const invoiceCommunication = await config.resolveInvoiceCommunication()
    if (!invoiceCommunication || !await isCurrent()) return unavailable()
    const client = new AntifraudGatewayClient({baseUrl: config.gatewayEndpoint, bearerCredential: async () => await isCurrent() ? token : '',
      invoiceCommunication, allowLocalTestEndpoint: config.allowLoopbackTest === true, ...(config.fetch ? {fetch: config.fetch} : {})})
    if (listPage) {
      const page = await client.listIndexedInvoices(cursor ?? undefined)
      return await isCurrent() ? Response.json(page, {headers}) : unavailable()
    }
    if (proofOnly) {
      const proof = await client.readRegisteredIndexedInvoiceSummary(artifactId)
      return await isCurrent() ? Response.json(proof, {headers}) : unavailable()
    }

    const readVerifiedOriginal = async () => {
      const {invoiceReference, manifestVersion, issuerReference, pdfArtifactId} =
        await client.readVerifiedIndexedInvoiceRepresentations(artifactId, version ?? undefined)
      const selection = {artifactId, invoiceReference, manifestVersion, issuerReference}
      return selector === 'checkoutReceiptFor'
        ? client.readVerifiedIndexedInvoiceCheckoutReceipt(selection)
        : client.readVerifiedIndexedInvoiceOriginal({...selection, representation: artifactId === pdfArtifactId ? 'invoice-pdf' : 'invoice-ubl'})
    }
    const readSelected = () => {
      if (offlineOptions && version) {
        const selection = {artifactId, manifestVersion: version}
        return offlineOptions.format === 'proof-annex'
          ? client.readRegisteredInvoiceAnnex({...selection, paper: offlineOptions.paper ?? 'a4'})
          : client.readRegisteredOfflineInvoicePackage(selection)
      }
      return indexOriginal ? client.readRegisteredIndexedInvoiceOriginal(artifactId) : readVerifiedOriginal()
    }
    const original = await readSelected()
    if (!await isCurrent()) return unavailable()
    return new Response(new Uint8Array(original.bytes), {headers: {...headers, 'content-type': original.mediaType,
      'content-length': String(original.bytes.byteLength), 'content-disposition': 'attachment; filename="' + original.fileName + '"'}})
  } catch (error) {
    if (error instanceof GatewayProtectedRequestError && error.status >= 500) {
      return Response.json({error: 'The invoice service is unavailable.'}, {status: 502, headers})
    }
    return unavailable()
  }
}


/** File a provider reference already selected from a governed portal connection. */
export async function serveRegisteredIndexedInvoiceLink(selection: InvoiceLinkSelection, config: Configuration): Promise<Response> {
  const token = config.session.gatewayAccessToken
  const isCurrent = async () => (await config.refreshSession())?.gatewayAccessToken === token
  try {
    const invoiceCommunication = await config.resolveInvoiceCommunication()
    if (!invoiceCommunication || !await isCurrent()) return unavailable()
    const client = new AntifraudGatewayClient({baseUrl: config.gatewayEndpoint, bearerCredential: async () => await isCurrent() ? token : '',
      invoiceCommunication, allowLocalTestEndpoint: config.allowLoopbackTest === true, ...(config.fetch ? {fetch: config.fetch} : {})})
    const entry = readInvoiceIndexEntry(await client.linkRegisteredInvoice(selection))
    if (entry?.origin !== 'linked') throw new Error('Invalid invoice link receipt.')
    return await isCurrent() ? Response.json({entry}, {status: 201, headers}) : unavailable()
  } catch (error) {
    if (!await isCurrent().catch(() => false)) return unavailable()
    const status = error instanceof GatewayProtectedRequestError && [400, 401, 403, 404, 409].includes(error.status)
      ? error.status : 502
    return Response.json({error: 'The provider invoice could not be saved.'}, {status, headers})
  }
}


/** Execute a disclosure action already validated against the portal session and its connections. */
export async function serveRegisteredInvoiceGrant(command: InvoiceGrantCommand, config: Configuration): Promise<Response> {
  const token = config.session.gatewayAccessToken
  const isCurrent = async () => (await config.refreshSession())?.gatewayAccessToken === token
  const denied = (status: number) => Response.json({error: 'Invoice sharing is unavailable.'}, {status, headers})
  try {
    const invoiceCommunication = await config.resolveInvoiceCommunication()
    if (!invoiceCommunication || !await isCurrent()) return denied(404)
    const client = new AntifraudGatewayClient({baseUrl: config.gatewayEndpoint, bearerCredential: async () => await isCurrent() ? token : '',
      invoiceCommunication, allowLocalTestEndpoint: config.allowLoopbackTest === true, ...(config.fetch ? {fetch: config.fetch} : {})})
    const result = await client.manageRegisteredInvoiceGrant(command)
    if (!await isCurrent()) return denied(404)
    if (command.action === 'revoke') return new Response(null, {status: 204, headers})
    return Response.json(result, {status: command.action === 'share' ? 201 : 200, headers})
  } catch (error) {
    if (!await isCurrent().catch(() => false)) return denied(404)
    const status = error instanceof GatewayProtectedRequestError && [400, 401, 403, 404, 409].includes(error.status)
      ? error.status : 502
    return denied(status)
  }
}
