import {createHash} from 'node:crypto'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import type {TrustedDocumentDeliveryContext} from 'antifraud-sdk-core-ts'
import type {AntifraudGatewayClient, InvoiceIssuanceReview} from './antifraud-gateway-client.js'
import {createTrustedDocumentDeliveryController, type RegisteredDocumentDeliveryCommunication} from './didcomm-document-transport.js'
import {invoiceClassification} from './invoice-upload.js'

const pdfLimit = 2 * 1024 * 1024
const ublLimit = 700 * 1024
const checkoutReceiptLimit = 4096

type IssuedInvoiceBinding = Readonly<{
  invoiceReference: string
  pdfContentId: string
  ublContentId: string
  checkoutReceiptContentId?: string
}>
type IssuedInvoicePairOptions = Readonly<{
  binding: IssuedInvoiceBinding
  destination: TrustedDocumentDeliveryContext
  readOriginals(binding: IssuedInvoiceBinding): Promise<Readonly<{pdf: Uint8Array; ubl: Uint8Array; checkoutReceipt?: Uint8Array}> | undefined>
  bearerCredential(): Promise<string>
  fetch?: typeof globalThis.fetch
  deliveryCommunication?: RegisteredDocumentDeliveryCommunication
}>

/** File the exact invoice representations and an explicitly bound checkout receipt through an approved recipient service. */
export async function deliverIssuedInvoicePair(options: IssuedInvoicePairOptions) {
  const {binding: suppliedBinding, destination: suppliedDestination} = options
  const binding = {...suppliedBinding}
  const {senderReference, recipientReference, serviceReference} = suppliedDestination
  const endpoint = URL.parse(serviceReference)
  if (!endpoint || endpoint.protocol !== 'https:' || endpoint.username || endpoint.password || endpoint.hash || endpoint.search ||
      endpoint.pathname !== '/v1/didcomm/invoice-intake') {
    throw new TypeError('An approved HTTPS invoice intake endpoint is required.')
  }
  if (!binding.invoiceReference.trim() || binding.invoiceReference.length > 256) {
    throw new TypeError('An issued invoice reference is required.')
  }
  const originals = await options.readOriginals(Object.freeze(binding))
  const pdf = exactOriginal(originals?.pdf, binding.pdfContentId, pdfLimit)
  const ubl = exactOriginal(originals?.ubl, binding.ublContentId, ublLimit)
  const checkoutReceipt = binding.checkoutReceiptContentId === undefined ? undefined
    : exactOriginal(originals?.checkoutReceipt, binding.checkoutReceiptContentId, checkoutReceiptLimit)
  if (!pdf.bytes.subarray(0, 5).equals(Buffer.from('%PDF-'))) throw new TypeError('The exact issued PDF original is unavailable.')
  const deliveryKey = createHash('sha256').update(JSON.stringify([
    senderReference, recipientReference, binding.invoiceReference, binding.pdfContentId, binding.ublContentId,
  ])).digest('hex')
  const controller = createTrustedDocumentDeliveryController({
    allowedMediaTypes: ['application/pdf', 'application/xml', 'application/json'], maxInlineBytes: pdfLimit,
    bearerCredential: options.bearerCredential,
    ...(options.deliveryCommunication ? {deliveryCommunication: options.deliveryCommunication} : {}),
    resolveTrustedContext: async () => ({senderReference, recipientReference, serviceReference: endpoint.href}),
    // Ask the Gateway for current authorization and the authoritative receipt on every attempt.
    receipts: {get: async () => undefined, put: async () => {}},
    ...(options.fetch ? {fetch: options.fetch} : {}),
  })
  const manifest = {id: `urn:invoice:set:${deliveryKey}`, name: 'Issued invoice originals',
    additionalType: 'https://schema.org/DigitalDocument', version: '1'}
  const deliver = (original: ReturnType<typeof exactOriginal>, kind: 'pdf' | 'ubl' | 'payment-receipt', mediaType: string) => {
    const reference = `${deliveryKey}:${kind}`
    return controller.deliver({
      operationId: `urn:operation:${reference}`, messageId: `urn:message:${reference}`, manifest,
      document: {id: `urn:issued-invoice:${reference}`, name: `Issued invoice ${kind.toUpperCase()}`,
        additionalType: kind === 'payment-receipt' ? manifest.additionalType : invoiceClassification, version: '1'},
      attachment: {kind: 'inline', bytes: original.bytes, mediaObject: {
        id: `urn:attachment:${reference}`, mediaType, contentSize: original.bytes.length,
        contentUrl: `urn:invoice:${original.contentId}`, digest: original.digest, digestAlgorithm: 'sha3-384',
        contentId: original.contentId,
      }},
    })
  }
  const pdfReceipt = await deliver(pdf, 'pdf', 'application/pdf')
  const ublReceipt = await deliver(ubl, 'ubl', 'application/xml')
  if (!checkoutReceipt) return {pdf: pdfReceipt, ubl: ublReceipt}
  return {pdf: pdfReceipt, ubl: ublReceipt, checkoutReceipt: await deliver(checkoutReceipt, 'payment-receipt', 'application/json')}
}

type InvoiceSigningIntent = Omit<InvoiceIssuanceReview, 'originals'>

type SignedInvoicePairOptions = IssuedInvoicePairOptions & Readonly<{
  issuerReference: string
  gateway: Pick<AntifraudGatewayClient, 'requestInvoiceIssuance' | 'prepareInvoiceIssuance' | 'submitInvoiceIssuanceProof'>
  decodeManifest: Parameters<AntifraudGatewayClient['prepareInvoiceIssuance']>[1]
  /** Use the enrolled organization signer and durably retain the exact proof for this intent across retries. */
  getOrSignInvoiceProof(intent: InvoiceSigningIntent): Promise<string>
}>

/** Deliver both originals before asking the seller Gateway to register their organization proof. */
export async function deliverSignedInvoicePair(options: SignedInvoicePairOptions) {
  const binding = {...options.binding}
  const {issuerReference, gateway, decodeManifest} = options
  if (!issuerReference.trim()) throw new TypeError('An approved invoice issuer is required.')

  const delivery = await deliverIssuedInvoicePair({...options, binding})
  const staged = await gateway.requestInvoiceIssuance(binding.invoiceReference)
  const {originals, ...intent} = await gateway.prepareInvoiceIssuance(staged.requestId, decodeManifest)
  const pdf = originals.find(document => document.role === 'invoice-pdf')
  const ubl = originals.find(document => document.role === 'invoice-ubl')
  if (staged.invoiceReference !== binding.invoiceReference || intent.invoiceReference !== binding.invoiceReference
    || intent.requestId !== staged.requestId || intent.manifestVersion !== staged.manifestVersion
    || intent.issuerReference !== issuerReference
    || pdf?.contentId !== binding.pdfContentId || ubl?.contentId !== binding.ublContentId) {
    throw new Error('The approved invoice review differs from the delivered originals or issuer.')
  }
  const receiptBinding = {requestId: intent.requestId, manifestVersion: intent.manifestVersion}
  const detachedProof = await options.getOrSignInvoiceProof(Object.freeze(intent))
  const proof = await gateway.submitInvoiceIssuanceProof(receiptBinding, detachedProof)
  return {delivery, proof}
}

function exactOriginal(input: Uint8Array | undefined, contentId: string, maximumBytes: number) {
  if (!(input instanceof Uint8Array) || input.byteLength === 0 || input.byteLength > maximumBytes) {
    throw new TypeError('The exact issued invoice original is unavailable.')
  }
  const bytes = Buffer.from(input)
  const digest = createHash('sha3-384').update(bytes).digest()
  if (buildSha3_384EvidenceContentIdFromDigest(digest) !== contentId) {
    throw new TypeError('The exact issued invoice original is unavailable.')
  }
  return {bytes, contentId, digest: digest.toString('base64')}
}
