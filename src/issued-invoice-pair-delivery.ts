import {createHash} from 'node:crypto'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import type {TrustedDocumentDeliveryContext} from 'antifraud-sdk-core-ts'
import {createTrustedDocumentDeliveryController} from './didcomm-document-transport.js'
import {invoiceClassification} from './invoice-upload.js'

const pdfLimit = 2 * 1024 * 1024
const ublLimit = 700 * 1024

type IssuedInvoiceBinding = Readonly<{invoiceReference: string; pdfContentId: string; ublContentId: string}>
type IssuedInvoicePairOptions = Readonly<{
  binding: IssuedInvoiceBinding
  destination: TrustedDocumentDeliveryContext
  readOriginals(binding: IssuedInvoiceBinding): Promise<Readonly<{pdf: Uint8Array; ubl: Uint8Array}> | undefined>
  bearerCredential(): Promise<string>
  fetch?: typeof globalThis.fetch
}>

/** File the two exact representations of an issued invoice through an approved recipient service. */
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
  if (!pdf.bytes.subarray(0, 5).equals(Buffer.from('%PDF-'))) throw new TypeError('The exact issued PDF original is unavailable.')
  const deliveryKey = createHash('sha256').update(JSON.stringify([
    senderReference, recipientReference, binding.invoiceReference, binding.pdfContentId, binding.ublContentId,
  ])).digest('hex')
  const controller = createTrustedDocumentDeliveryController({
    allowedMediaTypes: ['application/pdf', 'application/xml'], maxInlineBytes: pdfLimit,
    bearerCredential: options.bearerCredential,
    resolveTrustedContext: async () => ({senderReference, recipientReference, serviceReference: endpoint.href}),
    // Ask the Gateway for current authorization and the authoritative receipt on every attempt.
    receipts: {get: async () => undefined, put: async () => {}},
    ...(options.fetch ? {fetch: options.fetch} : {}),
  })
  const manifest = {id: `urn:invoice:set:${deliveryKey}`, name: 'Issued invoice originals',
    additionalType: 'https://schema.org/DigitalDocument', version: '1'}
  const deliver = (original: ReturnType<typeof exactOriginal>, kind: 'pdf' | 'ubl', mediaType: string) => {
    const reference = `${deliveryKey}:${kind}`
    return controller.deliver({
      operationId: `urn:operation:${reference}`, messageId: `urn:message:${reference}`, manifest,
      document: {id: `urn:issued-invoice:${reference}`, name: `Issued invoice ${kind.toUpperCase()}`,
        additionalType: invoiceClassification, version: '1'},
      attachment: {kind: 'inline', bytes: original.bytes, mediaObject: {
        id: `urn:attachment:${reference}`, mediaType, contentSize: original.bytes.length,
        contentUrl: `urn:invoice:${original.contentId}`, digest: original.digest, digestAlgorithm: 'sha3-384',
        contentId: original.contentId,
      }},
    })
  }
  const pdfReceipt = await deliver(pdf, 'pdf', 'application/pdf')
  const ublReceipt = await deliver(ubl, 'ubl', 'application/xml')
  return {pdf: pdfReceipt, ubl: ublReceipt}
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
