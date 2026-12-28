import {createHash} from 'node:crypto'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import type {TrustedDocumentDeliveryContext} from 'antifraud-sdk-core-ts'
import {createTrustedDocumentDeliveryController, type TrustedDocumentDeliveryInput} from './didcomm-document-transport.js'
import type {createErpNextDeliveryEvidenceReader, ErpNextSalesInvoiceBinding} from './erpnext-delivery-evidence.js'

type ErpNextIssuedInvoiceDelivery = Readonly<{
  reader: Pick<ReturnType<typeof createErpNextDeliveryEvidenceReader>, 'readSalesInvoice'>
  /** Assigned on the server to the exact supplier, customer and source version. */
  binding: ErpNextSalesInvoiceBinding
  destination: TrustedDocumentDeliveryContext & Readonly<{protectedLocator?: string}>
  bearerCredential(): Promise<string>
  fetch?: typeof globalThis.fetch
}>

const pdfType = 'application/pdf'
const maxInlineBytes = 2 * 1024 * 1024
const addressedInvoicePath = '/v1/didcomm/invoice-intake'

function approvedHttpsUrl(value: string, message: string): URL {
  const url = URL.parse(value)
  if (!url || url.protocol !== 'https:' || url.username || url.password || url.hash) {
    throw new TypeError(message)
  }
  return url
}

/** Deliver one already issued ERPNext original through a server-owned recipient binding. */
export async function deliverIssuedErpNextInvoice(options: ErpNextIssuedInvoiceDelivery) {
  const binding = structuredClone(options.binding)
  const {senderReference, recipientReference, serviceReference, protectedLocator} = options.destination
  const endpointError = 'An approved HTTPS invoice intake endpoint is required.'
  const endpoint = approvedHttpsUrl(serviceReference, endpointError)
  if (endpoint.pathname !== addressedInvoicePath || endpoint.search) throw new TypeError(endpointError)

  if (protectedLocator !== undefined) {
    const locatorError = 'An approved protected invoice locator is required.'
    approvedHttpsUrl(protectedLocator, locatorError)
    if (protectedLocator.length > 2048) throw new TypeError(locatorError)
  }

  const original = await options.reader.readSalesInvoice(binding)
  if (!original || original.invoice.invoiceId !== binding.salesInvoice || original.mediaType !== pdfType
    || original.contentId !== binding.contentId || !(original.bytes instanceof Uint8Array)) {
    throw new Error('The exact ERPNext invoice original is unavailable.')
  }
  const bytes = Buffer.from(original.bytes)
  const digest = createHash('sha3-384').update(bytes).digest()
  if (!bytes.subarray(0, 5).equals(Buffer.from('%PDF-'))
    || buildSha3_384EvidenceContentIdFromDigest(digest) !== binding.contentId) {
    throw new Error('The exact ERPNext invoice original is unavailable.')
  }

  const deliveryId = createHash('sha256').update(JSON.stringify([
    senderReference, recipientReference, binding.salesInvoice, binding.contentId, protectedLocator ?? null,
  ])).digest('hex')
  const mediaObject = {
    id: 'urn:attachment:' + deliveryId, mediaType: pdfType, contentSize: bytes.byteLength,
    contentUrl: protectedLocator ?? 'urn:pdf:' + binding.contentId,
    digestAlgorithm: 'sha3-384' as const, digest: digest.toString('base64'), contentId: binding.contentId,
  }
  const attachment: TrustedDocumentDeliveryInput['attachment'] = protectedLocator
    ? {kind: 'linked', mediaObject}
    : {kind: 'inline', mediaObject, bytes}
  const controller = createTrustedDocumentDeliveryController({
    allowedMediaTypes: [pdfType], maxInlineBytes,
    bearerCredential: options.bearerCredential,
    resolveTrustedContext: async () => ({senderReference, recipientReference, serviceReference: endpoint.href}),
    // Always ask the Gateway for current authorization and its durable receipt on retry.
    receipts: {get: async () => undefined, put: async () => {}},
    ...(options.fetch ? {fetch: options.fetch} : {}),
  })
  return controller.deliver({
    operationId: 'urn:operation:' + deliveryId,
    messageId: 'urn:message:' + deliveryId,
    manifest: {id: 'urn:invoice:set:' + deliveryId, name: 'Invoice delivery',
      additionalType: 'https://schema.org/DigitalDocument', version: '1'},
    document: {id: 'urn:issued-invoice:' + binding.salesInvoice, name: 'Supplier invoice PDF',
      additionalType: 'https://schema.org/Invoice', version: '1'},
    attachment,
  })
}
