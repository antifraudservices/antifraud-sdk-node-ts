import {DocumentUploadAdmissionError, readDocumentUploadRejection} from './document-upload-feedback.js'
import {randomUUID} from 'node:crypto'
import {AntifraudGatewayClient, prepareConfidentialArtifactUpload, type GatewayClientOptions, type RegisteredInvoiceCommunication} from './antifraud-gateway-client.js'

export const invoiceClassification = 'https://schema.org/Invoice'
export const invoiceArtifactReference = /^z[1-9A-HJ-NP-Za-km-z]{60,79}$/u
type InvoiceUploadFile = Readonly<{bytes: Uint8Array; mediaType: string; extension: string}>

export function readInvoiceIndexEntry(value: unknown) {
  if (!value || typeof value !== 'object') return undefined
  const {artifactId, classification, mediaType, origin, indexedAt} = value as Record<string, unknown>
  if (typeof artifactId !== 'string' || !invoiceArtifactReference.test(artifactId) || classification !== invoiceClassification
    || (mediaType !== 'application/pdf' && mediaType !== 'application/xml' && mediaType !== 'text/xml')
    || (origin !== 'uploaded' && origin !== 'linked') || typeof indexedAt !== 'string' || !Number.isFinite(Date.parse(indexedAt))) return undefined
  return {artifactId, classification, origin, mediaType, indexedAt}
}

type RegisteredInvoiceUploadAuthority = Readonly<{
  resolveInvoiceCommunication(): Promise<RegisteredInvoiceCommunication | undefined>
  isCurrent(): Promise<boolean>
}>

const uploadUnavailable = () => ({status: 404, body: {error: 'The registered invoice upload is unavailable.'}})
class InvoiceUploadSessionUnavailable extends Error {}

export async function uploadInvoiceOriginal(file: InvoiceUploadFile, options: GatewayClientOptions,
  authority?: RegisteredInvoiceUploadAuthority) {
  const {bytes, mediaType, extension} = file
  const version = randomUUID()
  const record = prepareConfidentialArtifactUpload({
    bytes, mediaType, fileName: 'invoice.' + extension, attachmentId: 'urn:uuid:' + randomUUID(),
    manifest: {id: 'urn:uuid:' + randomUUID(), name: 'Invoice original', additionalType: invoiceClassification, version},
    document: {id: 'urn:uuid:' + randomUUID(), name: 'Invoice file', additionalType: invoiceClassification, version},
  })
  const expectedId = record.document.documents[0].attachment.contentId
  try {
    const invoiceCommunication = authority ? await authority.resolveInvoiceCommunication() : options.invoiceCommunication
    if (authority && (!invoiceCommunication || !await authority.isCurrent())) return uploadUnavailable()
    const client = new AntifraudGatewayClient({...options, ...(invoiceCommunication ? {invoiceCommunication} : {}), async fetch(url, init) {
      if (authority && !await authority.isCurrent()) throw new InvoiceUploadSessionUnavailable()
      const response = await (options.fetch ?? globalThis.fetch)(url, init)
      const rejection = init?.method === 'POST' && readDocumentUploadRejection(response)
      if (rejection) {
        await response.body?.cancel().catch(() => undefined)
        throw rejection
      }
      return response
    }})
    const receipt = invoiceCommunication ? await client.uploadRegisteredInvoice(record) : await client.storeConfidentialArtifact(record)
    const entry = readInvoiceIndexEntry('indexEntry' in receipt ? receipt.indexEntry : undefined)
    if (!entry || entry.artifactId !== expectedId || entry.origin !== 'uploaded' || entry.mediaType !== mediaType) {
      throw new Error('Invoice was not registered in the index.')
    }
    if (!invoiceCommunication) {
      const artifact = 'artifact' in receipt ? receipt.artifact : undefined
      if (!matchesOriginal(artifact, expectedId, bytes.byteLength)) throw new Error('Upload receipt mismatch.')
    }
    if (invoiceCommunication || Object.hasOwn(receipt, 'originalReadback')) {
      if (!matchesOriginal(receipt.originalReadback, expectedId, bytes.byteLength)) throw new Error('Original readback mismatch.')
    } else {
      const stored = await client.readConfidentialArtifact(expectedId)
      if (!Buffer.from(stored.bytes).equals(bytes)) throw new Error('Original mismatch.')
    }
    if (authority && !await authority.isCurrent()) return uploadUnavailable()
    return {status: 201, body: {artifactId: expectedId, fileSize: bytes.byteLength}}
  } catch (error) {
    if (error instanceof InvoiceUploadSessionUnavailable) return uploadUnavailable()
    if (error instanceof DocumentUploadAdmissionError) return {status: error.status, body: {error: error.message}}
    return {status: 502, body: {error: 'The Gateway did not confirm the original.'}}
  }
}

function matchesOriginal(value: unknown, artifactId: string, length: number): boolean {
  if (!value || typeof value !== 'object') return false
  const actual = value as Record<string, unknown>
  return actual.artifactId === artifactId && actual.byteCount === length
}
