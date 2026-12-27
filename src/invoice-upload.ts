import {randomUUID} from 'node:crypto'
import {AntifraudGatewayClient, prepareConfidentialArtifactUpload, type GatewayClientOptions} from './antifraud-gateway-client.js'

export const invoiceClassification = 'https://schema.org/Invoice'
export const invoiceArtifactReference = /^z[1-9A-HJ-NP-Za-km-z]{60,79}$/u
type InvoiceUploadFile = Readonly<{bytes: Uint8Array; mediaType: string; extension: string}>

const rejections = new Map([
  ['quota-limit', {status: 409, message: 'Your document storage limit has been reached.'}],
  ['file-rejected', {status: 422, message: 'This file did not pass the safety check.'}],
  ['file-check-unavailable', {status: 503, message: 'The file safety check is temporarily unavailable. Try again later.'}],
  ['quota-unavailable', {status: 503, message: 'Document storage is temporarily unavailable. Try again later.'}],
])

class InvoiceAdmissionError extends Error {
  constructor(readonly status: number, message: string) {
    super(message)
  }
}

export function readInvoiceIndexEntry(value: unknown) {
  if (!value || typeof value !== 'object') return undefined
  const {artifactId, classification, mediaType, origin, indexedAt} = value as Record<string, unknown>
  if (typeof artifactId !== 'string' || !invoiceArtifactReference.test(artifactId) || classification !== invoiceClassification
    || (mediaType !== 'application/pdf' && mediaType !== 'application/xml' && mediaType !== 'text/xml')
    || (origin !== 'uploaded' && origin !== 'linked') || typeof indexedAt !== 'string' || !Number.isFinite(Date.parse(indexedAt))) return undefined
  return {artifactId, classification, origin, mediaType, indexedAt}
}

export async function uploadInvoiceOriginal(file: InvoiceUploadFile, options: GatewayClientOptions) {
  const {bytes, mediaType, extension} = file
  const client = new AntifraudGatewayClient({...options, async fetch(url, init) {
    const response = await (options.fetch ?? globalThis.fetch)(url, init)
    const reason = init?.method === 'POST' && !response.ok ? response.headers.get('x-antifraud-upload-reason') : null
    const rejection = reason && rejections.get(reason)
    if (rejection && rejection.status === response.status) {
      await response.body?.cancel().catch(() => undefined)
      throw new InvoiceAdmissionError(rejection.status, rejection.message)
    }
    return response
  }})
  const version = randomUUID()
  const record = prepareConfidentialArtifactUpload({
    bytes, mediaType, fileName: 'invoice.' + extension, attachmentId: 'urn:uuid:' + randomUUID(),
    manifest: {id: 'urn:uuid:' + randomUUID(), name: 'Invoice original', additionalType: invoiceClassification, version},
    document: {id: 'urn:uuid:' + randomUUID(), name: 'Invoice file', additionalType: invoiceClassification, version},
  })
  const expectedId = record.document.documents[0].attachment.contentId
  try {
    const receipt = await client.storeConfidentialArtifact(record)
    if (receipt.artifact.artifactId !== expectedId || receipt.artifact.byteCount !== bytes.byteLength) {
      throw new Error('Upload receipt mismatch.')
    }
    const entry = 'indexEntry' in receipt ? readInvoiceIndexEntry(receipt.indexEntry) : undefined
    if (!entry || entry.artifactId !== expectedId) throw new Error('Invoice was not registered in the index.')
    const stored = await client.readConfidentialArtifact(expectedId)
    if (!Buffer.from(stored.bytes).equals(bytes)) throw new Error('Original mismatch.')
    return {status: 201, body: {artifactId: expectedId, fileSize: stored.bytes.byteLength}}
  } catch (error) {
    if (error instanceof InvoiceAdmissionError) return {status: error.status, body: {error: error.message}}
    return {status: 502, body: {error: 'The Gateway did not confirm the original.'}}
  }
}
