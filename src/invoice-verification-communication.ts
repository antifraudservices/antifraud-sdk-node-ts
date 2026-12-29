import {randomUUID} from 'node:crypto'
import {readDidCommCommunicationBatch} from 'antifraud-data-utils-ts/didcomm-contracts'

export const invoiceCommunicationPath = '/v1/didcomm/communications'
export const invoiceCommunicationResultPath = invoiceCommunicationPath + '/_result'
export const maximumInvoiceCommunicationEnvelopeBytes = 128 * 1024

export const invoiceCommunicationChunkSize = 32 * 1024
export type InvoiceCommunicationRepresentation = 'invoice-pdf' | 'invoice-ubl' | 'checkout-receipt'
type ChunkSelection = Readonly<{representation: InvoiceCommunicationRepresentation; offset: number}>

export function invoiceVerificationMessage(artifactId: string, manifestVersion?: string, chunk?: ChunkSelection) {
  return invoiceMessage(artifactId, {...(manifestVersion === undefined ? {} : {manifestVersion}), ...chunk,
    request: {method: 'GET', operation: chunk ? 'read-invoice-chunk' : 'verify-invoice'}})
}

export function invoiceDisclosureMessage(artifactId: string, grantId: string, manifestVersion?: string,
  chunk?: ChunkSelection & {ublGrantId?: string}) {
  return invoiceMessage(artifactId, {grantId, ...(manifestVersion ? {manifestVersion} : {}), ...chunk,
    request: {method: 'GET', operation: chunk ? 'read-disclosed-invoice-chunk' : 'verify-disclosed-invoice'}})
}

export function invoiceDisclosureDiscoveryMessage(cursor?: string) {
  return invoiceMessage('invoice-disclosure-index', {...(cursor !== undefined ? {cursor} : {}),
    request: {method: 'GET', operation: 'discover-disclosed-invoices'}})
}

function invoiceMessage(artifactId: string, meta: Readonly<{request: Readonly<{method: 'GET'; operation: string}>;
  manifestVersion?: string; grantId?: string; ublGrantId?: string; representation?: InvoiceCommunicationRepresentation;
  offset?: number; cursor?: string}>) {
  const id = randomUUID()
  const communicationId = randomUUID()
  const attachmentId = randomUUID()
  return {
    id,
    thid: id,
    body: {data: [{type: 'Communication', id: communicationId, relationships: {
      operationDocument: {data: {type: 'Attachment', id: attachmentId}},
    }}]},
    attachments: [{id: attachmentId, media_type: 'application/vnd.api+json', data: {json: {data: [{
      type: 'DigitalDocument', id: artifactId, meta,
    }]}}}],
  } as const
}

/** Registered, server-side custody. The opener authenticates the expected Gateway, recipient and live reply profile. */
export type RegisteredInvoiceCommunication = Readonly<{
  seal(message: ReturnType<typeof invoiceVerificationMessage>): Promise<string>
  openVerifiedReply(encrypted: string): Promise<unknown>
}>

export function requireEncryptedInvoiceCommunication(value: unknown): string {
  if (typeof value !== 'string' || value.length > maximumInvoiceCommunicationEnvelopeBytes
    || !/^(?:[A-Za-z0-9_-]+\.){4}[A-Za-z0-9_-]+$/u.test(value)) {
    throw new Error('An encrypted invoice Communication is required.')
  }
  return value
}

function object(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}

export function correlateInvoiceVerificationReply(payload: unknown, messageId: string, threadId: string, communicationId: string) {
  if (object(payload) && payload.inReplyTo === messageId && payload.threadId === threadId
    && Array.isArray(payload.results) && payload.results.length === 1) {
    const [result] = payload.results
    if (object(result) && result.communicationId === communicationId && object(result.receipt)) return result.receipt
  }
  throw new Error('The expected invoice verification reply is unavailable.')
}

export function readInvoiceOriginalChunk(payload: unknown, expected: ChunkSelection & Readonly<{
  communicationId: string; artifactId: string; mediaType: string; limit: number; knownLength: number | undefined
}>) {
  const entries = readDidCommCommunicationBatch(payload)
  const [entry] = entries
  const attachment = entry?.attachments[0]
  const meta = entry?.communication.meta
  if (entries.length !== 1 || entry?.communication.id !== expected.communicationId
    || entry.operations.length || entry.attachments.length !== 1 || !attachment
    || attachment.media_type !== expected.mediaType || !('base64' in attachment.data)
    || !object(meta) || meta.artifactId !== expected.artifactId || meta.representation !== expected.representation
    || meta.offset !== expected.offset || typeof meta.totalBytes !== 'number' || !Number.isSafeInteger(meta.totalBytes)
    || meta.totalBytes <= expected.offset || meta.totalBytes > expected.limit
    || (expected.knownLength !== undefined && meta.totalBytes !== expected.knownLength)
    || attachment.byte_count !== Math.min(invoiceCommunicationChunkSize, meta.totalBytes - expected.offset)) {
    throw new Error('The expected original attachment is unavailable.')
  }
  const bytes = Buffer.from(attachment.data.base64, 'base64url')
  if (bytes.byteLength !== attachment.byte_count || bytes.toString('base64url') !== attachment.data.base64) {
    throw new Error('The expected original attachment is unavailable.')
  }
  return {bytes, totalBytes: meta.totalBytes}
}
