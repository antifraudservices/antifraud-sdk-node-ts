import {randomUUID} from 'node:crypto'

export const invoiceCommunicationPath = '/v1/didcomm/communications'
export const invoiceCommunicationResultPath = invoiceCommunicationPath + '/_result'
export const maximumInvoiceCommunicationEnvelopeBytes = 128 * 1024

export function invoiceVerificationMessage(artifactId: string, manifestVersion: string) {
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
      type: 'DigitalDocument', id: artifactId, meta: {manifestVersion, request: {method: 'GET', operation: 'verify-invoice'}},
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
