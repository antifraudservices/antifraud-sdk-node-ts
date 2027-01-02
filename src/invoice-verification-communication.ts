import {randomUUID} from 'node:crypto'
import type {ConfidentialArtifactGatewayRequest} from './antifraud-gateway-client.js'
import {readDidCommCommunicationBatch} from 'antifraud-data-utils-ts/didcomm-contracts'

export const invoiceCommunicationPath = '/v1/didcomm/communications'
export const invoiceCommunicationResultPath = invoiceCommunicationPath + '/_result'
export const maximumInvoiceCommunicationEnvelopeBytes = 128 * 1024
export const maximumSectionUploadCommunicationEnvelopeBytes = 2 * 1024 * 1024
export const maximumOfflinePackageReplyEnvelopeBytes = 768 * 1024
export const offlineInvoicePackageChunkSize = 256 * 1024
export const maximumManualInvoiceUploadEnvelopeBytes = 6 * 1024 * 1024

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

export function invoiceIssuanceMessage(id: string, operation: string, method: 'GET' | 'POST', fields = {}) {
  return invoiceMessage(id, {...fields, request: {method, operation}}, 'InvoiceIndex')
}

export function agreementSigningMessage(version: string, operation: string, method: 'GET' | 'POST', fields = {}) {
  return invoiceMessage(version, {...fields, request: {method, operation}}, 'Agreement')
}

export function employmentEvidenceMessage(version: string, paper: 'a4' | 'letter', chunk?: {exportHandle: string; offset: number}) {
  return invoiceMessage(version, {paper, ...chunk,
    request: chunk ? {method: 'GET', operation: 'read-employment-evidence'}
      : {method: 'POST', operation: 'prepare-employment-evidence'}}, 'EmploymentAttestation')
}

export function fulfillmentMessage(id: string, operation: string, method: 'GET' | 'POST', fields = {}) {
  return invoiceMessage(id, {...fields, request: {method, operation}}, 'Fulfillment')
}

export function invoiceIndexPageMessage(cursor?: string) {
  return invoiceMessage('invoices', {...(cursor !== undefined ? {cursor} : {}),
    request: {method: 'GET', operation: 'list-indexed-invoices'}}, 'InvoiceIndex')
}

export type InvoiceLinkSelection = Readonly<{providerReference: string; documentReference: string}>

export function indexedInvoiceLinkMessage(selection: InvoiceLinkSelection, artifactId?: string) {
  return invoiceMessage('invoices', {...selection, ...(artifactId === undefined ? {} : {artifactId}),
    request: artifactId === undefined
      ? {method: 'GET', operation: 'preview-indexed-invoice-link'}
      : {method: 'POST', operation: 'register-indexed-invoice-link'}}, 'InvoiceIndex')
}

export type InvoiceGrantCommand = Readonly<{artifactId: string}> & (
  Readonly<{action: 'list'; cursor?: string}>
  | Readonly<{action: 'share'; recipientReference: string; expiresAt: number}>
  | Readonly<{action: 'revoke'; disclosureId: string}>
)

export function invoiceGrantMessage(command: InvoiceGrantCommand, scope: 'indexed' | 'standing' = 'indexed') {
  const {artifactId} = command
  switch (command.action) {
    case 'list':
      return invoiceMessage(artifactId, {request: {method: 'GET', operation: `list-${scope}-invoice-grants`},
        ...(command.cursor === undefined ? {} : {cursor: command.cursor})}, 'InvoiceIndex')
    case 'share':
      return invoiceMessage(artifactId, {request: {method: 'POST', operation: `create-${scope}-invoice-grant`},
        recipientReference: command.recipientReference, expiresAt: command.expiresAt}, 'InvoiceIndex')
    case 'revoke':
      return invoiceMessage(artifactId, {request: {method: 'DELETE', operation: `revoke-${scope}-invoice-grant`},
        grantId: command.disclosureId}, 'InvoiceIndex')
  }
}

export function indexedInvoiceOriginalMessage(artifactId: string, offset: number) {
  return invoiceMessage(artifactId, {offset,
    request: {method: 'GET', operation: 'read-indexed-invoice-original'}}, 'InvoiceIndex')
}

export type InvoiceAnnexSelection = Readonly<{artifactId: string; manifestVersion: string; paper: 'a4' | 'letter'}>

export function registeredInvoiceAnnexMessage({artifactId, manifestVersion, paper}: InvoiceAnnexSelection, offset: number) {
  return invoiceMessage(artifactId, {manifestVersion, paper, offset,
    request: {method: 'GET', operation: 'read-indexed-invoice-annex'}}, 'InvoiceIndex')
}

export type OfflineInvoicePackageSelection = Readonly<{artifactId: string; manifestVersion: string}>
export const offlineInvoicePackageMediaType = 'application/vnd.antifraud.offline-invoice+json'

export function registeredOfflineInvoicePackageMessage(selection: OfflineInvoicePackageSelection,
  part?: Readonly<{exportHandle: string; offset: number}>) {
  return invoiceMessage(selection.artifactId, {manifestVersion: selection.manifestVersion, ...part,
    request: part ? {method: 'GET', operation: 'read-indexed-invoice-offline-package'}
      : {method: 'POST', operation: 'prepare-indexed-invoice-offline-package'}}, 'InvoiceIndex')
}

export function invoiceDisclosureDiscoveryMessage(cursor?: string) {
  return invoiceMessage('invoice-disclosure-index', {...(cursor !== undefined ? {cursor} : {}),
    request: {method: 'GET', operation: 'discover-disclosed-invoices'}})
}

export function invoiceSettlementMessage(invoiceReference: string, manifestVersion: string, receiptReference?: string) {
  const metadata = receiptReference === undefined
    ? {manifestVersion, request: {method: 'GET', operation: 'read-invoice-settlement'} as const}
    : {manifestVersion, receiptReference, request: {method: 'POST', operation: 'record-invoice-settlement-receipt'} as const}
  return invoiceMessage(invoiceReference, metadata, 'Invoice')
}

export function documentSectionReadMessage(section?: string, cursor?: string) {
  return invoiceMessage(section ?? 'catalog', {
    request: {method: 'GET', operation: section === undefined ? 'read-document-section-catalog' : 'list-document-section'},
    ...(cursor === undefined ? {} : {cursor}),
  }, 'DocumentSection')
}

export function educationBookletListMessage(cursor?: string) {
  return invoiceMessage('booklets', {request: {method: 'GET', operation: 'list-education-booklets'},
    ...(cursor === undefined ? {} : {cursor})}, 'EducationBooklet')
}

export function educationBookletAnnexMessage(credentialVersions: readonly string[], paper: InvoiceAnnexSelection['paper'], offset: number) {
  return invoiceMessage('booklets', {request: {method: 'GET', operation: 'read-education-booklet-annex'},
    credentialVersions, paper, offset}, 'EducationBooklet')
}

export function educationBookletPackageMessage(credentialVersions: readonly string[], chunk?: {exportHandle: string; offset: number}) {
  return invoiceMessage('booklets', {credentialVersions, ...(chunk ?? {}),
    request: chunk ? {method: 'GET', operation: 'read-education-booklet-package'}
      : {method: 'POST', operation: 'prepare-education-booklet-package'}}, 'EducationBooklet')
}

export function documentSectionOriginalMessage(section: string, entryId: string, artifactId: string, offset: number) {
  return invoiceMessage(section, {entryId, artifactId, offset,
    request: {method: 'GET', operation: 'read-document-section-original'}}, 'DocumentSection')
}

export type SectionLinkCommand = Readonly<{
  documentReference: string; classification: string; providerReference: string; providerDocumentReference: string
}>

export function documentSectionLinkMessage(section: string, command: SectionLinkCommand, artifactId?: string) {
  return invoiceMessage(section, {...command, ...(artifactId === undefined ? {} : {artifactId}),
    request: artifactId === undefined
      ? {method: 'GET', operation: 'preview-document-section-link'}
      : {method: 'POST', operation: 'register-document-section-link'}}, 'DocumentSection')
}

export function documentSectionUploadMessage(section: string, input: ConfidentialArtifactGatewayRequest) {
  const {document, fileName} = input
  return attachOriginal(invoiceMessage(section, {document, fileName,
    request: {method: 'POST', operation: 'upload-document-section'}}, 'DocumentSection'), input.attachment)
}

export function manualInvoiceUploadMessage(input: ConfidentialArtifactGatewayRequest) {
  const {document, fileName} = input
  return attachOriginal(invoiceMessage('invoices', {document, fileName,
    request: {method: 'POST', operation: 'upload-indexed-invoice'}}, 'InvoiceIndex'), input.attachment)
}

function attachOriginal(message: ReturnType<typeof invoiceMessage>, attachment: ConfidentialArtifactGatewayRequest['attachment']) {
  const [communication] = message.body.data
  return {...message,
    body: {data: [{...communication, relationships: {...communication.relationships,
      attachments: {data: [{type: 'Attachment', id: attachment.id}]},
    }}]},
    attachments: [...message.attachments, attachment] as const,
  } as const
}

export type RegisteredCommunicationMessage = ReturnType<typeof invoiceVerificationMessage | typeof documentSectionUploadMessage>

function invoiceMessage(artifactId: string, meta: Readonly<{request: Readonly<{method: 'GET' | 'POST' | 'DELETE'; operation: string}>;
  manifestVersion?: string; grantId?: string; ublGrantId?: string; representation?: InvoiceCommunicationRepresentation; recipientReference?: string; expiresAt?: number;
  offset?: number; paper?: InvoiceAnnexSelection['paper']; cursor?: string; receiptReference?: string; entryId?: string; artifactId?: string; exportHandle?: string; credentialVersions?: readonly string[]}> & Partial<SectionLinkCommand & Pick<ConfidentialArtifactGatewayRequest, 'document' | 'fileName'>>,
  type: 'Agreement' | 'DigitalDocument' | 'Invoice' | 'DocumentSection' | 'InvoiceIndex' | 'EducationBooklet' | 'Fulfillment' | 'EmploymentAttestation' = 'DigitalDocument') {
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
      type, id: artifactId, meta,
    }]}}}],
  } as const
}

/** Registered, server-side custody. The opener authenticates the expected Gateway, recipient and live reply profile. */
export type RegisteredInvoiceCommunication = Readonly<{
  seal(message: RegisteredCommunicationMessage): Promise<string>
  openVerifiedReply(encrypted: string): Promise<unknown>
}>

export function requireEncryptedInvoiceCommunication(value: unknown, maximumBytes = maximumInvoiceCommunicationEnvelopeBytes): string {
  if (typeof value !== 'string' || value.length > maximumBytes
    || !/^(?:[A-Za-z0-9_-]+\.){4}[A-Za-z0-9_-]+$/u.test(value)) {
    throw new Error('An encrypted invoice Communication is required.')
  }
  return value
}

function object(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}

export type RegisteredOperationResultField = 'receipt' | 'settlement' | 'recorded-settlement' | 'sections' | 'page' | 'original' | 'preview' | 'entry' | 'upload' | 'revocation' | 'annex' | 'archive' | 'review'

export function correlateInvoiceCommunicationReply(payload: unknown, messageId: string, threadId: string,
  communicationId: string, resultField: RegisteredOperationResultField) {
  if (object(payload) && payload.inReplyTo === messageId && payload.threadId === threadId
    && Array.isArray(payload.results) && payload.results.length === 1) {
    const [result] = payload.results
    if (object(result) && result.communicationId === communicationId) {
      const recording = resultField === 'recorded-settlement'
      const value = result[recording ? 'settlement' : resultField]
      if (resultField === 'sections' && Array.isArray(value)) return {sections: value}
      if (resultField !== 'sections' && object(value) && (!recording || result.receiptRecorded === true)) return value
    }
  }
  throw new Error('The expected registered Communication reply is unavailable.')
}

export function readInvoiceOriginalChunk(payload: unknown, expected: Readonly<{
  representation: InvoiceCommunicationRepresentation | 'section-original' | 'indexed-invoice-original' | 'invoice-proof-annex' | 'invoice-offline-package' | 'issuance-original' | 'issuance-manifest' | 'education-booklet-annex' | 'education-booklet-package' | 'agreement-original' | 'agreement-offline' | 'fulfillment-original' | 'employment-evidence'; offset: number;
  communicationId: string; artifactId: string; mediaType: string; limit: number; knownLength: number | undefined; chunkBytes?: number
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
    || attachment.byte_count !== Math.min(expected.chunkBytes ?? invoiceCommunicationChunkSize, meta.totalBytes - expected.offset)) {
    throw new Error('The expected original attachment is unavailable.')
  }
  const bytes = Buffer.from(attachment.data.base64, 'base64url')
  if (bytes.byteLength !== attachment.byte_count || bytes.toString('base64url') !== attachment.data.base64) {
    throw new Error('The expected original attachment is unavailable.')
  }
  return {bytes, totalBytes: meta.totalBytes}
}
