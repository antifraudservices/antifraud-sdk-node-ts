import {invoiceSettlementReceiptReference, parseInvoiceSettlement, parseRegisteredInvoiceSettlementBalance, type InvoiceSettlementSelection} from './invoice-settlement-response.js'
export type {InvoiceSettlement, InvoiceSettlementBalance, InvoiceSettlementSelection} from './invoice-settlement-response.js'
import {proofAnnexQuery, type ProofAnnexPaper} from './proof-annex-query.js'
import {readDocumentUploadRejection} from './document-upload-feedback.js'
import {educationBookletAnnexMessage, educationBookletListMessage, educationBookletPackageMessage} from './invoice-verification-communication.js'
import {correlateInvoiceCommunicationReply, documentSectionReadMessage, documentSectionOriginalMessage, documentSectionLinkMessage, documentSectionUploadMessage,
  agreementSigningMessage, employmentEvidenceMessage, fulfillmentMessage, invoiceIssuanceMessage, invoiceSettlementMessage, invoiceCommunicationPath, invoiceCommunicationResultPath, invoiceVerificationMessage, invoiceDisclosureMessage, invoiceDisclosureDiscoveryMessage, invoiceIndexPageMessage, manualInvoiceUploadMessage, indexedInvoiceOriginalMessage, indexedInvoiceLinkMessage, type InvoiceLinkSelection, invoiceGrantMessage, type InvoiceGrantCommand, registeredInvoiceAnnexMessage, type InvoiceAnnexSelection,
  registeredOfflineInvoicePackageMessage, offlineInvoicePackageMediaType, type OfflineInvoicePackageSelection,
  maximumOfflinePackageReplyEnvelopeBytes, offlineInvoicePackageChunkSize,
  type RegisteredOperationResultField, type SectionLinkCommand, type RegisteredCommunicationMessage,
  maximumInvoiceCommunicationEnvelopeBytes, maximumSectionUploadCommunicationEnvelopeBytes, maximumManualInvoiceUploadEnvelopeBytes, requireEncryptedInvoiceCommunication,
  readInvoiceOriginalChunk, invoiceCommunicationChunkSize, type InvoiceCommunicationRepresentation,
  type RegisteredInvoiceCommunication} from './invoice-verification-communication.js'
export type {RegisteredInvoiceCommunication} from './invoice-verification-communication.js'
import type {CredentialPresentationSubmission, CredentialPresentationVerificationResult, GaiaXComplianceSubmission} from 'antifraud-data-utils-ts/verification-contracts'
import {validatePresentationSubmission, validateGaiaXSubmission, parsePresentationReceipt, parseGaiaXSummary, type GaiaXComplianceVerificationSummary} from './gateway-verification-response.js'
export type {GaiaXComplianceVerificationSummary} from './gateway-verification-response.js'
// Copyright 2026 Antifraud Services Inc. under the Apache License, Version 2.0.

import type {
  DidCommInlineBinaryAttachment,
  SchemaOrgDigitalDocumentDescriptor,
  SchemaOrgConfidentialDocumentGraphInput,
  ManagedSignatureProof,
  SocialPublicationContent,
  SocialPublicationDemoRecord,
} from 'antifraud-data-utils-ts'
import {
  assertSha3_384EvidenceContentId,
  assertSha3_384EvidenceContentIdMatchesDigest,
  buildDidCommInlineBinaryAttachment,
  buildSchemaOrgConfidentialDocumentGraph,
  buildSha3_384EvidenceContentIdFromDigest,
} from 'antifraud-data-utils-ts'
import { createHash } from 'node:crypto'
import {
  getBookingDecisionPolicy, type BookingDecision, type BookingDecisionSelection, type BookingStatus,
} from 'antifraud-data-utils-ts/booking-transitions'

export type GatewayClientOptions = Readonly<{
  baseUrl: string
  bearerCredential(): Promise<string>
  fetch?: typeof globalThis.fetch
  invoiceCommunication?: RegisteredInvoiceCommunication
  registeredSectionReads?: true
  registeredAgreementSigning?: true
  registeredFulfillment?: true
  /** Protected HTTP is permitted only for explicit loopback tests under NODE_ENV=test. */
  allowLocalTestEndpoint?: boolean
}>

export type ServiceBookingDecision = BookingDecisionSelection & Readonly<{
  bookingReference: string
  action: BookingDecision
}>

export type ServiceBookingDecisionReceipt = Readonly<{
  bookingReference: string
  slotReference: string
  revision: number
  status: BookingStatus
}>

export class GatewayProtectedRequestError extends Error {
  constructor(operation: 'verification' | 'booking decision' | 'document disclosure' | 'linked document registration' | 'agreement approval' | 'education booklet' | 'document sections' | 'document section upload' | 'invoice upload' | 'fulfillment acceptance' | 'invoice issuance' | 'invoice settlement', readonly status: number) {
    super(`Gateway ${operation} failed with HTTP ${status}.`)
  }
}

export type IdentityEvidenceGatewayRequest = Readonly<{
  operationId: string
  subjectReference: string
  targets: readonly Readonly<Record<string, unknown>>[]
  evidence: readonly Readonly<Record<string, unknown>>[]
  encryptedClaims: string
}>

type QualificationEvidenceGatewayRequestBase = Readonly<{
  evidenceId: string
  subjectReference: string
  issuer: Readonly<{ legalIdentifier: string; jurisdiction: string }>
  qualificationReference: string
  documentCid: string
}>

export type QualificationEvidenceGatewayRequest = QualificationEvidenceGatewayRequestBase & (
  | Readonly<{confidentialClaims: Readonly<Record<string, unknown>>; encryptedClaims?: never}>
  | Readonly<{encryptedClaims: string; confidentialClaims?: never}>
)

export type ConfidentialArtifactGatewayRequest = Readonly<{
  document: SchemaOrgConfidentialDocumentGraphInput
  attachment: DidCommInlineBinaryAttachment
  fileName: string
}>

export type CreateDocumentDisclosure = Readonly<{
  artifactId: string
  recipientReference: string
  expiresAt: number
}>

export type DocumentDisclosure = Readonly<{
  id: string
  artifactId: string
  sourceOrganizationReference: string
  expiresAt: number
}>

export type StandingInvoiceDisclosure = DocumentDisclosure & Readonly<{issuerReference: string; startsAt: number}>
export type ManagedStandingInvoiceDisclosure = StandingInvoiceDisclosure & Readonly<{recipientReference: string}>

export type DisclosedInvoiceProofReceipt = Readonly<{artifactId: string}> & (
  | Readonly<{status: 'no-proof' | 'unavailable' | 'verification-failed'}>
  | Readonly<{status: 'verified'; manifestVersion: string; acceptedFulfillmentOriginals?: number; representation?: 'invoice-pdf' | 'invoice-ubl'}>
)

type InvoiceReviewDocument = Readonly<{
  contentId: string
  documentReference: string
  mediaType: string
  role: string
}>

type InvoiceReviewManifest = Readonly<{
  issuerReference: string
  invoiceReference: string
  documents: readonly InvoiceReviewDocument[]
}>

export type InvoiceIssuanceReview = Readonly<{
  requestId: string
  manifestVersion: string
  issuerReference: string
  invoiceReference: string
  keyId: string
  payload: Uint8Array
  originals: readonly (InvoiceReviewDocument & Readonly<{original: Uint8Array}>)[]
}>

const invoiceIssuancePath = '/v1/document-index/invoice-issuance'
const maximumInvoiceOriginalBytes = 32 * 1024 * 1024

export type FulfillmentReview = Readonly<{
  requestId: string
  contentId: string
  documentReference: string
  role: 'receipt' | 'service-acceptance'
  supplierReference: string
  receiverReference: string
  mediaType: 'application/pdf' | 'application/xml'
  keyId: string
  original: Uint8Array
  payload: Uint8Array
}>

export const invoiceIndexCursorShape = /^[A-Za-z0-9_-]{1,100}$/u
export const fulfillmentRequestShape = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u
const fulfillmentPath = '/v1/document-index/fulfillment'
const fulfillmentReference = /^[^\p{Cc}\p{Cs}]{1,180}$/u

export type FulfillmentRequestSummary = Readonly<{
  requestId: string
  documentReference: string
  role: 'receipt' | 'service-acceptance'
  expiresAt: number
}>

const issuedDocumentRequest = /^request:[0-9a-f]{64}$/u

export type InvoiceIssuanceRequestSummary = Readonly<{
  requestId: string
  invoiceReference: string
  manifestVersion: string
  expiresAt: number
}>

function parseInvoiceIssuanceRequestSummary(value: unknown): InvoiceIssuanceRequestSummary {
  if (!value || typeof value !== 'object') throw new Error('Invalid Gateway invoice issuance request.')
  const {requestId, invoiceReference, manifestVersion, expiresAt} = value as Partial<InvoiceIssuanceRequestSummary>
  if (typeof requestId !== 'string' || !issuedDocumentRequest.test(requestId)
    || typeof invoiceReference !== 'string' || !fulfillmentReference.test(invoiceReference)
    || invoiceReference.trim() !== invoiceReference || typeof manifestVersion !== 'string'
    || typeof expiresAt !== 'number' || !Number.isSafeInteger(expiresAt) || expiresAt < 1) {
    throw new Error('Invalid Gateway invoice issuance request.')
  }
  assertSha3_384EvidenceContentId(manifestVersion)
  return {requestId, invoiceReference, manifestVersion, expiresAt}
}

function parseFulfillmentRequestSummary(value: unknown): FulfillmentRequestSummary {
  if (!value || typeof value !== 'object') throw new Error('Invalid Gateway fulfillment request.')
  const {requestId, documentReference, role, expiresAt} = value as Partial<FulfillmentRequestSummary>
  if (typeof requestId !== 'string' || !issuedDocumentRequest.test(requestId)
    || typeof documentReference !== 'string' || !fulfillmentReference.test(documentReference)
    || (role !== 'receipt' && role !== 'service-acceptance')
    || typeof expiresAt !== 'number' || !Number.isSafeInteger(expiresAt) || expiresAt < 1) {
    throw new Error('Invalid Gateway fulfillment request.')
  }
  return {requestId, documentReference, role, expiresAt}
}

export type AgreementSigningRequest = Readonly<{
  manifestVersion: string
  documentContentId: string
  signing: 'independent' | 'ordered'
  keyId: string
  original: Uint8Array
  payload: Uint8Array
}>

export type AgreementApprovalReceipt = Readonly<{
  manifestVersion: string
  status: 'complete' | 'awaiting-signatures'
  signedCount: number
  requiredCount: number
}>

export type AgreementInvitation = Readonly<{
  agreementReference: string
  manifestVersion: string
  signing: 'independent' | 'ordered'
  status: 'ready' | 'waiting' | 'signed' | 'complete'
  signedCount: number
  requiredCount: number
  canExportOffline?: true
  canExportProofAnnex?: true
}>

const agreementCursor = /^[0-9a-f]{64}$/u
export type EducationBookletItem = Readonly<{
  credentialVersion: string
  qualificationReference: string
  type: string
  label?: string
}>

export type DocumentSectionSummary = Readonly<{
  id: string
  label?: string
  classifications: readonly Readonly<{id: string; label?: string; mediaTypes: readonly string[]}>[]
  read: boolean
  write: boolean
}>

export type SectionDocumentEntry = Readonly<{
  entryId: string
  artifactId: string
  documentReference: string
  classification: string
  mediaType: string
  origin: 'uploaded' | 'linked'
  indexedAt: string
}>

const sectionPath = '/v1/document-index/sections'
const documentCatalogLabel = /^(?!\s*$)[^\p{Cc}]{1,180}$/u
export const documentSectionId = /^[a-z][a-z0-9-]{0,63}$/u
export const documentSectionEntryId = /^[0-9a-f]{64}$/u
const documentIndexReference = /^[^\s\p{Cc}]{1,256}$/u
const documentProviderReference = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u
const documentMediaType = /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/u

function parseSectionEntry(value: unknown): SectionDocumentEntry {
  if (!value || typeof value !== 'object') throw new Error('Invalid Gateway document entry.')
  const {entryId, artifactId, documentReference, classification, origin, mediaType, indexedAt} = value as Partial<SectionDocumentEntry>
  if (typeof entryId !== 'string' || !documentSectionEntryId.test(entryId) || typeof artifactId !== 'string'
    || typeof documentReference !== 'string' || !documentIndexReference.test(documentReference)
    || typeof classification !== 'string' || !documentIndexReference.test(classification)
    || (origin !== 'uploaded' && origin !== 'linked') || typeof mediaType !== 'string' || !documentMediaType.test(mediaType)
    || typeof indexedAt !== 'string' || !Number.isFinite(Date.parse(indexedAt))) throw new Error('Invalid Gateway document entry.')
  assertSha3_384EvidenceContentId(artifactId)
  if (createHash('sha256').update(JSON.stringify([documentReference, artifactId])).digest('hex') !== entryId) {
    throw new Error('The Gateway document entry does not identify this version.')
  }
  return {entryId, artifactId, documentReference, classification, origin, mediaType, indexedAt}
}

function requireSectionId(id: string): void {
  if (!documentSectionId.test(id)) throw new TypeError('A valid document section is required.')
}

const educationPath = '/v1/document-index/education-booklets'
export const educationBookletMediaType = 'application/vnd.antifraud.education-booklet+json'
export const agreementOfflineMediaType = 'application/vnd.antifraud.agreement-offline+json'
const educationTypes = new Set(['degree', 'certificate', 'licence', 'accreditation', 'training'])
const maximumEducationPackageBytes = 45 * 1024 * 1024

const agreementPath = '/v1/document-index/agreements'
const agreementRef = /^[^\s\p{Cc}]{1,256}$/u
const detachedProof = /^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+$/u

async function readProtectedAttachment(response: Response, mediaType: string, maximumBytes: number, label: string):
  Promise<Readonly<{body: ReadableStream<Uint8Array>; size: number}>> {
  const size = Number(response.headers.get('content-length'))
  if (!response.body || response.headers.get('content-type') !== mediaType
    || !Number.isSafeInteger(size) || size <= 0 || size > maximumBytes) {
    await response.body?.cancel().catch(() => undefined)
    throw new Error(`Invalid Gateway ${label} attachment.`)
  }
  let read = 0
  return {size, body: response.body.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      read += chunk.byteLength
      if (read > size) throw new Error(`Invalid ${label} attachment size.`)
      controller.enqueue(chunk)
    },
    flush() {
      if (read !== size) throw new Error(`Incomplete ${label} attachment.`)
    },
  }))}
}

function parseAgreementInvitation(value: unknown): AgreementInvitation {
  if (!value || typeof value !== 'object') throw new Error('Invalid Gateway agreement invitation.')
  const {agreementReference, manifestVersion, signing, status, signedCount, requiredCount,
    canExportOffline, canExportProofAnnex} = value as Partial<AgreementInvitation>
  if (typeof agreementReference !== 'string' || !agreementRef.test(agreementReference) || typeof manifestVersion !== 'string'
    || (signing !== 'independent' && signing !== 'ordered')
    || (status !== 'ready' && status !== 'waiting' && status !== 'signed' && status !== 'complete')
    || typeof signedCount !== 'number' || !Number.isInteger(signedCount) || signedCount < 0
    || typeof requiredCount !== 'number' || !Number.isInteger(requiredCount) || requiredCount < 2 || requiredCount > 16
    || signedCount > requiredCount || (status === 'complete') !== (signedCount === requiredCount)
    || (canExportOffline !== undefined && (canExportOffline !== true || status !== 'complete'))
    || (canExportProofAnnex !== undefined && (canExportProofAnnex !== true || canExportOffline !== true))
    || (status === 'waiting' && signing !== 'ordered') || (status === 'signed' && signedCount < 1)) {
    throw new Error('Invalid Gateway agreement invitation.')
  }
  assertSha3_384EvidenceContentId(manifestVersion)
  return {agreementReference, manifestVersion, signing, status, signedCount, requiredCount,
    ...(canExportOffline ? {canExportOffline} : {}), ...(canExportProofAnnex ? {canExportProofAnnex} : {})}
}

function decodeProtectedDocumentBytes(value: unknown, limit: number): Uint8Array {
  if (typeof value !== 'string' || !value.length || value.length > 4 * Math.ceil(limit / 3)) {
    throw new Error('Invalid Gateway protected document bytes.')
  }
  const bytes = Buffer.from(value, 'base64')
  if (!bytes.length || bytes.length > limit || bytes.toString('base64') !== value) throw new Error('Invalid Gateway protected document bytes.')
  return bytes
}

async function readBoundedProtectedBytes(response: Response, limit: number): Promise<Buffer> {
  const reader = response.body?.getReader()
  if (!reader) throw new Error('Invalid Gateway protected document response.')
  const chunks: Uint8Array[] = []
  let size = 0
  try {
    for (;;) {
      const part = await reader.read()
      if (part.done) break
      size += part.value.byteLength
      if (size > limit) throw new Error('Invalid Gateway protected document response size.')
      chunks.push(part.value)
    }
  } catch (error) {
    await reader.cancel().catch(() => undefined)
    throw error
  } finally {
    reader.releaseLock()
  }
  return Buffer.concat(chunks, size)
}

async function readProtectedDocumentJson(response: Response, limit: number): Promise<Record<string, unknown>> {
  const bytes = await readBoundedProtectedBytes(response, limit)
  const value: unknown = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes))
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid Gateway protected document response.')
  return value as Record<string, unknown>
}

type OriginalArtifact = Readonly<{mediaType: string; fileName: string; bytes: Uint8Array}>

export type IndexedInvoiceOriginalSelection = Readonly<{
  artifactId: string
  issuerReference: string
  invoiceReference: string
  manifestVersion: string
  representation: 'invoice-pdf' | 'invoice-ubl'
}>

type VerifiedIndexedInvoiceRepresentations = Readonly<{
  invoiceReference: string
  issuerReference: string
  manifestVersion: string
  pdfArtifactId: string
  ublArtifactId: string
  checkoutReceiptArtifactId?: string
}>

export type DisclosedInvoiceOriginalSelection = Readonly<{
  grant: Pick<DocumentDisclosure, 'id' | 'artifactId'>
  manifestVersion: string
  representation: IndexedInvoiceOriginalSelection['representation']
}>

const invoiceOriginalMediaType = {'invoice-pdf': 'application/pdf', 'invoice-ubl': 'application/xml'} as const
const invoiceOriginalLimit = 2 * 1024 * 1024
const checkoutReceiptLimit = 4096

const disclosurePath = '/v1/document-disclosures'
const disclosureIdentifier = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u

function requireDisclosureIdentifier(id: string): void {
  if (!disclosureIdentifier.test(id)) throw new TypeError('A document disclosure identifier is required.')
}

function parseDocumentDisclosure(input: unknown): DocumentDisclosure {
  if (!input || typeof input !== 'object') throw new Error('Invalid Gateway document disclosure response.')
  const entry = input as Partial<DocumentDisclosure>
  const {id, artifactId, sourceOrganizationReference, expiresAt} = entry
  if (typeof id !== 'string' || typeof artifactId !== 'string'
    || typeof sourceOrganizationReference !== 'string' || !sourceOrganizationReference.trim()
    || typeof expiresAt !== 'number' || !Number.isSafeInteger(expiresAt) || expiresAt <= 0) {
    throw new Error('Invalid Gateway document disclosure response.')
  }
  requireDisclosureIdentifier(id)
  assertSha3_384EvidenceContentId(artifactId)
  return Object.freeze({id, artifactId, sourceOrganizationReference, expiresAt})
}

function isDisclosureReference(value: unknown): value is string {
  return typeof value === 'string' && /^[^\s\p{Cc}]{1,256}$/u.test(value)
}

function validateDocumentDisclosureCommand(command: CreateDocumentDisclosure): void {
  const {artifactId, recipientReference, expiresAt} = command
  assertSha3_384EvidenceContentId(artifactId)
  if (Object.keys(command).some(key => !['artifactId', 'recipientReference', 'expiresAt'].includes(key))
    || !isDisclosureReference(recipientReference) || !Number.isSafeInteger(expiresAt) || expiresAt <= 0) {
    throw new TypeError('Invalid document disclosure command.')
  }
}

function parseStandingInvoiceDisclosure(input: unknown, artifactId: string): StandingInvoiceDisclosure {
  const entry = parseDocumentDisclosure(input)
  const {issuerReference, startsAt} = input as Partial<StandingInvoiceDisclosure>
  if (entry.artifactId !== artifactId || !isDisclosureReference(issuerReference)
    || typeof startsAt !== 'number' || !Number.isSafeInteger(startsAt) || startsAt <= 0 || startsAt >= entry.expiresAt) {
    throw new Error('The Gateway standing disclosure does not match the requested invoice.')
  }
  return Object.freeze({...entry, issuerReference, startsAt})
}

async function readVerifiedArtifact(response: Response, artifactId: string, limit?: number): Promise<OriginalArtifact> {
  const disposition = response.headers.get('content-disposition') ?? ''
  const fileName = disposition.match(/filename="([^"]+)"/u)?.[1] ?? 'artifact.bin'
  const bytes = limit === undefined ? new Uint8Array(await response.arrayBuffer())
    : await readBoundedProtectedBytes(response, limit)
  const digest = createHash('sha3-384').update(bytes).digest('base64')
  assertSha3_384EvidenceContentIdMatchesDigest(artifactId, digest)
  return Object.freeze({
    mediaType: response.headers.get('content-type') ?? 'application/octet-stream',
    fileName, bytes,
  })
}

export type PrepareConfidentialArtifactUploadInput = Readonly<{
  bytes: Uint8Array
  fileName: string
  mediaType: string
  attachmentId: string
  manifest: SchemaOrgDigitalDocumentDescriptor
  document: SchemaOrgDigitalDocumentDescriptor
}>

/** Prepares the canonical Schema.org business record and DIDComm byte transport in one Node BFF call. */
export function prepareConfidentialArtifactUpload(
  input: PrepareConfidentialArtifactUploadInput,
): ConfidentialArtifactGatewayRequest {
  if (!(input.bytes instanceof Uint8Array) || input.bytes.byteLength === 0) {
    throw new TypeError('Confidential artifact bytes must not be empty.')
  }
  const fileName = input.fileName.trim()
  if (!fileName || /[\r\n]/u.test(fileName)) throw new TypeError('A safe artifact fileName is required.')
  const digestBytes = createHash('sha3-384').update(input.bytes).digest()
  const contentId = buildSha3_384EvidenceContentIdFromDigest(digestBytes)
  const attachment = Object.freeze({
    id: input.attachmentId,
    mediaType: input.mediaType,
    contentSize: input.bytes.byteLength,
    contentUrl: `/v1/confidential-artifacts/${encodeURIComponent(contentId)}`,
    digestAlgorithm: 'sha3-384' as const,
    digest: digestBytes.toString('base64'),
    contentId,
  })
  const document = Object.freeze({
    manifest: input.manifest,
    documents: Object.freeze([{...input.document, attachment}]) as SchemaOrgConfidentialDocumentGraphInput['documents'],
  })
  buildSchemaOrgConfidentialDocumentGraph(document)
  return Object.freeze({
    document,
    attachment: buildDidCommInlineBinaryAttachment({
      id: input.attachmentId,
      mediaType: input.mediaType,
      bytes: input.bytes,
    }),
    fileName,
  })
}

const CLIENT_OWNED_AUTHORITY = ['actor', 'channel', 'zone', 'smartContract'] as const
const CONTROLLER_OWNED_AUTHORITY = [...CLIENT_OWNED_AUTHORITY, 'organizationReference'] as const

function rejectClientOwnedAuthority(input: object): void {
  for (const property of CLIENT_OWNED_AUTHORITY) {
    if (Object.hasOwn(input, property)) {
      throw new TypeError(`The server-owned actor and infrastructure authority must not be supplied by the client (${property}).`)
    }
  }
}

function rejectControllerOwnedAuthority(input: object): void {
  for (const property of CONTROLLER_OWNED_AUTHORITY) {
    if (Object.hasOwn(input, property)) {
      throw new TypeError(`The server-owned actor and organization authority must not be supplied by the client (${property}).`)
    }
  }
}

export type ControllerWorkspace = Readonly<{
  organization: Readonly<{ reference: string; displayName: string; legalIdentifier?: string; jurisdiction?: string }>
  licences: Readonly<{ total: number; assigned: number; free: number }>
  departments: readonly Readonly<{ reference: string; name: string }>[]
  places: readonly Readonly<{
    reference: string
    name: string
    departmentReference: string
    containedInPlaceReference?: string
    geo?: Readonly<{ latitude: number; longitude: number; elevation?: number }>
    publishInCatalog: boolean
  }>[]
  services: readonly Readonly<{
    reference: string
    name: string
    description?: string
    serviceType: string
    departmentReference: string
    placeReferences: readonly string[]
    publishInCatalog: boolean
  }>[]
  catalog: Readonly<{ version: number; modifiedAt?: string }>
  groups: readonly Readonly<{ reference: string; name: string; capabilities: readonly string[]; authorizationReference: string }>[]
  invitations: readonly Readonly<{ reference: string; email: string; role: string; status: string; departmentReferences: readonly string[]; groupReferences: readonly string[] }>[]
  employees: readonly Readonly<{ reference: string; email: string; role: string; status: 'active' | 'inactive'; licenceReference: string; departmentReferences: readonly string[]; groupReferences: readonly string[]; deviceReferences: readonly string[] }>[]
  notifications: readonly Readonly<{ reference: string; recipientReference: string; event: string; recordedAt: string }>[]
}>

export type ControllerResources = Pick<ControllerWorkspace, 'organization' | 'licences' | 'departments' | 'groups' | 'invitations' | 'notifications'> & Readonly<{
  employees: readonly Omit<ControllerWorkspace['employees'][number], 'deviceReferences'>[]
  devices: readonly Readonly<{ employeeReference: string; deviceReferences: readonly string[] }>[]
}>

export type ClearingHouseItem = Readonly<{
  destinationOrganizationReference: string
  evidenceLocator: string
  sourceHostReference: string
  channelFamily: string
  lifecycleStatus: string
  deliveryState: string
  attemptCount: number
  queuedAt: string
  receiptReference?: string
}>

export class AntifraudGatewayClient {
  /** Lets the Professional checkout worker reject an older runtime before payment. */
  static get supportsRegisteredInvoiceIssuance(): true {
    return true
  }

  readonly #baseUrl: string
  readonly #bearerCredential: GatewayClientOptions['bearerCredential']
  readonly #fetch: typeof globalThis.fetch
  readonly #allowLocalTestEndpoint: boolean
  readonly #invoiceCommunication: GatewayClientOptions['invoiceCommunication']
  readonly #registeredSectionReads: boolean
  readonly #registeredAgreementSigning: boolean
  readonly #registeredFulfillment: boolean

  constructor(options: GatewayClientOptions) {
    this.#baseUrl = options.baseUrl.replace(/\/$/u, '')
    this.#bearerCredential = options.bearerCredential
    this.#fetch = options.fetch ?? globalThis.fetch
    this.#allowLocalTestEndpoint = options.allowLocalTestEndpoint === true
    this.#invoiceCommunication = options.invoiceCommunication
    this.#registeredSectionReads = options.registeredSectionReads === true
    this.#registeredAgreementSigning = options.registeredAgreementSigning === true
    this.#registeredFulfillment = options.registeredFulfillment === true
  }

  async verifyCredentialPresentation(input: CredentialPresentationSubmission): Promise<CredentialPresentationVerificationResult> {
    validatePresentationSubmission(input)
    return parsePresentationReceipt(await this.#protectedJsonRequest('/v1/clearing-house/presentations/verify', input), input)
  }

  async verifyGaiaXPresentation(input: GaiaXComplianceSubmission): Promise<GaiaXComplianceVerificationSummary> {
    validateGaiaXSubmission(input)
    return parseGaiaXSummary(await this.#protectedJsonRequest('/v1/clearing-house/gaia-x/verify', input), input)
  }

  async decideServiceBooking(input: ServiceBookingDecision): Promise<ServiceBookingDecisionReceipt> {
    const opaqueReference = /^[^\s\p{Cc}]{1,256}$/u
    if (!input || typeof input !== 'object'
      || Object.keys(input).some(key => !['bookingReference', 'slotReference', 'expectedRevision', 'action'].includes(key))) {
      throw new TypeError('Invalid booking decision.')
    }
    const {bookingReference, slotReference, expectedRevision, action} = input
    const policy = getBookingDecisionPolicy('provider', action) ?? getBookingDecisionPolicy('recipient', action)
    if (typeof bookingReference !== 'string' || !opaqueReference.test(bookingReference)
      || typeof slotReference !== 'string' || !opaqueReference.test(slotReference)
      || !Number.isSafeInteger(expectedRevision) || expectedRevision < 1 || expectedRevision === Number.MAX_SAFE_INTEGER
      || !policy) {
      throw new TypeError('Invalid booking decision.')
    }

    const result = await this.#protectedJsonRequest('/v1/service-bookings/decisions',
      {bookingReference, slotReference, expectedRevision, action}, 'booking decision')
    const revision = expectedRevision + 1
    const status = policy.to
    if (!result || typeof result !== 'object' || Array.isArray(result)) throw new Error('Invalid booking decision receipt.')
    const receipt = result as Partial<ServiceBookingDecisionReceipt>
    if (receipt.bookingReference !== bookingReference || receipt.slotReference !== slotReference
      || receipt.revision !== revision || receipt.status !== status) throw new Error('Invalid booking decision receipt.')
    return {bookingReference, slotReference, revision, status}
  }

  async recordIdentityEvidence(input: IdentityEvidenceGatewayRequest): Promise<Readonly<{
    channel: 'identity-global'
    transactionId: string
    anchor: Readonly<Record<string, unknown>>
  }>> {
    rejectClientOwnedAuthority(input)
    return this.#post('/v1/identity/evidence', input)
  }

  async recordQualificationEvidence(input: QualificationEvidenceGatewayRequest): Promise<Readonly<{
    channel: string
    transactionId: string
    status: string
    anchor: Readonly<Record<string, unknown>>
  }>> {
    rejectClientOwnedAuthority(input)
    return this.#post('/v1/education/qualification-evidence', input)
  }

  async storeConfidentialArtifact(input: ConfidentialArtifactGatewayRequest): Promise<Readonly<{
    document: Readonly<Record<string, unknown>>
    artifact: Readonly<{artifactId: string; objectName: string; byteCount: number}>
    originalReadback?: Readonly<{artifactId: string; byteCount: number}>
  }>> {
    rejectClientOwnedAuthority(input)
    return this.#post('/v1/confidential-artifacts', input)
  }

  async readConfidentialArtifact(artifactId: string): Promise<Readonly<{
    mediaType: string
    fileName: string
    bytes: Uint8Array
  }>> {
    const normalizedId = artifactId.trim()
    if (!normalizedId) throw new TypeError('An artifact identifier is required.')
    assertSha3_384EvidenceContentId(normalizedId)
    const response = await this.#authorizedFetch(
      `/v1/confidential-artifacts/${encodeURIComponent(normalizedId)}`,
      'GET',
    )
    if (!response.ok) await this.#throwGatewayError(response)
    return readVerifiedArtifact(response, normalizedId)
  }

  async registerLinkedDocument(command: Readonly<{
    artifactId: string
    providerReference: string
    documentReference: string
  }>): Promise<Readonly<{artifactId: string; mediaType: string; fileName: string}>> {
    const {artifactId, providerReference, documentReference} = command
    assertSha3_384EvidenceContentId(artifactId)
    const opaqueReference = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u
    if (Object.keys(command).some(key => !['artifactId', 'providerReference', 'documentReference'].includes(key))
      || typeof providerReference !== 'string' || !opaqueReference.test(providerReference)
      || typeof documentReference !== 'string' || !opaqueReference.test(documentReference)) {
      throw new TypeError('Invalid linked document registration command.')
    }
    const response = await this.#requestProtectedDocument(
      '/v1/linked-documents', 'POST', {artifactId, providerReference, documentReference}, 'linked document registration',
    )
    const payload: unknown = await response.json()
    if (!payload || typeof payload !== 'object') throw new Error('Invalid linked document registration response.')
    const receipt = payload as Record<string, unknown>
    if (receipt.artifactId !== artifactId || typeof receipt.mediaType !== 'string' || typeof receipt.fileName !== 'string') {
      throw new Error('The Gateway linked document receipt does not match the requested original.')
    }
    return Object.freeze({artifactId, mediaType: receipt.mediaType, fileName: receipt.fileName})
  }

  async createDocumentDisclosure(command: CreateDocumentDisclosure): Promise<DocumentDisclosure> {
    const {artifactId, recipientReference, expiresAt} = command
    validateDocumentDisclosureCommand(command)
    const response = await this.#requestProtectedDocument(disclosurePath, 'POST', {artifactId, recipientReference, expiresAt})
    const result = parseDocumentDisclosure(await response.json())
    if (result.artifactId !== artifactId || result.expiresAt !== expiresAt) {
      throw new Error('The Gateway disclosure does not match the requested original and expiry.')
    }
    return result
  }

  async createStandingInvoiceDisclosure(command: CreateDocumentDisclosure): Promise<StandingInvoiceDisclosure> {
    validateDocumentDisclosureCommand(command)
    const {artifactId, recipientReference, expiresAt} = command
    const entry = await this.#standingInvoiceGrantResult({action: 'share', artifactId, recipientReference, expiresAt}, 'entry')
    const rule = parseStandingInvoiceDisclosure(entry, artifactId)
    if (rule.expiresAt !== expiresAt) throw new Error('The Gateway standing disclosure does not match the requested expiry.')
    return rule
  }

  async listStandingInvoiceDisclosures(artifactId: string): Promise<readonly ManagedStandingInvoiceDisclosure[]> {
    const payload = await this.#standingInvoiceGrantResult({action: 'list', artifactId}, 'page')
    if (!Array.isArray(payload.entries) || payload.entries.length > 25) {
      throw new Error('Invalid Gateway standing disclosure list.')
    }
    return payload.entries.map((input: unknown) => {
      const rule = parseStandingInvoiceDisclosure(input, artifactId)
      const {recipientReference} = input as Partial<ManagedStandingInvoiceDisclosure>
      if (!isDisclosureReference(recipientReference)) throw new Error('Invalid Gateway standing disclosure connection.')
      return Object.freeze({...rule, recipientReference})
    })
  }

  async revokeStandingInvoiceDisclosure(artifactId: string, id: string): Promise<void> {
    requireDisclosureIdentifier(id)
    const result = await this.#standingInvoiceGrantResult({action: 'revoke', artifactId, disclosureId: id}, 'revocation')
    if (result.artifactId !== artifactId || result.grantId !== id || result.revoked !== true) {
      throw new Error('The Gateway did not confirm standing disclosure withdrawal.')
    }
  }

  async #standingInvoiceGrantResult(command: InvoiceGrantCommand, field: 'page' | 'entry' | 'revocation') {
    assertSha3_384EvidenceContentId(command.artifactId)
    const ready = await this.#prepareInvoiceCommunication(invoiceGrantMessage(command, 'standing'), field)
    await ready.submit()
    return (await ready.readReply()).result
  }

  async listDocumentDisclosures(): Promise<readonly DocumentDisclosure[]> {
    if (this.#invoiceCommunication) {
      const entries: DocumentDisclosure[] = []
      const seen = new Set<string>()
      let cursor: string | undefined
      do {
        const page = await this.listDocumentDisclosurePage(cursor)
        entries.push(...page.items)
        cursor = page.nextCursor
        if (cursor && seen.has(cursor)) throw new Error('The Gateway repeated an accounting disclosure cursor.')
        if (cursor) seen.add(cursor)
      } while (cursor)
      return entries
    }
    const response = await this.#requestProtectedDocument(disclosurePath, 'GET')
    const payload: unknown = await response.json()
    if (!payload || typeof payload !== 'object' || !('items' in payload) || !Array.isArray(payload.items)) {
      throw new Error('Invalid Gateway document disclosure list.')
    }
    return payload.items.map(parseDocumentDisclosure)
  }

  async listDocumentDisclosurePage(cursor?: string): Promise<Readonly<{
    items: readonly DocumentDisclosure[]; nextCursor?: string
  }>> {
    const cursorShape = /^[0-9a-f]{64}\.[0-9a-f]{64}$/u
    if (cursor !== undefined && !cursorShape.test(cursor)) throw new TypeError('Invalid document disclosure cursor.')
    let page: Record<string, unknown>
    if (this.#invoiceCommunication) {
      const prepared = await this.#prepareInvoiceCommunication(invoiceDisclosureDiscoveryMessage(cursor))
      await prepared.submit()
      page = (await prepared.readReply()).result
    } else {
      const query = new URLSearchParams({page: '1'})
      if (cursor !== undefined) query.set('cursor', cursor)
      const response = await this.#requestProtectedDocument(disclosurePath, 'GET', undefined, 'document disclosure', query)
      page = await readProtectedDocumentJson(response, 32 * 1024)
    }
    const {items, nextCursor} = page
    if (!Array.isArray(items) || items.length > 25
      || (nextCursor !== undefined && (typeof nextCursor !== 'string' || !cursorShape.test(nextCursor)))) {
      throw new Error('Invalid Gateway document disclosure page.')
    }
    return {items: items.map(parseDocumentDisclosure), ...(nextCursor ? {nextCursor} : {})}
  }

  async readDisclosedArtifact(entry: Pick<DocumentDisclosure, 'id' | 'artifactId'>, maximumBytes?: number,
    invoice?: Pick<DisclosedInvoiceOriginalSelection, 'manifestVersion' | 'representation'>): Promise<OriginalArtifact> {
    const {id, artifactId} = entry
    requireDisclosureIdentifier(id)
    assertSha3_384EvidenceContentId(artifactId)
    if (maximumBytes !== undefined && (!Number.isSafeInteger(maximumBytes) || maximumBytes <= 0)) {
      throw new TypeError('Expected a positive byte limit for the disclosed original.')
    }
    if (this.#invoiceCommunication && invoice) {
      return this.#readDisclosedInvoiceByCommunication(entry, invoice.manifestVersion, invoice.representation, undefined, maximumBytes)
    }
    const response = await this.#requestProtectedDocument(`${disclosurePath}/${id}/file`, 'GET')
    return readVerifiedArtifact(response, artifactId, maximumBytes)
  }

  /** Read one signed original under a currently authorized disclosure, including professional access. */
  async readVerifiedDisclosedInvoiceOriginal(selection: DisclosedInvoiceOriginalSelection): Promise<OriginalArtifact> {
    const {manifestVersion, representation} = selection
    const grant = {id: selection.grant.id, artifactId: selection.grant.artifactId}
    assertSha3_384EvidenceContentId(manifestVersion)
    if (representation !== 'invoice-pdf' && representation !== 'invoice-ubl') {
      throw new TypeError('A signed invoice representation is required.')
    }
    if (this.#invoiceCommunication) {
      return this.#readDisclosedInvoiceByCommunication(grant, manifestVersion, representation)
    }
    const verify = async () => {
      const proof = await this.checkDisclosedInvoiceProof(grant, true)
      if (proof.status !== 'verified' || proof.manifestVersion !== manifestVersion || proof.representation !== representation) {
        throw new Error('The expected disclosed invoice proof is unavailable.')
      }
    }
    await verify()
    const original = await this.readDisclosedArtifact(grant, invoiceOriginalLimit)
    if (original.mediaType !== invoiceOriginalMediaType[representation]) {
      throw new Error('The disclosed invoice original has an unexpected media type.')
    }
    await verify()
    return original
  }

  /** Read separate checkout evidence under the same installation's two live invoice grants. */
  async readDisclosedCheckoutReceipt(pdfGrant: string, ublGrant: string,
    expected?: Readonly<{pdfArtifactId: string; manifestVersion: string}>): Promise<OriginalArtifact> {
    requireDisclosureIdentifier(pdfGrant)
    requireDisclosureIdentifier(ublGrant)
    if (pdfGrant === ublGrant) throw new TypeError('The invoice originals require distinct disclosure identifiers.')
    if (this.#invoiceCommunication) {
      if (!expected) throw new TypeError('The encrypted checkout receipt requires the exact signed invoice.')
      return this.#readDisclosedInvoiceByCommunication({id: pdfGrant, artifactId: expected.pdfArtifactId},
        expected.manifestVersion, 'checkout-receipt', ublGrant)
    }
    const response = await this.#requestProtectedDocument(`${disclosurePath}/${pdfGrant}/checkout-receipt`,
      'GET', undefined, 'document disclosure', new URLSearchParams({ubl: ublGrant}))
    const artifactId = response.headers.get('x-antifraud-content-id')
    if (!artifactId || response.headers.get('content-type') !== 'application/json') {
      await response.body?.cancel().catch(() => undefined)
      throw new Error('The Gateway checkout receipt requires a JSON attachment and content identifier.')
    }
    return readVerifiedArtifact(response, artifactId, checkoutReceiptLimit)
  }

  /** Prepare an installation-scoped proof read without fetching an original. */
  async prepareDisclosedInvoiceVerification(entry: Pick<DocumentDisclosure, 'id' | 'artifactId'>, manifestVersion?: string) {
    requireDisclosureIdentifier(entry.id)
    assertSha3_384EvidenceContentId(entry.artifactId)
    if (manifestVersion !== undefined) assertSha3_384EvidenceContentId(manifestVersion)
    return this.#prepareInvoiceCommunication(invoiceDisclosureMessage(entry.artifactId, entry.id, manifestVersion))
  }

  async checkDisclosedInvoiceProof(entry: Pick<DocumentDisclosure, 'id' | 'artifactId'>, includeRepresentation = false): Promise<DisclosedInvoiceProofReceipt> {
    const {id, artifactId} = entry
    requireDisclosureIdentifier(id)
    assertSha3_384EvidenceContentId(artifactId)
    let receipt: unknown
    if (this.#invoiceCommunication) {
      const prepared = await this.prepareDisclosedInvoiceVerification(entry)
      try {
        await prepared.submit()
        const reply = (await prepared.readReply()).result
        const {artifactId: returnedId, manifestVersion, status, representation, acceptedFulfillmentOriginals} = reply
        receipt = {artifactId: returnedId, manifestVersion, status, ...(includeRepresentation ? {representation} : {}),
          ...(acceptedFulfillmentOriginals === undefined ? {} : {acceptedFulfillmentOriginals})}
      } catch (error) {
        if (error instanceof GatewayProtectedRequestError && error.status === 404) return {status: 'unavailable', artifactId}
        throw error
      }
    } else {
      const query = includeRepresentation ? new URLSearchParams({representation: '1'}) : undefined
      const response = await this.#requestProtectedDocument(`${disclosurePath}/${id}/verification`, 'GET', undefined, 'document disclosure', query)
      receipt = await response.json()
    }
    return this.#parseDisclosedInvoiceProof(receipt, artifactId, includeRepresentation)
  }

  #parseDisclosedInvoiceProof(value: unknown, artifactId: string, includeRepresentation: boolean): DisclosedInvoiceProofReceipt {
    const receipt = value as Partial<{artifactId: string; status: string; manifestVersion: string;
      acceptedFulfillmentOriginals: number; representation: string}> | null
    if (receipt?.artifactId === artifactId) {
      const {status, manifestVersion, acceptedFulfillmentOriginals, representation} = receipt
      const fields = Object.keys(receipt)
      const validRepresentation = includeRepresentation ? representation === 'invoice-pdf' || representation === 'invoice-ubl'
        : representation === undefined
      const validAcceptance = acceptedFulfillmentOriginals === undefined
        || (Number.isInteger(acceptedFulfillmentOriginals) && acceptedFulfillmentOriginals >= 0 && acceptedFulfillmentOriginals <= 62)
      if (status === 'verified' && typeof manifestVersion === 'string' && validRepresentation && validAcceptance
        && fields.length === 3 + Number(includeRepresentation) + Number(acceptedFulfillmentOriginals !== undefined)) {
        try {
          assertSha3_384EvidenceContentId(manifestVersion)
          return Object.freeze({status, artifactId, manifestVersion,
            ...(representation === 'invoice-pdf' || representation === 'invoice-ubl' ? {representation} : {}),
            ...(acceptedFulfillmentOriginals === undefined ? {} : {acceptedFulfillmentOriginals})})
        } catch {
          throw new Error('Invalid Gateway invoice proof receipt.')
        }
      }
      if (fields.length === 2 && (status === 'no-proof' || status === 'unavailable' || status === 'verification-failed')) {
        return Object.freeze({status, artifactId})
      }
    }
    throw new Error('Invalid Gateway invoice proof receipt.')
  }

  async revokeDocumentDisclosure(id: string): Promise<void> {
    requireDisclosureIdentifier(id)
    const response = await this.#requestProtectedDocument(`${disclosurePath}/${id}`, 'DELETE')
    if (response.status !== 204) throw new Error('The Gateway did not confirm disclosure withdrawal.')
  }

  async listDocumentSections(): Promise<readonly DocumentSectionSummary[]> {
    const {sections} = this.#registeredSectionReads ? await this.#readRegisteredSection() :
      await readProtectedDocumentJson(await this.#requestProtectedDocument(sectionPath, 'GET', undefined, 'document sections'), 128 * 1024)
    if (!Array.isArray(sections) || sections.length > 128) throw new Error('Invalid Gateway document section catalog.')
    return sections.map((value: Partial<DocumentSectionSummary>) => {
      if (!value || typeof value.id !== 'string' || !documentSectionId.test(value.id)
        || typeof value.read !== 'boolean' || typeof value.write !== 'boolean' || !Array.isArray(value.classifications)) {
        throw new Error('Invalid Gateway document section.')
      }
      const classifications = value.classifications.map((type: DocumentSectionSummary['classifications'][number]) => {
        if (!type || typeof type.id !== 'string' || !documentIndexReference.test(type.id) || !Array.isArray(type.mediaTypes)
          || type.mediaTypes.some(media => typeof media !== 'string' || !documentMediaType.test(media))) {
          throw new Error('Invalid Gateway document classification.')
        }
        const label = typeof type.label === 'string' && documentCatalogLabel.test(type.label) ? type.label : undefined
        return {id: type.id, mediaTypes: type.mediaTypes, ...(label === undefined ? {} : {label})}
      })
      const label = typeof value.label === 'string' && documentCatalogLabel.test(value.label) ? value.label : undefined
      return {id: value.id, classifications, read: value.read, write: value.write, ...(label === undefined ? {} : {label})}
    })
  }

  async listSectionDocuments(section: string, cursor?: string): Promise<Readonly<{
    entries: readonly SectionDocumentEntry[]; nextCursor?: string
  }>> {
    requireSectionId(section)
    if (cursor !== undefined && !documentSectionEntryId.test(cursor)) throw new TypeError('Invalid document cursor.')
    const query = cursor ? new URLSearchParams({cursor}) : undefined
    const {entries, nextCursor} = this.#registeredSectionReads ? await this.#readRegisteredSection(section, cursor) :
      await readProtectedDocumentJson(await this.#requestProtectedDocument(sectionPath + '/' + section, 'GET', undefined, 'document sections', query), 64 * 1024)
    if (!Array.isArray(entries) || entries.length > 25
      || (nextCursor !== undefined && (typeof nextCursor !== 'string' || !documentSectionEntryId.test(nextCursor)))) {
      throw new Error('Invalid Gateway document section page.')
    }
    return {entries: entries.map(parseSectionEntry), ...(nextCursor ? {nextCursor} : {})}
  }

  async #readRegisteredSection(section?: string, cursor?: string) {
    const ready = await this.#prepareInvoiceCommunication(documentSectionReadMessage(section, cursor),
      section === undefined ? 'sections' : 'page')
    await ready.submit()
    return (await ready.readReply()).result
  }

  async uploadSectionDocument(section: string, input: ConfidentialArtifactGatewayRequest): Promise<SectionDocumentEntry> {
    requireSectionId(section)
    const [document] = input.document.documents
    if (!document || input.document.documents.length !== 1) throw new TypeError('One document is required.')
    const receipt = this.#registeredSectionReads
      ? await this.#uploadRegisteredSection(section, input)
      : await readProtectedDocumentJson(await this.#requestProtectedDocument(
        sectionPath + '/' + section + '/uploads', 'POST', input, 'document section upload'), 4096)
    const entry = parseSectionEntry(receipt)
    if (entry.origin !== 'uploaded' || entry.artifactId !== document.attachment.contentId || entry.documentReference !== document.id
      || entry.classification !== document.additionalType || entry.mediaType !== document.attachment.mediaType) {
      throw new Error('The Gateway upload receipt does not identify this document.')
    }
    return entry
  }

  async linkSectionDocument(section: string, command: SectionLinkCommand): Promise<SectionDocumentEntry> {
    requireSectionId(section)
    const {documentReference, classification, providerReference, providerDocumentReference} = command
    if (!documentIndexReference.test(documentReference) || !documentIndexReference.test(classification)
      || !documentProviderReference.test(providerReference) || !documentProviderReference.test(providerDocumentReference)) {
      throw new TypeError('Invalid document link.')
    }
    const selection = {documentReference, classification, providerReference, providerDocumentReference}
    const entry = this.#registeredSectionReads
      ? await this.#registerSectionLink(section, selection)
      : parseSectionEntry(await readProtectedDocumentJson(await this.#requestProtectedDocument(
        sectionPath + '/' + section + '/links', 'POST', selection, 'document sections'), 4096))
    if (entry.origin !== 'linked' || entry.documentReference !== documentReference || entry.classification !== classification) {
      throw new Error('The Gateway link receipt does not identify this document.')
    }
    return entry
  }

  async #registerSectionLink(section: string, selection: SectionLinkCommand): Promise<SectionDocumentEntry> {
    const preview = await this.#prepareInvoiceCommunication(documentSectionLinkMessage(section, selection), 'preview')
    await preview.submit()
    const {artifactId, mediaType} = (await preview.readReply()).result
    if (typeof artifactId !== 'string' || typeof mediaType !== 'string' || !documentMediaType.test(mediaType)) {
      throw new Error('The linked original preview is unavailable.')
    }
    assertSha3_384EvidenceContentId(artifactId)
    const registration = await this.#prepareInvoiceCommunication(
      documentSectionLinkMessage(section, selection, artifactId), 'entry')
    await registration.submit()
    const entry = parseSectionEntry((await registration.readReply()).result)
    if (entry.artifactId !== artifactId || entry.mediaType !== mediaType) {
      throw new Error('The Gateway link receipt does not identify the previewed version.')
    }
    return entry
  }

  async readSectionDocument(section: string, entryId: string, artifactId: string): Promise<OriginalArtifact> {
    requireSectionId(section)
    if (!documentSectionEntryId.test(entryId)) throw new TypeError('A valid document entry identifier is required.')
    assertSha3_384EvidenceContentId(artifactId)
    if (this.#registeredSectionReads) return this.#readRegisteredSectionOriginal(section, entryId, artifactId)
    const response = await this.#requestProtectedDocument(sectionPath + '/' + section + '/' + entryId + '/file',
      'GET', undefined, 'document sections')
    return readVerifiedArtifact(response, artifactId, 8 * 1024 * 1024)
  }

  async #readRegisteredSectionOriginal(section: string, entryId: string, artifactId: string): Promise<OriginalArtifact> {
    return this.#readRegisteredOriginal(artifactId, 'section-original', 8 * 1024 * 1024,
      offset => documentSectionOriginalMessage(section, entryId, artifactId, offset), result => {
        const {mediaType, fileName} = result
        if (result.section === section && result.entryId === entryId && result.artifactId === artifactId
          && typeof mediaType === 'string' && documentMediaType.test(mediaType) && typeof fileName === 'string') {
          return {mediaType, fileName}
        }
      })
  }

  /** Read the exact indexed record without requesting an issuer proof or a delegated grant. */
  async readRegisteredIndexedInvoiceOriginal(artifactId: string): Promise<OriginalArtifact> {
    assertSha3_384EvidenceContentId(artifactId)
    return this.#readRegisteredOriginal(artifactId, 'indexed-invoice-original', 8 * 1024 * 1024,
      offset => indexedInvoiceOriginalMessage(artifactId, offset), result => {
        const {mediaType} = result
        if (result.artifactId === artifactId
          && (mediaType === 'application/pdf' || mediaType === 'application/xml' || mediaType === 'text/xml')) {
          return {mediaType, fileName: mediaType === 'application/pdf' ? 'invoice.pdf' : 'invoice.xml'}
        }
      })
  }

  /** Read an annex whose full digest is bound to the selected invoice, proof version and paper. */
  async readRegisteredInvoiceAnnex(selection: InvoiceAnnexSelection): Promise<OriginalArtifact> {
    const {artifactId, manifestVersion, paper} = selection
    assertSha3_384EvidenceContentId(artifactId)
    assertSha3_384EvidenceContentId(manifestVersion)
    if (paper !== 'a4' && paper !== 'letter') throw new TypeError('Invalid annex paper.')
    return this.#readRegisteredOriginal(artifactId, 'invoice-proof-annex', 8 * 1024 * 1024,
      offset => registeredInvoiceAnnexMessage(selection, offset), result => {
        if (result.artifactId !== artifactId || result.manifestVersion !== manifestVersion || result.paper !== paper
          || result.mediaType !== 'application/pdf' || typeof result.annexContentId !== 'string') return
        assertSha3_384EvidenceContentId(result.annexContentId)
        return {contentId: result.annexContentId, mediaType: result.mediaType, fileName: 'invoice-signature-annex.pdf'}
      })
  }

  /** Recover the immutable package committed by one registered preparation job. */
  async readRegisteredOfflineInvoicePackage(selection: OfflineInvoicePackageSelection): Promise<OriginalArtifact> {
    const {artifactId, manifestVersion} = selection
    assertSha3_384EvidenceContentId(artifactId)
    assertSha3_384EvidenceContentId(manifestVersion)
    const maximum = 45 * 1024 * 1024
    const message = registeredOfflineInvoicePackageMessage(selection)
    const request = await this.#prepareInvoiceCommunication(message, 'archive')
    await request.submit()
    const {result: archive} = await request.readReply()
    const {contentId, expiresAt, totalBytes, chunkBytes = invoiceCommunicationChunkSize} = archive
    const matches = (candidate: Record<string, unknown>) =>
      candidate.artifactId === artifactId && candidate.manifestVersion === manifestVersion && candidate.handle === message.id
      && candidate.mediaType === offlineInvoicePackageMediaType && candidate.contentId === contentId
      && candidate.expiresAt === expiresAt && candidate.totalBytes === totalBytes
      && (candidate.chunkBytes ?? invoiceCommunicationChunkSize) === chunkBytes
    if (!matches(archive) || (chunkBytes !== invoiceCommunicationChunkSize && chunkBytes !== offlineInvoicePackageChunkSize)
      || typeof contentId !== 'string' || typeof totalBytes !== 'number' || !Number.isSafeInteger(totalBytes)
      || totalBytes <= 0 || totalBytes > maximum || typeof expiresAt !== 'number' || !Number.isSafeInteger(expiresAt)
      || expiresAt <= Math.floor(Date.now() / 1000)) {
      throw new Error('The expected offline invoice package is unavailable.')
    }
    assertSha3_384EvidenceContentId(contentId)
    const original = await this.#readRegisteredOriginal(contentId, 'invoice-offline-package', totalBytes,
      offset => registeredOfflineInvoicePackageMessage(selection, {exportHandle: message.id, offset}),
      result => matches(result) ? {mediaType: offlineInvoicePackageMediaType, fileName: 'invoice-offline.json'} : undefined, chunkBytes)
    if (original.bytes.byteLength !== totalBytes || expiresAt <= Math.floor(Date.now() / 1000)) {
      throw new Error('The expected offline invoice package is unavailable.')
    }
    return original
  }

  async #readRegisteredOriginal(
    artifactId: string | undefined, representation: 'section-original' | 'indexed-invoice-original' | 'invoice-proof-annex' | 'invoice-offline-package' | 'issuance-original' | 'issuance-manifest' | 'education-booklet-annex' | 'education-booklet-package' | 'agreement-original' | 'agreement-offline' | 'fulfillment-original' | 'employment-evidence', limit: number,
    message: (offset: number) => RegisteredCommunicationMessage,
    identify: (result: Record<string, unknown>) => (Omit<OriginalArtifact, 'bytes'> & {contentId?: string}) | undefined,
    chunkBytes = invoiceCommunicationChunkSize,
  ): Promise<OriginalArtifact> {
    let original: OriginalArtifact | undefined
    let resolvedContentId: string | undefined
    const field = representation === 'invoice-proof-annex' || representation === 'education-booklet-annex' ? 'annex'
      : representation === 'invoice-offline-package' || representation === 'education-booklet-package' || representation === 'agreement-offline'
        || representation === 'employment-evidence' ? 'archive' : 'original'
    const replyLimit = chunkBytes === offlineInvoicePackageChunkSize ? maximumOfflinePackageReplyEnvelopeBytes : undefined
    for (let offset = 0; offset < (original?.bytes.byteLength ?? 1); offset += chunkBytes) {
      const request = await this.#prepareInvoiceCommunication(message(offset), field, undefined, replyLimit)
      await request.submit()
      const {reply, communicationId, result} = await request.readReply()
      const identity = identify(result)
      if (!identity) throw new Error('The expected indexed original is unavailable.')
      const {mediaType, fileName, contentId = artifactId} = identity
      if (!contentId) throw new Error('The expected indexed original is unavailable.')
      resolvedContentId ??= contentId
      if (contentId !== resolvedContentId || (original && (mediaType !== original.mediaType || fileName !== original.fileName))) {
        throw new Error('The expected indexed original is unavailable.')
      }
      const part = readInvoiceOriginalChunk(reply, {communicationId, artifactId: resolvedContentId, representation,
        offset, mediaType, limit, knownLength: original?.bytes.byteLength, chunkBytes})
      original ??= {mediaType, fileName, bytes: new Uint8Array(part.totalBytes)}
      original.bytes.set(part.bytes, offset)
    }
    if (!original || !resolvedContentId) throw new Error('The expected indexed original is unavailable.')
    assertSha3_384EvidenceContentIdMatchesDigest(resolvedContentId, createHash('sha3-384').update(original.bytes).digest('base64'))
    return Object.freeze(original)
  }

  async #uploadRegisteredSection(section: string, input: ConfidentialArtifactGatewayRequest) {
    const ready = await this.#prepareInvoiceCommunication(documentSectionUploadMessage(section, input), 'entry', 'section')
    await ready.submit()
    return (await ready.readReply()).result
  }

  async listEducationBookletItems(after?: string): Promise<Readonly<{
    entries: readonly EducationBookletItem[]
    nextCursor?: string
  }>> {
    if (after !== undefined && !agreementCursor.test(after)) throw new TypeError('Invalid education list cursor.')
    const {entries, nextCursor} = this.#invoiceCommunication ? await this.#listRegisteredEducationBooklets(after) :
      await readProtectedDocumentJson(await this.#requestProtectedDocument(educationPath, 'GET', undefined, 'education booklet', after), 32768)
    if (!Array.isArray(entries) || entries.length > 25
      || (nextCursor !== undefined && (typeof nextCursor !== 'string' || !agreementCursor.test(nextCursor)))) {
      throw new Error('Invalid Gateway education collection.')
    }
    const items = entries.map((entry: unknown): EducationBookletItem => {
      if (!entry || typeof entry !== 'object') throw new Error('Invalid Gateway education item.')
      const {credentialVersion, qualificationReference, type, label} = entry as Partial<EducationBookletItem>
      if (typeof credentialVersion !== 'string' || typeof qualificationReference !== 'string' || !agreementRef.test(qualificationReference)
        || typeof type !== 'string' || !educationTypes.has(type)
        || (label !== undefined && (typeof label !== 'string' || label.length > 180 || !label.trim()))) {
        throw new Error('Invalid Gateway education item.')
      }
      assertSha3_384EvidenceContentId(credentialVersion)
      return {credentialVersion, qualificationReference, type, ...(label ? {label} : {})}
    })
    return {entries: items, ...(nextCursor ? {nextCursor} : {})}
  }

  async #listRegisteredEducationBooklets(after?: string) {
    const ready = await this.#prepareInvoiceCommunication(educationBookletListMessage(after), 'page')
    await ready.submit()
    return (await ready.readReply()).result
  }

  async downloadEducationBooklet(versions: readonly string[], format?: 'proof-annex', paper?: ProofAnnexPaper): Promise<Readonly<{body: ReadableStream<Uint8Array>; size: number}>> {
    if (!Array.isArray(versions) || !versions.length || versions.length > 16 || new Set(versions).size !== versions.length
      || versions.some(version => typeof version !== 'string')) throw new TypeError('Invalid education booklet selection.')
    versions.forEach(assertSha3_384EvidenceContentId)
    const query = proofAnnexQuery(format, paper)
    const response = await this.#requestProtectedDocument(educationPath, 'POST', {credentialVersions: versions}, 'education booklet', query)
    return readProtectedAttachment(response, format ? 'application/pdf' : educationBookletMediaType,
      format ? 12 * 1024 * 1024 : maximumEducationPackageBytes, 'education booklet')
  }

  async readRegisteredEducationBookletAnnex(versions: readonly string[], paper: ProofAnnexPaper = 'a4'): Promise<OriginalArtifact> {
    if (!Array.isArray(versions) || versions.length < 1 || versions.length > 16 || new Set(versions).size !== versions.length
      || (paper !== 'a4' && paper !== 'letter')) throw new TypeError('Invalid education booklet selection.')
    const selected = [...versions]
    selected.forEach(assertSha3_384EvidenceContentId)
    return this.#readRegisteredOriginal(undefined, 'education-booklet-annex', 12 * 1024 * 1024,
      offset => educationBookletAnnexMessage(selected, paper, offset), result => {
        const {credentialVersions} = result
        if (result.paper !== paper || result.mediaType !== 'application/pdf' || typeof result.annexContentId !== 'string'
          || !Array.isArray(credentialVersions) || credentialVersions.length !== selected.length
          || selected.some((version, i) => credentialVersions[i] !== version)) return
        assertSha3_384EvidenceContentId(result.annexContentId)
        return {contentId: result.annexContentId, mediaType: 'application/pdf', fileName: 'education-booklet-annex.pdf'}
      })
  }

  async readRegisteredEducationBookletPackage(versions: readonly string[]): Promise<OriginalArtifact> {
    if (!Array.isArray(versions) || versions.length < 1 || versions.length > 16 || new Set(versions).size !== versions.length) {
      throw new TypeError('Invalid education booklet selection.')
    }
    const selected = [...versions]
    selected.forEach(assertSha3_384EvidenceContentId)
    const message = educationBookletPackageMessage(selected)
    const request = await this.#prepareInvoiceCommunication(message, 'archive')
    await request.submit()
    const {result: archive} = await request.readReply()
    const {bookletVersion, contentId, expiresAt, totalBytes} = archive
    const matches = (candidate: Record<string, unknown>) => {
      const {credentialVersions} = candidate
      return candidate.handle === message.id && candidate.bookletVersion === bookletVersion
        && candidate.contentId === contentId && candidate.expiresAt === expiresAt && candidate.totalBytes === totalBytes
        && candidate.chunkBytes === offlineInvoicePackageChunkSize && candidate.mediaType === educationBookletMediaType
        && Array.isArray(credentialVersions) && credentialVersions.length === selected.length
        && selected.every((version, position) => credentialVersions[position] === version)
    }
    if (!matches(archive) || typeof bookletVersion !== 'string' || typeof contentId !== 'string'
      || typeof totalBytes !== 'number' || !Number.isSafeInteger(totalBytes) || totalBytes < 1 || totalBytes > maximumEducationPackageBytes
      || typeof expiresAt !== 'number' || !Number.isSafeInteger(expiresAt) || expiresAt <= Math.floor(Date.now() / 1000)) {
      throw new Error('The expected education booklet package is unavailable.')
    }
    assertSha3_384EvidenceContentId(bookletVersion)
    assertSha3_384EvidenceContentId(contentId)
    const original = await this.#readRegisteredOriginal(contentId, 'education-booklet-package', totalBytes,
      offset => educationBookletPackageMessage(selected, {exportHandle: message.id, offset}),
      result => matches(result) ? {mediaType: educationBookletMediaType, fileName: 'education-booklet.json'} : undefined,
      offlineInvoicePackageChunkSize)
    if (original.bytes.byteLength !== totalBytes || expiresAt <= Math.floor(Date.now() / 1000)) {
      throw new Error('The expected education booklet package is unavailable.')
    }
    return original
  }

  /** Read the issued package for the current registered device and exact employment version. */
  async readRegisteredEmploymentEvidence(version: string, paper: ProofAnnexPaper = 'a4'): Promise<OriginalArtifact> {
    assertSha3_384EvidenceContentId(version)
    if (paper !== 'a4' && paper !== 'letter') throw new TypeError('Invalid employment evidence paper size.')
    const prepare = employmentEvidenceMessage(version, paper)
    const archive = await this.#registeredOperationResult(prepare, 'archive')
    const {contentId, totalBytes, expiresAt} = archive
    const mediaType = 'application/json'
    const currentSecond = () => Math.floor(Date.now() / 1000)
    const matches = (candidate: Record<string, unknown>) => candidate.handle === prepare.id
      && candidate.version === version && candidate.paper === paper && candidate.mediaType === mediaType
      && candidate.totalBytes === totalBytes && candidate.expiresAt === expiresAt && candidate.contentId === contentId
      && candidate.chunkBytes === offlineInvoicePackageChunkSize
    if (!matches(archive) || typeof contentId !== 'string' || typeof expiresAt !== 'number'
      || !Number.isSafeInteger(expiresAt) || expiresAt <= currentSecond()
      || typeof totalBytes !== 'number' || !Number.isSafeInteger(totalBytes) || totalBytes < 1 || totalBytes > 2 * 1024 * 1024) {
      throw new Error('The expected employment evidence is unavailable.')
    }
    assertSha3_384EvidenceContentId(contentId)
    const artifact = await this.#readRegisteredOriginal(contentId, 'employment-evidence', totalBytes,
      offset => employmentEvidenceMessage(version, paper, {exportHandle: prepare.id, offset}),
      result => matches(result) ? {mediaType, fileName: 'employment-evidence.json'} : undefined, offlineInvoicePackageChunkSize)
    if (artifact.bytes.byteLength !== totalBytes || expiresAt <= currentSecond()) {
      throw new Error('The expected employment evidence is unavailable.')
    }
    return artifact
  }

  async downloadAgreementOfflinePackage(manifestVersion: string, format?: 'proof-annex', paper?: ProofAnnexPaper) {
    assertSha3_384EvidenceContentId(manifestVersion)
    const query = proofAnnexQuery(format, paper)
    if (this.#registeredAgreementSigning) return this.#downloadRegisteredAgreement(manifestVersion, format, paper)
    const response = await this.#requestProtectedDocument(
      `${agreementPath}/${manifestVersion}/offline-package`, 'GET', undefined, 'agreement approval', query,
    )
    return readProtectedAttachment(response, format ? 'application/pdf' : agreementOfflineMediaType, 12 * 1024 * 1024, 'agreement')
  }

  async #downloadRegisteredAgreement(manifestVersion: string, format?: 'proof-annex', paper?: ProofAnnexPaper) {
    const selection = {format: format ?? 'package', ...(format ? {paper: paper ?? 'a4'} : {})}
    const mediaType = format ? 'application/pdf' : agreementOfflineMediaType
    const prepare = agreementSigningMessage(manifestVersion, 'prepare-agreement-offline', 'POST', selection)
    const archive = await this.#registeredOperationResult(prepare, 'archive')
    const {contentId, totalBytes, expiresAt} = archive
    const matches = (candidate: Record<string, unknown>) =>
      candidate.handle === prepare.id && candidate.manifestVersion === manifestVersion && candidate.format === selection.format
      && candidate.paper === selection.paper && candidate.mediaType === mediaType
      && candidate.totalBytes === totalBytes && candidate.expiresAt === expiresAt && candidate.contentId === contentId
      && candidate.chunkBytes === offlineInvoicePackageChunkSize
    if (!matches(archive) || typeof contentId !== 'string' || typeof expiresAt !== 'number' || !Number.isSafeInteger(expiresAt)
      || expiresAt <= Math.floor(Date.now() / 1000) || typeof totalBytes !== 'number' || !Number.isSafeInteger(totalBytes)
      || totalBytes < 1 || totalBytes > 12 * 1024 * 1024) throw new Error('The expected agreement export is unavailable.')
    assertSha3_384EvidenceContentId(contentId)
    const {bytes} = await this.#readRegisteredOriginal(contentId, 'agreement-offline', totalBytes,
      offset => agreementSigningMessage(manifestVersion, 'read-agreement-offline', 'GET',
        {...selection, exportHandle: prepare.id, offset}),
      result => matches(result) ? {mediaType, fileName: format ? 'agreement-signature-annex.pdf' : 'agreement-offline.json'} : undefined,
      offlineInvoicePackageChunkSize)
    if (bytes.byteLength !== totalBytes || expiresAt <= Math.floor(Date.now() / 1000)) {
      throw new Error('The expected agreement export is unavailable.')
    }
    return {size: bytes.byteLength, body: new ReadableStream<Uint8Array>({start(controller) {
      controller.enqueue(bytes)
      controller.close()
    }})}
  }

  async publishAgreementInvitations(manifestVersion: string): Promise<Readonly<{manifestVersion: string; status: 'published'}>> {
    assertSha3_384EvidenceContentId(manifestVersion)
    const receipt = this.#registeredAgreementSigning
      ? await this.#registeredOperationResult(agreementSigningMessage(manifestVersion, 'publish-agreement-invitations', 'POST'), 'receipt')
      : await readProtectedDocumentJson(await this.#requestProtectedDocument(
        `${agreementPath}/invitations`, 'POST', {manifestVersion}, 'agreement approval'), 2048)
    if (receipt.manifestVersion !== manifestVersion || receipt.status !== 'published') {
      throw new Error('Invalid Gateway agreement publication receipt.')
    }
    return {manifestVersion, status: 'published'}
  }

  async listAgreementInvitations(after?: string): Promise<Readonly<{
    entries: readonly AgreementInvitation[]
    nextCursor?: string
    canPublishInvitations?: true
  }>> {
    if (after !== undefined && !agreementCursor.test(after)) throw new TypeError('Invalid agreement invitation cursor.')
    const page = this.#registeredAgreementSigning
      ? await this.#registeredOperationResult(agreementSigningMessage('invitations', 'list-agreement-invitations', 'GET',
        after === undefined ? {} : {cursor: after}), 'page')
      : await readProtectedDocumentJson(await this.#requestProtectedDocument(
        `${agreementPath}/invitations`, 'GET', undefined, 'agreement approval', after), 32768)
    const {entries, nextCursor, canPublishInvitations} = page
    if (!Array.isArray(entries) || entries.length > 25
      || (nextCursor !== undefined && (typeof nextCursor !== 'string' || !agreementCursor.test(nextCursor)))
      || (canPublishInvitations !== undefined && canPublishInvitations !== true)) {
      throw new Error('Invalid Gateway agreement invitation page.')
    }
    return {entries: entries.map(parseAgreementInvitation), ...(nextCursor ? {nextCursor} : {}),
      ...(canPublishInvitations === true ? {canPublishInvitations} : {})}
  }

  async prepareAgreementApproval(manifestVersion: string): Promise<AgreementSigningRequest> {
    assertSha3_384EvidenceContentId(manifestVersion)
    const draft = this.#registeredAgreementSigning
      ? await this.#registeredOperationResult(agreementSigningMessage(manifestVersion, 'prepare-agreement-signature', 'GET'), 'review')
      : await readProtectedDocumentJson(await this.#requestProtectedDocument(
        `${agreementPath}/${manifestVersion}/signing-request`, 'GET', undefined, 'agreement approval'), 12 * 1024 * 1024)
    const {documentContentId, signing, keyId} = draft
    if (draft.manifestVersion !== manifestVersion || typeof documentContentId !== 'string'
      || (signing !== 'independent' && signing !== 'ordered') || typeof keyId !== 'string' || !agreementRef.test(keyId)) {
      throw new Error('Invalid Gateway agreement review.')
    }
    const original = this.#registeredAgreementSigning
      ? await this.#readRegisteredAgreementOriginal(manifestVersion, documentContentId, draft.totalBytes)
      : decodeProtectedDocumentBytes(draft.original, 8 * 1024 * 1024)
    assertSha3_384EvidenceContentIdMatchesDigest(documentContentId, createHash('sha3-384').update(original).digest('base64'))
    return {manifestVersion, documentContentId, signing, keyId, original, payload: decodeProtectedDocumentBytes(draft.payload, 16384)}
  }

  async #readRegisteredAgreementOriginal(version: string, documentContentId: string, totalBytes: unknown) {
    assertSha3_384EvidenceContentId(documentContentId)
    if (typeof totalBytes !== 'number' || !Number.isSafeInteger(totalBytes) || totalBytes < 1 || totalBytes > 8 * 1024 * 1024) {
      throw new Error('Invalid Gateway agreement original length.')
    }
    const original = await this.#readRegisteredOriginal(documentContentId, 'agreement-original', totalBytes,
      offset => agreementSigningMessage(version, 'read-agreement-signing-original', 'GET', {offset}),
      result => result.manifestVersion === version && result.documentContentId === documentContentId
        ? {fileName: 'agreement-original', mediaType: 'application/octet-stream'} : undefined)
    if (original.bytes.byteLength !== totalBytes) throw new Error('Invalid Gateway agreement original length.')
    return Buffer.from(original.bytes)
  }

  async submitAgreementProof(manifestVersion: string, proof: string): Promise<AgreementApprovalReceipt> {
    assertSha3_384EvidenceContentId(manifestVersion)
    if (typeof proof !== 'string' || proof.length > 16384 || !detachedProof.test(proof)) {
      throw new TypeError('Invalid detached agreement proof.')
    }
    const receipt = this.#registeredAgreementSigning
      ? await this.#registeredOperationResult(agreementSigningMessage(manifestVersion, 'submit-agreement-signature', 'POST', {proof}), 'receipt')
      : await readProtectedDocumentJson(await this.#requestProtectedDocument(
        `${agreementPath}/${manifestVersion}/proofs`, 'POST', {proof}, 'agreement approval'), 4096)
    const {status, signedCount, requiredCount} = receipt
    if (receipt.manifestVersion !== manifestVersion || typeof signedCount !== 'number' || !Number.isInteger(signedCount)
      || typeof requiredCount !== 'number' || !Number.isInteger(requiredCount) || requiredCount < 2 || requiredCount > 16
      || signedCount < 1 || signedCount > requiredCount
      || (status !== 'complete' && status !== 'awaiting-signatures') || (status === 'complete') !== (signedCount === requiredCount)) {
      throw new Error('Invalid Gateway agreement approval receipt.')
    }
    return {manifestVersion, status, signedCount, requiredCount}
  }

  async issueFulfillmentRequest(orderReference: string): Promise<FulfillmentRequestSummary> {
    if (typeof orderReference !== 'string' || !fulfillmentRequestShape.test(orderReference)) {
      throw new TypeError('Invalid fulfillment order reference.')
    }
    const issued = this.#registeredFulfillment
      ? await this.#registeredOperationResult(fulfillmentMessage(orderReference, 'issue-fulfillment-request', 'POST'), 'entry')
      : await readProtectedDocumentJson(await this.#requestProtectedDocument(
        fulfillmentPath + '/requests', 'POST', {orderReference}, 'fulfillment acceptance'), 4096)
    return parseFulfillmentRequestSummary(issued)
  }

  async listFulfillmentRequests(after?: string): Promise<Readonly<{
    entries: readonly FulfillmentRequestSummary[]; nextCursor?: string
  }>> {
    if (after !== undefined && !/^[0-9a-f]{64}$/u.test(after)) throw new TypeError('Invalid fulfillment request cursor.')
    const {entries, nextCursor} = this.#registeredFulfillment
      ? await this.#registeredOperationResult(fulfillmentMessage('requests', 'list-fulfillment-requests', 'GET',
        after === undefined ? {} : {cursor: after}), 'page')
      : await readProtectedDocumentJson(await this.#requestProtectedDocument(
        fulfillmentPath + '/requests', 'GET', undefined, 'fulfillment acceptance', after), 32768)
    if (!Array.isArray(entries) || entries.length > 25
      || (nextCursor !== undefined && (typeof nextCursor !== 'string' || !/^[0-9a-f]{64}$/u.test(nextCursor)))) {
      throw new Error('Invalid Gateway fulfillment request page.')
    }
    return {entries: entries.map(parseFulfillmentRequestSummary), ...(nextCursor ? {nextCursor} : {})}
  }

  async listIndexedInvoicePdfCandidates(cursor?: string): Promise<Readonly<{
    entries: readonly Readonly<{artifactId: string; indexedAt: string}>[]; nextCursor?: string
  }>> {
    const {entries, nextCursor} = await this.listIndexedInvoices(cursor)
    return {entries: entries.filter(entry => entry.mediaType === 'application/pdf')
      .map(({artifactId, indexedAt}) => ({artifactId, indexedAt})), ...(nextCursor ? {nextCursor} : {})}
  }

  async listIndexedInvoices(cursor?: string): Promise<Readonly<{
    entries: readonly Readonly<{artifactId: string; indexedAt: string; classification: 'https://schema.org/Invoice';
      origin: 'uploaded' | 'linked'; mediaType: 'application/pdf' | 'application/xml' | 'text/xml'}>[];
    nextCursor?: string
  }>> {
    if (cursor !== undefined && !invoiceIndexCursorShape.test(cursor)) throw new TypeError('Invalid invoice index cursor.')
    let page: Record<string, unknown>
    if (this.#invoiceCommunication) {
      const ready = await this.#prepareInvoiceCommunication(invoiceIndexPageMessage(cursor), 'page')
      await ready.submit()
      page = (await ready.readReply()).result
    } else {
      const query = cursor ? new URLSearchParams({cursor}) : undefined
      const response = await this.#requestProtectedDocument('/v1/document-index/invoices', 'GET', undefined, 'document disclosure', query)
      page = await readProtectedDocumentJson(response, 32 * 1024)
    }
    const {entries, nextCursor} = page
    if (!Array.isArray(entries) || entries.length > 25
      || (nextCursor !== undefined && (typeof nextCursor !== 'string' || !invoiceIndexCursorShape.test(nextCursor)))) {
      throw new Error('Invalid Gateway invoice index page.')
    }
    const indexed = entries.map(entry => {
      if (!entry || typeof entry !== 'object') throw new Error('Invalid Gateway invoice index entry.')
      const {artifactId, indexedAt, classification, origin, mediaType}: Record<string, unknown> = entry
      if (classification !== 'https://schema.org/Invoice'
        || typeof artifactId !== 'string' || typeof indexedAt !== 'string' || !Number.isFinite(Date.parse(indexedAt))
        || (origin !== 'uploaded' && origin !== 'linked')
        || (mediaType !== 'application/pdf' && mediaType !== 'application/xml' && mediaType !== 'text/xml')) {
        throw new Error('Invalid Gateway invoice index entry.')
      }
      assertSha3_384EvidenceContentId(artifactId)
      return {artifactId, indexedAt, classification, origin, mediaType} as const
    })
    return {entries: indexed, ...(nextCursor ? {nextCursor} : {})}
  }

  async readIndexedInvoicePdfProof(artifactId: string, expectedVersion?: string): Promise<Readonly<{
    invoiceReference: string; issuerReference: string; invoiceVersion: string
  }> | undefined> {
    assertSha3_384EvidenceContentId(artifactId)
    if (expectedVersion !== undefined) assertSha3_384EvidenceContentId(expectedVersion)
    if (this.#invoiceCommunication) {
      const proof = await this.readVerifiedIndexedInvoiceRepresentations(artifactId, expectedVersion)
      return {invoiceReference: proof.invoiceReference, issuerReference: proof.issuerReference, invoiceVersion: proof.manifestVersion}
    }
    const path = '/v1/document-index/invoices/' + artifactId + '/verification'
    const response = await this.#requestProtectedDocument(path, 'GET', undefined, 'document disclosure')
    const {status, artifactId: returnedId, invoiceReference, issuerReference, manifestVersion} =
      await readProtectedDocumentJson(response, 4096)
    if (returnedId !== artifactId) throw new Error('The indexed invoice proof does not match its original.')
    if (status === 'no-proof' || status === 'unavailable' || status === 'verification-failed') return undefined
    if (status !== 'verified' || typeof invoiceReference !== 'string' || !fulfillmentRequestShape.test(invoiceReference)
      || !isDisclosureReference(issuerReference) || typeof manifestVersion !== 'string'
      || (expectedVersion !== undefined && manifestVersion !== expectedVersion)) {
      throw new Error('Invalid Gateway invoice proof.')
    }
    assertSha3_384EvidenceContentId(manifestVersion)
    return {invoiceReference, issuerReference, invoiceVersion: manifestVersion}
  }

  /** Run the exact source disclosure action through the enrolled Gateway. */
  async manageRegisteredInvoiceGrant(command: InvoiceGrantCommand) {
    const {artifactId, action} = command
    assertSha3_384EvidenceContentId(artifactId)
    const field = action === 'list' ? 'page' : action === 'share' ? 'entry' : 'revocation'
    const ready = await this.#prepareInvoiceCommunication(invoiceGrantMessage(command), field)
    await ready.submit()
    const {result} = await ready.readReply()
    if (action === 'revoke') {
      if (result.artifactId !== artifactId || result.grantId !== command.disclosureId || result.revoked !== true) {
        throw new Error('Invalid invoice revocation receipt.')
      }
      return undefined
    }
    if (action === 'share') {
      const entry = readManagedInvoiceGrant(result, artifactId)
      if (entry.expiresAt !== command.expiresAt) throw new Error('Invalid invoice grant expiry.')
      return entry
    }
    const {entries, nextCursor} = result
    if (!Array.isArray(entries) || entries.length > 25 || (nextCursor !== undefined
      && (typeof nextCursor !== 'string' || !invoiceIndexCursorShape.test(nextCursor)))) {
      throw new Error('Invalid invoice grant page.')
    }
    return {entries: entries.map(value => {
      const entry = readManagedInvoiceGrant(value, artifactId)
      const {recipientReference} = value
      if (typeof recipientReference !== 'string' || !isDisclosureReference(recipientReference)) {
        throw new Error('Invalid invoice grant recipient.')
      }
      return {...entry, recipientReference}
    }), ...(nextCursor ? {nextCursor} : {})}
  }

  /** Pin the provider result before the Gateway binds it to the holder's index. */
  async linkRegisteredInvoice({providerReference, documentReference}: InvoiceLinkSelection) {
    if (!documentProviderReference.test(providerReference) || !documentProviderReference.test(documentReference)) {
      throw new TypeError('Invalid provider invoice reference.')
    }
    const selection = {providerReference, documentReference}
    const preview = await this.#prepareInvoiceCommunication(indexedInvoiceLinkMessage(selection), 'preview')
    await preview.submit()
    const {artifactId, mediaType} = (await preview.readReply()).result
    if (typeof artifactId !== 'string'
      || (mediaType !== 'application/pdf' && mediaType !== 'application/xml' && mediaType !== 'text/xml')) {
      throw new Error('The linked invoice preview is unavailable.')
    }
    assertSha3_384EvidenceContentId(artifactId)
    const registration = await this.#prepareInvoiceCommunication(indexedInvoiceLinkMessage(selection, artifactId), 'entry')
    await registration.submit()
    const {result} = await registration.readReply()
    if (result.artifactId !== artifactId || result.mediaType !== mediaType || result.origin !== 'linked') {
      throw new Error('The invoice link receipt does not identify the previewed version.')
    }
    return result
  }

  /** File a manual invoice via the enrolled Gateway and return its correlated submission receipt. */
  async uploadRegisteredInvoice(input: ConfidentialArtifactGatewayRequest) {
    const ready = await this.#prepareInvoiceCommunication(manualInvoiceUploadMessage(input), 'upload', 'invoice')
    await ready.submit()
    return (await ready.readReply()).result
  }

  /** Prepare proof discovery or an exact-version check. Reuse the sealed request on retry. */
  async prepareIndexedInvoiceVerification(artifactId: string, manifestVersion?: string) {
    assertSha3_384EvidenceContentId(artifactId)
    if (manifestVersion !== undefined) assertSha3_384EvidenceContentId(manifestVersion)
    const prepared = await this.#prepareInvoiceCommunication(invoiceVerificationMessage(artifactId, manifestVersion))
    return {submit: prepared.submit, readReply: async () =>
      this.#parseIndexedInvoiceRepresentations((await prepared.readReply()).result, artifactId, manifestVersion)}
  }

  async #prepareInvoiceCommunication(message: RegisteredCommunicationMessage,
    resultField: RegisteredOperationResultField = 'receipt', upload?: 'section' | 'invoice',
    replyLimit = maximumInvoiceCommunicationEnvelopeBytes) {
    const communication = this.#invoiceCommunication
    if (!communication) throw new Error('Registered invoice Communications are unavailable.')
    this.#requireProtectedEndpoint(invoiceCommunicationPath, 'invoice verification')
    const {id, thid, body: {data: [{id: communicationId}]}} = message
    const limit = upload === 'invoice' ? maximumManualInvoiceUploadEnvelopeBytes
      : upload === 'section' ? maximumSectionUploadCommunicationEnvelopeBytes : maximumInvoiceCommunicationEnvelopeBytes
    const envelope = {request: requireEncryptedInvoiceCommunication(await communication.seal(message), limit)}
    const purpose = upload === 'invoice' ? 'invoice upload' : upload === 'section' ? 'document section upload' : 'document disclosure'
    return {
      submit: async () => {
        const response = await this.#requestProtectedDocument(invoiceCommunicationPath, 'POST', envelope, purpose)
        await response.body?.cancel().catch(() => undefined)
        if (response.status !== 202) throw new Error('The Gateway did not acknowledge invoice verification.')
      },
      readReply: async () => {
        const response = await this.#requestProtectedDocument(invoiceCommunicationResultPath, 'POST', envelope)
        if (response.status !== 200) {
          await response.body?.cancel().catch(() => undefined)
          throw new Error('The expected invoice verification reply is unavailable.')
        }
        const wrapper = await readProtectedDocumentJson(response, replyLimit + 32)
        if (Object.keys(wrapper).length !== 1) throw new Error('The expected invoice verification reply is unavailable.')
        const reply = await communication.openVerifiedReply(requireEncryptedInvoiceCommunication(wrapper.response, replyLimit))
        return {reply, communicationId, result: correlateInvoiceCommunicationReply(reply, id, thid, communicationId, resultField)}
      },
    }
  }

  /** Resolve the signed invoice's two exact originals under the current index credential. */
  async readVerifiedIndexedInvoiceRepresentations(artifactId: string, expectedVersion?: string): Promise<VerifiedIndexedInvoiceRepresentations> {
    assertSha3_384EvidenceContentId(artifactId)
    if (this.#invoiceCommunication) {
      const prepared = await this.prepareIndexedInvoiceVerification(artifactId, expectedVersion)
      await prepared.submit()
      return prepared.readReply()
    }
    if (expectedVersion !== undefined) assertSha3_384EvidenceContentId(expectedVersion)
    const path = '/v1/document-index/invoices/' + artifactId + '/verification'
    const response = await this.#requestProtectedDocument(path, 'GET', undefined, 'document disclosure',
      new URLSearchParams({originals: '1'}))
    return this.#parseIndexedInvoiceRepresentations(await readProtectedDocumentJson(response, 4096), artifactId, expectedVersion)
  }

  /** Read a browser-safe proof summary from the registered index authority. */
  async readRegisteredIndexedInvoiceSummary(artifactId: string) {
    assertSha3_384EvidenceContentId(artifactId)
    const prepared = await this.#prepareInvoiceCommunication(invoiceVerificationMessage(artifactId))
    await prepared.submit()
    const {result: receipt} = await prepared.readReply()
    const {invoiceReference, issuerReference, manifestVersion, checkoutReceiptArtifactId} =
      this.#parseIndexedInvoiceRepresentations(receipt, artifactId)
    const {verifiedOriginals, fulfillmentOriginals, acceptedFulfillmentOriginals} = receipt
    if (typeof verifiedOriginals !== 'number' || !Number.isInteger(verifiedOriginals) || verifiedOriginals < 2 || verifiedOriginals > 64
      || typeof fulfillmentOriginals !== 'number' || !Number.isInteger(fulfillmentOriginals)
      || fulfillmentOriginals < 0 || fulfillmentOriginals > verifiedOriginals - 2
      || (acceptedFulfillmentOriginals !== undefined && (typeof acceptedFulfillmentOriginals !== 'number'
        || !Number.isInteger(acceptedFulfillmentOriginals) || acceptedFulfillmentOriginals < 0
        || acceptedFulfillmentOriginals > fulfillmentOriginals))) throw new Error('Invalid Gateway invoice evidence counts.')
    return {status: 'verified' as const, artifactId, invoiceReference, issuerReference, manifestVersion,
      verifiedOriginals, fulfillmentOriginals, verifiedOriginalAvailable: true as const,
      ...(acceptedFulfillmentOriginals === undefined ? {} : {acceptedFulfillmentOriginals}),
      ...(receipt.offlineExportAvailable === true ? {offlineExportAvailable: true as const} : {}),
      ...(checkoutReceiptArtifactId ? {checkoutReceiptAvailable: true as const} : {})}
  }

  #parseIndexedInvoiceRepresentations(proof: Record<string, unknown>, artifactId: string, expectedVersion?: string):
    VerifiedIndexedInvoiceRepresentations {
    const {invoiceReference, issuerReference, manifestVersion, invoiceOriginals, checkoutReceiptArtifactId} = proof
    if (proof.status !== 'verified' || proof.artifactId !== artifactId || !isDisclosureReference(invoiceReference)
      || !isDisclosureReference(issuerReference) || typeof manifestVersion !== 'string'
      || (expectedVersion !== undefined && manifestVersion !== expectedVersion)
      || !invoiceOriginals || typeof invoiceOriginals !== 'object' || Array.isArray(invoiceOriginals)) {
      throw new Error('The expected verified invoice representations are unavailable.')
    }
    const {pdfArtifactId, ublArtifactId} = invoiceOriginals as Record<string, unknown>
    if (typeof pdfArtifactId !== 'string' || typeof ublArtifactId !== 'string' || pdfArtifactId === ublArtifactId
      || (pdfArtifactId !== artifactId && ublArtifactId !== artifactId)) {
      throw new Error('The expected verified invoice representations are unavailable.')
    }
    for (const id of [manifestVersion, pdfArtifactId, ublArtifactId]) assertSha3_384EvidenceContentId(id)
    if (checkoutReceiptArtifactId !== undefined) {
      if (typeof checkoutReceiptArtifactId !== 'string' || checkoutReceiptArtifactId === pdfArtifactId
        || checkoutReceiptArtifactId === ublArtifactId) throw new Error('Invalid Gateway checkout receipt identifier.')
      assertSha3_384EvidenceContentId(checkoutReceiptArtifactId)
    }
    return {invoiceReference, issuerReference, manifestVersion, pdfArtifactId, ublArtifactId,
      ...(checkoutReceiptArtifactId ? {checkoutReceiptArtifactId} : {})}
  }

  async #readIndexedInvoiceByCommunication(selection: Omit<IndexedInvoiceOriginalSelection, 'representation'>,
    representation: InvoiceCommunicationRepresentation): Promise<OriginalArtifact> {
    const {artifactId, issuerReference, invoiceReference, manifestVersion} = selection
    return this.#readInvoiceCommunicationOriginal(representation,
      chunk => invoiceVerificationMessage(artifactId, manifestVersion, chunk),
      receipt => {
        const proof = this.#parseIndexedInvoiceRepresentations(receipt, artifactId, manifestVersion)
        if (proof.issuerReference !== issuerReference || proof.invoiceReference !== invoiceReference) return
        if (representation === 'checkout-receipt') return proof.checkoutReceiptArtifactId
        const selected = representation === 'invoice-pdf' ? proof.pdfArtifactId : proof.ublArtifactId
        return selected === artifactId ? selected : undefined
      })
  }

  async #readDisclosedInvoiceByCommunication(grant: Pick<DocumentDisclosure, 'id' | 'artifactId'>, manifestVersion: string,
    representation: InvoiceCommunicationRepresentation, ublGrantId?: string, maximumBytes?: number): Promise<OriginalArtifact> {
    requireDisclosureIdentifier(grant.id)
    assertSha3_384EvidenceContentId(grant.artifactId)
    assertSha3_384EvidenceContentId(manifestVersion)
    return this.#readInvoiceCommunicationOriginal(representation,
      chunk => invoiceDisclosureMessage(grant.artifactId, grant.id, manifestVersion, {...chunk, ...(ublGrantId ? {ublGrantId} : {})}),
      receipt => {
        const expectedRole = representation === 'checkout-receipt' ? 'invoice-pdf' : representation
        if (receipt.status !== 'verified' || receipt.manifestVersion !== manifestVersion
          || receipt.artifactId !== grant.artifactId || receipt.representation !== expectedRole) return
        if (representation !== 'checkout-receipt') return grant.artifactId
        const checkoutId = receipt.checkoutReceiptArtifactId
        if (typeof checkoutId !== 'string' || checkoutId === grant.artifactId) return
        assertSha3_384EvidenceContentId(checkoutId)
        return checkoutId
      }, maximumBytes)
  }

  async #readInvoiceCommunicationOriginal(representation: InvoiceCommunicationRepresentation,
    message: (chunk: {representation: InvoiceCommunicationRepresentation; offset: number}) => ReturnType<typeof invoiceVerificationMessage>,
    originalFromProof: (receipt: Record<string, unknown>) => string | undefined, maximumBytes?: number): Promise<OriginalArtifact> {
    const receipt = representation === 'checkout-receipt'
    const mediaType = receipt ? 'application/json' : invoiceOriginalMediaType[representation]
    const defaultLimit = receipt ? checkoutReceiptLimit : invoiceOriginalLimit
    const limit = Math.min(defaultLimit, maximumBytes ?? defaultLimit)
    const fileName = receipt ? 'checkout-receipt.json' : representation === 'invoice-pdf' ? 'invoice.pdf' : 'invoice.xml'
    let original: Uint8Array | undefined
    let originalId: string | undefined
    for (let offset = 0; offset < (original?.byteLength ?? 1); offset += invoiceCommunicationChunkSize) {
      const prepared = await this.#prepareInvoiceCommunication(message({representation, offset}))
      await prepared.submit()
      const result = await prepared.readReply()
      const selected = originalFromProof(result.result)
      if (!selected || (originalId !== undefined && originalId !== selected)) {
        throw new Error('The expected verified invoice original is unavailable.')
      }
      originalId = selected
      const part = readInvoiceOriginalChunk(result.reply, {communicationId: result.communicationId,
        artifactId: selected, representation, offset, mediaType, limit, knownLength: original?.byteLength})
      original ??= new Uint8Array(part.totalBytes)
      original.set(part.bytes, offset)
    }
    if (!original || !originalId) throw new Error('The expected indexed invoice original is unavailable.')
    assertSha3_384EvidenceContentIdMatchesDigest(originalId, createHash('sha3-384').update(original).digest('base64'))
    return Object.freeze({mediaType, fileName, bytes: original})
  }

  /** Read the buyer's checkout evidence only while the exact signed pair and receipt remain bound. */
  async readVerifiedIndexedInvoiceCheckoutReceipt(selection: Omit<IndexedInvoiceOriginalSelection, 'representation'>): Promise<OriginalArtifact> {
    const {artifactId, issuerReference, invoiceReference, manifestVersion} = selection
    assertSha3_384EvidenceContentId(artifactId)
    assertSha3_384EvidenceContentId(manifestVersion)
    if (!isDisclosureReference(issuerReference) || !isDisclosureReference(invoiceReference)) {
      throw new TypeError('An exact indexed invoice selection is required.')
    }
    if (this.#invoiceCommunication) return this.#readIndexedInvoiceByCommunication(selection, 'checkout-receipt')
    const verify = async () => {
      const proof = await this.readVerifiedIndexedInvoiceRepresentations(artifactId, manifestVersion)
      if (!proof.checkoutReceiptArtifactId || proof.invoiceReference !== invoiceReference
        || proof.issuerReference !== issuerReference || proof.manifestVersion !== manifestVersion) {
        throw new Error('The expected indexed checkout receipt is unavailable.')
      }
      return proof.checkoutReceiptArtifactId
    }
    const receiptId = await verify()
    const response = await this.#requestProtectedDocument('/v1/confidential-artifacts/' + receiptId, 'GET')
    if (response.headers.get('content-type') !== 'application/json') {
      await response.body?.cancel().catch(() => undefined)
      throw new Error('The indexed checkout receipt has an unexpected media type.')
    }
    const receipt = await readVerifiedArtifact(response, receiptId, checkoutReceiptLimit)
    if (await verify() !== receiptId) throw new Error('The expected indexed checkout receipt is unavailable.')
    return receipt
  }

  /** Read an original through the current authority of the authenticated index account. */
  async readVerifiedIndexedInvoiceOriginal(selection: IndexedInvoiceOriginalSelection): Promise<OriginalArtifact> {
    const {artifactId, issuerReference, invoiceReference, manifestVersion, representation} = selection
    assertSha3_384EvidenceContentId(artifactId)
    assertSha3_384EvidenceContentId(manifestVersion)
    if (!isDisclosureReference(issuerReference) || !isDisclosureReference(invoiceReference)
      || (representation !== 'invoice-pdf' && representation !== 'invoice-ubl')) {
      throw new TypeError('A verified indexed invoice reference and representation are required.')
    }
    if (this.#invoiceCommunication) return this.#readIndexedInvoiceByCommunication(selection, representation)
    const path = '/v1/document-index/invoices/' + artifactId
    const verify = async () => {
      const response = await this.#requestProtectedDocument(path + '/verification', 'GET')
      const proof = await readProtectedDocumentJson(response, 4096)
      if (proof.status !== 'verified' || proof.artifactId !== artifactId || proof.issuerReference !== issuerReference
        || proof.invoiceReference !== invoiceReference || proof.manifestVersion !== manifestVersion) {
        throw new Error('The expected indexed invoice proof is unavailable.')
      }
    }
    await verify()
    const response = await this.#requestProtectedDocument(path + '/file', 'GET')
    if (response.headers.get('content-type') !== invoiceOriginalMediaType[representation]) {
      await response.body?.cancel().catch(() => undefined)
      throw new Error('The indexed invoice original has an unexpected media type.')
    }
    const original = await readVerifiedArtifact(response, artifactId, invoiceOriginalLimit)
    await verify()
    return original
  }

  async readInvoiceSettlement(selection: InvoiceSettlementSelection) {
    return this.#exchangeInvoiceSettlement(selection)
  }

  /** Read version-pinned totals through registered custody without accessing provider receipts. */
  async readRegisteredInvoiceSettlement(selection: InvoiceSettlementSelection) {
    const prepared = await this.#prepareRegisteredSettlement(selection)
    await prepared.submit()
    return prepared.readReply()
  }

  /** Bind a provider receipt to one signed invoice version and reuse the sealed request for retries. */
  async prepareRegisteredInvoiceSettlementReceipt(selection: InvoiceSettlementSelection, receiptReference: string) {
    if (typeof receiptReference !== 'string' || !invoiceSettlementReceiptReference.test(receiptReference)) {
      throw new TypeError('A provider receipt reference is required.')
    }
    return this.#prepareRegisteredSettlement(selection, receiptReference)
  }

  async #prepareRegisteredSettlement({invoiceReference, invoiceVersion}: InvoiceSettlementSelection, receiptReference?: string) {
    if (typeof invoiceReference !== 'string' || !fulfillmentRequestShape.test(invoiceReference)) {
      throw new TypeError('An invoice settlement reference is required.')
    }
    assertSha3_384EvidenceContentId(invoiceVersion)
    const communication = await this.#prepareInvoiceCommunication(
      invoiceSettlementMessage(invoiceReference, invoiceVersion, receiptReference),
      receiptReference === undefined ? 'settlement' : 'recorded-settlement')
    return {submit: communication.submit, readReply: async () =>
      parseRegisteredInvoiceSettlementBalance({invoiceReference, invoiceVersion}, (await communication.readReply()).result)}
  }

  async recordInvoiceSettlementReceipt(selection: InvoiceSettlementSelection, receiptReference: string) {
    if (typeof receiptReference !== 'string' || !invoiceSettlementReceiptReference.test(receiptReference)) {
      throw new TypeError('A provider receipt reference is required.')
    }
    const settlement = await this.#exchangeInvoiceSettlement(selection, {receiptReference})
    if (!settlement.receipts.some(receipt => receipt.receiptReference === receiptReference)) {
      throw new Error('The verified invoice settlement receipt is missing.')
    }
    return settlement
  }

  async #exchangeInvoiceSettlement(selection: InvoiceSettlementSelection, command?: {receiptReference: string}) {
    const {invoiceReference, invoiceVersion} = selection
    if (typeof invoiceReference !== 'string' || !fulfillmentRequestShape.test(invoiceReference)) {
      throw new TypeError('An invoice settlement reference is required.')
    }
    assertSha3_384EvidenceContentId(invoiceVersion)
    const response = await this.#requestProtectedDocument('/v1/document-index/invoice-settlements/' + invoiceReference,
      command ? 'POST' : 'GET', command, 'invoice settlement', new URLSearchParams({version: invoiceVersion}))
    return parseInvoiceSettlement({invoiceReference, invoiceVersion}, await readProtectedDocumentJson(response, 256 * 1024))
  }

  async requestInvoiceIssuance(invoiceReference: string): Promise<InvoiceIssuanceRequestSummary> {
    if (typeof invoiceReference !== 'string' || !fulfillmentRequestShape.test(invoiceReference)) {
      throw new TypeError('Invalid approved invoice reference.')
    }
    if (this.#invoiceCommunication) {
      const summary = parseInvoiceIssuanceRequestSummary(await this.#registeredOperationResult(
        invoiceIssuanceMessage(invoiceReference, 'stage-invoice-issuance', 'POST'), 'entry'))
      if (summary.invoiceReference !== invoiceReference) throw new Error('Invalid Gateway invoice issuance request.')
      return summary
    }
    const response = await this.#requestProtectedDocument(invoiceIssuancePath + '/requests', 'POST', {invoiceReference}, 'invoice issuance')
    return parseInvoiceIssuanceRequestSummary(await readProtectedDocumentJson(response, 4096))
  }

  async listInvoiceIssuanceRequests(after?: string): Promise<Readonly<{
    entries: readonly InvoiceIssuanceRequestSummary[]; nextCursor?: string
  }>> {
    if (after !== undefined && !/^[0-9a-f]{64}$/u.test(after)) throw new TypeError('Invalid invoice request cursor.')
    const page = this.#invoiceCommunication ? await this.#registeredOperationResult(invoiceIssuanceMessage(
      'issuance-requests', 'list-invoice-issuance', 'GET', after === undefined ? {} : {cursor: after}), 'page')
      : await readProtectedDocumentJson(await this.#requestProtectedDocument(invoiceIssuancePath + '/requests', 'GET',
        undefined, 'invoice issuance', after), 32768)
    const {entries, nextCursor} = page
    if (!Array.isArray(entries) || entries.length > 25
      || (nextCursor !== undefined && (typeof nextCursor !== 'string' || !/^[0-9a-f]{64}$/u.test(nextCursor)))) {
      throw new Error('Invalid Gateway invoice issuance request page.')
    }
    return {entries: entries.map(parseInvoiceIssuanceRequestSummary), ...(nextCursor ? {nextCursor} : {})}
  }

  /** The document composition supplies the shared canonical invoice manifest decoder. */
  async prepareInvoiceIssuance(requestId: string, decodeManifest: (payload: Uint8Array) => InvoiceReviewManifest): Promise<InvoiceIssuanceReview> {
    if (typeof requestId !== 'string' || !fulfillmentRequestShape.test(requestId)) throw new TypeError('Invalid invoice issuance request.')
    if (this.#invoiceCommunication) return this.#prepareRegisteredIssuance(requestId, decodeManifest)
    const response = await this.#requestProtectedDocument(invoiceIssuancePath + '/' + requestId + '/signing-request',
      'GET', undefined, 'invoice issuance')
    const draft = await readProtectedDocumentJson(response, 45 * 1024 * 1024)
    const {manifestVersion, keyId, originals} = draft
    if (typeof manifestVersion !== 'string' || typeof keyId !== 'string' || !agreementRef.test(keyId)
      || !Array.isArray(originals) || originals.length < 2 || originals.length > 64) {
      throw new Error('Invalid Gateway invoice issuance review.')
    }
    const payload = decodeProtectedDocumentBytes(draft.payload, 65536)
    assertSha3_384EvidenceContentIdMatchesDigest(manifestVersion, createHash('sha3-384').update(payload).digest('base64'))
    const {issuerReference, invoiceReference, documents} = decodeManifest(new Uint8Array(payload))
    if (issuerReference !== draft.issuerReference || invoiceReference !== draft.invoiceReference
      || documents.length !== originals.length) throw new Error('Invalid Gateway invoice issuance manifest.')
    const expected = new Map(documents.map(document => [document.contentId, document]))
    let remaining = maximumInvoiceOriginalBytes
    const checked = originals.map((value: unknown) => {
      if (!value || typeof value !== 'object') throw new Error('Invalid Gateway invoice original.')
      const entry = value as Partial<InvoiceReviewDocument> & {original?: unknown}
      const document = entry.contentId && expected.get(entry.contentId)
      if (!document || entry.role !== document.role || entry.mediaType !== document.mediaType
        || entry.documentReference !== document.documentReference) throw new Error('Invalid Gateway invoice original.')
      const original = decodeProtectedDocumentBytes(entry.original, remaining)
      remaining -= original.length
      assertSha3_384EvidenceContentIdMatchesDigest(document.contentId, createHash('sha3-384').update(original).digest('base64'))
      expected.delete(document.contentId)
      return {...document, original}
    })
    return {requestId, manifestVersion, issuerReference, invoiceReference, keyId, payload, originals: checked}
  }

  async submitInvoiceIssuanceProof(review: Pick<InvoiceIssuanceReview, 'requestId' | 'manifestVersion'>, proof: string) {
    const {requestId, manifestVersion} = review
    assertSha3_384EvidenceContentId(manifestVersion)
    if (typeof requestId !== 'string' || !fulfillmentRequestShape.test(requestId)
      || typeof proof !== 'string' || proof.length > 16384 || !detachedProof.test(proof)) {
      throw new TypeError('Invalid detached invoice issuance proof.')
    }
    const receipt = this.#invoiceCommunication ? await this.#registeredOperationResult(invoiceIssuanceMessage(
      requestId, 'commit-invoice-issuance', 'POST', {manifestVersion, proof}), 'receipt')
      : await readProtectedDocumentJson(await this.#requestProtectedDocument(invoiceIssuancePath + '/' + requestId + '/proofs',
        'POST', {manifestVersion, proof}, 'invoice issuance'), 4096)
    if (receipt.status !== 'registered' || receipt.manifestVersion !== manifestVersion) {
      throw new Error('Invalid Gateway invoice issuance receipt.')
    }
    return {status: 'registered' as const, manifestVersion}
  }

  async #registeredOperationResult(message: RegisteredCommunicationMessage, field: RegisteredOperationResultField) {
    const job = await this.#prepareInvoiceCommunication(message, field)
    await job.submit()
    return (await job.readReply()).result
  }

  async #prepareRegisteredIssuance(requestId: string, decodeManifest: (payload: Uint8Array) => InvoiceReviewManifest): Promise<InvoiceIssuanceReview> {
    const {manifestVersion, keyId, manifestBytes, issuerReference, invoiceReference} = await this.#registeredOperationResult(
      invoiceIssuanceMessage(requestId, 'prepare-invoice-issuance', 'GET'), 'entry')
    if (typeof manifestVersion !== 'string' || typeof keyId !== 'string' || !agreementRef.test(keyId) || typeof manifestBytes !== 'number'
      || !Number.isSafeInteger(manifestBytes) || manifestBytes < 1 || manifestBytes > 65536) {
      throw new Error('Invalid Gateway invoice issuance review.')
    }
    assertSha3_384EvidenceContentId(manifestVersion)
    const read = (artifactId: string, mediaType: string, limit: number, original: boolean) => this.#readRegisteredOriginal(
      artifactId, original ? 'issuance-original' : 'issuance-manifest', limit,
      offset => invoiceIssuanceMessage(requestId,
        original ? 'read-invoice-issuance-original' : 'read-invoice-issuance-manifest', 'GET',
        {...(original ? {artifactId} : {}), manifestVersion, offset}),
      result => result.artifactId === artifactId && result.mediaType === mediaType && result.manifestVersion === manifestVersion
        ? {mediaType, fileName: 'review'} : undefined,
    )
    const {bytes: payload} = await read(manifestVersion, 'application/json', manifestBytes, false)
    const manifest = decodeManifest(payload)
    if (payload.byteLength !== manifestBytes || manifest.issuerReference !== issuerReference
      || manifest.invoiceReference !== invoiceReference || manifest.documents.length < 2 || manifest.documents.length > 64
      || new Set(manifest.documents.map(document => document.contentId)).size !== manifest.documents.length) {
      throw new Error('Invalid Gateway invoice issuance manifest.')
    }
    let remaining = maximumInvoiceOriginalBytes
    const originals = []
    for (const document of manifest.documents) {
      assertSha3_384EvidenceContentId(document.contentId)
      const {bytes} = await read(document.contentId, document.mediaType, remaining, true)
      remaining -= bytes.byteLength
      originals.push({...document, original: Buffer.from(bytes)})
    }
    return {requestId, manifestVersion, issuerReference: manifest.issuerReference, invoiceReference: manifest.invoiceReference,
      keyId, payload: Buffer.from(payload), originals}
  }

  async prepareFulfillmentAcceptance(requestId: string): Promise<FulfillmentReview> {
    if (!fulfillmentRequestShape.test(requestId)) throw new TypeError('Invalid fulfillment request.')
    const draft = this.#registeredFulfillment
      ? await this.#registeredOperationResult(fulfillmentMessage(requestId, 'prepare-fulfillment-acceptance', 'GET'), 'review')
      : await readProtectedDocumentJson(await this.#requestProtectedDocument(
        `${fulfillmentPath}/${requestId}/signing-request`, 'GET', undefined, 'fulfillment acceptance'), 12 * 1024 * 1024)
    const {contentId, documentReference, role, supplierReference, receiverReference, mediaType, keyId} = draft
    if (typeof contentId !== 'string' || (role !== 'receipt' && role !== 'service-acceptance')
      || (mediaType !== 'application/pdf' && mediaType !== 'application/xml') || typeof keyId !== 'string' || !agreementRef.test(keyId)
      || typeof documentReference !== 'string' || !fulfillmentReference.test(documentReference)
      || typeof supplierReference !== 'string' || !fulfillmentReference.test(supplierReference)
      || typeof receiverReference !== 'string' || !fulfillmentReference.test(receiverReference) || receiverReference === supplierReference) {
      throw new Error('Invalid Gateway fulfillment review.')
    }
    const original = this.#registeredFulfillment
      ? await this.#readRegisteredFulfillmentOriginal(requestId, contentId, mediaType, draft.totalBytes)
      : decodeProtectedDocumentBytes(draft.original, 8 * 1024 * 1024)
    const payload = decodeProtectedDocumentBytes(draft.payload, 4096)
    assertSha3_384EvidenceContentIdMatchesDigest(contentId, createHash('sha3-384').update(original).digest('base64'))
    const statement: unknown = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(payload))
    const expected = {profile: 'fulfillment-acceptance-v1', contentId, documentReference, role, supplierReference, receiverReference}
    if (!statement || typeof statement !== 'object' || Object.keys(statement).length !== Object.keys(expected).length
      || Object.entries(expected).some(([key, value]) => (statement as Record<string, unknown>)[key] !== value)) {
      throw new Error('Invalid Gateway fulfillment statement.')
    }
    return {requestId, contentId, documentReference, role, supplierReference, receiverReference, mediaType, keyId, original, payload}
  }

  async #readRegisteredFulfillmentOriginal(requestId: string, contentId: string, mediaType: string, totalBytes: unknown) {
    assertSha3_384EvidenceContentId(contentId)
    if (typeof totalBytes !== 'number' || !Number.isSafeInteger(totalBytes) || totalBytes < 1 || totalBytes > 8 * 1024 * 1024) {
      throw new Error('Invalid Gateway fulfillment original length.')
    }
    const original = await this.#readRegisteredOriginal(contentId, 'fulfillment-original', totalBytes,
      offset => fulfillmentMessage(requestId, 'read-fulfillment-original', 'GET', {offset}),
      result => result.requestId === requestId && result.contentId === contentId && result.mediaType === mediaType
        ? {fileName: 'fulfillment-original', mediaType} : undefined)
    if (original.bytes.byteLength !== totalBytes) throw new Error('Invalid Gateway fulfillment original length.')
    return Buffer.from(original.bytes)
  }

  async submitFulfillmentProof(review: Pick<FulfillmentReview, 'requestId' | 'contentId' | 'documentReference'>, proof: string) {
    assertSha3_384EvidenceContentId(review.contentId)
    if (!fulfillmentRequestShape.test(review.requestId) || typeof proof !== 'string' || proof.length > 16384 || !detachedProof.test(proof)) {
      throw new TypeError('Invalid detached fulfillment proof.')
    }
    const receipt = this.#registeredFulfillment
      ? await this.#registeredOperationResult(fulfillmentMessage(review.requestId, 'submit-fulfillment-acceptance', 'POST', {proof}), 'receipt')
      : await readProtectedDocumentJson(await this.#requestProtectedDocument(
        `${fulfillmentPath}/${review.requestId}/proofs`, 'POST', {proof}, 'fulfillment acceptance'), 4096)
    if (receipt.status !== 'registered' || receipt.contentId !== review.contentId || receipt.documentReference !== review.documentReference) {
      throw new Error('Invalid Gateway fulfillment receipt.')
    }
    return {status: 'registered' as const, contentId: review.contentId, documentReference: review.documentReference}
  }

  async readControllerResource<T extends keyof ControllerResources>(
    resource: T, filters: Readonly<{ email?: string; role?: string; reference?: string }> = {},
  ): Promise<ControllerResources[T]> {
    const query = new URLSearchParams()
    for (const [name, value] of Object.entries(filters)) {
      if (value !== undefined) query.set(name, value)
    }
    return this.#request(`/v1/controller/${encodeURIComponent(resource)}${query.size ? `?${query}` : ''}`, 'GET')
  }

  async readControllerWorkspace(): Promise<ControllerWorkspace> {
    return this.#request('/v1/controller/workspace', 'GET')
  }

  async createControllerDepartment(input: Readonly<{ name: string }>): Promise<unknown> {
    rejectControllerOwnedAuthority(input)
    return this.#request('/v1/controller/departments', 'POST', input)
  }

  async createControllerPlace(input: Readonly<{
    name: string
    departmentReference: string
    containedInPlaceReference?: string
    geo?: Readonly<{ latitude: number; longitude: number; elevation?: number }>
  }>): Promise<unknown> {
    rejectControllerOwnedAuthority(input)
    return this.#request('/v1/controller/places', 'POST', input)
  }

  async createControllerClientService(input: Readonly<{
    name: string
    description?: string
    serviceType: string
    departmentReference: string
    placeReferences: readonly string[]
  }>): Promise<unknown> {
    rejectControllerOwnedAuthority(input)
    return this.#request('/v1/controller/services', 'POST', input)
  }

  async setControllerPlaceCatalogPublication(placeReference: string, publishInCatalog: boolean): Promise<unknown> {
    return this.#request(
      `/v1/controller/places/${encodeURIComponent(placeReference)}/catalog-publication`,
      'PUT',
      { publishInCatalog },
    )
  }

  async setControllerClientServiceCatalogPublication(serviceReference: string, publishInCatalog: boolean): Promise<unknown> {
    return this.#request(
      `/v1/controller/services/${encodeURIComponent(serviceReference)}/catalog-publication`,
      'PUT',
      { publishInCatalog },
    )
  }

  async readControllerServiceCatalog(): Promise<Readonly<Record<string, unknown>>> {
    return this.#request('/v1/controller/service-catalog', 'GET')
  }

  async readPublicOrganizationServiceCatalog(organizationReference: string): Promise<Readonly<Record<string, unknown>>> {
    return this.#request(
      `/v1/public/organization-service-catalog/${encodeURIComponent(organizationReference)}`,
      'GET',
    )
  }

  async createControllerGroup(input: Readonly<{ name: string; capabilities: readonly string[] }>): Promise<unknown> {
    rejectControllerOwnedAuthority(input)
    return this.#request('/v1/controller/groups', 'POST', input)
  }

  async createControllerInvitation(input: Readonly<{ email: string; role: string; groupReferences: readonly string[]; departmentReferences: readonly string[] }>): Promise<unknown> {
    rejectControllerOwnedAuthority(input)
    return this.#request('/v1/controller/invitations', 'POST', input)
  }

  async acceptControllerInvitation(invitationReference: string, input: Readonly<{ deviceReference: string }>): Promise<unknown> {
    rejectControllerOwnedAuthority(input)
    return this.#request(`/v1/controller/invitations/${encodeURIComponent(invitationReference)}/accept`, 'POST', input)
  }

  async setControllerEmployeeStatus(employeeReference: string, status: 'active' | 'inactive'): Promise<unknown> {
    return this.#request(`/v1/controller/employees/${encodeURIComponent(employeeReference)}/status`, 'PUT', { status })
  }

  async setControllerEmployeeMemberships(employeeReference: string, input: Readonly<{ groupReferences: readonly string[]; departmentReferences: readonly string[] }>): Promise<unknown> {
    rejectControllerOwnedAuthority(input)
    return this.#request(`/v1/controller/employees/${encodeURIComponent(employeeReference)}/memberships`, 'PUT', input)
  }

  async purgeControllerEmployee(employeeReference: string): Promise<unknown> {
    return this.#request(`/v1/controller/employees/${encodeURIComponent(employeeReference)}`, 'DELETE')
  }

  async listClearingHouseInbox(): Promise<Readonly<{ items: readonly ClearingHouseItem[] }>> {
    return this.#request('/v1/clearing-house/inbox', 'GET')
  }

  async readClearingHouseEvidence(evidenceLocator: string): Promise<Readonly<{
    evidenceLocator: string
    confidentialClaims: Readonly<Record<string, unknown>>
  }>> {
    const normalizedLocator = evidenceLocator.trim()
    if (!normalizedLocator) throw new TypeError('An evidence locator is required.')
    return this.#request(`/v1/clearing-house/evidence/${encodeURIComponent(normalizedLocator)}`, 'GET')
  }

  async decideClearingHouseEvidence(evidenceLocator: string, input: Readonly<{ decision: 'confirmed' | 'rejected' | 'revoked'; issuerProofReference: string }>): Promise<unknown> {
    rejectControllerOwnedAuthority(input)
    return this.#request(`/v1/clearing-house/evidence/${encodeURIComponent(evidenceLocator)}/decision`, 'POST', input)
  }

  async recordSocialPublication(input: Readonly<{
    content: SocialPublicationContent
    proof: ManagedSignatureProof
  }>): Promise<SocialPublicationDemoRecord> {
    rejectClientOwnedAuthority(input)
    return this.#post('/v1/social/publications', input)
  }

  async readSocialPublication(publicationId: string): Promise<SocialPublicationDemoRecord> {
    const normalizedId = publicationId.trim()
    if (!normalizedId) throw new TypeError('A social publication identifier is required.')
    return this.#request(`/v1/social/publications/${encodeURIComponent(normalizedId)}`, 'GET')
  }

  async #protectedJsonRequest(
    path: string, body: object, operation: 'verification' | 'booking decision' = 'verification',
  ): Promise<unknown> {
    this.#requireProtectedEndpoint(path, operation)
    const response = await this.#authorizedFetch(path, 'POST', body, true)
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined)
      throw new GatewayProtectedRequestError(operation, response.status)
    }
    try {return await response.json()}
    catch {throw new Error(`The gateway ${operation} response is invalid.`)}
  }

  async #requestProtectedDocument(
    path: string, method: 'GET' | 'POST' | 'DELETE', body?: object,
    operation: 'document disclosure' | 'linked document registration' | 'agreement approval' | 'education booklet' | 'document sections' | 'document section upload' | 'invoice upload' | 'fulfillment acceptance' | 'invoice issuance' | 'invoice settlement' = 'document disclosure',
    pagination?: string | URLSearchParams,
  ): Promise<Response> {
    this.#requireProtectedEndpoint(path, operation)
    const query = typeof pagination === 'string' ? new URLSearchParams({after: pagination}) : pagination
    const target = query ? path + '?' + query.toString() : path
    const response = await this.#authorizedFetch(target, method, body, true)
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined)
      const rejection = (operation === 'document section upload' || operation === 'invoice upload') && readDocumentUploadRejection(response)
      throw rejection || new GatewayProtectedRequestError(operation, response.status)
    }
    return response
  }

  #requireProtectedEndpoint(path: string, operation: string): void {
    const endpoint = new URL(`${this.#baseUrl}${path}`)
    const localTest = this.#allowLocalTestEndpoint && process.env.NODE_ENV === 'test'
      && endpoint.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(endpoint.hostname)
    if ((!localTest && endpoint.protocol !== 'https:') || endpoint.username || endpoint.password || endpoint.search || endpoint.hash) {
      throw new Error(`Gateway ${operation} requires an HTTPS endpoint or an explicit loopback test.`)
    }
  }

  async #post<T>(path: string, body: object): Promise<T> {
    return this.#request(path, 'POST', body)
  }

  async #request<T>(path: string, method: 'GET' | 'POST' | 'PUT' | 'DELETE', body?: object): Promise<T> {
    const response = await this.#authorizedFetch(path, method, body)
    const payload: unknown = await response.json()
    if (!response.ok) {
      const message = payload && typeof payload === 'object' && 'error' in payload
        ? String(payload.error)
        : `Gateway request failed with HTTP ${response.status}.`
      throw new Error(message)
    }
    return payload as T
  }

  async #authorizedFetch(
    path: string,
    method: 'GET' | 'POST' | 'PUT' | 'DELETE',
    body?: object,
    protectedRequest = false,
  ): Promise<Response> {
    const bearerCredential = (await this.#bearerCredential()).trim()
    if (!bearerCredential) throw new TypeError('A bearer credential is required.')
    return this.#fetch(`${this.#baseUrl}${path}`, {
      method,
      ...(protectedRequest ? {redirect: 'error' as const, cache: 'no-store' as const, signal: AbortSignal.timeout(20_000)} : {}),
      headers: {
        ...(protectedRequest ? {accept: 'application/json'} : {}),
        authorization: `Bearer ${bearerCredential}`,
        ...(body ? { 'content-type': 'application/json' } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    })
  }

  async #throwGatewayError(response: Response): Promise<never> {
    let message = `Gateway request failed with HTTP ${response.status}.`
    try {
      const payload: unknown = await response.json()
      if (payload && typeof payload === 'object' && 'error' in payload) message = String(payload.error)
    } catch {
      // Binary endpoints may return an empty or non-JSON error body.
    }
    throw new Error(message)
  }
}


function readManagedInvoiceGrant(value: unknown, artifactId: string) {
  if (!value || typeof value !== 'object') throw new Error('Invalid invoice grant receipt.')
  const {id, artifactId: sourceId, expiresAt} = value as Record<string, unknown>
  if (typeof id !== 'string' || !/^[a-f0-9-]{36}$/u.test(id) || sourceId !== artifactId
    || typeof expiresAt !== 'number' || !Number.isSafeInteger(expiresAt) || expiresAt <= 0) {
    throw new Error('Invalid invoice grant receipt.')
  }
  return {id, artifactId, expiresAt}
}
