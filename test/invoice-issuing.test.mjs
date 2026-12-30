// Flow contract: registered issuance uses encrypted submit and result POSTs throughout; the issuer client checks the canonical manifest and every original before handing a review to the organization wallet, then accepts a receipt only for that reviewed version.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {AntifraudGatewayClient} from '../dist/index.js'

const hash = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const originals = [
  ['invoice-pdf', 'application/pdf', Buffer.from('%PDF-1.4\nOriginal\n%%EOF')],
  ['invoice-ubl', 'application/xml', Buffer.from('<Invoice/>')],
].map(([role, mediaType, bytes]) => ({role, mediaType, contentId: hash(bytes), documentReference: 'invoice-129', original: bytes.toString('base64')}))
const manifest = {issuerReference: 'org:supplier', invoiceReference: 'invoice-129',
  documents: originals.map(({original, ...document}) => document)}
const payload = Buffer.from(JSON.stringify(manifest))
const manifestVersion = hash(payload)
const valid = {issuerReference: manifest.issuerReference, invoiceReference: manifest.invoiceReference,
  keyId: 'org:supplier#billing', originals, payload: payload.toString('base64'), manifestVersion}
const decoder = bytes => JSON.parse(Buffer.from(bytes))
const requestId = 'invoice-request-129'
const proof = 'header..signature'

test('approves only a complete exact review and a matching receipt', async () => {
  let review = valid
  let receipt = {status: 'registered', manifestVersion}
  const calls = []
  const gateway = new AntifraudGatewayClient({
    baseUrl: 'https://example.invalid',
    bearerCredential: async () => 'supplier',
    fetch: async (url, request) => {
      assert.equal(new Headers(request.headers).get('authorization'), 'Bearer supplier')
      calls.push([new URL(url).pathname, JSON.parse(request.body ?? 'null')])
      return new Response(JSON.stringify(request.method === 'GET' ? review : receipt), {headers: {'content-type': 'application/json'}})
    },
  })
  const verified = await gateway.prepareInvoiceIssuance(requestId, decoder)
  assert.equal(verified.requestId, requestId)
  assert.equal(verified.keyId, valid.keyId)
  assert.deepEqual(verified.payload, payload)
  assert.deepEqual(verified.originals.map(document => document.original), originals.map(document => Buffer.from(document.original, 'base64')))
  assert.deepEqual(await gateway.submitInvoiceIssuanceProof(verified, proof), receipt)
  assert.deepEqual(calls, [
    ['/v1/document-index/invoice-issuance/invoice-request-129/signing-request', null],
    ['/v1/document-index/invoice-issuance/invoice-request-129/proofs', {proof, manifestVersion}],
  ])
  for (const mutated of [
    {...valid, manifestVersion: hash(Buffer.from('other invoice'))},
    {...valid, invoiceReference: 'misleading reference'},
    {...valid, originals: [originals[0], originals[0]]},
    {...valid, originals: [originals[0]]},
    {...valid, originals: [{...originals[0], mediaType: 'application/xml'}, originals[1]]},
    {...valid, originals: [{...originals[0], original: Buffer.from('other bytes').toString('base64')}, originals[1]]},
  ]) {
    review = mutated
    await assert.rejects(gateway.prepareInvoiceIssuance(requestId, decoder))
  }
  receipt = {...receipt, manifestVersion: hash(Buffer.from('other invoice'))}
  await assert.rejects(gateway.submitInvoiceIssuanceProof(verified, proof), /receipt/u)
})

test('uses only registered submit and result POSTs to stage, review and sign', async () => {
  assert.equal(AntifraudGatewayClient.supportsRegisteredInvoiceIssuance, true)
  const entry = {requestId: 'request:' + 'f'.repeat(64), invoiceReference: valid.invoiceReference, manifestVersion, expiresAt: Date.now() + 60_000}
  const encrypted = 'a.b.c.d.e'
  const operations = []
  let message
  const client = new AntifraudGatewayClient({
    baseUrl: 'https://example.invalid',
    bearerCredential: async () => 'supplier',
    invoiceCommunication: {
      async seal(next) {message = next; return encrypted},
      async openVerifiedReply() {
        const [operation] = message.attachments[0].data.json.data
        const {operation: name} = operation.meta.request
        operations.push(name)
        const communicationId = message.body.data[0].id
        const result = value => ({inReplyTo: message.id, threadId: message.thid, results: [{communicationId, ...value}]})
        if (name === 'stage-invoice-issuance') return result({entry})
        if (name === 'list-invoice-issuance') return result({page: {entries: [entry]}})
        if (name === 'commit-invoice-issuance') return result({receipt: {status: 'registered', manifestVersion}})
        if (name === 'prepare-invoice-issuance') {
          const {originals, payload, ...review} = valid
          return result({entry: {...review, manifestBytes: Buffer.from(payload, 'base64').length}})
        }
        const isManifest = name === 'read-invoice-issuance-manifest'
        const document = isManifest ? {contentId: manifestVersion, mediaType: 'application/json', original: valid.payload}
          : originals.find(item => item.contentId === operation.meta.artifactId)
        const bytes = Buffer.from(document.original, 'base64')
        return {...result({original: {artifactId: document.contentId, mediaType: document.mediaType, manifestVersion}}),
          body: {data: [{type: 'Communication', id: communicationId, meta: {
            artifactId: document.contentId, representation: isManifest ? 'issuance-manifest' : 'issuance-original',
            offset: 0, totalBytes: bytes.length,
          }, relationships: {attachments: {data: [{type: 'Attachment', id: 'readback'}]}}}]},
          attachments: [{id: 'readback', media_type: document.mediaType, byte_count: bytes.length,
            data: {base64: bytes.toString('base64url')}}]}
      },
    },
    fetch: async (url, request) => {
      assert.equal(request.method, 'POST')
      const path = new URL(url).pathname
      assert.match(path, /^\/v1\/didcomm\/communications(?:\/_result)?$/u)
      assert.deepEqual(JSON.parse(request.body), {request: encrypted})
      return path.endsWith('/_result') ? new Response(JSON.stringify({response: encrypted})) : new Response(null, {status: 202})
    },
  })
  assert.deepEqual(await client.requestInvoiceIssuance(valid.invoiceReference), entry)
  assert.deepEqual(await client.listInvoiceIssuanceRequests(), {entries: [entry]})
  const review = await client.prepareInvoiceIssuance(entry.requestId, decoder)
  assert.deepEqual(Buffer.from(review.payload), payload)
  assert.deepEqual(review.originals.map(document => Buffer.from(document.original)), originals.map(document => Buffer.from(document.original, 'base64')))
  assert.deepEqual(await client.submitInvoiceIssuanceProof(review, proof), {status: 'registered', manifestVersion})
  assert.deepEqual(operations, ['stage-invoice-issuance', 'list-invoice-issuance', 'prepare-invoice-issuance',
    'read-invoice-issuance-manifest', 'read-invoice-issuance-original', 'read-invoice-issuance-original', 'commit-invoice-issuance'])
})
