// Flow contract: the issuer client checks the canonical manifest and every original before handing a review to the organization wallet, then accepts a receipt only for that reviewed version.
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
