// Flow contract: trusted issued PDF and UBL are delivered to the exact destination as two DIDComm attachments. A partial delivery is retryable with identical message IDs, changed source bytes fail before any delivery, and a retained seller proof is submitted only after both receipts and a matching Gateway review. An explicitly bound checkout receipt is sent as a distinct JSON document only after both originals. Registered delivery sends only compact envelopes and accepts only a verified receipt bound to the submitted message.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'

const pdf = Buffer.from('%PDF-1.7\n%%EOF\n')
const ubl = Buffer.from('<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"/>')
const contentId = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const binding = {invoiceReference: 'invoice-001', pdfContentId: contentId(pdf), ublContentId: contentId(ubl)}
const destination = {senderReference: 'did:example:supplier', recipientReference: 'did:example:buyer',
  serviceReference: 'https://gateway.example/v1/didcomm/invoice-intake'}
const originals = {pdf, ubl}

function fixture() {
  const messages = []
  let failXml = true
  const options = {binding, destination, readOriginals: async () => originals, bearerCredential: async () => 'fixture',
    async fetch(_url, init) {
      const body = JSON.parse(init.body)
      messages.push(body)
      if (messages.length === 2 && failXml) {
        failXml = false
        return Response.json({}, {status: 503})
      }
      return Response.json({deliveryReference: 'receipt:' + body.id, deliveredAt: '2026-12-28T00:00:00Z'})
    },
  }
  return {messages, options}
}

test('recovers both destination receipts after a partial delivery with exact original bytes', async () => {
  const {messages, options} = fixture()
  await assert.rejects(sdk.deliverIssuedInvoicePair(options), /HTTP 503/)
  const result = await sdk.deliverIssuedInvoicePair(options)
  assert.deepEqual(messages.slice(0, 2), messages.slice(2))
  assert.notEqual(result.pdf.deliveryReference, result.ubl.deliveryReference)
  assert.equal(messages[0].body.document.data[0].id, messages[1].body.document.data[0].id)
  for (const [index, bytes] of [pdf, ubl].entries()) {
    assert.equal(messages[index].from, destination.senderReference)
    assert.deepEqual(messages[index].to, [destination.recipientReference])
    assert.deepEqual(Buffer.from(messages[index].attachments[0].data.base64, 'base64url'), bytes)
    assert.equal(messages[index].body.document.data[2].attributes.identifier.value, contentId(bytes))
  }
})

test('refuses the entire pair when one original changes or routing is invalid', async () => {
  const {messages, options} = fixture()
  await assert.rejects(sdk.deliverIssuedInvoicePair({...options,
    readOriginals: async () => ({pdf, ubl: Buffer.from('<Invoice/>')}),
  }), /exact.*original/i)
  await assert.rejects(sdk.deliverIssuedInvoicePair({...options, destination: {...destination,
    serviceReference: 'https://gateway.example/v1/elsewhere',
  }}), /approved.*endpoint/i)
  assert.equal(messages.length, 0)
})

function signedPairFixture() {
  const {messages, options} = fixture()
  const payload = Buffer.from('canonical invoice manifest')
  const manifestVersion = contentId(payload)
  const requestId = 'request:' + 'a'.repeat(64)
  const review = {requestId, manifestVersion, issuerReference: 'urn:org:supplier',
    invoiceReference: binding.invoiceReference, keyId: 'enrolled-key', payload,
    originals: [
      {role: 'invoice-pdf', mediaType: 'application/pdf', contentId: binding.pdfContentId, original: pdf},
      {role: 'invoice-ubl', mediaType: 'application/xml', contentId: binding.ublContentId, original: ubl},
    ],
  }
  const submitted = []
  let issuedProof
  let signCount = 0
  const signed = {...options, issuerReference: review.issuerReference, decodeManifest: () => ({}),
    gateway: {
      async requestInvoiceIssuance(invoiceReference) {
        assert.ok(messages.length >= 4)
        assert.equal(messages.length % 2, 0)
        return {requestId, invoiceReference, manifestVersion, expiresAt: 9999999999999}
      },
      async prepareInvoiceIssuance(id, decode) {
        assert.equal(id, requestId)
        assert.equal(decode, signed.decodeManifest)
        return review
      },
      async submitInvoiceIssuanceProof(intent, proof) {
        assert.deepEqual(intent, {requestId, manifestVersion})
        submitted.push(proof)
        if (submitted.length === 1) throw new Error('proof receipt lost')
        return {status: 'registered', manifestVersion}
      },
    },
    async getOrSignInvoiceProof(intent) {
      assert.deepEqual(intent, {requestId, manifestVersion, issuerReference: review.issuerReference,
        invoiceReference: binding.invoiceReference, keyId: review.keyId, payload})
      if (!issuedProof) {
        signCount += 1
        issuedProof = 'signed..retained'
      }
      return issuedProof
    },
  }
  return {signed, review, submitted, getSignCount: () => signCount}
}

test('registers the seller proof after successful pair delivery and recovers from a lost proof receipt', async () => {
  const {signed, submitted, getSignCount} = signedPairFixture()
  await assert.rejects(sdk.deliverSignedInvoicePair(signed), /HTTP 503/)
  assert.equal(getSignCount(), 0)
  await assert.rejects(sdk.deliverSignedInvoicePair(signed), /proof receipt lost/)
  const result = await sdk.deliverSignedInvoicePair(signed)
  assert.equal(result.proof.status, 'registered')
  assert.notEqual(result.delivery.pdf.deliveryReference, result.delivery.ubl.deliveryReference)
  assert.deepEqual(submitted, ['signed..retained', 'signed..retained'])
  assert.equal(getSignCount(), 1)
})

test('refuses to sign an inconsistent issuer or exact original binding', async () => {
  for (const change of [
    review => {review.issuerReference = 'urn:org:other'},
    review => {review.originals[1].contentId = contentId(Buffer.from('different XML'))},
    review => {review.manifestVersion = contentId(Buffer.from('different manifest'))},
  ]) {
    const {signed, review, submitted, getSignCount} = signedPairFixture()
    await assert.rejects(sdk.deliverSignedInvoicePair(signed), /HTTP 503/)
    change(review)
    await assert.rejects(sdk.deliverSignedInvoicePair(signed), /approved invoice review/i)
    assert.equal(getSignCount(), 0)
    assert.deepEqual(submitted, [])
  }
})

test('delivers a bound sandbox checkout receipt after the exact invoice originals with stable retry references', async () => {
  const {options, messages} = fixture()
  const checkoutReceipt = Buffer.from('{"receiptReference":"invoice-001-payment-receipt"}\n')
  const withReceipt = {...options, binding: {...binding, checkoutReceiptContentId: contentId(checkoutReceipt)},
    readOriginals: async () => ({pdf, ubl, checkoutReceipt})}
  await assert.rejects(sdk.deliverIssuedInvoicePair({...withReceipt,
    readOriginals: async () => ({pdf, ubl, checkoutReceipt: Buffer.from('changed')}),
  }), /exact.*original/i)
  assert.equal(messages.length, 0)
  await assert.rejects(sdk.deliverIssuedInvoicePair(withReceipt), /HTTP 503/)
  const first = await sdk.deliverIssuedInvoicePair(withReceipt)
  const repeated = await sdk.deliverIssuedInvoicePair(withReceipt)
  assert.equal(first.checkoutReceipt.deliveryReference, repeated.checkoutReceipt.deliveryReference)
  assert.deepEqual(messages.slice(2, 5), messages.slice(5))
  assert.deepEqual(messages.slice(2, 5).map(message => message.body.document.data[2].attributes.encodingFormat),
    ['application/pdf', 'application/xml', 'application/json'])
  const [pdfMessage, , receipt] = messages.slice(2, 5)
  assert.equal(receipt.body.document.data[0].id, pdfMessage.body.document.data[0].id)
  assert.equal(receipt.body.document.data[1].attributes.additionalType, 'https://schema.org/DigitalDocument')
  assert.deepEqual(Buffer.from(receipt.attachments[0].data.base64, 'base64url'), checkoutReceipt)
})

test('sends the pair and payment receipt through registered encrypted submission and readback', async () => {
  const commands = []
  const calls = []
  let wrongReceipt = false
  const options = {
    binding: {...binding, checkoutReceiptContentId: contentId('opaque payment evidence')}, destination,
    readOriginals: async () => ({...originals, checkoutReceipt: Buffer.from('opaque payment evidence')}),
    bearerCredential: async () => 'fixture',
    deliveryCommunication: {
      async seal(message) {commands.push(message); return 'a.b.c.d.' + commands.length},
      async openVerifiedReply(value) {
        const message = commands[Number(value.split('.').at(-1)) - 1]
        return {inReplyTo: wrongReceipt ? 'unexpected' : message.id, threadId: message.thid,
          receipt: {deliveryReference: 'receipt:' + message.id, deliveredAt: '2026-12-28T00:00:00Z'}}
      },
    },
    async fetch(url, init) {
      const body = JSON.parse(init.body)
      assert.deepEqual(Object.keys(body), ['request'])
      assert.match(body.request, /^a\.b\.c\.d\.\d+$/u)
      assert.equal(init.redirect, 'error')
      assert.equal(init.method, 'POST')
      calls.push({url: String(url), request: body.request})
      return String(url).endsWith('/_result')
        ? Response.json({response: body.request}) : Response.json({status: 'accepted'}, {status: 202})
    },
  }
  const result = await sdk.deliverIssuedInvoicePair(options)
  assert.ok(result.checkoutReceipt.deliveryReference)
  assert.equal(commands.length, 3)
  for (const [index, [bytes, mediaType]] of [[pdf, 'application/pdf'], [ubl, 'application/xml'],
    [Buffer.from('opaque payment evidence'), 'application/json']].entries()) {
    const {body, attachments} = commands[index]
    assert.equal(body.data[0].type, 'Communication')
    assert.equal(body.data[0].relationships.attachments.data[0].id, attachments[0].id)
    assert.equal(attachments[0].media_type, mediaType)
    assert.deepEqual(Buffer.from(attachments[0].data.base64, 'base64url'), bytes)
    assert.equal(attachments[1].data.json.data[0].meta.request.operation, 'deliver-addressed-invoice')
    assert.deepEqual(calls.slice(index * 2, index * 2 + 2), [
      {url: destination.serviceReference, request: 'a.b.c.d.' + (index + 1)},
      {url: destination.serviceReference + '/_result', request: 'a.b.c.d.' + (index + 1)},
    ])
  }
  wrongReceipt = true
  await assert.rejects(sdk.deliverIssuedInvoicePair(options), /receipt.*request/iu)
})
