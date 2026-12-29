// Flow contract: trusted issued PDF and UBL are delivered to the exact destination as two DIDComm attachments. A partial delivery is retryable with identical message IDs, and changed source bytes fail before any delivery.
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
