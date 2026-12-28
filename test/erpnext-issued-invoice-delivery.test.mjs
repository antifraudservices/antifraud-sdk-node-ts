// Flow contract: 1. Read a submitted Sales Invoice under the enrolled supplier and exact customer binding.
// 2. Send the verified original bytes or its approved protected reference to the verified recipient.
// 3. Repeat the operation in a fresh worker and recover the Gateway receipt with the same message identifier.
// Authorization invariant: the enrolled worker owns the ERP source binding and Gateway destination.
// Persistence invariant: the Gateway is authoritative for delivery continuity and the worker keeps no copy of the original.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'

const bytes = Buffer.from('%PDF-1.7\n%%EOF\n')
const contentId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const binding = {company: 'Supplier', customer: 'Buyer', salesOrder: 'SO-1', deliveryNote: 'DN-1',
  salesInvoice: 'SINV-1', fileReference: 'FILE-1', contentId}
const destination = {senderReference: 'did:example:supplier', recipientReference: 'did:example:buyer',
  serviceReference: 'https://gateway.example/v1/didcomm/invoice-intake'}
const original = {bytes, contentId, mediaType: 'application/pdf', invoice: {invoiceId: binding.salesInvoice}}
const protectedLocator = 'https://erp.example/invoices/SINV-1?version=1'

function fixture() {
  const requests = []
  const reads = []
  const receipt = {deliveryReference: 'urn:delivery:erpnext', deliveredAt: '2026-12-28T00:00:00.000Z'}
  return {requests, reads, receipt, options: {
    binding, destination,
    reader: {async readSalesInvoice(input) { reads.push(input); return original }},
    bearerCredential: async () => 'supplier-service-credential',
    async fetch(url, init) {
      requests.push({url: String(url), init, body: JSON.parse(init.body)})
      return Response.json(receipt)
    },
  }}
}

test('delivers the submitted PDF and retries through the Gateway with stable continuity', async () => {
  const {options, reads, requests, receipt} = fixture()
  const first = await sdk.deliverIssuedErpNextInvoice(options)
  const second = await sdk.deliverIssuedErpNextInvoice(options)
  assert.deepEqual(reads, [binding, binding])
  assert.deepEqual(second, first)
  assert.equal(first.deliveryReference, receipt.deliveryReference)
  assert.equal(requests.length, 2)
  assert.deepEqual(requests[0].body, requests[1].body)
  const {url, init, body} = requests[0]
  assert.equal(url, destination.serviceReference)
  assert.equal(init.redirect, 'error')
  assert.equal(init.headers.authorization, 'Bearer supplier-service-credential')
  assert.equal(body.from, destination.senderReference)
  assert.deepEqual(body.to, [destination.recipientReference])
  assert.equal(body.body.document.data[1].id, 'urn:issued-invoice:SINV-1')
  assert.deepEqual(Buffer.from(body.attachments[0].data.base64, 'base64url'), bytes)
  assert.equal(body.body.document.data[2].attributes.identifier.value, contentId)
})

test('sends only the approved protected link under a different delivery identity', async () => {
  const {options, requests} = fixture()
  const inline = await sdk.deliverIssuedErpNextInvoice(options)
  const linked = await sdk.deliverIssuedErpNextInvoice({...options, destination: {...destination, protectedLocator}})
  assert.notEqual(linked.messageId, inline.messageId)
  const {data} = requests[1].body.attachments[0]
  assert.deepEqual(data.links, [protectedLocator])
  assert.match(data.hash, /^z[1-9A-HJ-NP-Za-km-z]+$/u)
  assert.equal(requests[1].body.body.document.data[2].attributes.identifier.value, contentId)
  assert.equal(data.base64, undefined)
})

test('refuses missing or changed originals and unapproved endpoint shapes without delivery', async () => {
  const {options, requests, reads} = fixture()
  for (const value of [undefined, {...original, bytes: Buffer.from('%PDF-1.7\nchanged')},
    {...original, invoice: {invoiceId: 'SINV-2'}}]) {
    await assert.rejects(sdk.deliverIssuedErpNextInvoice({...options, reader: {async readSalesInvoice() { return value }}}),
      /original.*unavailable/i)
  }
  for (const serviceReference of ['https://gateway.example/other', 'http://gateway.example/v1/didcomm/invoice-intake',
    destination.serviceReference + '?mode=other']) {
    await assert.rejects(sdk.deliverIssuedErpNextInvoice({...options, destination: {...destination, serviceReference}}),
      /approved.*endpoint/i)
  }
  await assert.rejects(sdk.deliverIssuedErpNextInvoice({...options, destination: {...destination,
    protectedLocator: 'https://worker:secret@erp.example/invoices/SINV-1'}}), /protected.*locator/i)
  assert.equal(reads.length, 0)
  assert.equal(requests.length, 0)
})
