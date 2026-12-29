// Flow contract: a registered invoice client prepares one exact-version Communication and reuses
// its sealed bytes for retries and reply retrieval. Accept only the checked reply for the same
// message, thread, Communication and invoice. A trusted BFF can use the same client for a PDF.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {AntifraudGatewayClient, createVerifiedInvoicePdfRoute} from '../dist/index.js'

const id = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
const bytes = Buffer.from('%PDF-1.4\nsynthetic invoice\n%%EOF')
const artifactId = id(bytes)
const manifestVersion = id('verified manifest')
const ublArtifactId = id('invoice XML')
const baseUrl = 'https://gateway.example.invalid'
const submitPath = '/v1/didcomm/communications'
const replyPath = submitPath + '/_result'
const receipt = {status: 'verified', artifactId, manifestVersion, invoiceReference: 'invoice:1', issuerReference: 'org:clinic',
  invoiceOriginals: {pdfArtifactId: artifactId, ublArtifactId}}
const expected = {manifestVersion, invoiceReference: receipt.invoiceReference, issuerReference: receipt.issuerReference,
  pdfArtifactId: artifactId, ublArtifactId}

function fixture() {
  let request
  let changes = {}
  let revoked = false
  let sealCount = 0
  const requests = []
  const invoiceCommunication = {
    async seal(message) {
      sealCount++
      request = message
      return 'header.key.iv.ciphertext.tag'
    },
    async openVerifiedReply(ciphertext) {
      assert.equal(ciphertext, 'reply.key.iv.ciphertext.tag')
      return {inReplyTo: request.id, threadId: request.thid,
        results: [{communicationId: request.body.data[0].id, receipt}], ...changes}
    },
  }
  const fetch = async (url, options) => {
    const target = new URL(url)
    assert.equal(target.origin, baseUrl)
    assert.equal(target.search, '')
    assert.equal(options.redirect, 'error')
    assert.equal(options.cache, 'no-store')
    assert.equal(options.headers.authorization, 'Bearer buyer-session')
    requests.push({path: target.pathname, method: options.method, body: options.body})
    if (target.pathname.endsWith('/file')) return new Response(bytes, {headers: {'content-type': 'application/pdf'}})
    assert.equal(options.method, 'POST')
    assert.deepEqual(JSON.parse(options.body), {request: 'header.key.iv.ciphertext.tag'})
    if (target.pathname === submitPath) return new Response(null, {status: 202})
    assert.equal(target.pathname, replyPath)
    return revoked ? Response.json({}, {status: 404}) : Response.json({response: 'reply.key.iv.ciphertext.tag'})
  }
  const options = {baseUrl, bearerCredential: async () => 'buyer-session', invoiceCommunication, fetch}
  return {options, requests, get sealed() {return request}, get sealCount() {return sealCount},
    changeReply(value) {changes = value}, revoke() {revoked = true}}
}

test('keeps the exact envelope for retries and binds a verified reply to the prepared Communication', async () => {
  const source = fixture()
  const client = new AntifraudGatewayClient(source.options)
  await assert.rejects(client.readVerifiedIndexedInvoiceRepresentations(artifactId), /manifest version/u)
  assert.equal(source.requests.length, 0)
  const prepared = await client.prepareIndexedInvoiceVerification(artifactId, manifestVersion)
  assert.deepEqual(source.sealed.attachments[0].data.json.data, [{type: 'DigitalDocument', id: artifactId,
    meta: {manifestVersion, request: {method: 'GET', operation: 'verify-invoice'}}}])
  assert.equal(source.sealed.body.data[0].relationships.operationDocument.data.id, source.sealed.attachments[0].id)
  await prepared.submit()
  await prepared.submit()
  assert.deepEqual(await prepared.readReply(), expected)
  assert.equal(source.sealCount, 1)
  assert.deepEqual(source.requests.map(request => request.path), [submitPath, submitPath, replyPath])
  assert.equal(new Set(source.requests.map(request => request.body)).size, 1)
  for (const changes of [{threadId: 'unrelated'}, {inReplyTo: 'unrelated'},
    {results: [{communicationId: 'unrelated', receipt}]}, {results: [{communicationId: source.sealed.body.data[0].id,
      receipt: {...receipt, manifestVersion: id('different version')}}]}]) {
    source.changeReply(changes)
    await assert.rejects(prepared.readReply(), /expected/u)
  }
  source.revoke()
  await assert.rejects(prepared.readReply(), {status: 404})
})

test('keeps the browser PDF route and uses the encrypted verification client before and after reading the original', async () => {
  const source = fixture()
  const selection = {kind: 'indexed', artifactId, invoiceReference: receipt.invoiceReference, issuerReference: receipt.issuerReference,
    manifestVersion, gatewayAccessToken: 'buyer-session'}
  const route = createVerifiedInvoicePdfRoute({portalOrigin: 'https://portal.example.invalid', gatewayEndpoint: baseUrl,
    resolveSelection: async () => selection, resolveInvoiceCommunication: async () => source.options.invoiceCommunication,
    fetch: source.options.fetch})
  const response = await route(new Request('https://portal.example.invalid/api/invoices/pdf?invoice=invoice%3A1',
    {headers: {'sec-fetch-site': 'same-origin', cookie: 'session=trusted'}}))
  assert.equal(response.status, 200)
  assert.deepEqual(Buffer.from(await response.arrayBuffer()), bytes)
  assert.deepEqual(source.requests.map(request => [request.method, request.path]), [
    ['POST', submitPath], ['POST', replyPath], ['GET', '/v1/document-index/invoices/' + artifactId + '/file'],
    ['POST', submitPath], ['POST', replyPath],
  ])
})
