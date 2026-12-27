// Flow contract: the supplier reviews an exact invoice through a same-origin authenticated route. Downloads and wallet approval use the same reviewed version and key. The browser cannot provide proofs or choose the wallet, recipient or invoice contents.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as adapter from '../dist/index.js'

const hash = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
const bytes = Buffer.from('%PDF-1.4\nSynthetic invoice\n%%EOF')
const originals = [
  ['invoice-pdf', 'application/pdf', bytes],
  ['invoice-ubl', 'application/xml', Buffer.from('<Invoice/>')],
].map(([role, mediaType, file]) => ({role, mediaType, contentId: hash(file), documentReference: 'Invoice 129', original: file.toString('base64')}))
const manifest = {issuerReference: 'org:supplier', invoiceReference: 'Invoice 129',
  documents: originals.map(({original, ...document}) => document)}
const payload = Buffer.from(JSON.stringify(manifest))
const version = hash(payload)
const origin = 'https://supplier.example'
const endpoint = origin + '/api/documents/invoice-issuance'
const requestId = 'bill-129'
const path = '?request=' + requestId
const proof = 'header..detachedSignature'

test('pins authorized document downloads and explicit wallet approval to the same invoice and current enrollment', async () => {
  let keyId = 'org:supplier#billing'
  let authorization = 'Bearer authorized-test-session'
  let state = 'active'
  let walletAvailable = true
  let walletCalls = 0
  let reads = 0
  let writes = 0
  const route = adapter.createInvoiceIssuanceRoute({
    portalOrigin: origin, gatewayEndpoint: 'https://gateway.example',
    decodeManifest: bytes => JSON.parse(Buffer.from(bytes)),
    async resolveSession() {
      if (state === 'revoked') return
      return {gatewayAccessToken: authorization.slice(7), ...(walletAvailable && {
        async signReviewedInvoice(intent) {
          walletCalls++
          assert.equal(intent.requestId, requestId)
          assert.equal(intent.manifestVersion, version)
          assert.equal(intent.keyId, keyId)
          assert.equal(intent.issuerReference, manifest.issuerReference)
          assert.deepEqual(intent.payload, payload)
          assert.equal('originals' in intent, false)
          if (state === 'revoke-on-sign') state = 'revoked'
          return proof
        },
      })}
    },
    async fetch(url, init) {
      assert.equal(new Headers(init.headers).get('authorization'), authorization)
      const action = new URL(url).pathname
      if (init.method === 'GET') {
        reads++
        assert.equal(action, '/v1/document-index/invoice-issuance/bill-129/signing-request')
        return Response.json({keyId, manifestVersion: version, issuerReference: manifest.issuerReference,
          invoiceReference: manifest.invoiceReference, payload: payload.toString('base64'), originals})
      }
      writes++
      assert.equal(action, '/v1/document-index/invoice-issuance/bill-129/proofs')
      assert.deepEqual(JSON.parse(init.body), {manifestVersion: version, proof})
      return Response.json({status: 'registered', manifestVersion: version})
    },
  })
  const get = (suffix, headers = {'sec-fetch-site': 'same-origin', cookie: 'session=1'}) => route(new Request(endpoint + suffix, {headers}))
  const post = (command, from = origin) => route(new Request(endpoint, {method: 'POST',
    headers: {origin: from, cookie: 'session=1', 'content-type': 'application/json'}, body: JSON.stringify(command)}))
  assert.equal((await get(path, {'sec-fetch-site': 'cross-site', cookie: 'session=1'})).status, 403)
  assert.equal((await get(path, {'sec-fetch-site': 'same-origin'})).status, 401)
  assert.equal((await post({requestId}, 'https://other.example')).status, 403)
  assert.equal(reads, 0)
  const opened = await get(path)
  assert.equal(opened.status, 200)
  assert.equal(opened.headers.get('cache-control'), 'no-store')
  const review = await opened.json()
  assert.equal(review.requestId, requestId)
  assert.equal(review.invoiceReference, 'Invoice 129')
  assert.equal(review.manifestVersion, version)
  assert.equal(review.walletAvailable, true)
  assert.deepEqual(review.originals, manifest.documents)
  assert.equal('payload' in review, false)
  assert.equal('keyId' in review, false)
  const command = {requestId, reviewBinding: review.reviewBinding}
  const download = path + '&original=' + originals[0].contentId + '&review=' + review.reviewBinding
  const file = await get(download)
  assert.equal(file.status, 200)
  assert.equal(file.headers.get('content-type'), 'application/pdf')
  assert.match(file.headers.get('content-disposition'), /^attachment;/u)
  assert.equal(file.headers.get('x-content-type-options'), 'nosniff')
  assert.deepEqual(Buffer.from(await file.arrayBuffer()), bytes)
  assert.equal((await get(path + '&original=' + originals[0].contentId)).status, 400)
  assert.equal((await get(path + '&request=other')).status, 400)
  assert.equal((await get(path + '&original=' + hash('outside') + '&review=' + review.reviewBinding)).status, 404)
  assert.equal((await post({...command, proof})).status, 400)
  keyId = 'org:supplier#new-key'
  assert.equal((await get(download)).status, 409)
  assert.equal((await post(command)).status, 409)
  assert.equal(walletCalls, 0)
  keyId = 'org:supplier#billing'
  walletAvailable = false
  assert.equal((await post(command)).status, 403)
  walletAvailable = true
  state = 'revoke-on-sign'
  assert.equal((await post(command)).status, 401)
  assert.equal(writes, 0)
  state = 'active'
  const completed = await post(command)
  assert.equal(completed.status, 200)
  assert.deepEqual(await completed.json(), {status: 'registered', manifestVersion: version})
  assert.equal(walletCalls, 2)
  assert.equal(writes, 1)
  assert.equal(authorization, 'Bearer authorized-test-session')
})

test('opens the addressed request from an approved source reference and lists only the bounded summaries', async () => {
  const cursor = 'a'.repeat(64)
  const entry = {requestId: 'request:' + 'b'.repeat(64), invoiceReference: 'Invoice 129', manifestVersion: version, expiresAt: 1800000000000}
  let reply = {entries: [entry], nextCursor: cursor}
  const calls = []
  const route = adapter.createInvoiceIssuanceRoute({
    portalOrigin: origin, gatewayEndpoint: 'https://gateway.example',
    decodeManifest: () => assert.fail('Discovery does not open originals.'),
    resolveSession: async () => ({gatewayAccessToken: 'supplier-session'}),
    async fetch(url, init) {
      calls.push([new URL(url).pathname + new URL(url).search, init.method, JSON.parse(init.body ?? 'null')])
      return Response.json(init.method === 'POST' ? entry : reply, {status: init.method === 'POST' ? 201 : 200})
    },
  })
  const command = invoiceReference => new Request(endpoint, {method: 'POST',
    headers: {origin, cookie: 'session=1', 'content-type': 'application/json'}, body: JSON.stringify(invoiceReference)})
  const list = (query = '?inbox=1') => route(new Request(endpoint + query, {headers: {'sec-fetch-site': 'same-origin', cookie: 'session=1'}}))
  const created = await route(command({invoiceReference: 'approved-129'}))
  assert.equal(created.status, 201)
  assert.deepEqual(await created.json(), entry)
  assert.deepEqual(await (await list('?inbox=1&after=' + cursor)).json(), reply)
  assert.equal((await route(command({invoiceReference: 'approved-129', buyer: 'org:farm'}))).status, 400)
  assert.equal((await list('?inbox=1&request=bill-129')).status, 400)
  assert.deepEqual(calls, [
    ['/v1/document-index/invoice-issuance/requests', 'POST', {invoiceReference: 'approved-129'}],
    ['/v1/document-index/invoice-issuance/requests?after=' + cursor, 'GET', null],
  ])
  reply = {entries: [{...entry, requestId: 'other' }]}
  assert.equal((await list()).status, 502)
})
