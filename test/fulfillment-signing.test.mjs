// Flow contract: the same-origin receiver can review an exact version and use an enrolled wallet only after explicit approval. A substituted original or changed signing request reaches neither the wallet nor proof submission.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'

const original = Buffer.from('%PDF-1.4\nReceipt\n%%EOF')
const contentId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(original).digest())
const subject = {profile: 'fulfillment-acceptance-v1', contentId, documentReference: 'REFERENCE-129', role: 'receipt',
  supplierReference: 'org:supplier', receiverReference: 'org:receiver'}
const payload = Buffer.from(JSON.stringify(subject))
const ready = {contentId, documentReference: subject.documentReference, role: subject.role,
  supplierReference: subject.supplierReference, receiverReference: subject.receiverReference,
  mediaType: 'application/pdf', keyId: 'receiver:key', original: original.toString('base64'), payload: payload.toString('base64')}

test('binds portal confirmation and wallet submission to the reviewed receipt', async () => {
  let approve = 0
  let submits = 0
  let mode = 'valid'
  const route = sdk.createFulfillmentApprovalRoute({
    portalOrigin: 'https://personal.example', gatewayEndpoint: 'https://gateway.example',
    resolveSession: async cookie => cookie === 'session=receiver' ? {
      gatewayAccessToken: 'receiver-token',
      async signReviewedFulfillment(intent) {
        approve++
        assert.equal(intent.keyId, ready.keyId)
        assert.deepEqual(Buffer.from(intent.payload), payload)
        assert.equal(intent.contentId, contentId)
        return 'header..proof'
      },
    } : undefined,
    async fetch(url, init) {
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer receiver-token')
      assert.equal(init.redirect, 'error')
      if (init.method === 'GET') return Response.json({...ready,
        ...(mode === 'bad-original' && {original: Buffer.from('new file').toString('base64')}),
        ...(mode === 'bad-subject' && {receiverReference: 'org:outside'}),
        ...(mode === 'key-changed' && {keyId: 'receiver:new-key'})})
      assert.equal(new URL(url).pathname, '/v1/document-index/fulfillment/receiving-129/proofs')
      assert.deepEqual(JSON.parse(init.body), {proof: 'header..proof'})
      submits++
      return Response.json({status: 'registered', contentId, documentReference: subject.documentReference})
    },
  })
  const base = 'https://personal.example/api/documents/fulfillment'
  const read = (query = '?request=receiving-129') => route(new Request(base + query,
    {headers: {cookie: 'session=receiver', 'sec-fetch-site': 'same-origin'}}))
  const post = (body, origin = 'https://personal.example') => route(new Request(base, {method: 'POST',
    headers: {origin, cookie: 'session=receiver', 'content-type': 'application/json'}, body: JSON.stringify(body)}))
  assert.equal((await route(new Request(base))).status, 403)
  assert.equal((await read('?request=receiving-129&tenant=outside')).status, 400)
  const review = await (await read()).json()
  assert.match(review.reviewBinding, /^[0-9a-f]{64}$/u)
  assert.equal(review.walletAvailable, true)
  assert.equal(review.contentId, contentId)
  assert.equal('payload' in review, false)
  const file = await read('?request=receiving-129&original=1')
  assert.equal(file.headers.get('cache-control'), 'no-store')
  assert.deepEqual(Buffer.from(await file.arrayBuffer()), original)
  const command = {requestId: 'receiving-129', reviewBinding: review.reviewBinding}
  assert.equal((await post(command, 'https://outside.example')).status, 403)
  assert.equal((await post({...command, proof: 'caller-proof'})).status, 400)
  mode = 'key-changed'
  assert.equal((await post(command)).status, 409)
  mode = 'bad-original'
  assert.equal((await post(command)).status, 502)
  mode = 'bad-subject'
  assert.equal((await post(command)).status, 502)
  assert.equal(approve, 0)
  assert.equal(submits, 0)
  mode = 'valid'
  const done = await post(command)
  assert.equal(done.status, 200)
  assert.deepEqual(await done.json(), {status: 'registered', contentId, documentReference: subject.documentReference})
  assert.equal(approve, 1)
  assert.equal(submits, 1)
})

test('issues by approved order reference and lists private request summaries without authority fields', async () => {
  const entry = {requestId: 'request:' + 'a'.repeat(64), documentReference: 'RECEIPT-129', role: 'receipt',
    expiresAt: 1798319000000}
  let writes = 0
  const route = sdk.createFulfillmentApprovalRoute({
    portalOrigin: 'https://personal.example', gatewayEndpoint: 'https://gateway.example',
    resolveSession: async () => ({gatewayAccessToken: 'enrolled'}),
    async fetch(url, init) {
      const target = new URL(url)
      assert.equal(target.pathname, '/v1/document-index/fulfillment/requests')
      if (init.method === 'POST') {
        writes++
        assert.deepEqual(JSON.parse(init.body), {orderReference: 'ORDER-129'})
        return Response.json({...entry, receiverReference: 'private'}, {status: 201})
      }
      assert.equal(target.searchParams.get('after'), 'b'.repeat(64))
      return Response.json({entries: [{...entry, receiverReference: 'private'}], nextCursor: 'c'.repeat(64)})
    },
  })
  const base = 'https://personal.example/api/documents/fulfillment'
  const post = value => route(new Request(base, {method: 'POST', headers: {
    origin: 'https://personal.example', cookie: 'session=authorized', 'content-type': 'application/json',
  }, body: JSON.stringify(value)}))
  assert.equal((await post({orderReference: 'ORDER-129', receiverReference: 'org:chosen'})).status, 400)
  assert.equal(writes, 0)
  const published = await post({orderReference: 'ORDER-129'})
  assert.equal(published.status, 201)
  assert.deepEqual(await published.json(), entry)
  const list = await route(new Request(base + '?inbox=1&after=' + 'b'.repeat(64),
    {headers: {cookie: 'session=authorized', 'sec-fetch-site': 'same-origin'}}))
  assert.equal(list.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await list.json(), {entries: [entry], nextCursor: 'c'.repeat(64)})
})
