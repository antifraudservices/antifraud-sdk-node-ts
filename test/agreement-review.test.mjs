// Flow contract: fetch an agreement's reviewed bytes through the scoped BFF, verify the original, and require the same signing payload at approval. Only the trusted current wallet connection is invoked. Reject cross-origin requests, changed payloads, wrong originals, extra authority fields and invalid Gateway receipts. Preserve printable and package availability for completed inbox entries with current export permission. A filing owner can submit only an approved agreement version for invitation publication. Download a completed agreement only through the authenticated same-origin route and forward the bounded private package or printable annex in its declared format and supported paper size.
// When the session provides registered agreement custody, review, original retrieval and approval use only encrypted POST to the Gateway.
// The same registered BFF session lists addressed invitations and submits a publication request without a direct Gateway URL.
// The registered download correlates preparation and chunks and checks the complete file digest before returning a private package or printable annex.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildDidCommInlineBinaryAttachment, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {readDidCommCommunicationBatch} from 'antifraud-data-utils-ts/didcomm-contracts'
import * as sdk from '../dist/index.js'

const portal = 'https://portal.example'
const gateway = 'https://gateway.example'
const original = Buffer.from('Synthetic agreement original')
const manifest = Buffer.from('Canonical exact signing payload')
const cid = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const version = cid(manifest)
const draft = {manifestVersion: version, documentContentId: cid(original), original: original.toString('base64'),
  payload: manifest.toString('base64'), signing: 'ordered', keyId: 'wallet:billing'}
const proof = 'a..b'
const receipt = {manifestVersion: version, status: 'awaiting-signatures', signedCount: 1, requiredCount: 2}

test('the agreement BFF uses registered custody for review and proof submission', async () => {
  let current
  let originalReply = original
  let exportHandle
  let exportExpires
  let corruptExport = false
  const packageText = JSON.stringify({profile: 'offline-agreement', fixture: 'X'.repeat(300_000)})
  const jobs = []
  const path = '/v1/didcomm/communications'
  const route = sdk.createAgreementApprovalRoute({
    portalOrigin: portal, gatewayEndpoint: gateway,
    resolveSession: async () => ({
      gatewayAccessToken: 'scoped',
      agreementCommunication: {
        async seal(message) {
          current = message
          return 'a.b.c.d.e'
        },
        async openVerifiedReply() {
          const [entry] = readDidCommCommunicationBatch(current)
          const [job] = entry.operations
          assert.equal(job.type, 'Agreement')
          const communicationId = entry.communication.id
          const reply = {inReplyTo: current.id, threadId: current.thid}
          const {operation} = job.meta.request
          jobs.push(operation)
          if (operation === 'list-agreement-invitations') {
            assert.equal(job.id, 'invitations')
            return {...reply, results: [{communicationId, page: {entries: [], canPublishInvitations: true}}]}
          }
          assert.equal(job.id, version)
          if (operation === 'prepare-agreement-offline' || operation === 'read-agreement-offline') {
            const annex = job.meta.format === 'proof-annex'
            const bytes = Buffer.from(annex ? '%PDF-1.4\nSigned verification annex' : packageText)
            const mediaType = annex ? 'application/pdf' : sdk.agreementOfflineMediaType
            if (operation === 'prepare-agreement-offline') {
              exportHandle = current.id
              exportExpires = Math.floor(Date.now() / 1000) + 60
            }
            const archive = {handle: exportHandle, manifestVersion: version, format: job.meta.format,
              ...(annex ? {paper: 'a4'} : {}), mediaType, totalBytes: bytes.length, contentId: cid(bytes),
              expiresAt: exportExpires, chunkBytes: 256 * 1024}
            const envelope = {...reply, results: [{communicationId, archive}]}
            if (operation === 'prepare-agreement-offline') return envelope
            assert.equal(job.meta.exportHandle, exportHandle)
            const {offset} = job.meta
            const chunk = bytes.subarray(offset, offset + archive.chunkBytes)
            const attachment = buildDidCommInlineBinaryAttachment({
              id: 'export', mediaType, bytes: corruptExport && offset > 0 ? Buffer.alloc(chunk.length, 1) : chunk,
            })
            return {...envelope, attachments: [attachment], body: {data: [{type: 'Communication', id: communicationId,
              meta: {artifactId: archive.contentId, representation: 'agreement-offline', offset, totalBytes: bytes.length},
              relationships: {attachments: {data: [{type: 'Attachment', id: attachment.id}]}}}]}}
          }
          if (operation === 'publish-agreement-invitations') {
            return {...reply, results: [{communicationId, receipt: {manifestVersion: version, status: 'published'}}]}
          }
          if (operation === 'prepare-agreement-signature') {
            const {original: _original, ...review} = draft
            return {...reply, results: [{communicationId, review: {...review, totalBytes: original.length}}]}
          }
          if (operation === 'read-agreement-signing-original') {
            const attachment = buildDidCommInlineBinaryAttachment({
              id: 'original', mediaType: 'application/octet-stream', bytes: originalReply,
            })
            return {...reply, results: [{communicationId, original: {manifestVersion: version, documentContentId: draft.documentContentId}}],
              body: {data: [{type: 'Communication', id: communicationId,
                meta: {artifactId: draft.documentContentId, representation: 'agreement-original', offset: 0, totalBytes: originalReply.length},
                relationships: {attachments: {data: [{type: 'Attachment', id: attachment.id}]}}}]}, attachments: [attachment]}
          }
          assert.equal(operation, 'submit-agreement-signature')
          assert.equal(job.meta.proof, proof)
          return {...reply, results: [{communicationId, receipt}]}
        },
      },
      async signReviewedAgreement(intent) {
        assert.deepEqual(Buffer.from(intent.payload), manifest)
        return proof
      },
    }),
    async fetch(url, init) {
      const target = new URL(url)
      assert.equal(target.origin, gateway)
      assert.equal(init.method, 'POST')
      assert.deepEqual(JSON.parse(init.body), {request: 'a.b.c.d.e'})
      if (target.pathname === path) return new Response(null, {status: 202})
      assert.equal(target.pathname, path + '/_result')
      return Response.json({response: 'e.d.c.b.a'})
    },
  })
  const url = portal + '/api/documents/agreements'
  const headers = {cookie: 'session=owner', 'sec-fetch-site': 'same-origin'}
  const inbox = await route(new Request(url + '?inbox=1', {headers}))
  assert.equal(inbox.status, 200)
  assert.deepEqual(await inbox.json(), {entries: [], canPublishInvitations: true})
  const publication = await route(new Request(url + '?action=publish-invitations', {method: 'POST',
    headers: {...headers, origin: portal, 'content-type': 'application/json'}, body: JSON.stringify({manifestVersion: version})}))
  assert.equal(publication.status, 200)
  assert.deepEqual(await publication.json(), {manifestVersion: version, status: 'published'})
  const review = await route(new Request(url + '?version=' + version, {headers}))
  assert.equal(review.status, 200)
  const {reviewBinding} = await review.json()
  const approve = () => route(new Request(url, {method: 'POST',
    headers: {...headers, origin: portal, 'content-type': 'application/json'},
    body: JSON.stringify({manifestVersion: version, reviewBinding})}))
  originalReply = Buffer.alloc(original.length, 1)
  assert.equal((await approve()).status, 502)
  originalReply = original
  assert.deepEqual(await (await approve()).json(), receipt)
  assert.equal(jobs.filter(operation => operation === 'submit-agreement-signature').length, 1)
  const download = (format = '') => route(new Request(url + '?version=' + version + '&offline=1' + format, {headers}))
  const pack = await download()
  assert.equal(pack.status, 200)
  assert.equal(pack.headers.get('content-type'), sdk.agreementOfflineMediaType)
  assert.equal(await pack.text(), packageText)
  const annex = await download('&format=proof-annex&paper=a4')
  assert.equal(annex.status, 200)
  assert.equal(annex.headers.get('content-type'), 'application/pdf')
  assert.match(await annex.text(), /^%PDF-/u)
  corruptExport = true
  assert.equal((await download()).status, 502)
})

test('an explicit review handoff can invoke only the current wallet with authoritative signing bytes', async () => {
  let returned = draft
  let returnedReceipt = receipt
  let currentWallet = true
  const requests = []
  let signings = 0
  const route = sdk.createAgreementApprovalRoute({
    portalOrigin: portal, gatewayEndpoint: gateway,
    resolveSession: async cookie => cookie === 'session=owner' ? {
      gatewayAccessToken: 'scoped',
      signReviewedAgreement: currentWallet ? async request => {
        signings++
        assert.equal(request.manifestVersion, version)
        assert.deepEqual(Buffer.from(request.payload), manifest)
        assert.equal(request.keyId, draft.keyId)
        return proof
      } : undefined,
    } : undefined,
    fetch: async (target, init) => {
      assert.equal(init.redirect, 'error')
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer scoped')
      const path = new URL(target).pathname
      requests.push(path)
      if (path.endsWith('/signing-request')) return Response.json(returned)
      assert.equal(path, '/v1/document-index/agreements/' + version + '/proofs')
      assert.deepEqual(JSON.parse(init.body), {proof})
      return Response.json(returnedReceipt)
    },
  })
  const headers = {cookie: 'session=owner', 'sec-fetch-site': 'same-origin'}
  const get = (query, extra = {}) => route(new Request(portal + '/api/documents/agreements?' + query,
    {headers: {...headers, ...extra}}))
  const approve = (changes = {}, origin = portal) => route(new Request(portal + '/api/documents/agreements', {
    method: 'POST', headers: {...headers, origin, 'content-type': 'application/json'},
    body: JSON.stringify({manifestVersion: version, reviewBinding: fingerprint, ...changes}),
  }))
  assert.equal((await get('version=' + version, {'sec-fetch-site': 'cross-site'})).status, 403)
  const review = await get('version=' + version)
  assert.equal(review.status, 200)
  assert.equal(review.headers.get('cache-control'), 'no-store')
  const {reviewBinding: fingerprint, ...summary} = await review.json()
  assert.equal(typeof fingerprint, 'string')
  assert.deepEqual(summary, {manifestVersion: version, documentContentId: draft.documentContentId, signing: 'ordered',
    walletAvailable: true})
  const file = await get('version=' + version + '&original=1')
  assert.match(file.headers.get('content-disposition'), /^attachment;/u)
  assert.deepEqual(Buffer.from(await file.arrayBuffer()), original)
  assert.equal((await approve({}, 'https://other.example')).status, 403)
  assert.equal((await approve({actor: 'caller-chosen'})).status, 400)
  returned = {...draft, payload: Buffer.from('Different countersignature binding').toString('base64')}
  assert.equal((await approve()).status, 409)
  returned = {...draft, original: Buffer.from('Different original').toString('base64')}
  assert.equal((await approve()).status, 502)
  assert.equal(signings, 0)
  returned = draft
  currentWallet = false
  assert.equal((await approve()).status, 403)
  assert.equal(signings, 0)
  currentWallet = true
  assert.deepEqual(await (await approve()).json(), receipt)
  returnedReceipt = {...receipt, status: 'complete'}
  assert.equal((await approve()).status, 502)
  assert.equal(signings, 2)
})

test('lists only safe addressed invitation summaries with a scoped continuation', async () => {
  const after = 'a'.repeat(64)
  const nextCursor = 'b'.repeat(64)
  const entry = {agreementReference: 'agreement:shipment-014', manifestVersion: version, signing: 'ordered',
    status: 'waiting', signedCount: 0, requiredCount: 2}
  let current = {entries: [{...entry, document: 'private', signer: 'private'}], nextCursor}
  const fetch = async (input, init) => {
    const target = new URL(input)
    assert.equal(target.pathname, '/v1/document-index/agreements/invitations')
    assert.equal(init.redirect, 'error')
    assert.equal(new Headers(init.headers).get('authorization'), 'Bearer scoped')
    assert.equal(target.searchParams.get('after'), after)
    return Response.json(current)
  }
  const route = sdk.createAgreementApprovalRoute({portalOrigin: portal, gatewayEndpoint: gateway,
    resolveSession: async () => ({gatewayAccessToken: 'scoped'}), fetch})
  const request = (query, site = 'same-origin') => route(new Request(
    portal + '/api/documents/agreements?' + query, {headers: {'sec-fetch-site': site, cookie: 'session=synthetic'}}))
  assert.equal((await request('inbox=1&after=' + after, 'cross-site')).status, 403)
  assert.equal((await request('inbox=1&after=' + after + '&participant=another')).status, 400)
  const valid = await request('inbox=1&after=' + after)
  assert.equal(valid.status, 200)
  assert.deepEqual(await valid.json(), {entries: [entry], nextCursor})
  const complete = {...entry, status: 'complete', signedCount: 2, canExportOffline: true}
  current = {entries: [complete], nextCursor}
  assert.deepEqual(await (await request('inbox=1&after=' + after)).json(), {entries: [complete], nextCursor})
  const printable = {...complete, canExportProofAnnex: true}
  current = {entries: [printable], nextCursor}
  assert.deepEqual(await (await request('inbox=1&after=' + after)).json(), {entries: [printable], nextCursor})
  current = {entries: [{...printable, canExportOffline: undefined}], nextCursor}
  assert.equal((await request('inbox=1&after=' + after)).status, 502)
  current = {entries: [], canPublishInvitations: true}
  assert.deepEqual(await (await request('inbox=1&after=' + after)).json(), {entries: [], canPublishInvitations: true})
  current = {entries: [], canPublishInvitations: 'true'}
  assert.equal((await request('inbox=1&after=' + after)).status, 502)
  current = {entries: [{...entry, canExportOffline: true}], nextCursor}
  assert.equal((await request('inbox=1&after=' + after)).status, 502)
  current = {entries: [{...entry, status: 'complete'}], nextCursor}
  assert.equal((await request('inbox=1&after=' + after)).status, 502)
})


test('streams the offline agreement with only the authorized source credential', async () => {
  const mediaType = 'application/vnd.antifraud.agreement-offline+json'
  const bytes = Buffer.from('{"profile":"offline-agreement-package-v1"}')
  const headers = {'content-type': mediaType, 'content-length': String(bytes.byteLength)}
  let response = () => new Response(bytes, {headers})
  let gatewayQuery
  const route = sdk.createAgreementApprovalRoute({
    portalOrigin: portal, gatewayEndpoint: gateway,
    resolveSession: async cookie => cookie === 'session=owner' ? {gatewayAccessToken: 'scoped'} : undefined,
    fetch: async (target, init) => {
      assert.equal(new URL(target).pathname, '/v1/document-index/agreements/' + version + '/offline-package')
      gatewayQuery = new URL(target).search
      assert.equal(init.redirect, 'error')
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer scoped')
      return response()
    },
  })
  const download = (query = '', site = 'same-origin') => route(new Request(
    portal + '/api/documents/agreements?offline=1&version=' + version + query,
    {headers: {'sec-fetch-site': site, cookie: 'session=owner'}}))
  assert.equal((await download('', 'cross-site')).status, 403)
  assert.equal((await download('&original=1')).status, 400)
  const result = await download()
  assert.equal(result.status, 200)
  assert.equal(result.headers.get('cache-control'), 'no-store')
  assert.equal(result.headers.get('content-disposition'), 'attachment; filename="agreement-offline.json"')
  assert.deepEqual(Buffer.from(await result.arrayBuffer()), bytes)
  assert.equal((await download('&format=proof-annex&format=proof-annex')).status, 400)
  assert.equal((await download('&format=proof-annex')).status, 502)
  const pdf = Buffer.from('%PDF-1.4 fixture')
  response = () => new Response(pdf, {headers: {'content-type': 'application/pdf', 'content-length': String(pdf.length)}})
  const annex = await download('&format=proof-annex')
  assert.equal(annex.status, 200)
  assert.equal(annex.headers.get('content-type'), 'application/pdf')
  assert.equal(annex.headers.get('content-disposition'), 'attachment; filename="agreement-signature-annex.pdf"')
  assert.deepEqual(Buffer.from(await annex.arrayBuffer()), pdf)
  assert.equal(gatewayQuery, '?format=proof-annex')
  for (const query of ['&paper=letter', '&format=proof-annex&paper=a3', '&format=proof-annex&paper=a4&paper=letter']) {
    assert.equal((await download(query)).status, 400)
  }
  const letter = await download('&format=proof-annex&paper=letter')
  assert.equal(letter.status, 200)
  assert.deepEqual(Buffer.from(await letter.arrayBuffer()), pdf)
  assert.equal(gatewayQuery, '?format=proof-annex&paper=letter')
  response = () => new Response(null, {status: 403})
  assert.equal((await download()).status, 403)
  response = () => new Response(bytes, {headers: {...headers, 'content-length': String(bytes.byteLength - 1)}})
  await assert.rejects((await download()).arrayBuffer(), /Invalid agreement attachment size/u)
  response = () => new Response(bytes, {headers: {...headers, 'content-type': 'text/html'}})
  assert.equal((await download()).status, 502)
})

test('publishes an approved agreement version through the authenticated same-origin BFF', async () => {
  let requests = 0
  const route = sdk.createAgreementApprovalRoute({
    portalOrigin: portal, gatewayEndpoint: gateway,
    resolveSession: async () => ({gatewayAccessToken: 'scoped'}),
    fetch: async (target, init) => {
      requests++
      assert.equal(new URL(target).pathname, '/v1/document-index/agreements/invitations')
      assert.equal(init.method, 'POST')
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer scoped')
      assert.deepEqual(JSON.parse(init.body), {manifestVersion: version})
      return Response.json({status: 'published', manifestVersion: version})
    },
  })
  const publish = (body, origin = portal) => route(new Request(portal + '/api/documents/agreements?action=publish-invitations', {
    method: 'POST', body: JSON.stringify(body),
    headers: {cookie: 'session=controller', origin, 'content-type': 'application/json'},
  }))
  assert.equal((await publish({manifestVersion: version}, 'https://other.example')).status, 403)
  assert.equal((await publish({manifestVersion: version, participants: ['caller-selected']})).status, 400)
  assert.equal(requests, 0)
  const result = await publish({manifestVersion: version})
  assert.equal(result.status, 200)
  assert.deepEqual(await result.json(), {status: 'published', manifestVersion: version})
  assert.equal(requests, 1)
})
