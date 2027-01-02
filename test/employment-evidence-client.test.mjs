// Flow contract:
// 1. A registered device requests one exact employment version and paper size.
// 2. Its bound Communication prepares the export, then reads the archive in order over encrypted POST.
// 3. The SDK correlates every result and checks the complete byte digest before returning.
// 4. A changed version, corrupted later chunk, expired archive or missing device binding returns no evidence.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildDidCommInlineBinaryAttachment, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {readDidCommCommunicationBatch} from 'antifraud-data-utils-ts/didcomm-contracts'
import * as sdk from '../dist/index.js'
const {AntifraudGatewayClient} = sdk

const chunkBytes = 256 * 1024
const bytes = Buffer.from(JSON.stringify({annex: 'X'.repeat(chunkBytes + 10)}))
const cid = input => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(input).digest())
const version = cid('employment')
const path = '/v1/didcomm/communications'

function device(tampering) {
  const requested = []
  let message
  let archive
  const options = {
    baseUrl: 'https://gateway.example',
    bearerCredential: async () => 'scoped',
    invoiceCommunication: {
      async seal(value) {message = value; return 'a.b.c.d.e'},
      async openVerifiedReply() {
        const [entry] = readDidCommCommunicationBatch(message)
        const [job] = entry.operations
        const communicationId = entry.communication.id
        assert.equal(job.type, 'EmploymentAttestation')
        assert.equal(job.id, version)
        assert.equal(job.meta.paper, 'letter')
        const {operation, method} = job.meta.request
        assert.deepEqual(Object.keys(job.meta).sort(), operation === 'prepare-employment-evidence'
          ? ['paper', 'request'] : ['exportHandle', 'offset', 'paper', 'request'])
        if (operation === 'prepare-employment-evidence') {
          assert.equal(method, 'POST')
          archive = {handle: message.id, version: tampering === 'version' ? cid('another') : version,
            paper: 'letter', mediaType: 'application/json', totalBytes: bytes.length, chunkBytes,
            expiresAt: Math.floor(Date.now() / 1000) + (tampering === 'expired' ? -1 : 60), contentId: cid(bytes)}
        }
        const reply = {inReplyTo: message.id, threadId: message.thid, results: [{communicationId, archive}]}
        if (operation === 'prepare-employment-evidence') return reply
        assert.equal(operation, 'read-employment-evidence')
        assert.equal(method, 'GET')
        assert.equal(job.meta.exportHandle, archive.handle)
        const {offset} = job.meta
        const selected = bytes.subarray(offset, offset + chunkBytes)
        const attachment = buildDidCommInlineBinaryAttachment({id: 'export', mediaType: 'application/json',
          bytes: tampering === 'bytes' && offset > 0 ? Buffer.alloc(selected.length) : selected})
        return {...reply, body: {data: [{type: 'Communication', id: communicationId,
          meta: {artifactId: archive.contentId, representation: 'employment-evidence', offset, totalBytes: bytes.length},
          relationships: {attachments: {data: [{type: 'Attachment', id: attachment.id}]}}}]}, attachments: [attachment]}
      },
    },
    async fetch(url, init) {
      const target = new URL(url)
      assert.equal(target.origin, 'https://gateway.example')
      assert.equal(init.method, 'POST')
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer scoped')
      assert.deepEqual(JSON.parse(init.body), {request: 'a.b.c.d.e'})
      requested.push(target.pathname)
      if (target.pathname === path) return new Response(null, {status: 202})
      assert.equal(target.pathname, path + '/_result')
      return Response.json({response: 'e.d.c.b.a'})
    },
  }
  return {client: new AntifraudGatewayClient(options), options, requested}
}

test('the registered SDK reads the exact multi-chunk employment evidence', async () => {
  const {client, requested} = device()
  const evidence = await client.readRegisteredEmploymentEvidence(version, 'letter')
  assert.deepEqual(Buffer.from(evidence.bytes), bytes)
  assert.equal(evidence.mediaType, 'application/json')
  assert.deepEqual(requested, Array.from({length: 3}, () => [path, path + '/_result']).flat())
})

test('the registered SDK refuses mismatched evidence and never falls back to a direct request', async () => {
  for (const kind of ['version', 'bytes', 'expired']) {
    const {client} = device(kind)
    await assert.rejects(client.readRegisteredEmploymentEvidence(version, 'letter'), /unavailable|digest|match/i)
  }
  const unregistered = new AntifraudGatewayClient({
    baseUrl: 'https://gateway.example', bearerCredential: async () => 'scoped',
    fetch: async () => assert.fail('A missing device binding cannot make a Gateway request.'),
  })
  await assert.rejects(unregistered.readRegisteredEmploymentEvidence(version, 'letter'), /registered|encrypted/i)
})

test('the Personal BFF exports only for a same-origin session with registered device custody', async () => {
  const {options, requested} = device()
  const portalOrigin = 'https://personal.example'
  const route = sdk.createEmploymentEvidenceRoute({
    portalOrigin, gatewayEndpoint: options.baseUrl, fetch: options.fetch,
    async resolveSession(cookie) {if (cookie === 'session=active') return {gatewayAccessToken: 'scoped'}},
    async resolveCommunication(cookie, token) {
      if (cookie === 'session=active' && token === 'scoped' && enrolled) return options.invoiceCommunication
    },
  })
  let enrolled = false
  function post({cookie = 'session=active', origin = portalOrigin, body = {version, paper: 'letter'}} = {}) {
    return route(new Request(portalOrigin + '/api/documents/employment', {method: 'POST',
      headers: {origin, cookie, 'content-type': 'application/json'}, body: JSON.stringify(body)}))
  }
  assert.equal((await post({origin: 'https://other.example'})).status, 403)
  assert.equal((await post({cookie: 'session=closed'})).status, 401)
  assert.equal((await post()).status, 503)
  enrolled = true
  assert.equal((await post({body: {version, paper: 'letter', holderKeyId: 'fake'}})).status, 400)
  assert.equal((await route(new Request(portalOrigin + '/api/documents/employment'))).status, 405)
  assert.deepEqual(requested, [])
  const delivered = await post()
  assert.equal(delivered.status, 200)
  assert.equal(delivered.headers.get('cache-control'), 'no-store')
  assert.match(delivered.headers.get('content-disposition'), /^attachment;/)
  assert.deepEqual(Buffer.from(await delivered.arrayBuffer()), bytes)
})
