// Flow contract: a same-origin holder session lists only safe education metadata. Registered listing uses a correlated sealed reply and denies withdrawn or missing custody. Downloads use only selected exact versions and bounded private attachments. The printable format accepts only a PDF and an optional supported paper size.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {mkdtemp, rm, writeFile} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import test from 'node:test'
import {buildDidCommInlineBinaryAttachment, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'
const portal = 'https://portal.example'
const gateway = 'https://gateway.example'
const version = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('synthetic course').digest())
const summary = {credentialVersion: version, qualificationReference: 'qualification:course', type: 'training', label: 'Animal care training'}
const media = 'application/vnd.antifraud.education-booklet+json'
const contents = '{"profile":"offline-education-booklet-v1"}'

test('loads the mounted session authority and requires registered custody for every configured operation', async t => {
  assert.equal(typeof sdk.createConfiguredEducationBookletHandler, 'function')
  const directory = await mkdtemp(join(tmpdir(), 'af-education-session-'))
  t.after(() => rm(directory, {recursive: true, force: true}))
  const file = join(directory, 'session.cjs')
  await writeFile(file, `
    exports.resolveDocumentSession = async cookie => cookie === 'auth=holder' ? {gatewayAccessToken: 'scoped'} : undefined
    exports.resolveInvoiceCommunication = async () => undefined
  `, {mode: 0o600})
  const env = {
    ANTIFRAUD_DOCUMENT_PORTAL_ORIGIN: portal, ANTIFRAUD_DOCUMENT_GATEWAY_ORIGIN: gateway,
    ANTIFRAUD_DOCUMENT_SESSION_MODULE: file, ANTIFRAUD_DOCUMENT_REGISTERED_EDUCATION_BOOKLETS: 'false',
  }
  const upstream = t.mock.method(globalThis, 'fetch', async () => new Response(null, {status: 404}))
  const handle = sdk.createConfiguredEducationBookletHandler(env)
  const list = cookie => handle(new Request(portal + '/api/documents/education-booklets', {
    headers: {cookie, 'sec-fetch-site': 'same-origin'},
  }))
  assert.equal((await list('auth=foreign')).status, 401)
  assert.equal((await list('auth=holder')).status, 503)
  for (const suffix of ['', '?format=proof-annex']) {
    const response = await handle(new Request(portal + '/api/documents/education-booklets' + suffix, {
      method: 'POST', headers: {cookie: 'auth=holder', origin: portal, 'content-type': 'application/json'},
      body: JSON.stringify({credentialVersions: [version]}),
    }))
    assert.equal(response.status, 503)
    assert.equal(response.headers.get('cache-control'), 'no-store')
  }
  assert.equal(upstream.mock.callCount(), 0)
})

test('reassembles the exact registered JSON export and refuses withdrawal without a partial download', async () => {
  const bytes = Buffer.from(JSON.stringify({profile: 'offline-education-booklet-v1', sample: 'a'.repeat(263000)}))
  const contentId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
  const path = '/v1/didcomm/communications'
  const chunkBytes = 256 * 1024
  let message, handle, withdrawn = false
  const offsets = []
  const route = sdk.createEducationBookletRoute({portalOrigin: portal, gatewayEndpoint: gateway,
    resolveSession: async () => ({gatewayAccessToken: 'holder-token'}),
    registeredPackage: true,
    resolveBookletCommunication: async () => ({
      async seal(request) {message = request; return 'header.key.iv.ciphertext.tag'},
      async openVerifiedReply() {
        const {offset} = message.attachments[0].data.json.data[0].meta
        const communicationId = message.body.data[0].id
        const archive = {handle, contentId, bookletVersion: version, totalBytes: bytes.length, chunkBytes,
          mediaType: media, expiresAt: expiry, credentialVersions: [version]}
        const result = {inReplyTo: message.id, threadId: message.thid, results: [{communicationId, archive}]}
        if (offset === undefined) return result
        const attachment = buildDidCommInlineBinaryAttachment({id: 'chunk', mediaType: media,
          bytes: bytes.subarray(offset, offset + chunkBytes)})
        return {...result, body: {data: [{type: 'Communication', id: communicationId, meta: {artifactId: contentId,
          offset, totalBytes: bytes.length, representation: 'education-booklet-package'},
        relationships: {attachments: {data: [{type: 'Attachment', id: attachment.id}]}}}]}, attachments: [attachment]}
      },
    }),
    fetch: async (input, init) => {
      assert.equal(init.method, 'POST')
      const operation = message.attachments[0].data.json.data[0]
      assert.equal(operation.type, 'EducationBooklet')
      assert.deepEqual(operation.meta.credentialVersions, [version])
      const {offset, request, exportHandle} = operation.meta
      if (new URL(input).pathname === path) {
        if (offset === undefined) {
          assert.deepEqual(request, {method: 'POST', operation: 'prepare-education-booklet-package'})
          handle = message.id
        } else {
          assert.deepEqual(request, {method: 'GET', operation: 'read-education-booklet-package'})
          assert.equal(exportHandle, handle)
          offsets.push(offset)
        }
        return new Response(null, {status: 202})
      }
      assert.equal(new URL(input).pathname, path + '/_result')
      return withdrawn && offset > 0 ? new Response(null, {status: 404})
        : Response.json({response: 'reply.key.iv.ciphertext.tag'})
    },
  })
  const expiry = Math.floor(Date.now() / 1000) + 60
  const download = () => route(new Request(portal + '/api/documents/education', {method: 'POST',
    headers: {origin: portal, cookie: 'auth=holder', 'content-type': 'application/json'},
    body: JSON.stringify({credentialVersions: [version]})}))
  const result = await download()
  assert.equal(result.status, 200)
  assert.deepEqual(Buffer.from(await result.arrayBuffer()), bytes)
  withdrawn = true
  const denied = await download()
  assert.equal(denied.status, 404)
  assert.equal(denied.headers.has('content-disposition'), false)
  assert.deepEqual(offsets, [0, chunkBytes, 0, chunkBytes])
})

test('downloads only the complete registered annex and never falls back on denied or changed chunks', async () => {
  const pdf = Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.alloc(32768, 65)])
  const id = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(pdf).digest())
  let message, mode = 'allowed'
  const path = '/v1/didcomm/communications'
  const offsets = []
  const route = sdk.createEducationBookletRoute({portalOrigin: portal, gatewayEndpoint: gateway,
    resolveSession: async () => ({gatewayAccessToken: 'holder-token'}),
    registeredAnnex: true,
    resolveBookletCommunication: async () => mode === 'missing' ? undefined : {
      async seal(request) {message = request; return 'header.key.iv.ciphertext.tag'},
      async openVerifiedReply() {
        const {offset, credentialVersions, paper} = message.attachments[0].data.json.data[0].meta
        const communicationId = message.body.data[0].id
        const attachment = buildDidCommInlineBinaryAttachment({id: 'annex-chunk', mediaType: 'application/pdf',
          bytes: pdf.subarray(offset, offset + 32768)})
        return {inReplyTo: message.id, threadId: message.thid,
          results: [{communicationId, annex: {annexContentId: id, mediaType: 'application/pdf', credentialVersions,
            paper: offset > 0 && mode === 'substituted' ? 'a4' : paper}}],
          body: {data: [{type: 'Communication', id: communicationId, meta: {artifactId: id, offset,
            totalBytes: pdf.length, representation: 'education-booklet-annex'},
          relationships: {attachments: {data: [{type: 'Attachment', id: attachment.id}]}}}]},
          attachments: [attachment]}
      },
    },
    fetch: async (input, init) => {
      assert.equal(init.method, 'POST')
      assert.equal(new URL(input).search, '')
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer holder-token')
      const operation = message.attachments[0].data.json.data[0]
      assert.equal(operation.type, 'EducationBooklet')
      assert.equal(operation.id, 'booklets')
      assert.deepEqual(operation.meta.request, {method: 'GET', operation: 'read-education-booklet-annex'})
      assert.deepEqual(operation.meta.credentialVersions, [version])
      assert.equal(operation.meta.paper, 'letter')
      if (new URL(input).pathname === path) {
        offsets.push(operation.meta.offset)
        return new Response(null, {status: 202})
      }
      assert.equal(new URL(input).pathname, path + '/_result')
      return operation.meta.offset > 0 && mode === 'withdrawn' ? new Response(null, {status: 404})
        : Response.json({response: 'reply.key.iv.ciphertext.tag'})
    },
  })
  const download = () => route(new Request(portal + '/api/documents/education?format=proof-annex&paper=letter',
    {method: 'POST', headers: {cookie: 'auth=holder', origin: portal, 'content-type': 'application/json'},
      body: JSON.stringify({credentialVersions: [version]})}))
  const response = await download()
  assert.equal(response.status, 200)
  assert.deepEqual(Buffer.from(await response.arrayBuffer()), pdf)
  assert.deepEqual(offsets, [0, 32768])
  mode = 'substituted'
  assert.equal((await download()).status, 502)
  mode = 'withdrawn'
  assert.equal((await download()).status, 404)
  mode = 'missing'
  assert.equal((await download()).status, 503)
  assert.deepEqual(offsets, [0, 32768, 0, 32768, 0, 32768])
})

test('lists through registered encrypted POST with a scoped cursor and no direct fallback', async () => {
  const cursor = 'a'.repeat(64)
  const path = '/v1/didcomm/communications'
  const requests = []
  let message
  let available = true
  let admitted = true
  let correlated = true
  const route = sdk.createEducationBookletRoute({
    portalOrigin: portal, gatewayEndpoint: gateway,
    resolveSession: async () => ({gatewayAccessToken: 'holder-token'}),
    resolveBookletCommunication: async cookie => {
      assert.equal(cookie, 'auth=holder')
      if (available) return {
        async seal(request) {message = request; return 'header.key.iv.ciphertext.tag'},
        async openVerifiedReply() {
          return {inReplyTo: message.id, threadId: correlated ? message.thid : 'another-thread',
            results: [{communicationId: message.body.data[0].id, page: {entries: [{...summary, holderReference: 'private'}]}}]}
        },
      }
    },
    fetch: async (input, init) => {
      const target = new URL(input)
      assert.equal(target.origin, gateway)
      assert.equal(target.search, '')
      assert.equal(init.method, 'POST')
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer holder-token')
      assert.deepEqual(JSON.parse(init.body), {request: 'header.key.iv.ciphertext.tag'})
      requests.push(target.pathname)
      if (target.pathname === path) return new Response(null, {status: 202})
      assert.equal(target.pathname, path + '/_result')
      return admitted ? Response.json({response: 'reply.key.iv.ciphertext.tag'}) : new Response(null, {status: 404})
    },
  })
  const get = () => route(new Request(portal + '/api/documents/education?after=' + cursor,
    {headers: {cookie: 'auth=holder', 'sec-fetch-site': 'same-origin'}}))
  assert.deepEqual(await (await get()).json(), {entries: [summary]})
  assert.deepEqual(message.attachments[0].data.json.data, [{type: 'EducationBooklet', id: 'booklets',
    meta: {request: {method: 'GET', operation: 'list-education-booklets'}, cursor}}])
  correlated = false
  assert.equal((await get()).status, 502)
  admitted = false
  assert.equal((await get()).status, 404)
  available = false
  assert.equal((await get()).status, 503)
  assert.deepEqual(requests, [path, path + '/_result', path, path + '/_result', path, path + '/_result'])
})

test('lists available versions and forwards a private attachment for an explicit selection', async () => {
  let requests = 0
  let outlet = media
  let outcome = 200
  const route = sdk.createEducationBookletRoute({
    portalOrigin: portal, gatewayEndpoint: gateway,
    resolveSession: async cookie => cookie === 'auth=holder' ? {gatewayAccessToken: 'scoped'} : undefined,
    fetch: async (url, init) => {
      requests++
      const target = new URL(url)
      assert.equal(target.origin + target.pathname, gateway + '/v1/document-index/education-booklets')
      assert.equal(init.redirect, 'error')
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer scoped')
      if (init.method === 'GET') {
        assert.equal(target.searchParams.get('after'), 'a'.repeat(64))
        return Response.json({entries: [{...summary, holderReference: 'private'}], nextCursor: 'b'.repeat(64)})
      }
      assert.deepEqual(JSON.parse(init.body), {credentialVersions: [version]})
      if (outcome !== 200) return new Response(null, {status: outcome})
      return new Response(contents, {headers: {'content-type': outlet, 'content-length': String(contents.length)}})
    },
  })
  const api = portal + '/api/documents/education'
  const get = (site = 'same-origin', query = 'after=' + 'a'.repeat(64)) => route(new Request(api + '?' + query,
    {headers: {cookie: 'auth=holder', 'sec-fetch-site': site}}))
  assert.equal((await get('cross-site')).status, 403)
  assert.equal((await get('same-origin', 'subject=other')).status, 400)
  const list = await get()
  assert.equal(list.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await list.json(), {entries: [summary], nextCursor: 'b'.repeat(64)})
  const post = (input = {credentialVersions: [version]}, origin = portal) => route(new Request(api, {
    method: 'POST', headers: {cookie: 'auth=holder', origin, 'content-type': 'application/json'}, body: JSON.stringify(input),
  }))
  assert.equal((await post({credentialVersions: [version], subjectReference: 'foreign'})).status, 400)
  assert.equal((await post({credentialVersions: [version, version]})).status, 400)
  assert.equal((await post(undefined, 'https://other.example')).status, 403)
  assert.equal(requests, 1)
  const download = await post()
  assert.equal(download.headers.get('content-disposition'), 'attachment; filename="education-booklet.json"')
  assert.equal(download.headers.get('cache-control'), 'no-store')
  assert.equal(await download.text(), contents)
  outlet = 'text/html'
  assert.equal((await post()).status, 502)
  outcome = 403
  assert.equal((await post()).status, 403)
})

test('forwards only authorized printable annex requests as bounded PDF downloads', async () => {
  let outlet = 'application/pdf'
  let requests = 0
  let gatewayQuery
  const pdf = '%PDF-1.4'
  const route = sdk.createEducationBookletRoute({
    portalOrigin: portal, gatewayEndpoint: gateway,
    resolveSession: async () => ({gatewayAccessToken: 'scoped'}),
    fetch: async (url, init) => {
      requests++
      assert.equal(new URL(url).pathname, '/v1/document-index/education-booklets')
      gatewayQuery = new URL(url).search
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer scoped')
      assert.deepEqual(JSON.parse(init.body), {credentialVersions: [version]})
      return new Response(pdf, {headers: {'content-type': outlet, 'content-length': String(pdf.length)}})
    },
  })
  const post = (query, origin = portal) => route(new Request(portal + '/api/documents/education?' + query, {
    method: 'POST', headers: {cookie: 'auth=holder', origin, 'content-type': 'application/json'},
    body: JSON.stringify({credentialVersions: [version]}),
  }))
  assert.equal((await post('format=proof-annex', 'https://other.example')).status, 403)
  assert.equal((await post('format=proof-annex&extra=1')).status, 400)
  for (const query of ['paper=letter', 'format=proof-annex&paper=a3', 'format=proof-annex&paper=a4&paper=letter']) {
    assert.equal((await post(query)).status, 400)
  }
  assert.equal(requests, 0)
  const reply = await post('format=proof-annex')
  assert.equal(reply.status, 200)
  assert.equal(reply.headers.get('content-type'), 'application/pdf')
  assert.equal(reply.headers.get('content-disposition'), 'attachment; filename="education-booklet-annex.pdf"')
  assert.equal(reply.headers.get('cache-control'), 'no-store')
  assert.equal(await reply.text(), pdf)
  assert.equal(gatewayQuery, '?format=proof-annex')
  assert.equal((await post('format=proof-annex&paper=letter')).status, 200)
  assert.equal(gatewayQuery, '?format=proof-annex&paper=letter')
  assert.equal((await post('paper=a4&format=proof-annex')).status, 200)
  assert.equal(gatewayQuery, '?format=proof-annex&paper=a4')
  outlet = media
  assert.equal((await post('format=proof-annex')).status, 502)
})
