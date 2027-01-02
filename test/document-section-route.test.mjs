// Flow contract: the same-origin portal preserves approved catalog labels, reports validated upload refusals, files and lists governed originals through the authenticated SDK, then releases only bytes matching the selected version. The session owns provider choices and the browser cannot supply organization authority.
// Registered original downloads reassemble correlated DIDComm attachments and withhold every byte on later denial or digest mismatch.
// Registered uploads bind the original attachment, retain the existing portal size bound and require a correlated receipt.
// Registered link filing pins the provider preview and sends only encrypted Communications to the Gateway.
// A mounted portal requires registered custody for every request, without an environment switch or a direct Gateway fallback.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {mkdtemp, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'
import {createDocumentSectionPortalClient} from '../dist/document-section-browser.js'

const portal = 'https://portal.example'
const gateway = 'https://gateway.example'
const root = '/v1/document-index/sections'
const api = portal + '/api/documents/sections'
const pdf = Buffer.from('%PDF-1.4\nAn original agreement\n%%EOF\n')
const artifactId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(pdf).digest())
const documentReference = 'agreement:example'
const entryId = createHash('sha256').update(JSON.stringify([documentReference, artifactId])).digest('hex')
const classification = 'https://schema.org/DigitalDocument'
const entry = {entryId, artifactId, documentReference, classification, origin: 'uploaded', mediaType: 'application/pdf',
  indexedAt: '2026-12-26T20:00:00.000Z'}

test('mounted document sections deny missing and withdrawn custody without contacting the Gateway', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'af-section-session-'))
  const missing = join(directory, 'missing.cjs')
  const withdrawn = join(directory, 'withdrawn.cjs')
  const session = "exports.resolveDocumentSession = async () => ({gatewayAccessToken: 'scoped'})"
  await writeFile(missing, session)
  await writeFile(withdrawn, session + '\nexports.resolveSectionCommunication = async () => undefined')
  const settings = {
    ANTIFRAUD_DOCUMENT_PORTAL_ORIGIN: portal, ANTIFRAUD_DOCUMENT_GATEWAY_ORIGIN: gateway,
    ANTIFRAUD_DOCUMENT_REGISTERED_SECTION_READS: 'false', ANTIFRAUD_DOCUMENT_SESSION_MODULE: missing,
  }
  const keys = Object.keys(settings)
  const previous = new Map(keys.map(key => [key, process.env[key]]))
  t.after(async () => {
    for (const [key, value] of previous) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
    await rm(directory, {recursive: true, force: true})
  })
  Object.assign(process.env, settings)
  const upstream = t.mock.method(globalThis, 'fetch', async () => new Response(null, {status: 404}))
  for (const file of [missing, withdrawn]) {
    process.env.ANTIFRAUD_DOCUMENT_SESSION_MODULE = file
    const response = await sdk.serveConfiguredDocumentSections(new Request(api,
      {headers: {cookie: 'session=holder', 'sec-fetch-site': 'same-origin'}}))
    assert.equal(response.status, 503)
    assert.equal(response.headers.get('cache-control'), 'no-store')
  }
  assert.equal(upstream.mock.callCount(), 0)
})

test('files the exact browser upload by encrypted POST and verifies the receipt', async () => {
  const large = Buffer.concat([pdf, Buffer.alloc(700 * 1024 - pdf.length, 32)])
  const version = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(large).digest())
  const uploaded = {...entry, artifactId: version,
    entryId: createHash('sha256').update(JSON.stringify([documentReference, version])).digest('hex')}
  const envelope = 'header.key.iv.' + 'x'.repeat(1600000) + '.tag'
  const paths = []
  let message
  let wrongVersion = false
  const handler = sdk.createDocumentSectionRoute({
    portalOrigin: portal, gatewayEndpoint: gateway,
    resolveSession: async () => ({gatewayAccessToken: 'holder-token'}),
    resolveSectionCommunication: async () => ({
      async seal(request) {message = request; return envelope},
      async openVerifiedReply() {
        return {inReplyTo: message.id, threadId: message.thid, results: [{
          communicationId: message.body.data[0].id, entry: wrongVersion ? entry : uploaded,
        }]}
      },
    }),
    fetch: async (url, init) => {
      assert.equal(init.method, 'POST')
      assert.equal(JSON.parse(init.body).request, envelope)
      const path = new URL(url).pathname
      paths.push(path)
      return path.endsWith('/_result') ? Response.json({response: 'reply.key.iv.ciphertext.tag'})
        : new Response(null, {status: 202})
    },
  })
  const send = () => handler(new Request(api + '?section=agreements', {
    method: 'POST', headers: {cookie: 'session=holder', origin: portal, 'content-type': 'application/pdf', 'x-document-filename': 'Original.pdf',
      'x-document-classification': classification, 'x-document-reference': documentReference},
    body: large,
  }))
  const response = await send()
  assert.equal(response.status, 201)
  assert.deepEqual(await response.json(), {entry: uploaded})
  const [operation, file] = message.attachments
  assert.deepEqual(operation.data.json.data[0].meta.request, {method: 'POST', operation: 'upload-document-section'})
  assert.equal(operation.data.json.data[0].meta.document.documents[0].attachment.contentId, version)
  assert.equal(operation.data.json.data[0].meta.fileName, 'Original.pdf')
  assert.deepEqual(message.body.data[0].relationships.attachments.data, [{type: 'Attachment', id: file.id}])
  assert.deepEqual(Buffer.from(file.data.base64, 'base64url'), large)
  wrongVersion = true
  assert.equal((await send()).status, 502)
  const path = '/v1/didcomm/communications'
  assert.deepEqual(paths, [path, path + '/_result', path, path + '/_result'])
})

test('files the exact authorized provider link through registered POST without a fallback', async () => {
  const requests = []
  const command = {documentReference, classification, providerReference: 'provider:one', providerDocumentReference: 'file:one'}
  const path = '/v1/didcomm/communications'
  let message
  const handler = sdk.createDocumentSectionRoute({
    portalOrigin: portal, gatewayEndpoint: gateway,
    resolveSession: async () => ({gatewayAccessToken: 'holder-token',
      documentProviders: [{reference: 'provider:one', label: 'Approved provider'}]}),
    resolveSectionCommunication: async () => ({
      async seal(request) {message = request; return 'header.key.iv.ciphertext.tag'},
      async openVerifiedReply() {
        const [operation] = message.attachments[0].data.json.data
        const communicationId = message.body.data[0].id
        const result = operation.meta.request.method === 'GET' ? {preview: {artifactId, mediaType: entry.mediaType}}
          : {entry: {...entry, origin: 'linked'}}
        return {inReplyTo: message.id, threadId: message.thid, results: [{communicationId, ...result}]}
      },
    }),
    fetch: async (input, init) => {
      assert.equal(init.method, 'POST')
      const url = new URL(input)
      assert.equal(url.search, '')
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer holder-token')
      assert.deepEqual(JSON.parse(init.body), {request: 'header.key.iv.ciphertext.tag'})
      if (url.pathname === path) {
        requests.push(message.attachments[0].data.json.data[0])
        return new Response(null, {status: 202})
      }
      assert.equal(url.pathname, path + '/_result')
      return Response.json({response: 'reply.key.iv.ciphertext.tag'})
    },
  })
  const post = value => handler(new Request(api + '?section=agreements', {
    method: 'POST', headers: {'content-type': 'application/json', cookie: 'session=holder', origin: portal},
    body: JSON.stringify(value),
  }))
  assert.equal((await post({...command, providerReference: 'provider:foreign'})).status, 403)
  const registered = await post(command)
  assert.equal(registered.status, 201)
  assert.deepEqual(await registered.json(), {entry: {...entry, origin: 'linked'}})
  assert.deepEqual(requests, [
    {type: 'DocumentSection', id: 'agreements',
      meta: {...command, request: {method: 'GET', operation: 'preview-document-section-link'}}},
    {type: 'DocumentSection', id: 'agreements',
      meta: {...command, artifactId, request: {method: 'POST', operation: 'register-document-section-link'}}},
  ])
})

test('a registered section BFF uses only encrypted POST for reads and refuses missing or withdrawn custody', async () => {
  const cursor = 'a'.repeat(64)
  const catalog = [{id: 'agreements', classifications: [{id: classification, mediaTypes: ['application/pdf']}], read: true, write: false}]
  const path = '/v1/didcomm/communications'
  const requests = []
  let message
  let admitted = true
  let custodyAvailable = true
  let currentReply = true
  const handler = sdk.createDocumentSectionRoute({
    portalOrigin: portal, gatewayEndpoint: gateway,
    resolveSession: async () => ({gatewayAccessToken: 'holder-token'}),
    resolveSectionCommunication: async cookie => {
      assert.equal(cookie, 'session=holder')
      if (custodyAvailable) return {
        async seal(request) {message = request; return 'header.key.iv.ciphertext.tag'},
        async openVerifiedReply() {
          const operation = message.attachments[0].data.json.data[0]
          const communicationId = message.body.data[0].id
          const result = operation.id === 'catalog' ? {sections: catalog} : {page: {entries: [entry], nextCursor: cursor}}
          return {inReplyTo: message.id, threadId: currentReply ? message.thid : 'unrelated', results: [{communicationId, ...result}]}
        },
      }
    },
    fetch: async (input, init) => {
      const target = new URL(input)
      assert.equal(target.origin, gateway)
      assert.equal(target.search, '')
      assert.equal(init.method, 'POST')
      assert.equal(init.redirect, 'error')
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer holder-token')
      assert.deepEqual(JSON.parse(init.body), {request: 'header.key.iv.ciphertext.tag'})
      requests.push(target.pathname)
      if (target.pathname === path) return new Response(null, {status: 202})
      assert.equal(target.pathname, path + '/_result')
      return admitted ? Response.json({response: 'reply.key.iv.ciphertext.tag'}) : Response.json({}, {status: 404})
    },
  })
  const get = (query = '') => handler(new Request(api + query, {headers: {
    cookie: 'session=holder', 'sec-fetch-site': 'same-origin',
  }}))
  assert.deepEqual((await (await get()).json()).sections, catalog)
  assert.deepEqual(message.attachments[0].data.json.data, [{type: 'DocumentSection', id: 'catalog',
    meta: {request: {method: 'GET', operation: 'read-document-section-catalog'}}}])
  assert.equal(message.body.data[0].relationships.operationDocument.data.id, message.attachments[0].id)
  const query = '?section=agreements&cursor=' + cursor
  assert.deepEqual(await (await get(query)).json(), {entries: [entry], nextCursor: cursor})
  assert.deepEqual(message.attachments[0].data.json.data, [{type: 'DocumentSection', id: 'agreements',
    meta: {request: {method: 'GET', operation: 'list-document-section'}, cursor}}])
  currentReply = false
  assert.equal((await get()).status, 502)
  admitted = false
  assert.equal((await get(query)).status, 404)
  custodyAvailable = false
  assert.equal((await get()).status, 503)
  const download = '?section=agreements&entry=' + entryId + '&version=' + artifactId
  assert.equal((await get(download)).status, 503)
  assert.equal((await handler(new Request(api + '?section=agreements', {method: 'POST',
    headers: {cookie: 'session=holder', origin: portal},
  }))).status, 503)
  assert.deepEqual(requests, Array.from({length: 4}, () => [path, path + '/_result']).flat())
})

test('only releases the complete exact section original after reading encrypted attachments', async () => {
  const original = Buffer.concat([pdf, Buffer.alloc(40000, 42)])
  const selectedId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(original).digest())
  const selectedEntry = createHash('sha256').update(JSON.stringify([documentReference, selectedId])).digest('hex')
  const path = '/v1/didcomm/communications'
  const offsets = []
  let message
  let revokeLater = false
  let corruptLater = false
  const handler = sdk.createDocumentSectionRoute({
    portalOrigin: portal, gatewayEndpoint: gateway, resolveSession: async () => ({gatewayAccessToken: 'section-reader'}),
    resolveSectionCommunication: async () => ({
      async seal(request) {message = request; return 'header.key.iv.ciphertext.tag'},
      async openVerifiedReply() {
        const communicationId = message.body.data[0].id
        const {meta: {offset}} = message.attachments[0].data.json.data[0]
        const bytes = Buffer.from(original.subarray(offset, offset + 32768))
        if (corruptLater && offset) bytes[0] ^= 1
        return {inReplyTo: message.id, threadId: message.thid,
          results: [{communicationId, original: {section: 'agreements', entryId: selectedEntry, artifactId: selectedId,
            mediaType: 'application/pdf', fileName: 'Agreement.pdf'}}],
          body: {data: [{type: 'Communication', id: communicationId,
            meta: {artifactId: selectedId, representation: 'section-original', offset, totalBytes: original.length},
            relationships: {attachments: {data: [{type: 'Attachment', id: 'chunk'}]}}}]},
          attachments: [{id: 'chunk', media_type: 'application/pdf', byte_count: bytes.length,
            data: {base64: bytes.toString('base64url')}}],
        }
      },
    }),
    fetch: async (input, init) => {
      const url = new URL(input)
      assert.equal(init.method, 'POST')
      assert.equal(url.search, '')
      const [operation] = message.attachments[0].data.json.data
      const {offset} = operation.meta
      assert.deepEqual(operation, {type: 'DocumentSection', id: 'agreements', meta: {
        request: {method: 'GET', operation: 'read-document-section-original'}, offset, entryId: selectedEntry, artifactId: selectedId,
      }})
      if (url.pathname === path) {
        offsets.push(offset)
        return new Response(null, {status: 202})
      }
      assert.equal(url.pathname, path + '/_result')
      return revokeLater && offset ? Response.json({}, {status: 404}) : Response.json({response: 'reply.key.iv.ciphertext.tag'})
    },
  })
  const get = () => handler(new Request(api + '?section=agreements&entry=' + selectedEntry + '&version=' + selectedId,
    {headers: {cookie: 'session=holder', 'sec-fetch-site': 'same-origin'}}))
  const opened = await get()
  assert.equal(opened.status, 200)
  assert.equal(opened.headers.get('content-disposition'), 'attachment; filename="Agreement.pdf"')
  assert.deepEqual(Buffer.from(await opened.arrayBuffer()), original)
  assert.deepEqual(offsets, [0, 32768])
  revokeLater = true
  const denied = await get()
  assert.equal(denied.status, 404)
  assert.equal(denied.headers.has('content-disposition'), false)
  revokeLater = false
  corruptLater = true
  const changed = await get()
  assert.equal(changed.status, 502)
  assert.equal(changed.headers.has('content-disposition'), false)
})

test('serves the catalog, an exact upload and link, and a digest-verified private download', async () => {
  let calls = 0
  let replaced = false
  let uploadFailure
  const handler = sdk.createDocumentSectionRoute({
    portalOrigin: portal, gatewayEndpoint: gateway,
    resolveSession: async cookie => cookie === 'session=holder'
      ? {gatewayAccessToken: 'holder-token', documentProviders: [{reference: 'provider:one', label: 'Approved provider'}]} : undefined,
    fetch: async (input, init) => {
      calls++
      const url = new URL(input)
      assert.equal(url.origin, gateway)
      assert.equal(init.redirect, 'error')
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer holder-token')
      if (url.pathname === root) return Response.json({sections: [
        {id: 'agreements', label: 'Signed agreements', classifications: [{id: classification, label: 'Signed business record', mediaTypes: ['application/pdf']}], read: true, write: true, tenant: 'private'},
      ]})
      if (url.pathname === root + '/agreements/uploads') {
        const {attachment, document} = JSON.parse(init.body)
        assert.deepEqual(Buffer.from(attachment.data.base64, 'base64url'), pdf)
        assert.equal(document.documents[0].id, documentReference)
        assert.equal(document.documents[0].additionalType, classification)
        if (uploadFailure) return Response.json({error: 'Private scanner diagnostic'}, uploadFailure)
        return Response.json({...entry, privateValue: 'private'}, {status: 201})
      }
      if (url.pathname === root + '/agreements/links') {
        assert.deepEqual(JSON.parse(init.body), {providerReference: 'provider:one', providerDocumentReference: 'file:one',
          classification, documentReference})
        return Response.json({...entry, origin: 'linked'}, {status: 201})
      }
      if (url.pathname === root + '/agreements') {
        assert.equal(url.searchParams.get('cursor'), 'a'.repeat(64))
        return Response.json({entries: [entry]})
      }
      assert.equal(url.pathname, root + '/agreements/' + entryId + '/file')
      const original = replaced ? Buffer.alloc(pdf.length, 42) : pdf
      return new Response(original, {headers: {'content-type': 'application/pdf', 'content-length': String(original.length),
        'content-disposition': 'attachment; filename="agreement.pdf"'}})
    },
  })
  const get = (query = '', headers = {}) => handler(new Request(api + query, {headers: {
    cookie: 'session=holder', 'sec-fetch-site': 'same-origin', ...headers,
  }}))
  const post = (body, headers = {}, query = '?section=agreements') => handler(new Request(api + query, {
    method: 'POST', headers: {cookie: 'session=holder', origin: portal, ...headers}, body,
  }))
  assert.equal((await get('', {'sec-fetch-site': 'cross-site'})).status, 403)
  assert.equal((await get('', {cookie: ''})).status, 401)
  assert.equal((await get('?section=agreements&tenant=outside')).status, 400)
  const link = {classification, documentReference, providerReference: 'provider:one', providerDocumentReference: 'file:one'}
  const json = {'content-type': 'application/json'}
  assert.equal((await post(JSON.stringify({...link, actor: 'outside'}), json)).status, 400)
  assert.equal((await post(JSON.stringify({...link, providerReference: 'provider:foreign'}), json)).status, 403)
  assert.equal(calls, 0)
  const catalog = await (await get()).json()
  assert.deepEqual(catalog.providers, [{reference: 'provider:one', label: 'Approved provider'}])
  assert.equal('tenant' in catalog.sections[0], false)
  assert.equal(catalog.sections[0].label, 'Signed agreements')
  assert.equal(catalog.sections[0].classifications[0].label, 'Signed business record')
  const headers = {'content-type': 'application/pdf', 'x-document-reference': documentReference,
    'x-document-classification': classification}
  const uploaded = await post(pdf, headers)
  assert.equal(uploaded.status, 201)
  assert.deepEqual(await uploaded.json(), {entry})
  assert.equal((await post('Not a PDF', headers)).status, 415)
  uploadFailure = {status: 422, headers: {'x-antifraud-upload-reason': 'file-rejected'}}
  const rejected = await post(pdf, headers)
  assert.equal(rejected.status, 422)
  assert.equal(rejected.headers.get('x-antifraud-upload-reason'), 'file-rejected')
  assert.deepEqual(await rejected.json(), {error: 'This file did not pass the safety check.'})
  uploadFailure = undefined

  const savedLink = await post(JSON.stringify(link), json)
  assert.equal(savedLink.status, 201)
  assert.equal((await savedLink.json()).entry.origin, 'linked')
  assert.deepEqual(await (await get('?section=agreements&cursor=' + 'a'.repeat(64))).json(), {entries: [entry]})
  const download = '?section=agreements&entry=' + entryId + '&version=' + artifactId
  const recovered = await get(download)
  assert.equal(recovered.status, 200)
  assert.equal(recovered.headers.get('cache-control'), 'no-store')
  assert.equal(recovered.headers.get('content-disposition'), 'attachment; filename="agreement.pdf"')
  assert.deepEqual(Buffer.from(await recovered.arrayBuffer()), pdf)
  replaced = true
  assert.equal((await get(download)).status, 502)
})

test('browser upload surfaces a recognized refusal without trusting a remote error body', async () => {
  const file = new File([pdf], 'safe.pdf', {type: 'application/pdf'})
  const selection = {documentReference, classification}
  const makeClient = status => createDocumentSectionPortalClient(async (_url, init) => {
    assert.equal(init.method, 'POST')
    return Response.json({error: 'Private scanner diagnostic'}, {status, headers: {'x-antifraud-upload-reason': 'quota-limit'}})
  }, '/api/documents/sections')
  await assert.rejects(makeClient(409).upload('agreements', selection, file), {
    name: 'DocumentUploadAdmissionError', message: 'Your document storage limit has been reached.',
  })
  await assert.rejects(makeClient(422).upload('agreements', selection, file), /could not complete/)
})
