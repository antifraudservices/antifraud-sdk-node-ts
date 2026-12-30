// Flow contract: a registered invoice client prepares one exact-version Communication and reuses
// its sealed bytes for retries and reply retrieval. Discover the current proof over the same transport. Accept only the checked reply for the same
// message, thread, Communication and invoice. A trusted BFF retrieves the complete PDF through
// encrypted chunks, withholds partial bytes, and never uses a Gateway file GET. A delegated BFF
// selects the live grant rather than borrowing the index holder session. An index page requires the same current portal session before and after the exchange. An exact indexed file can be downloaded independently of issuer proof only after all encrypted chunks match its content identifier. A portal issues, lists and revokes only an exact scoped invoice grant over registered POST. A printable annex is returned only after every encrypted chunk matches the requested version, paper and complete-file digest.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'
const {AntifraudGatewayClient, createVerifiedInvoicePdfRoute} = sdk

const id = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
const bytes = Buffer.from('%PDF-1.4\n' + 'synthetic invoice '.repeat(1900) + '\n%%EOF')
const artifactId = id(bytes)
const manifestVersion = id('verified manifest')
const ublArtifactId = id('invoice XML')
const baseUrl = 'https://gateway.example.invalid'
const submitPath = '/v1/didcomm/communications'
const replyPath = submitPath + '/_result'
const receipt = {status: 'verified', artifactId, manifestVersion, verifiedOriginals: 2, fulfillmentOriginals: 0, invoiceReference: 'invoice:1', issuerReference: 'org:clinic',
  invoiceOriginals: {pdfArtifactId: artifactId, ublArtifactId}}
const expected = {manifestVersion, invoiceReference: receipt.invoiceReference, issuerReference: receipt.issuerReference,
  pdfArtifactId: artifactId, ublArtifactId}

function fixture(archiveChunkBytes = 32 * 1024) {
  let request
  let changes = {}
  let revoked = false
  let corruptChunk = false
  let denyOffset
  let sealCount = 0
  const requests = []
  let archive
  const packageBytes = archiveChunkBytes > 32 * 1024
    ? Buffer.concat([bytes, Buffer.alloc(archiveChunkBytes, 65)]) : bytes
  const invoiceCommunication = {
    async seal(message) {
      sealCount++
      request = message
      return 'header.key.iv.ciphertext.tag'
    },
    async openVerifiedReply(ciphertext) {
      assert.equal(ciphertext, 'reply.key.iv.ciphertext.tag')
      const communicationId = request.body.data[0].id
      const {meta} = request.attachments[0].data.json.data[0]
      const prepareArchive = meta.request.operation === 'prepare-indexed-invoice-offline-package'
      const readArchive = meta.request.operation === 'read-indexed-invoice-offline-package'
      const archiveMediaType = 'application/vnd.antifraud.offline-invoice+json'
      if (prepareArchive) archive = {handle: request.id, artifactId, manifestVersion, contentId: id(packageBytes),
        totalBytes: packageBytes.length, expiresAt: Math.floor(Date.now() / 1000) + 60, mediaType: archiveMediaType,
        ...(archiveChunkBytes > 32 * 1024 ? {chunkBytes: archiveChunkBytes} : {})}
      if (readArchive) {
        assert.equal(meta.exportHandle, archive.handle)
        assert.equal(meta.manifestVersion, manifestVersion)
      }
      const annex = meta.request.operation === 'read-indexed-invoice-annex'
      const annexContentId = corruptChunk && meta.offset > 0 ? id('different complete annex') : artifactId
      const indexed = meta.request.operation === 'read-indexed-invoice-original'
      const result = {inReplyTo: request.id, threadId: request.thid, results: [
        prepareArchive || readArchive ? {communicationId, archive} : annex ? {communicationId, annex: {artifactId, annexContentId, manifestVersion, mediaType: 'application/pdf', paper: 'letter'}}
          : indexed ? {communicationId, original: {artifactId, mediaType: 'application/pdf'}} : {communicationId, receipt},
      ], ...changes}
      if (!readArchive && !annex && !indexed && !['read-invoice-chunk', 'read-disclosed-invoice-chunk'].includes(meta.request.operation)) return result
      const original = readArchive ? packageBytes : bytes
      const limit = readArchive ? archiveChunkBytes : 32 * 1024
      const chunk = Buffer.from(original.subarray(meta.offset, meta.offset + limit))
      if (corruptChunk && meta.offset > 0) chunk[0] ^= 1
      return {...result, body: {data: [{type: 'Communication', id: communicationId,
        meta: {artifactId: readArchive ? archive.contentId : annex ? annexContentId : artifactId, representation: readArchive ? 'invoice-offline-package' : annex ? 'invoice-proof-annex' : indexed ? 'indexed-invoice-original' : 'invoice-pdf', offset: meta.offset, totalBytes: original.length},
        relationships: {attachments: {data: [{type: 'Attachment', id: 'chunk'}]}}}]},
      attachments: [{id: 'chunk', media_type: readArchive ? archiveMediaType : 'application/pdf', byte_count: chunk.length,
        data: {base64: chunk.toString('base64url')}}]}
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
    assert.ok(!target.pathname.endsWith('/file'), 'Registered reads cannot use the direct file route.')
    assert.equal(options.method, 'POST')
    assert.deepEqual(JSON.parse(options.body), {request: 'header.key.iv.ciphertext.tag'})
    if (target.pathname === submitPath) return new Response(null, {status: 202})
    assert.equal(target.pathname, replyPath)
    const offset = request.attachments[0].data.json.data[0].meta.offset
    return (revoked || (offset !== undefined && offset === denyOffset)) ? Response.json({}, {status: 404}) : Response.json({response: 'reply.key.iv.ciphertext.tag'})
  }
  const options = {baseUrl, bearerCredential: async () => 'buyer-session', invoiceCommunication, fetch}
  return {options, requests, get sealed() {return request}, get sealCount() {return sealCount},
    changeReply(value) {changes = value}, revoke() {revoked = true},
    denyAfter(value) {denyOffset = value}, damageFinalChunk() {corruptChunk = true}}
}

test('keeps the exact envelope for retries and binds a verified reply to the prepared Communication', async () => {
  const source = fixture()
  const client = new AntifraudGatewayClient(source.options)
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

test('discovers the current proof over registered encrypted POST when the exact version is unknown', async () => {
  const source = fixture()
  const client = new AntifraudGatewayClient(source.options)
  assert.deepEqual(await client.readVerifiedIndexedInvoiceRepresentations(artifactId), expected)
  assert.deepEqual(source.sealed.attachments[0].data.json.data, [{type: 'DigitalDocument', id: artifactId,
    meta: {request: {method: 'GET', operation: 'verify-invoice'}}}])
  assert.deepEqual(source.requests.map(({path, method}) => [method, path]), [['POST', submitPath], ['POST', replyPath]])
  assert.equal(source.sealCount, 1)
  source.revoke()
  await assert.rejects(client.readVerifiedIndexedInvoiceRepresentations(artifactId), {status: 404})
})

test('returns a minimal proof and pinned original to the portal using only the registered transport', async () => {
  const source = fixture()
  let active = true
  const session = {gatewayAccessToken: 'buyer-session'}
  const query = params => sdk.serveRegisteredIndexedInvoiceRead(new URLSearchParams(params), {
    gatewayEndpoint: baseUrl, session, refreshSession: async () => active ? session : undefined,
    resolveInvoiceCommunication: async () => source.options.invoiceCommunication, fetch: source.options.fetch,
  })
  const checkoutReceiptArtifactId = id('checkout receipt')
  source.changeReply({results: [{receipt: {...receipt, checkoutReceiptArtifactId}, get communicationId() {return source.sealed.body.data[0].id}}]})
  const proof = await query({verifyFor: artifactId})
  assert.equal(proof.status, 200)
  assert.deepEqual(await proof.json(), {status: 'verified', artifactId, manifestVersion, invoiceReference: receipt.invoiceReference,
    issuerReference: receipt.issuerReference, verifiedOriginals: 2, fulfillmentOriginals: 0, checkoutReceiptAvailable: true,
    verifiedOriginalAvailable: true})
  source.changeReply({})
  const file = await query({verifiedOriginalFor: artifactId, version: manifestVersion})
  assert.equal(file.status, 200)
  assert.deepEqual(Buffer.from(await file.arrayBuffer()), bytes)
  assert.equal(file.headers.get('content-disposition'), 'attachment; filename="invoice.pdf"')
  assert.equal((await query({verifiedOriginalFor: artifactId, version: id('stale')})).status, 404)
  active = false
  assert.equal((await query({verifyFor: artifactId})).status, 404)
  assert.ok(source.requests.every(({method}) => method === 'POST'))
})

test('returns a registered invoice page only while the portal session remains current', async () => {
  const source = fixture()
  const session = {gatewayAccessToken: 'buyer-session'}
  const entries = [{artifactId, classification: 'https://schema.org/Invoice', origin: 'linked',
    mediaType: 'application/pdf', indexedAt: '2026-12-29T00:00:00.000Z'}]
  const page = {entries, nextCursor: 'next-page'}
  source.changeReply({results: [{page, get communicationId() {return source.sealed.body.data[0].id}}]})
  let active = true
  let withdrawOnReply = false
  const config = {gatewayEndpoint: baseUrl, session, refreshSession: async () => active ? session : undefined,
    resolveInvoiceCommunication: async () => ({
      ...source.options.invoiceCommunication,
      async openVerifiedReply(ciphertext) {
        if (withdrawOnReply) active = false
        return source.options.invoiceCommunication.openVerifiedReply(ciphertext)
      },
    }), fetch: source.options.fetch}
  const read = query => sdk.serveRegisteredIndexedInvoiceRead(new URLSearchParams(query), config)
  assert.equal((await read('cursor=1&cursor=2')).status, 400)
  assert.equal(source.requests.length, 0)
  const response = await read('cursor=prior-page')
  assert.equal(response.status, 200)
  assert.equal(response.headers.get('cache-control'), 'private, no-store')
  assert.deepEqual(await response.json(), page)
  withdrawOnReply = true
  const denied = await read('')
  assert.equal(denied.status, 404)
  assert.doesNotMatch(await denied.text(), /next-page/u)
  assert.deepEqual(source.requests.map(({method, path}) => [method, path]),
    [['POST', submitPath], ['POST', replyPath], ['POST', submitPath], ['POST', replyPath]])
})

test('keeps the browser PDF route and assembles the full original from encrypted Communications', async () => {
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
    ['POST', submitPath], ['POST', replyPath], ['POST', submitPath], ['POST', replyPath],
  ])
})

test('rejects an original whose later chunk is withdrawn or changes the original digest', async () => {
  const selection = {artifactId, manifestVersion, invoiceReference: receipt.invoiceReference,
    issuerReference: receipt.issuerReference, representation: 'invoice-pdf'}
  const withdrawn = fixture()
  withdrawn.denyAfter(32 * 1024)
  const damaged = fixture()
  damaged.damageFinalChunk()
  await assert.rejects(new AntifraudGatewayClient(withdrawn.options).readVerifiedIndexedInvoiceOriginal(selection), {status: 404})
  await assert.rejects(new AntifraudGatewayClient(damaged.options).readVerifiedIndexedInvoiceOriginal(selection))
})


test('retrieves a delegated PDF through the registered grant over encrypted POST', async () => {
  const source = fixture()
  const grant = {id: 'e2680039-9bab-4e9d-a271-406654b49ae6', artifactId}
  const selection = {kind: 'disclosed', grant, invoiceReference: receipt.invoiceReference,
    manifestVersion, gatewayAccessToken: 'buyer-session'}
  source.changeReply({results: [{communicationId: undefined, receipt: {...receipt, representation: 'invoice-pdf'}}]})
  const transport = {...source.options.invoiceCommunication, async openVerifiedReply(ciphertext) {
    const response = await source.options.invoiceCommunication.openVerifiedReply(ciphertext)
    response.results[0].communicationId = source.sealed.body.data[0].id
    return response
  }}
  const route = createVerifiedInvoicePdfRoute({portalOrigin: 'https://portal.example.invalid', gatewayEndpoint: baseUrl,
    resolveSelection: async () => selection, resolveInvoiceCommunication: async () => transport, fetch: source.options.fetch})
  const response = await route(new Request('https://portal.example.invalid/api/invoices/pdf?invoice=invoice%3A1',
    {headers: {'sec-fetch-site': 'same-origin', cookie: 'session:professional'}}))
  assert.equal(response.status, 200)
  assert.deepEqual(Buffer.from(await response.arrayBuffer()), bytes)
  assert.equal(source.sealed.attachments[0].data.json.data[0].meta.grantId, grant.id)
  assert.equal(source.sealed.attachments[0].data.json.data[0].meta.request.operation, 'read-disclosed-invoice-chunk')
  assert.deepEqual(source.requests.map(({method, path}) => [method, path]),
    [['POST', submitPath], ['POST', replyPath], ['POST', submitPath], ['POST', replyPath]])
})


test('streams only the complete indexed original from the portal after verifying all encrypted chunks', async () => {
  const session = {gatewayAccessToken: 'buyer-session'}
  for (const mode of ['success', 'withdrawn', 'tampered']) {
    const source = fixture()
    if (mode === 'withdrawn') source.denyAfter(32 * 1024)
    if (mode === 'tampered') source.damageFinalChunk()
    const response = await sdk.serveRegisteredIndexedInvoiceRead(new URLSearchParams({artifactId}), {
      gatewayEndpoint: baseUrl, session, refreshSession: async () => session,
      resolveInvoiceCommunication: async () => source.options.invoiceCommunication, fetch: source.options.fetch,
    })
    assert.equal(response.status, mode === 'success' ? 200 : 404)
    assert.deepEqual(source.requests.map(({method, path}) => [method, path]), [
      ['POST', submitPath], ['POST', replyPath], ['POST', submitPath], ['POST', replyPath],
    ])
    assert.deepEqual(source.sealed.attachments[0].data.json.data, [{type: 'InvoiceIndex', id: artifactId,
      meta: {offset: 32 * 1024, request: {method: 'GET', operation: 'read-indexed-invoice-original'}}}])
    if (mode === 'success') {
      assert.equal(response.headers.get('content-disposition'), 'attachment; filename="invoice.pdf"')
      assert.deepEqual(Buffer.from(await response.arrayBuffer()), bytes)
    } else assert.doesNotMatch(await response.text(), /%PDF/u)
  }
})


test('uses one registered session to create, list and revoke exact invoice grants', async () => {
  const session = {gatewayAccessToken: 'buyer-session'}
  const expiresAt = Date.now() + 60_000
  const disclosure = {artifactId, expiresAt, id:'e623f8a1-663c-8aa1-a860-a3434a8e4d69'}
  const recipientReference = 'erp:registered'
  for (const [action, fields, operation, method, expected, result] of [
    ['share', {expiresAt, recipientReference}, 'create-indexed-invoice-grant', 'POST', 201, {entry: disclosure}],
    ['list', {cursor:'cursor-2'}, 'list-indexed-invoice-grants', 'GET', 200, {page:{entries:[{...disclosure, recipientReference}]}}],
    ['revoke', {disclosureId:disclosure.id}, 'revoke-indexed-invoice-grant', 'DELETE', 204,
      {revocation:{grantId:disclosure.id, artifactId, revoked:true}}],
    ['revoke', {disclosureId:disclosure.id}, 'revoke-indexed-invoice-grant', 'DELETE', 502,
      {revocation:{grantId:disclosure.id, artifactId:ublArtifactId, revoked:true}}],
  ]) {
    const source = fixture()
    source.changeReply({results:[{...result, get communicationId() {return source.sealed.body.data[0].id}}]})
    const response = await sdk.serveRegisteredInvoiceGrant({action, artifactId, ...fields}, {
      gatewayEndpoint: baseUrl, session, refreshSession: async () => session,
      resolveInvoiceCommunication: async () => source.options.invoiceCommunication, fetch: source.options.fetch,
    })
    assert.equal(response.status, expected)
    const metadata = {...fields}
    if (metadata.disclosureId) {metadata.grantId = metadata.disclosureId; delete metadata.disclosureId}
    assert.deepEqual(source.sealed.attachments[0].data.json.data, [{type:'InvoiceIndex', id:artifactId,
      meta:{...metadata, request:{method, operation}}}])
    assert.deepEqual(source.requests.map(({method,path}) => [method,path]), [['POST',submitPath], ['POST',replyPath]])
    if (expected === 201) assert.equal((await response.json()).id, disclosure.id)
    if (expected === 200) assert.equal((await response.json()).entries[0].recipientReference, recipientReference)
  }
  const unavailable = await sdk.serveRegisteredInvoiceGrant({action:'list', artifactId}, {
    gatewayEndpoint: baseUrl, session, refreshSession: async () => session,
    resolveInvoiceCommunication: async () => undefined, fetch: () => assert.fail('No raw fallback'),
  })
  assert.equal(unavailable.status, 404)
})


test('withholds a printable annex unless every encrypted chunk belongs to the exact page format and invoice version', async () => {
  for (const mode of ['success', 'withdrawn', 'changed']) {
    const source = fixture()
    const client = new AntifraudGatewayClient(source.options)
    if (mode === 'withdrawn') source.denyAfter(32 * 1024)
    if (mode === 'changed') source.damageFinalChunk()
    const read = client.readRegisteredInvoiceAnnex({artifactId, manifestVersion, paper: 'letter'})
    if (mode === 'success') {
      const original = await read
      assert.deepEqual(Buffer.from(original.bytes), bytes)
      assert.equal(original.fileName, 'invoice-signature-annex.pdf')
    } else await assert.rejects(read)
    assert.deepEqual(source.requests.map(({method, path}) => [method, path]),
      [['POST', submitPath], ['POST', replyPath], ['POST', submitPath], ['POST', replyPath]])
    assert.deepEqual(source.sealed.attachments[0].data.json.data[0], {type: 'InvoiceIndex', id: artifactId, meta: {
      manifestVersion, paper: 'letter', offset: 32 * 1024, request: {method: 'GET', operation: 'read-indexed-invoice-annex'},
    }})
  }
})


test('downloads one frozen offline invoice package and withholds incomplete or changed bytes', async () => {
  for (const mode of ['success', 'withdrawn', 'tampered']) {
    const source = fixture()
    const client = new AntifraudGatewayClient(source.options)
    if (mode === 'withdrawn') source.denyAfter(32 * 1024)
    if (mode === 'tampered') source.damageFinalChunk()
    const read = client.readRegisteredOfflineInvoicePackage({artifactId, manifestVersion})
    if (mode === 'success') {
      const file = await read
      assert.equal(file.fileName, 'invoice-offline.json')
      assert.deepEqual(Buffer.from(file.bytes), bytes)
    } else await assert.rejects(read)
    assert.deepEqual(source.requests.map(({method, path}) => [method, path]),
      [['POST', submitPath], ['POST', replyPath], ['POST', submitPath], ['POST', replyPath], ['POST', submitPath], ['POST', replyPath]])
  }
})


test('uses bounded large replies for a prepared package while keeping the complete digest check', async () => {
  const source = fixture(256 * 1024)
  const client = new AntifraudGatewayClient(source.options)
  const file = await client.readRegisteredOfflineInvoicePackage({artifactId, manifestVersion})
  assert.deepEqual(Buffer.from(file.bytes), Buffer.concat([bytes, Buffer.alloc(256 * 1024, 65)]))
  assert.equal(source.requests.length, 6)
  assert.equal(source.sealed.attachments[0].data.json.data[0].meta.offset, 256 * 1024)
})
