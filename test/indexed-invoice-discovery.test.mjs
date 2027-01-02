// Flow contract: only currently authorized, signed PDF versions in the recipient index can be listed. Each Gateway request is an encrypted Communication POST. The browser receives a selection and cursor, without Gateway IDs or tokens.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'

const digest = text => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(text).digest())
const valid = digest('signed original')
const hidden = digest('another sector')
const unsigned = digest('no signature')
const xml = digest('structured original')
const version = digest('proof')
const indexedAt = '2026-12-29T00:00:00.000Z'
const portalOrigin = 'https://portal.example'
const gatewayEndpoint = 'https://gateway.example'
const request = (query = '') => new Request(portalOrigin + '/api/invoices' + query, {
  headers: {cookie: 'session=owner', 'sec-fetch-site': 'same-origin'},
})

function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'indexed-invoice-'))
  t.after(() => rmSync(directory, {recursive: true, force: true}))
  const authority = join(directory, 'authority.cjs')
  const calls = []
  let active = true
  let revoke = false
  let mismatch = false
  let registered = true
  let sequence = 0
  const details = new Map([[valid, 'invoice:clinic-1'], [hidden, 'invoice:other-sector']])
  const envelopes = new Map()
  writeFileSync(authority, `module.exports = {
    accessKind: 'indexed', portalOrigin: '${portalOrigin}', gatewayEndpoint: '${gatewayEndpoint}',
    resolveInvoiceIndexSession(cookie) { return globalThis.__testInvoiceToken(cookie) },
    resolveInvoiceIndexCommunication(cookie) { return globalThis.__testInvoiceCustody(cookie) },
    resolveDocument(cookie, reference, manifestVersion) {
      if (cookie === 'session=owner' && reference === 'invoice:clinic-1') return {issuerReference: 'org:clinic', pdf: {
        kind: 'indexed', invoiceReference: reference, manifestVersion, artifactId: '${valid}', issuerReference: 'org:clinic'
      }}
    }
  }`)
  t.after(() => {
    delete globalThis.__testInvoiceToken
    delete globalThis.__testInvoiceCustody
  })
  globalThis.__testInvoiceToken = cookie => active && cookie === 'session=owner' ? 'current-gateway-token' : undefined
  globalThis.__testInvoiceCustody = cookie => registered && active && cookie === 'session=owner' ? {
    async seal(message) {
      const ciphertext = 'header.key.iv.ciphertext' + ++sequence + '.tag'
      envelopes.set(ciphertext, message)
      return ciphertext
    },
    async openVerifiedReply(ciphertext) {
      const message = envelopes.get(ciphertext)
      const operation = message.attachments[0].data.json.data[0]
      const {id: artifactId} = operation
      const result = operation.type === 'InvoiceIndex' ? {page: {
        entries: [valid, hidden, unsigned, xml].map(id => ({
          artifactId: id, indexedAt, mediaType: id === xml ? 'application/xml' : 'application/pdf',
          origin: 'uploaded', classification: 'https://schema.org/Invoice',
        })), nextCursor: 'next-page',
      }} : {receipt: {
        artifactId: mismatch ? xml : artifactId, status: 'verified', invoiceReference: details.get(artifactId),
        issuerReference: 'org:clinic', manifestVersion: version, invoiceOriginals: {pdfArtifactId: artifactId, ublArtifactId: xml},
      }}
      return {inReplyTo: message.id, threadId: message.thid,
        results: [{communicationId: message.body.data[0].id, ...result}]}
    },
  } : undefined
  const mock = t.mock.method(globalThis, 'fetch', async (input, init) => {
    const {pathname, search} = new URL(input)
    const operation = envelopes.get(JSON.parse(init.body).request)?.attachments[0].data.json.data[0]
    assert.equal(init.method, 'POST')
    assert.equal(search, '')
    assert.ok(operation)
    calls.push({pathname, operation})
    assert.equal(init.headers.authorization, 'Bearer current-gateway-token')
    if (operation.id === unsigned) return new Response(null, {status: 404})
    if (revoke && operation.type !== 'InvoiceIndex') active = false
    return pathname.endsWith('/_result') ? Response.json({response: JSON.parse(init.body).request})
      : new Response(null, {status: 202})
  })
  return {authority, calls, mock, revokeDuringProof() { revoke = true }, wrongProof() { mismatch = true },
    withdrawCustody() { registered = false }}
}

test('returns only the exact authorized signed PDF and an opaque page cursor', async t => {
  const {authority, calls} = fixture(t)
  const route = sdk.openConfiguredIndexedInvoiceDiscoveryRoute(authority)
  const response = await route(request('?cursor=previous-page'))
  assert.equal(response.status, 200)
  assert.equal(response.headers.get('cache-control'), 'private, no-store')
  assert.deepEqual(await response.json(), {
    entries: [{invoiceReference: 'invoice:clinic-1', invoiceVersion: version, indexedAt}], nextCursor: 'next-page',
  })
  assert.equal(calls[0].operation.meta.cursor, 'previous-page')
  assert.deepEqual(calls.slice(0, 2).map(({pathname}) => pathname),
    ['/v1/didcomm/communications', '/v1/didcomm/communications/_result'])
  assert.equal(calls.length, 7)
  assert.ok(calls.every(({operation}) => operation.id !== xml))
})

test('returns no invoice index when registered custody has been withdrawn', async t => {
  const {authority, mock, withdrawCustody} = fixture(t)
  const route = sdk.openConfiguredIndexedInvoiceDiscoveryRoute(authority)
  withdrawCustody()
  const response = await route(request())
  assert.equal(response.status, 404)
  assert.equal(mock.mock.callCount(), 0)
})

test('withholds all entries for revoked sessions and rejects invalid upstream proof bindings', async t => {
  const {authority, calls, wrongProof, revokeDuringProof} = fixture(t)
  const route = sdk.openConfiguredIndexedInvoiceDiscoveryRoute(authority)
  assert.equal((await route(new Request(portalOrigin + '/api/invoices', {
    headers: {cookie: 'session=owner', 'sec-fetch-site': 'cross-site'},
  }))).status, 403)
  assert.equal((await route(request('?cursor=a&cursor=b'))).status, 400)
  assert.equal(calls.length, 0)
  wrongProof()
  assert.equal((await route(request())).status, 502)
  revokeDuringProof()
  const denied = await route(request())
  assert.equal(denied.status, 404)
  assert.doesNotMatch(await denied.text(), /invoice:clinic-1|next-page/)
})

test('lists invoice candidates with correlated encrypted POSTs when custody is registered', async t => {
  let message
  const calls = []
  const ciphertext = 'header.key.iv.ciphertext.tag'
  const entries = [valid, xml].map(artifactId => ({
    artifactId, indexedAt, mediaType: artifactId === xml ? 'application/xml' : 'application/pdf',
    origin: 'uploaded', classification: 'https://schema.org/Invoice',
  }))
  t.mock.method(globalThis, 'fetch', async (input, init) => {
    calls.push(new URL(input).pathname)
    assert.equal(init.method, 'POST')
    assert.deepEqual(JSON.parse(init.body), {request: ciphertext})
    return calls.length % 2 === 1 ? new Response(null, {status: 202}) : Response.json({response: ciphertext})
  })
  const client = new sdk.AntifraudGatewayClient({
    baseUrl: gatewayEndpoint, bearerCredential: () => 'current-gateway-token',
    invoiceCommunication: {
      async seal(payload) { message = payload; return ciphertext },
      async openVerifiedReply(reply) {
        assert.equal(reply, ciphertext)
        return {inReplyTo: message.id, threadId: message.thid,
          results: [{communicationId: message.body.data[0].id, page: {entries, nextCursor: 'next-page'}}]}
      },
    },
  })
  assert.deepEqual(await client.listIndexedInvoicePdfCandidates('prior-page'),
    {entries: [{artifactId: valid, indexedAt}], nextCursor: 'next-page'})
  assert.deepEqual(message.attachments[0].data.json.data, [{type: 'InvoiceIndex', id: 'invoices',
    meta: {cursor: 'prior-page', request: {method: 'GET', operation: 'list-indexed-invoices'}}}])
  const exchange = ['/v1/didcomm/communications', '/v1/didcomm/communications/_result']
  assert.deepEqual(calls, exchange)
  assert.deepEqual(await client.listIndexedInvoices(), {entries, nextCursor: 'next-page'})
  assert.deepEqual(calls, [...exchange, ...exchange])
})
