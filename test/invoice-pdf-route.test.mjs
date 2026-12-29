// Flow contract: 1. The same-origin portal resolves the signed-in holder or assigned professional's exact invoice selection.
// 2. The Gateway proves the original before and after returning bytes, then the portal rechecks its own current selection.
// 3. Return the original PDF as a private attachment. A foreign tenant, revoked grant, changed selection or invalid request receives no bytes.
// 4. A FHIR attachment URL pins the signed manifest. Reject an invalid or superseded version before requesting any PDF bytes.
import assert from 'node:assert/strict'
import {createHash, randomUUID} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'

const origin = 'https://portal.example'
const endpoint = 'https://gateway.example'
const bytes = Buffer.from('%PDF-1.4\nExact signed clinic invoice\n%%EOF')
const hash = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
const artifactId = hash(bytes)
const invoiceReference = 'invoice:vet-1'
const issuerReference = 'org:clinic'
const manifestVersion = hash('signed manifest')
const grant = {id: randomUUID(), artifactId}
const indexed = {kind: 'indexed', invoiceReference, issuerReference, artifactId, manifestVersion, gatewayAccessToken: 'holder'}
const disclosed = {kind: 'disclosed', invoiceReference, grant, manifestVersion, gatewayAccessToken: 'staff'}
const disclosedReceipt = {status: 'verified', artifactId, manifestVersion, representation: 'invoice-pdf'}
const indexedReceipt = {status: 'verified', artifactId, invoiceReference, issuerReference, manifestVersion}

function request({site = 'same-origin', cookie = 'session=one', query = '?invoice=' + invoiceReference, method = 'GET'} = {}) {
  const headers = {'sec-fetch-site': site}
  if (cookie) headers.cookie = cookie
  return new Request(origin + '/api/invoices/pdf' + query, {method, headers})
}

for (const selection of [indexed, disclosed]) {
  test('downloads only the current verified PDF for ' + selection.kind + ' access', async () => {
    let mode = 'valid'
    let current = selection
    const calls = []
    const pins = []
    const route = sdk.createVerifiedInvoicePdfRoute({
      portalOrigin: origin, gatewayEndpoint: endpoint,
      async resolveSelection(cookie, reference, version) {
        assert.equal(cookie, 'session=one')
        assert.equal(reference, invoiceReference)
        pins.push(version)
        return current
      },
      async fetch(url, init) {
        const {origin, pathname} = new URL(url)
        assert.equal(origin, endpoint)
        assert.equal(init.headers.authorization, 'Bearer ' + selection.gatewayAccessToken)
        assert.equal(init.redirect, 'error')
        calls.push(pathname)
        if (mode === 'foreign' || mode === 'withdrawn') return Response.json({}, {status: 404})
        if (pathname.endsWith('/file')) {
          if (mode === 'withdraw-during-file') mode = 'withdrawn'
          if (mode === 'change-portal-selection') current = {...selection, manifestVersion: hash('changed')}
          return new Response(bytes, {headers: {'content-type': 'application/pdf', 'content-disposition': 'attachment; filename="clinic.pdf"'}})
        }
        return Response.json(selection.kind === 'indexed' ? indexedReceipt : disclosedReceipt)
      },
    })
    assert.equal((await route(request({site: 'same-site'}))).status, 403)
    assert.equal((await route(request({cookie: ''}))).status, 401)
    assert.equal((await route(request({query: '?invoice=one&invoice=two'}))).status, 400)
    assert.equal((await route(request({method: 'POST'}))).status, 405)
    assert.equal(calls.length, 0)

    const response = await route(request())
    assert.equal(response.status, 200)
    assert.equal(response.headers.get('content-type'), 'application/pdf')
    assert.equal(response.headers.get('content-disposition'), 'attachment; filename="invoice.pdf"')
    assert.equal(response.headers.get('cache-control'), 'private, no-store')
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), bytes)
    const path = selection.kind === 'indexed' ? '/v1/document-index/invoices/' + artifactId : '/v1/document-disclosures/' + grant.id
    assert.deepEqual(calls, [path + '/verification', path + '/file', path + '/verification'])
    assert.deepEqual(pins, [undefined, undefined])

    const pinnedQuery = '?invoice=' + encodeURIComponent(invoiceReference) + '&version='
    const pinned = await route(request({query: pinnedQuery + manifestVersion}))
    assert.equal(pinned.status, 200)
    assert.deepEqual(Buffer.from(await pinned.arrayBuffer()), bytes)
    assert.deepEqual(pins.slice(2), [manifestVersion, manifestVersion])
    const callsAfterPinned = calls.length
    assert.equal((await route(request({query: pinnedQuery + hash('old version')}))).status, 404)
    for (const suffix of ['', 'invalid', manifestVersion + '&version=' + manifestVersion, manifestVersion + '&tenant=other']) {
      assert.equal((await route(request({query: pinnedQuery + suffix}))).status, 400)
    }
    assert.equal(calls.length, callsAfterPinned)

    for (const denied of ['foreign', 'withdraw-during-file', 'change-portal-selection']) {
      mode = denied
      current = selection
      const response = await route(request({query: pinnedQuery + manifestVersion}))
      assert.equal(response.status, 404)
      assert.doesNotMatch(await response.text(), /%PDF|Bearer|signed manifest/)
    }
  })
}
