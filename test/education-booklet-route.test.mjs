// Flow contract: a same-origin holder session lists only safe education metadata, submits only selected exact versions and downloads the bounded private Gateway attachment. Denied grants and substituted media produce no download. The printable format carries the same exact selection and an optional supported paper size and accepts only a PDF.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'
const portal = 'https://portal.example'
const gateway = 'https://gateway.example'
const version = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('synthetic course').digest())
const summary = {credentialVersion: version, qualificationReference: 'qualification:course', type: 'training', label: 'Animal care training'}
const media = 'application/vnd.antifraud.education-booklet+json'
const contents = '{"profile":"offline-education-booklet-v1"}'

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
