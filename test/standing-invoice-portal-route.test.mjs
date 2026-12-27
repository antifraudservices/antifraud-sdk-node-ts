// Flow contract: the portal accepts same-origin authenticated creates and withdrawals and recovers only exact-seed rules through the scoped Gateway client. Installation references and access tokens stay out of the page response.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'

test('allows only enrolled accounting connections and returns bounded management data', async () => {
  const artifactId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('seed').digest())
  const portalOrigin = 'https://portal.example.invalid'
  const gatewayEndpoint = 'https://gateway.example.invalid'
  const recipientReference = 'connection:private-erp'
  const ruleId = 'e86ee307-04cc-45bb-8dd5-7bb8e8c72210'
  const calls = []
  let saved
  const route = sdk.createStandingInvoicePortalRoute({portalOrigin, gatewayEndpoint,
    resolveSession: async cookie => cookie === 'session=ok' ? {gatewayAccessToken: 'fixture-token',
      documentRecipients: [{reference: recipientReference, label: 'Accounting team'}]} : undefined,
    fetch: async (url, init) => {
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer fixture-token')
      assert.equal(init.redirect, 'error')
      const path = new URL(url).pathname
      const base = '/v1/document-index/invoices/' + artifactId + '/standing-disclosures'
      assert.equal(path, init.method === 'DELETE' ? base + '/' + ruleId : base)
      calls.push(init.method)
      if (init.method === 'POST') {
        const body = JSON.parse(init.body)
        assert.equal(body.recipientReference, recipientReference)
        saved = {id: ruleId, artifactId, sourceOrganizationReference: 'org:private-buyer', issuerReference: 'org:supplier',
          startsAt: body.expiresAt - 3600000, expiresAt: body.expiresAt}
        return Response.json(saved, {status: 201})
      }
      if (init.method === 'DELETE') {
        saved = undefined
        return new Response(null, {status: 204})
      }
      return Response.json({entries: saved ? [{...saved, recipientReference}] : []})
    },
  })
  const path = portalOrigin + '/api/documents/standing-invoices'
  const read = cookie => new Request(path + '?invoice=' + artifactId, {headers: {cookie, 'sec-fetch-site': 'same-origin'}})
  const post = (body, origin = portalOrigin) => new Request(path, {method: 'POST', body: JSON.stringify(body),
    headers: {origin, cookie: 'session=ok', 'content-type': 'application/json'}})
  const command = {action: 'authorize', artifactId, recipientReference, durationHours: 1}
  assert.equal((await route(read('session=bad'))).status, 401)
  assert.equal((await route(post(command, 'https://wrong.example.invalid'))).status, 403)
  assert.equal((await route(post({...command, recipientReference: 'connection:unknown'}))).status, 403)
  assert.equal((await route(post({...command, issuerReference: 'org:caller'}))).status, 400)
  assert.deepEqual(calls, [])
  const created = await route(post(command))
  assert.equal(created.status, 201)
  assert.equal(created.headers.get('cache-control'), 'no-store')
  const result = await route(read('session=ok'))
  const data = await result.json()
  assert.deepEqual(data.entries, [{id: ruleId, issuerReference: 'org:supplier', recipientLabel: 'Accounting team', expiresAt: saved.expiresAt}])
  assert.equal(JSON.stringify(data).includes('fixture-token'), false)
  assert.equal(JSON.stringify(data).includes('org:private-buyer'), false)
  assert.equal((await route(post({action: 'withdraw', artifactId, ruleId}))).status, 204)
  assert.deepEqual((await (await route(read('session=ok'))).json()).entries, [])
  assert.deepEqual(calls, ['POST', 'GET', 'DELETE', 'GET'])
})
