// Flow contract: the same-origin portal requires enrolled custody before listing, creating or withdrawing a standing grant. Both HTTP legs are POST and the authenticated Communication binds the seed, operation and reply. Installation references and access tokens stay out of page data.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'

test('withholds standing grant management when registered custody is unavailable', async () => {
  const artifactId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('seed').digest())
  const portalOrigin = 'https://portal.example.invalid'
  let upstream = 0
  const route = sdk.createStandingInvoicePortalRoute({portalOrigin, gatewayEndpoint: 'https://gateway.example.invalid',
    resolveSession: async () => ({gatewayAccessToken: 'fixture-token'}),
    resolveInvoiceCommunication: async () => undefined,
    fetch: async () => {upstream++; return Response.json({entries: []})},
  })
  const response = await route(new Request(portalOrigin + '/api/documents/standing-invoices?invoice=' + artifactId,
    {headers: {cookie: 'session=ok', 'sec-fetch-site': 'same-origin'}}))
  assert.equal(response.status, 503)
  assert.equal(upstream, 0)
})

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
    resolveInvoiceCommunication: async (cookie, token) => {
      assert.equal(cookie, 'session=ok')
      assert.equal(token, 'fixture-token')
      let message
      return {
        async seal(request) {message = request; return 'header.key.iv.ciphertext.tag'},
        async openVerifiedReply() {
          const job = message.attachments[0].data.json.data[0]
          assert.equal(job.id, artifactId)
          const {request, expiresAt, recipientReference: recipient, grantId} = job.meta
          calls.push(request)
          let result
          if (request.operation === 'create-standing-invoice-grant') {
            assert.equal(recipient, recipientReference)
            saved = {id: ruleId, artifactId, sourceOrganizationReference: 'org:private-buyer', issuerReference: 'org:supplier',
              startsAt: expiresAt - 3600000, expiresAt}
            result = {entry: saved}
          } else if (request.operation === 'revoke-standing-invoice-grant') {
            assert.equal(grantId, ruleId)
            saved = undefined
            result = {revocation: {artifactId, grantId, revoked: true}}
          } else {
            result = {page: {entries: saved ? [{...saved, recipientReference}] : []}}
          }
          return {threadId: message.thid, inReplyTo: message.id,
            results: [{communicationId: message.body.data[0].id, ...result}]}
        },
      }
    },
    fetch: async (url, init) => {
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer fixture-token')
      assert.equal(init.redirect, 'error')
      assert.equal(init.method, 'POST')
      assert.deepEqual(JSON.parse(init.body), {request: 'header.key.iv.ciphertext.tag'})
      const path = new URL(url).pathname
      if (path === '/v1/didcomm/communications') return new Response(null, {status: 202})
      assert.equal(path, '/v1/didcomm/communications/_result')
      return Response.json({response: 'reply.key.iv.ciphertext.tag'})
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
  assert.deepEqual(calls, [
    {method: 'POST', operation: 'create-standing-invoice-grant'},
    {method: 'GET', operation: 'list-standing-invoice-grants'},
    {method: 'DELETE', operation: 'revoke-standing-invoice-grant'},
    {method: 'GET', operation: 'list-standing-invoice-grants'},
  ])
})
