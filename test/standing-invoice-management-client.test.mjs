// Flow contract: registered custody creates, recovers and withdraws the standing rule for the exact seed invoice using encrypted POST. The client rejects a different seed, a different rule acknowledgement and caller-supplied issuer authority.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {AntifraudGatewayClient} from '../dist/index.js'

test('manages the standing rule only through its correlated registered job', async () => {
  const cid = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
  const artifactId = cid('invoice')
  const rule = {id: 'e86ee307-04cc-45bb-8dd5-7bb8e8c72210', artifactId, sourceOrganizationReference: 'org:buyer',
    issuerReference: 'org:supplier', recipientReference: 'connection:accounting', startsAt: 1800000000000, expiresAt: 1800000001000}
  const {recipientReference, ...receipt} = rule
  const calls = []
  let wrongInvoice = false
  let wrongRule = false
  let message
  const envelope = 'header.key.iv.ciphertext.tag'
  const client = new AntifraudGatewayClient({baseUrl: 'https://gateway.example.invalid', bearerCredential: async () => 'source-token',
    invoiceCommunication: {
      async seal(request) {message = request; return envelope},
      async openVerifiedReply() {
        const job = message.attachments[0].data.json.data[0]
        assert.equal(job.id, artifactId)
        const {request} = job.meta
        let fields
        if (request.operation === 'create-standing-invoice-grant') {
          assert.deepEqual(job.meta, {request: {method: 'POST', operation: 'create-standing-invoice-grant'},
            recipientReference, expiresAt: rule.expiresAt})
          fields = {entry: receipt}
        } else if (request.operation === 'revoke-standing-invoice-grant') {
          assert.deepEqual(job.meta, {request: {method: 'DELETE', operation: 'revoke-standing-invoice-grant'}, grantId: rule.id})
          fields = {revocation: {artifactId, grantId: wrongRule ? 'another-rule' : rule.id, revoked: true}}
        } else {
          assert.deepEqual(job.meta, {request: {method: 'GET', operation: 'list-standing-invoice-grants'}})
          fields = {page: {entries: [wrongInvoice ? {...rule, artifactId: cid('other invoice')} : rule]}}
        }
        return {threadId: message.thid, inReplyTo: message.id,
          results: [{communicationId: message.body.data[0].id, ...fields}]}
      },
    },
    fetch: async (url, init) => {
      const path = new URL(url).pathname
      assert.equal(init.method, 'POST')
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer source-token')
      assert.deepEqual(JSON.parse(init.body), {request: envelope})
      calls.push(path)
      if (path === '/v1/didcomm/communications') return new Response(null, {status: 202})
      assert.equal(path, '/v1/didcomm/communications/_result')
      return Response.json({response: 'reply.key.iv.ciphertext.tag'})
    }})
  const command = {artifactId, recipientReference, expiresAt: rule.expiresAt}
  await assert.rejects(async () => client.createStandingInvoiceDisclosure({...command, issuerReference: 'org:caller'}), /Invalid document disclosure/)
  assert.deepEqual(await client.createStandingInvoiceDisclosure(command), receipt)
  assert.deepEqual(await client.listStandingInvoiceDisclosures(artifactId), [rule])
  await client.revokeStandingInvoiceDisclosure(artifactId, rule.id)
  const path = '/v1/didcomm/communications'
  assert.deepEqual(calls, Array.from({length: 3}, () => [path, path + '/_result']).flat())
  wrongInvoice = true
  await assert.rejects(client.listStandingInvoiceDisclosures(artifactId), /requested invoice/)
  wrongRule = true
  await assert.rejects(client.revokeStandingInvoiceDisclosure(artifactId, rule.id), /did not confirm standing disclosure withdrawal/)
})
