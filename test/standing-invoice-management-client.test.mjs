// Flow contract: an authenticated source can create, recover and revoke a standing rule at the exact seed invoice path. Cross-version responses and extra authority fields are rejected.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {AntifraudGatewayClient} from '../dist/index.js'

test('manages the standing rule at its authenticated invoice path', async () => {
  const cid = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
  const artifactId = cid('invoice')
  const rule = {id: 'e86ee307-04cc-45bb-8dd5-7bb8e8c72210', artifactId, sourceOrganizationReference: 'org:buyer',
    issuerReference: 'org:supplier', recipientReference: 'connection:accounting', startsAt: 1800000000000, expiresAt: 1800000001000}
  const {recipientReference, ...receipt} = rule
  const calls = []
  let wrongInvoice = false
  const client = new AntifraudGatewayClient({baseUrl: 'https://gateway.example.invalid', bearerCredential: async () => 'source-token',
    fetch: async (url, init) => {
      const path = new URL(url).pathname
      const method = init.method
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer source-token')
      calls.push({method, path})
      if (method === 'DELETE') return new Response(null, {status: 204})
      if (method === 'POST') {
        assert.deepEqual(JSON.parse(init.body), {recipientReference, expiresAt: rule.expiresAt})
        return Response.json(receipt, {status: 201})
      }
      return Response.json({entries: [wrongInvoice ? {...rule, artifactId: cid('other invoice')} : rule]})
    }})
  const command = {artifactId, recipientReference, expiresAt: rule.expiresAt}
  await assert.rejects(async () => client.createStandingInvoiceDisclosure({...command, issuerReference: 'org:caller'}), /Invalid document disclosure/)
  assert.deepEqual(await client.createStandingInvoiceDisclosure(command), receipt)
  assert.deepEqual(await client.listStandingInvoiceDisclosures(artifactId), [rule])
  await client.revokeStandingInvoiceDisclosure(artifactId, rule.id)
  const base = '/v1/document-index/invoices/' + artifactId + '/standing-disclosures'
  assert.deepEqual(calls, [{method: 'POST', path: base}, {method: 'GET', path: base}, {method: 'DELETE', path: base + '/' + rule.id}])
  wrongInvoice = true
  await assert.rejects(client.listStandingInvoiceDisclosures(artifactId), /requested invoice/)
})
