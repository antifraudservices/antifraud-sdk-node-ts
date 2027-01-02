// Flow contract: the portal resolves its authenticated selection and displays only the exact authorized invoice settlement. A stale version, claimed authority, cross-site request or revoked session yields no receipt. A server worker can submit only a provider receipt reference and requires its verified readback.
// New Gateways return a complete, internally consistent allocation. A legacy balance-only response remains readable without assuming either party's responsibility.
// A portal balance view pins the version and exposes confirmed amounts without revealing internal receipt, payer or adjudication identifiers.
// The client requests the exact signed version on the wire before the Gateway reads or records a receipt.
// The configured balance route requires a separately enrolled settlement transport. The registered balance route uses only signed encrypted Gateway POST and withholds a reply with a substituted correlation, invoice version, or extra private fields.
// The recording client reuses its exact sealed request and requires a durable receipt acknowledgment without disclosing provider receipt details.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'

const digest = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
const invoiceReference = 'invoice:vet-31'
const invoiceVersion = digest('signed manifest')
const adjudicationReference = 'adjudication:31'
const selection = {invoiceReference, invoiceVersion}
const receipt = {...selection, adjudicationReference, currency: 'USD', status: 'settled', receiptReference: 'provider:receipt-31',
  payerReference: 'org:insurer', payeeReference: 'org:owner', amountMinor: 8000}
const settlement = {...selection, adjudicationReference, currency: 'USD', mode: 'owner-reimbursement',
  invoiceBalanceMinor: 0, ownerReimbursementBalanceMinor: 0, receipts: [receipt]}
const allocation = {invoiceTotalMinor: 10000, ownerResponsibilityMinor: 2000, insurerResponsibilityMinor: 8000,
  ownerPayableToClinicMinor: 0, insurerPayableToClinicMinor: 0}
const portalOrigin = 'https://portal.example'
const gatewayEndpoint = 'https://gateway.example'
const url = portalOrigin + '/api/invoice-settlement?invoice=' + invoiceReference

function fixture() {
  const observed = []
  let response = settlement
  const options = {baseUrl: gatewayEndpoint, bearerCredential: async () => 'provider-scope-token', async fetch(input, init) {
    observed.push({input, init})
    return response instanceof Response ? response : Response.json(response)
  }}
  return {observed, options, setResponse(value) {response = value}}
}

test('reads exact settlement and records one opaque receipt reference over the same protected Gateway transport', async () => {
  const {observed, options, setResponse} = fixture()
  const client = new sdk.AntifraudGatewayClient(options)
  assert.deepEqual(await client.readInvoiceSettlement(selection), settlement)
  assert.deepEqual(await client.recordInvoiceSettlementReceipt(selection, receipt.receiptReference), settlement)
  for (const {input, init} of observed) {
    assert.equal(input, gatewayEndpoint + '/v1/document-index/invoice-settlements/' + invoiceReference
      + '?' + new URLSearchParams({version: invoiceVersion}))
    assert.equal(init.redirect, 'error')
    assert.equal(init.headers.authorization, 'Bearer provider-scope-token')
  }
  assert.equal(observed[0].init.body, undefined)
  assert.deepEqual(JSON.parse(observed[1].init.body), {receiptReference: receipt.receiptReference})

  for (const invalid of [
    {...settlement, invoiceVersion: digest('other version')},
    {...settlement, receipts: [{...receipt, invoiceReference: 'invoice:other'}]},
    {...settlement, receipts: [receipt, receipt]},
    {...settlement, receipts: [{...receipt, status: 'pending'}]},
    {...settlement, ownerReimbursementBalanceMinor: -1},
  ]) {
    setResponse(invalid)
    await assert.rejects(client.readInvoiceSettlement(selection), /invoice settlement/i)
  }
  setResponse({...settlement, receipts: []})
  await assert.rejects(client.recordInvoiceSettlementReceipt(selection, receipt.receiptReference), /receipt.*missing/i)
  const requestsBeforeVersionRejection = observed.length
  setResponse(Response.json({error: 'Unsupported version query'}, {status: 400}))
  await assert.rejects(client.recordInvoiceSettlementReceipt(selection, receipt.receiptReference), {status: 400})
  assert.equal(observed.length, requestsBeforeVersionRejection + 1)
  setResponse(Response.json({error: 'provider private detail'}, {status: 404}))
  await assert.rejects(client.readInvoiceSettlement(selection), {message: 'Gateway invoice settlement failed with HTTP 404.'})
})

test('preserves complete final allocations and rejects partial or inconsistent amounts', async () => {
  const {options, setResponse} = fixture()
  const client = new sdk.AntifraudGatewayClient(options)
  const reimbursed = {...settlement, ...allocation}
  const reimbursementPending = {...reimbursed, receipts: [], invoiceBalanceMinor: 10000,
    ownerPayableToClinicMinor: 10000, ownerReimbursementBalanceMinor: 8000}
  const insurerOwesAll = {...reimbursed, mode: 'direct-payment', receipts: [], invoiceBalanceMinor: 10000,
    ownerResponsibilityMinor: 0, insurerResponsibilityMinor: 10000, insurerPayableToClinicMinor: 10000}
  const ownerOwesAll = {...insurerOwesAll, ownerResponsibilityMinor: 10000, insurerResponsibilityMinor: 0,
    ownerPayableToClinicMinor: 10000, insurerPayableToClinicMinor: 0}
  for (const current of [reimbursed, reimbursementPending, insurerOwesAll, ownerOwesAll]) {
    setResponse(current)
    assert.deepEqual(await client.readInvoiceSettlement(selection), current)
  }
  setResponse(reimbursed)
  assert.deepEqual(await client.recordInvoiceSettlementReceipt(selection, receipt.receiptReference), reimbursed)

  for (const invalid of [
    {...settlement, invoiceTotalMinor: 10000},
    {...reimbursed, ownerResponsibilityMinor: undefined},
    {...reimbursed, invoiceTotalMinor: null},
    {...reimbursed, invoiceTotalMinor: Number.MAX_SAFE_INTEGER + 1},
    {...reimbursed, ownerResponsibilityMinor: 0},
    {...reimbursed, ownerPayableToClinicMinor: 1},
    {...reimbursed, insurerPayableToClinicMinor: 1, invoiceBalanceMinor: 1},
    {...reimbursed, ownerReimbursementBalanceMinor: 8001},
    {...insurerOwesAll, insurerPayableToClinicMinor: 9999, ownerPayableToClinicMinor: 1},
  ]) {
    setResponse(invalid)
    await assert.rejects(client.readInvoiceSettlement(selection), /invoice settlement/i)
  }
})

test('serves the verified selected version through the read-only portal route and rechecks the browser session', async () => {
  const {observed, options, setResponse} = fixture()
  setResponse({...settlement, ...allocation})
  let allow = true
  let withdraw = false
  let reads = 0
  const route = sdk.createInvoiceSettlementRoute({portalOrigin, gatewayEndpoint, fetch: options.fetch,
    async resolveSelection(cookie, reference) {
      assert.equal(cookie, 'sid=fixture')
      assert.equal(reference, invoiceReference)
      reads++
      if (allow && !(withdraw && reads === 2)) return {...selection, gatewayAccessToken: 'provider-scope-token'}
    },
  })
  const request = (target = url, extra = {}) => new Request(target, {headers: {
    cookie: 'sid=fixture', 'sec-fetch-site': 'same-origin',
  }, ...extra})
  assert.equal((await route(request(url, {headers: {'sec-fetch-site': 'cross-site'}}))).status, 403)
  assert.equal((await route(request(url + '&tenant=foreign'))).status, 400)
  assert.equal((await route(request(url, {method: 'POST'}))).status, 405)
  assert.equal(observed.length, 0)
  const response = await route(request())
  assert.equal(response.status, 200)
  assert.equal(response.headers.get('cache-control'), 'private, no-store')
  assert.deepEqual(await response.json(), {...settlement, ...allocation})
  assert.equal(reads, 2)

  reads = 0
  withdraw = true
  const denied = await route(request())
  assert.equal(denied.status, 404)
  assert.doesNotMatch(await denied.text(), /receipt-31|org:insurer/)
  allow = false
  assert.equal((await route(request())).status, 404)
  assert.equal(observed.length, 2)
})

test('returns only versioned settlement amounts and distinguishes reimbursement from payment to the clinic', async () => {
  const {observed, options, setResponse} = fixture()
  const route = sdk.createVersionedInvoiceBalanceRoute({portalOrigin, gatewayEndpoint, fetch: options.fetch,
    async resolveSelection(cookie, reference, version) {
      assert.equal(cookie, 'sid=fixture')
      if (reference === invoiceReference && version === invoiceVersion) return {...selection, gatewayAccessToken: 'provider-scope-token'}
    },
  })
  const request = (target = url + '&version=' + invoiceVersion) =>
    new Request(target, {headers: {cookie: 'sid=fixture', 'sec-fetch-site': 'same-origin'}})
  assert.equal((await route(request(url))).status, 400)
  assert.equal((await route(request(url + '&version=bad'))).status, 400)
  assert.equal((await route(request(url + '&version=' + digest('wrong version')))).status, 404)
  assert.equal(observed.length, 0)

  const pending = {...settlement, ...allocation, receipts: [], invoiceBalanceMinor: 10000,
    ownerPayableToClinicMinor: 10000, ownerReimbursementBalanceMinor: 8000}
  setResponse(pending)
  const before = await (await route(request())).json()
  assert.deepEqual(before, {...selection, currency: 'USD', mode: 'owner-reimbursement', invoiceBalanceMinor: 10000,
    ownerReimbursementBalanceMinor: 8000, ...allocation, ownerPayableToClinicMinor: 10000,
    ownerPaidToClinicMinor: 0, insurerPaidToClinicMinor: 0, ownerReimbursedMinor: 0})

  setResponse({...settlement, ...allocation})
  const final = await route(request())
  assert.equal(final.headers.get('cache-control'), 'private, no-store')
  assert.deepEqual(await final.json(), {...selection, currency: 'USD', mode: 'owner-reimbursement', invoiceBalanceMinor: 0,
    ownerReimbursementBalanceMinor: 0, ...allocation,
    ownerPaidToClinicMinor: 10000, insurerPaidToClinicMinor: 0, ownerReimbursedMinor: 8000})

  setResponse({...settlement, ...allocation, mode: 'direct-payment', receipts: [
    {...receipt, payeeReference: 'org:clinic'},
    {...receipt, payerReference: 'org:owner', payeeReference: 'org:clinic', amountMinor: 2000,
      receiptReference: 'provider:owner-payment'},
  ]})
  const direct = await (await route(request())).json()
  assert.equal(direct.ownerPaidToClinicMinor, 2000)
  assert.equal(direct.insurerPaidToClinicMinor, 8000)
  assert.equal(direct.ownerReimbursedMinor, 0)
  for (const key of ['receipts', 'payerReference', 'payeeReference', 'adjudicationReference']) assert.ok(!(key in direct))

  setResponse(settlement)
  const legacy = await (await route(request())).json()
  assert.equal(legacy.invoiceBalanceMinor, 0)
  assert.ok(!('insurerPaidToClinicMinor' in legacy))
})

test('withholds the versioned balance when the current authorization changes during readback', async () => {
  const {options} = fixture()
  let checks = 0
  const route = sdk.createVersionedInvoiceBalanceRoute({portalOrigin, gatewayEndpoint, fetch: options.fetch,
    async resolveSelection() {
      return {...selection, gatewayAccessToken: ++checks === 1 ? 'provider-scope-token' : 'new-scope-token'}
    },
  })
  const withheld = await route(new Request(url + '&version=' + invoiceVersion,
    {headers: {cookie: 'sid=fixture', 'sec-fetch-site': 'same-origin'}}))
  assert.equal(withheld.status, 404)
  assert.deepEqual(await withheld.json(), {error: 'Invoice settlement is unavailable.'})
})


test('requires the configured holder or disclosed role and its own registered settlement custody', t => {
  const directory = mkdtempSync(join(tmpdir(), 'invoice-authority-'))
  t.after(() => rmSync(directory, {recursive: true, force: true}))
  const configure = (name, accessKind, methods) => {
    const path = join(directory, name + '.cjs')
    writeFileSync(path, `module.exports = {
      accessKind: '${accessKind}', portalOrigin: '${portalOrigin}', gatewayEndpoint: '${gatewayEndpoint}',
      ${methods}
    }`)
    return path
  }
  const separateSelection = 'async resolveSettlementSelection() { return undefined }'
  assert.throws(() => sdk.openConfiguredVersionedInvoiceBalanceRoute('./authority.cjs', 'indexed'), /configuration is invalid/)
  for (const accessKind of ['indexed', 'disclosed']) {
    const missing = configure(accessKind + '-missing', accessKind, separateSelection)
    assert.throws(() => sdk.openConfiguredVersionedInvoiceBalanceRoute(missing, accessKind), /configuration is invalid/)
    const badCustody = configure(accessKind + '-wrong-custody', accessKind, separateSelection + ', resolveSettlementCommunication: true')
    assert.throws(() => sdk.openConfiguredVersionedInvoiceBalanceRoute(badCustody, accessKind), /configuration is invalid/)
    const documentsOnly = configure(accessKind + '-documents', accessKind,
      'async resolveSelection() { throw new Error("document consent grants must be independent") }')
    assert.throws(() => sdk.openConfiguredVersionedInvoiceBalanceRoute(documentsOnly, accessKind), /configuration is invalid/)
    const ready = configure(accessKind + '-ready', accessKind, separateSelection + ', async resolveSettlementCommunication() {}')
    assert.equal(typeof sdk.openConfiguredVersionedInvoiceBalanceRoute(ready, accessKind), 'function')
    const otherKind = accessKind === 'indexed' ? 'disclosed' : 'indexed'
    assert.throws(() => sdk.openConfiguredVersionedInvoiceBalanceRoute(ready, otherKind), /configuration is invalid/)
  }
})


test('reads versioned amounts through registered settlement custody and never falls back to Gateway GET', async () => {
  const {receipts, adjudicationReference: _privateReference, ...publicSettlement} = {...settlement, ...allocation}
  const requests = []
  const encryptedRequest = 'seal.key.iv.payload.tag'
  const encryptedReply = 'reply.key.iv.payload.tag'
  let sealed
  let reply = {}
  let resultBalance = publicSettlement
  let authorized = true
  const custody = {
    async seal(message) {
      sealed = message
      const [{id: communicationId, relationships}] = message.body.data
      assert.equal(relationships.operationDocument.data.id, message.attachments[0].id)
      assert.deepEqual(message.attachments[0].data.json.data, [{type: 'Invoice', id: invoiceReference,
        meta: {request: {method: 'GET', operation: 'read-invoice-settlement'}, manifestVersion: invoiceVersion}}])
      assert.ok(communicationId)
      return encryptedRequest
    },
    async openVerifiedReply(value) {
      assert.equal(value, encryptedReply)
      return {inReplyTo: sealed.id, threadId: sealed.thid,
        results: [{communicationId: sealed.body.data[0].id, settlement: resultBalance}], ...reply}
    },
  }
  const route = sdk.createVersionedInvoiceBalanceRoute({portalOrigin, gatewayEndpoint,
    async resolveSelection() {return {...selection, gatewayAccessToken: 'settlement-only-token'}},
    async resolveSettlementCommunication(cookie, selected) {
      assert.equal(cookie, 'sid=fixture')
      assert.deepEqual(selected, {...selection, gatewayAccessToken: 'settlement-only-token'})
      return authorized ? custody : undefined
    },
    async fetch(input, init) {
      requests.push([new URL(input).pathname, init.method])
      assert.equal(init.headers.authorization, 'Bearer settlement-only-token')
      assert.deepEqual(JSON.parse(init.body), {request: encryptedRequest})
      return new URL(input).pathname.endsWith('/_result')
        ? Response.json({response: encryptedReply}) : new Response(null, {status: 202})
    },
  })
  const request = () => new Request(url + '&version=' + invoiceVersion,
    {headers: {cookie: 'sid=fixture', 'sec-fetch-site': 'same-origin'}})
  const result = await route(request())
  assert.equal(result.status, 200)
  assert.deepEqual(await result.json(), {...publicSettlement, ownerPaidToClinicMinor: 10000,
    insurerPaidToClinicMinor: 0, ownerReimbursedMinor: 8000})
  const wire = [['/v1/didcomm/communications', 'POST'], ['/v1/didcomm/communications/_result', 'POST']]
  assert.deepEqual(requests, wire)
  reply = {inReplyTo: 'another-request'}
  assert.equal((await route(request())).status, 502)
  reply = {results: [{communicationId: 'not-our-communication', settlement: publicSettlement}]}
  assert.equal((await route(request())).status, 502)
  reply = {}
  for (const invalid of [{...publicSettlement, invoiceVersion: digest('other signed version')},
    {...publicSettlement, receipts}, {...publicSettlement, ownerResponsibilityMinor: 9999}]) {
    resultBalance = invalid
    assert.equal((await route(request())).status, 502)
  }
  authorized = false
  assert.equal((await route(request())).status, 404)
  assert.deepEqual(requests, Array.from({length: 6}, () => wire).flat())
})

test('prepares a version-pinned receipt once and verifies only the correlated encrypted durable acknowledgment', async () => {
  const {receipts, adjudicationReference: _private, ...publicSettlement} = {...settlement, ...allocation}
  const sent = []
  let sealed
  let duplicateSeals = 0
  let reply
  const requestText = 'request.key.iv.payload.tag'
  const replyText = 'reply.key.iv.payload.tag'
  const invoiceCommunication = {
    async seal(message) {
      duplicateSeals++
      sealed = message
      assert.deepEqual(message.attachments[0].data.json.data, [{
        type: 'Invoice', id: invoiceReference, meta: {manifestVersion: invoiceVersion,
          receiptReference: receipt.receiptReference, request: {method: 'POST', operation: 'record-invoice-settlement-receipt'}},
      }])
      return requestText
    },
    async openVerifiedReply(ciphertext) {
      assert.equal(ciphertext, replyText)
      return reply
    },
  }
  const client = new sdk.AntifraudGatewayClient({baseUrl: gatewayEndpoint, invoiceCommunication,
    bearerCredential: async () => 'recorder-only', async fetch(url, init) {
      const {pathname} = new URL(url)
      sent.push([pathname, init.method, JSON.parse(init.body)])
      assert.equal(init.headers.authorization, 'Bearer recorder-only')
      return pathname.endsWith('/_result')
        ? Response.json({response: replyText}) : new Response(null, {status: 202})
    },
  })
  const pending = await client.prepareRegisteredInvoiceSettlementReceipt(selection, receipt.receiptReference)
  await pending.submit()
  await pending.submit()
  const confirmation = {communicationId: sealed.body.data[0].id, settlement: publicSettlement, receiptRecorded: true}
  reply = {inReplyTo: sealed.id, threadId: sealed.thid, results: [confirmation]}
  assert.deepEqual(await pending.readReply(), publicSettlement)
  const prefix = '/v1/didcomm/communications'
  assert.deepEqual(sent, [prefix, prefix, prefix + '/_result'].map(path => [path, 'POST', {request: requestText}]))
  for (const invalid of [
    {...confirmation, receiptRecorded: false},
    {...confirmation, communicationId: 'other-operation'},
    {...confirmation, settlement: {...publicSettlement, invoiceVersion: digest('other manifest')}},
    {...confirmation, settlement: {...publicSettlement, receipts}},
  ]) {
    reply = {...reply, results: [invalid]}
    await assert.rejects(pending.readReply(), /expected|invalid/iu)
  }
  await assert.rejects(client.prepareRegisteredInvoiceSettlementReceipt(selection, 'invalid reference'), /receipt reference/u)
  assert.equal(duplicateSeals, 1)
})
