// Flow contract: the portal resolves its authenticated selection and displays only the exact authorized invoice settlement. A stale version, claimed authority, cross-site request or revoked session yields no receipt. A server worker can submit only a provider receipt reference and requires its verified readback.
// New Gateways return a complete, internally consistent allocation. A legacy balance-only response remains readable without assuming either party's responsibility.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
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
    assert.equal(input, gatewayEndpoint + '/v1/document-index/invoice-settlements/' + invoiceReference)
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
