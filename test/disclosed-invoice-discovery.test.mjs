// Flow contract: an accounting installation discovers complete invoice pairs from the scoped Gateway list alone. A signed PDF and UBL must share the source, version and evaluated receiver policy. Expired grants, ambiguous pairs and unrelated files are omitted, while session failures stop discovery. Discovery follows bounded, installation-scoped pages even when a page has no eligible items. Preparing the draft rechecks both grants and the original bytes before returning data to the ERP.
import assert from 'node:assert/strict'
import {createHash, randomUUID} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'

const cid = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const pdf = Buffer.from('%PDF-1.7\nSynthetic invoice')
const xml = Buffer.from(`<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
 xmlns:b="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2"
 xmlns:a="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2">
 <b:ID>INVOICE-42</b:ID><b:IssueDate>2026-12-24</b:IssueDate><b:DocumentCurrencyCode>CAD</b:DocumentCurrencyCode>
 <a:AccountingSupplierParty><a:Party><a:PartyIdentification><b:ID>SUPPLIER</b:ID></a:PartyIdentification></a:Party></a:AccountingSupplierParty>
 <a:LegalMonetaryTotal><b:PayableAmount currencyID="CAD">12.00</b:PayableAmount></a:LegalMonetaryTotal>
 <a:InvoiceLine><b:ID>1</b:ID><b:InvoicedQuantity unitCode="C62">1</b:InvoicedQuantity><b:LineExtensionAmount currencyID="CAD">12.00</b:LineExtensionAmount>
 <a:Item><a:SellersItemIdentification><b:ID>ITEM</b:ID></a:SellersItemIdentification></a:Item><a:Price><b:PriceAmount currencyID="CAD">12.00</b:PriceAmount></a:Price></a:InvoiceLine>
 </Invoice>`)
const version = cid('first version')
const otherVersion = cid('second version')

function entry(bytes, representation, manifestVersion = version, sourceOrganizationReference = 'org:buyer') {
  const artifactId = cid(bytes)
  return {grant: {id: randomUUID(), artifactId, sourceOrganizationReference, expiresAt: Date.now() + 60000},
    proof: {artifactId, status: 'verified', manifestVersion, representation, acceptedFulfillmentOriginals: 1}, bytes}
}

function fixture(rows, discover) {
  let fileReads = 0
  const missing = new Set()
  let denied = false
  let afterFile
  const client = new sdk.AntifraudGatewayClient({
    baseUrl: 'https://gateway.example',
    bearerCredential: async () => 'registered-installation',
    async fetch(target, init) {
      assert.equal(init.headers.authorization, 'Bearer registered-installation')
      assert.equal(init.redirect, 'error')
      if (denied) return new Response(null, {status: 401})
      const url = new URL(target)
      const [, , , id, action] = url.pathname.split('/')
      if (!id) return discover ? discover(url) : Response.json({items: rows.map(row => row.grant)})
      const row = rows.find(candidate => candidate.grant.id === id)
      if (!row || missing.has(id)) return new Response(null, {status: 404})
      if (action === 'verification') {
        assert.equal(url.search, '?representation=1')
        return Response.json(row.proof)
      }
      assert.equal(action, 'file')
      fileReads++
      afterFile?.()
      return new Response(row.bytes, {headers: {'content-length': String(row.bytes.length),
        'content-type': row.proof.representation === 'invoice-pdf' ? 'application/pdf' : 'application/xml'}})
    },
  })
  return {client, missing, count: () => fileReads, deny: () => {denied = true}, afterFile: callback => {afterFile = callback}}
}

test('discovers scoped complete pairs without reading files or crossing source and version', async () => {
  const first = entry(pdf, 'invoice-pdf')
  const second = entry(xml, 'invoice-ubl')
  const incomplete = entry(pdf, 'invoice-pdf', otherVersion)
  const foreign = entry(xml, 'invoice-ubl', otherVersion, 'org:unrelated')
  const skipped = entry(Buffer.from('legacy'), 'invoice-pdf')
  delete skipped.proof.acceptedFulfillmentOriginals
  const expired = entry(pdf, 'invoice-pdf', cid('expired version'))
  const {client, missing, count, deny} = fixture([foreign, second, incomplete, skipped, expired, first])
  missing.add(expired.grant.id)
  assert.deepEqual(await sdk.discoverDisclosedInvoicePairs(client), [{
    sourceOrganizationReference: first.grant.sourceOrganizationReference, manifestVersion: version,
    acceptedFulfillmentOriginals: 1, pdf: first.grant, ubl: second.grant,
  }])
  assert.equal(count(), 0)
  deny()
  await assert.rejects(sdk.discoverDisclosedInvoicePairs(client), {status: 401})
})

test('refuses conflicting representations and rechecks authorization after both exact file reads', async () => {
  const first = entry(pdf, 'invoice-pdf')
  const second = entry(xml, 'invoice-ubl')
  const competing = entry(Buffer.from('%PDF-1.7\nOther bytes'), 'invoice-pdf')
  const {client: conflict} = fixture([first, second, competing])
  assert.deepEqual(await sdk.discoverDisclosedInvoicePairs(conflict), [])
  const {client, missing, afterFile} = fixture([first, second])
  const [pair] = await sdk.discoverDisclosedInvoicePairs(client)
  const different = 'org:other'
  await assert.rejects(sdk.readDisclosedInvoiceForDraft(client, {
    ...pair, sourceOrganizationReference: different,
    pdf: {...pair.pdf, sourceOrganizationReference: different},
    ubl: {...pair.ubl, sourceOrganizationReference: different},
  }), /current authorized disclosure/u)
  await assert.rejects(sdk.readDisclosedInvoiceForDraft(client, {...pair, acceptedFulfillmentOriginals: undefined}),
    /Invalid invoice disclosure pair/u)
  const draft = await sdk.readDisclosedInvoiceForDraft(client, pair)
  assert.equal(draft.invoice.invoiceId, 'INVOICE-42')
  assert.deepEqual(Buffer.from(draft.pdf.bytes), pdf)
  assert.deepEqual(Buffer.from(draft.ubl.bytes), xml)
  afterFile(() => missing.add(second.grant.id))
  await assert.rejects(sdk.readDisclosedInvoiceForDraft(client, pair), {status: 404})
})


test('follows an empty accounting page and pairs representations filed on different pages', async () => {
  const first = entry(pdf, 'invoice-pdf')
  const second = entry(xml, 'invoice-ubl')
  const cursors = ['a'.repeat(64) + '.' + 'b'.repeat(64), 'c'.repeat(64) + '.' + 'd'.repeat(64)]
  const pages = []
  const {client} = fixture([first, second], url => {
    assert.equal(url.searchParams.get('page'), '1')
    const cursor = url.searchParams.get('cursor')
    pages.push(cursor)
    if (!cursor) return Response.json({items: [], nextCursor: cursors[0]})
    if (cursor === cursors[0]) return Response.json({items: [first.grant], nextCursor: cursors[1]})
    assert.equal(cursor, cursors[1])
    return Response.json({items: [second.grant]})
  })
  const result = await sdk.discoverDisclosedInvoicePairs(client)
  assert.deepEqual(result.map(pair => [pair.pdf.id, pair.ubl.id]), [[first.grant.id, second.grant.id]])
  assert.deepEqual(pages, [null, ...cursors])
  const draft = await sdk.readDisclosedInvoiceForDraft(client, result[0])
  assert.equal(draft.invoice.invoiceId, 'INVOICE-42')
})


test('supports an older Gateway and refuses nonadvancing pages', async () => {
  const rows = [entry(pdf, 'invoice-pdf'), entry(xml, 'invoice-ubl')]
  const calls = []
  const {client: legacy} = fixture(rows, url => {
    calls.push(url.search)
    return url.search ? new Response(null, {status: 400}) : Response.json({items: rows.map(row => row.grant)})
  })
  assert.equal((await sdk.discoverDisclosedInvoicePairs(legacy)).length, 1)
  assert.deepEqual(calls, ['?page=1', ''])
  const cursor = 'b'.repeat(64) + '.' + 'f'.repeat(64)
  const {client: repeating} = fixture(rows, () => Response.json({items: [], nextCursor: cursor}))
  await assert.rejects(sdk.discoverDisclosedInvoicePairs(repeating), /repeated an accounting disclosure cursor/u)
})
