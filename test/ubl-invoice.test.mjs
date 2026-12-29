// Flow contract: derive the exact supported accounting fields from the retained UBL Invoice original. Reject ambiguous namespaces, conflicting values, unsafe XML and unhandled commercial adjustments before creating an ERP draft. A zero-EUR checkout remains a zero-payable draft without currency conversion. Reconcile exact declared header taxes and preserve their scheme, category and amount for the approved accounting installation. Preserve declared billing periods and actual delivery dates at their own scope without inferring issuance or due dates.
// A QuickBooks review maps only the approved source organization, vendor, account and items. Keep the exact original invoice reference and version outside the provider's transaction number.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {prepareQuickBooksBillReview, readUblInvoiceForDraft} from '../dist/index.js'

const invoice = `<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
 xmlns:x="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2"
 xmlns:y="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2">
 <x:ID>FARM-42</x:ID><x:IssueDate>2026-12-24</x:IssueDate><x:DueDate>2027-01-24</x:DueDate>
 <x:DocumentCurrencyCode>CAD</x:DocumentCurrencyCode>
 <y:DespatchDocumentReference><x:ID>DN-8</x:ID></y:DespatchDocumentReference>
 <y:ReceiptDocumentReference><x:ID>ACCEPT-8</x:ID></y:ReceiptDocumentReference>
 <y:AccountingSupplierParty><y:Party><y:PartyIdentification><x:ID schemeID="test">SUP-7</x:ID></y:PartyIdentification></y:Party></y:AccountingSupplierParty>
 <y:LegalMonetaryTotal><x:PayableAmount currencyID="CAD">120.00</x:PayableAmount></y:LegalMonetaryTotal>
 <y:InvoiceLine><x:ID>1</x:ID><x:InvoicedQuantity unitCode="C62">2</x:InvoicedQuantity>
 <x:LineExtensionAmount currencyID="CAD">120.00</x:LineExtensionAmount>
 <y:Item><y:SellersItemIdentification><x:ID>ITEM-A</x:ID></y:SellersItemIdentification></y:Item>
 <y:Price><x:PriceAmount currencyID="CAD">60.00</x:PriceAmount></y:Price></y:InvoiceLine>
</Invoice>`

test('prepares a QuickBooks bill for review with exact source scope and approved accounting values', () => {
  const sourceOrganizationReference = 'org:buyer'
  const manifestVersion = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(invoice).digest())
  const source = {sourceOrganizationReference, manifestVersion, invoice: readUblInvoiceForDraft(Buffer.from(invoice))}
  const profile = {sourceOrganizationReference, companyId: '42', currency: 'CAD', payableAccountId: '12',
    supplier: {id: 'SUP-7', scheme: 'test', vendorId: '23', items: [{id: 'ITEM-A', unit: 'C62', itemId: '31'}]}}
  assert.deepEqual(prepareQuickBooksBillReview(source, profile), {
    companyId: '42', sourceOrganizationReference, invoiceReference: 'FARM-42', manifestVersion, expectedTotalMinor: '12000',
    bill: {VendorRef: {value: '23'}, APAccountRef: {value: '12'}, CurrencyRef: {value: 'CAD'},
      TxnDate: '2026-12-24', DueDate: '2027-01-24',
      Line: [{Amount: 120, DetailType: 'ItemBasedExpenseLineDetail',
        ItemBasedExpenseLineDetail: {ItemRef: {value: '31'}, Qty: 2, UnitPrice: 60}}]},
  })
  assert.throws(() => prepareQuickBooksBillReview({...source, sourceOrganizationReference: 'org:other'}, profile), /organization/u)
  assert.throws(() => prepareQuickBooksBillReview(source, {...profile, currency: 'USD'}), /currency/u)
  assert.throws(() => prepareQuickBooksBillReview(source, {...profile, supplier: {...profile.supplier, scheme: 'other'}}), /vendor/u)
  assert.throws(() => prepareQuickBooksBillReview(source, {...profile, supplier: {...profile.supplier, items: []}}), /item/u)
  assert.throws(() => prepareQuickBooksBillReview({...source, invoice: {...source.invoice,
    taxes: [{schemeId: 'GST', categoryId: 'S', amount: '6.00'}]}}, profile), /tax/u)
  assert.throws(() => prepareQuickBooksBillReview({...source, invoice: {...source.invoice, payableAmount: '120.01'}}, profile), /total/u)
})

test('reads the UBL namespace paths and preserves decimals and fulfillment references', () => {
  assert.deepEqual(readUblInvoiceForDraft(Buffer.from(invoice)), {
    invoiceId: 'FARM-42', issueDate: '2026-12-24', dueDate: '2027-01-24', currency: 'CAD',
    supplierId: 'SUP-7', supplierIdScheme: 'test', payableAmount: '120.00',
    despatchReferences: ['DN-8'], receiptReferences: ['ACCEPT-8'],
    lines: [{lineId: '1', itemId: 'ITEM-A', quantity: '2', unit: 'C62', unitPrice: '60.00', lineAmount: '120.00'}],
  })
})

test('accepts a zero-EUR invoice for the authorized sandbox licence offer', () => {
  const zero = invoice.replaceAll('CAD', 'EUR').replaceAll('120.00', '0.00').replace('60.00', '0.00')
  const draft = readUblInvoiceForDraft(Buffer.from(zero))
  assert.equal(draft.currency, 'EUR')
  assert.equal(draft.payableAmount, '0.00')
  assert.equal(draft.lines[0].quantity, '2')
  assert.equal(draft.lines[0].unitPrice, '0.00')
  assert.equal(draft.lines[0].lineAmount, '0.00')
  assert.throws(() => readUblInvoiceForDraft(Buffer.from(zero.replace('currencyID="EUR"', 'currencyID="CAD"'))), /inconsistent currencies/u)
  assert.throws(() => readUblInvoiceForDraft(Buffer.from(zero.replaceAll('EUR', 'GBP'))), /Unsupported UBL draft currency/u)
})

const datedInvoice = invoice
  .replace('<y:DespatchDocumentReference>', `
    <y:InvoicePeriod><x:StartDate>2026-11-01</x:StartDate><x:EndDate>2026-11-30</x:EndDate></y:InvoicePeriod>
    <y:InvoicePeriod><x:StartDate>2026-12-05</x:StartDate></y:InvoicePeriod>
    <y:InvoicePeriod><x:DescriptionCode>35</x:DescriptionCode></y:InvoicePeriod>
    <y:DespatchDocumentReference>`)
  .replace('<y:LegalMonetaryTotal>', `
    <y:Delivery><x:ActualDeliveryDate>2026-11-25</x:ActualDeliveryDate></y:Delivery>
    <y:Delivery><x:ActualDeliveryDate>2026-12-03</x:ActualDeliveryDate></y:Delivery>
    <y:Delivery><y:RequestedDeliveryPeriod><x:EndDate>2026-12-07</x:EndDate></y:RequestedDeliveryPeriod></y:Delivery>
    <y:LegalMonetaryTotal>`)
  .replace('<y:Item>', `
    <y:InvoicePeriod><x:EndDate>2026-11-22</x:EndDate></y:InvoicePeriod>
    <y:Delivery><x:ActualDeliveryDate>2026-11-28</x:ActualDeliveryDate></y:Delivery>
    <y:Item>`)

test('keeps invoice and line periods, actual delivery dates, emission and due date independent', () => {
  const projected = readUblInvoiceForDraft(Buffer.from(datedInvoice))
  assert.equal(projected.issueDate, '2026-12-24')
  assert.equal(projected.dueDate, '2027-01-24')
  assert.deepEqual(projected.invoicePeriods, [
    {startDate: '2026-11-01', endDate: '2026-11-30'}, {startDate: '2026-12-05'},
  ])
  assert.deepEqual(projected.actualDeliveryDates, ['2026-11-25', '2026-12-03'])
  assert.deepEqual(projected.lines[0].invoicePeriods, [{endDate: '2026-11-22'}])
  assert.deepEqual(projected.lines[0].actualDeliveryDates, ['2026-11-28'])
  assert.equal(projected.payableAmount, '120.00')
  assert.deepEqual(projected.receiptReferences, ['ACCEPT-8'])
})

test('rejects reversed periods, invalid actual dates and ambiguous date elements', () => {
  for (const changed of [
    datedInvoice.replace('2026-11-01', '2026-12-01'),
    datedInvoice.replace('2026-11-28', '2026-02-30'),
    datedInvoice.replace('</x:StartDate>', '</x:StartDate><x:StartDate>2026-11-02</x:StartDate>'),
    datedInvoice.replace('</x:ActualDeliveryDate>', '</x:ActualDeliveryDate><x:ActualDeliveryDate>2026-11-26</x:ActualDeliveryDate>'),
  ]) assert.throws(() => readUblInvoiceForDraft(Buffer.from(changed)), /UBL/)
})

test('rejects ambiguous, unsafe and unsupported projections', () => {
  for (const broken of [
    invoice.replace('Invoice-2', 'ForeignInvoice'),
    invoice.replace('<x:ID>FARM-42</x:ID>', '<x:ID>FARM-42</x:ID><x:ID>INJECTED</x:ID>'),
    invoice.replace('<x:ID>FARM-42</x:ID>', '<x:ID xmlns:x="urn:unrelated">FARM-42</x:ID>'),
    invoice.replace('2026-12-24', '2026-02-31'),
    invoice.replace('<Invoice ', '<!DOCTYPE Invoice SYSTEM "urn:fixture"><Invoice '),
    invoice.replace('120.00</x:PayableAmount>', '125.00</x:PayableAmount>'),
    invoice.replace('currencyID="CAD">60.00', 'currencyID="USD">60.00'),
    invoice.replace('unitCode="C62">2', 'unitCode="C62">2e0'),
    invoice.replace('</y:Price>', '<x:BaseQuantity>2</x:BaseQuantity></y:Price>'),
    invoice.replace('<y:LegalMonetaryTotal>', '<y:AllowanceCharge/><y:LegalMonetaryTotal>'),
    invoice.replace('</Invoice>', '<y:TaxTotal><x:TaxAmount currencyID="CAD">5.00</x:TaxAmount></y:TaxTotal></Invoice>'),
    invoice.replace('>ITEM-A<', '><x:ID>ITEM-A</x:ID><'),
  ]) assert.throws(() => readUblInvoiceForDraft(Buffer.from(broken)))
})


function taxTotal(scheme, category, amount) {
  return `<y:TaxTotal><x:TaxAmount currencyID="CAD">${amount}</x:TaxAmount>
    <y:TaxSubtotal><x:TaxableAmount currencyID="CAD">120.00</x:TaxableAmount>
      <x:TaxAmount currencyID="CAD">${amount}</x:TaxAmount>
      <y:TaxCategory><x:ID>${category}</x:ID><y:TaxScheme><x:ID>${scheme}</x:ID></y:TaxScheme></y:TaxCategory>
    </y:TaxSubtotal></y:TaxTotal>`
}
const taxHeaders = taxTotal('GST', 'standard', '6.00') + taxTotal('PST', 'standard', '8.40')
const taxedInvoice = invoice.replace('<y:LegalMonetaryTotal>', taxHeaders + `<y:LegalMonetaryTotal>
  <x:TaxExclusiveAmount currencyID="CAD">120.00</x:TaxExclusiveAmount>
  <x:TaxInclusiveAmount currencyID="CAD">134.40</x:TaxInclusiveAmount>`)
  .replace('120.00</x:PayableAmount>', '134.40</x:PayableAmount>')

test('preserves declared tax subtotals without deriving rates, and reconciles the payable amount', () => {
  const projected = readUblInvoiceForDraft(Buffer.from(taxedInvoice))
  assert.equal(projected.payableAmount, '134.40')
  assert.deepEqual(projected.taxes, [
    {schemeId: 'GST', categoryId: 'standard', amount: '6.00'},
    {schemeId: 'PST', categoryId: 'standard', amount: '8.40'},
  ])
  const usd = readUblInvoiceForDraft(Buffer.from(taxedInvoice.replaceAll('CAD', 'USD')))
  assert.equal(usd.currency, 'USD')
  assert.deepEqual(usd.taxes, projected.taxes)
})

test('rejects incomplete, duplicated, incompatible and unreconciled tax declarations', () => {
  for (const broken of [
    taxedInvoice.replace('6.00</x:TaxAmount>', '6.01</x:TaxAmount>'),
    taxedInvoice.replace('134.40</x:PayableAmount>', '134.41</x:PayableAmount>'),
    taxedInvoice.replace('134.40</x:TaxInclusiveAmount>', '134.41</x:TaxInclusiveAmount>'),
    taxedInvoice.replace('120.00</x:TaxExclusiveAmount>', '120.01</x:TaxExclusiveAmount>'),
    taxedInvoice.replace('<x:ID>PST</x:ID>', '<x:ID>GST</x:ID>'),
    taxedInvoice.replace('currencyID="CAD">6.00</x:TaxAmount>', 'currencyID="USD">6.00</x:TaxAmount>'),
    taxedInvoice.replace('<x:ID>standard</x:ID>', ''),
    taxedInvoice.replace('<y:Price>', taxTotal('GST', 'standard', '6.00') + '<y:Price>'),
    taxedInvoice.replace('<y:TaxSubtotal>', '<x:TaxIncludedIndicator>true</x:TaxIncludedIndicator><y:TaxSubtotal>'),
    taxedInvoice.replace('<y:TaxSubtotal>', '<x:RoundingAmount currencyID="CAD">0.01</x:RoundingAmount><y:TaxSubtotal>'),
    taxedInvoice.replace('<x:DocumentCurrencyCode>CAD</x:DocumentCurrencyCode>',
      '<x:DocumentCurrencyCode>CAD</x:DocumentCurrencyCode><x:TaxCurrencyCode>USD</x:TaxCurrencyCode>'),
  ]) assert.throws(() => readUblInvoiceForDraft(Buffer.from(broken)))
})
