// Flow contract: the approved ERP installation supplies a submitted order, its exact submitted delivery note and a private PDF attached to that note. Changed bytes, unrelated rows and lost ERP authority yield no evidence. A submitted sales invoice preserves only reconciled additive taxes mapped through approved seller accounts.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'

const PDF = Buffer.from('%PDF-1.4\nProtected receipt\n%%EOF')
const contentId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(PDF).digest())
const input = {company: 'Fixture Feed Co', customer: 'Fixture Farm',
  salesOrder: 'SAL-ORD-129', deliveryNote: 'DN-129', fileReference: 'file129', contentId}
const order = {name: input.salesOrder, company: input.company, customer: input.customer, docstatus: 1,
  items: [{name: 'order-line-129', item_code: 'FEED', qty: 4}]}
const delivery = {name: input.deliveryNote, company: input.company, customer: input.customer, docstatus: 1, is_return: 0,
  items: [{against_sales_order: input.salesOrder, so_detail: 'order-line-129', item_code: 'FEED', qty: 2}]}
const file = {name: input.fileReference, attached_to_doctype: 'Delivery Note', attached_to_name: input.deliveryNote,
  is_private: 1, file_url: '/private/files/recipient%20copy.pdf', file_name: 'recipient copy.pdf'}

test('uses approved ERP metadata and checks exact private attachment bytes', async () => {
  let variant = 'valid'
  let fileReads = 0
  const reader = sdk.createErpNextDeliveryEvidenceReader({
    endpoint: 'https://erp.example', resolveToken: async () => 'key129:secret129',
    async fetch(url, init) {
      assert.equal(init.method, 'GET')
      assert.equal(new Headers(init.headers).get('authorization'), 'token key129:secret129')
      assert.equal(init.redirect, 'error')
      const target = new URL(url)
      assert.equal(target.origin, 'https://erp.example')
      switch (target.pathname) {
        case '/api/resource/Sales%20Order/SAL-ORD-129':
          return Response.json({data: {...order, ...(variant === 'wrong-customer' && {customer: 'Elsewhere'})}})
        case '/api/resource/Delivery%20Note/DN-129':
          if (variant === 'lost-role') return Response.json({message: 'private diagnostic'}, {status: 403})
          return Response.json({data: {...delivery,
            ...(variant === 'cancelled' && {docstatus: 2}),
            ...(variant === 'return' && {is_return: 1, return_against: 'DN-OLD'}),
            ...(variant === 'wrong-order-item' && {items: [{...delivery.items[0], so_detail: 'unrelated'}]}),
            ...(variant === 'wrong-line-order' && {items: [{...delivery.items[0], against_sales_order: 'SAL-OTHER'}]}),
          }})
        case '/api/resource/File/file129':
          return Response.json({data: {...file,
            ...(variant === 'wrong-file' && {attached_to_name: 'DN-OTHER'}),
            ...(variant === 'public-file' && {is_private: 0}),
            ...(variant === 'other-path' && {file_url: '/private/files/%2E%2E%2Fapi'}),
          }})
        case '/private/files/recipient%20copy.pdf':
          fileReads++
          return new Response(variant === 'changed' ? Buffer.from('%PDF-1.4\nchanged') : PDF,
            {headers: {'content-type': 'application/pdf'}})
        default: throw new Error('Unexpected ERP request.')
      }
    },
  })
  assert.deepEqual(await reader.read(input), {contentId, bytes: new Uint8Array(PDF), fileName: 'recipient copy.pdf', mediaType: 'application/pdf'})
  for (const invalid of ['cancelled', 'return', 'wrong-order-item', 'wrong-line-order', 'wrong-customer', 'lost-role',
    'wrong-file', 'public-file', 'other-path']) {
    variant = invalid
    assert.equal(await reader.read(input), undefined, invalid)
  }
  assert.equal(fileReads, 1)
  variant = 'changed'
  assert.equal(await reader.read(input), undefined)
  assert.equal(fileReads, 2)
  assert.equal(await reader.read({...input, salesOrder: '../System Manager'}), undefined)
})

test('reads a submitted sale and the exact private invoice PDF through the approved delivery chain', async () => {
  const binding = {...input, salesInvoice: 'INV-129'}
  const billed = {
    name: binding.salesInvoice, company: input.company, customer: input.customer, docstatus: 1, is_return: 0,
    currency: 'CAD', posting_date: '2026-12-27', due_date: '2027-01-02', grand_total: 129,
    net_total: 129, total_taxes_and_charges: 0, discount_amount: 0, rounding_adjustment: 0, taxes: [],
    items: [{name: 'sale-line-129', sales_order: input.salesOrder, delivery_note: input.deliveryNote,
      dn_detail: 'delivery-line-129', so_detail: 'order-line-129', item_code: 'FEED', uom: 'Nos',
      qty: 2, rate: 64.5, amount: 129, net_amount: 129}],
  }
  let overrides = {}
  let pdfReads = 0
  const reader = sdk.createErpNextDeliveryEvidenceReader({
    endpoint: 'https://erp.example', resolveToken: async () => 'key129:secret129',
    async fetch(url) {
      switch (decodeURIComponent(new URL(url).pathname)) {
        case '/api/resource/Sales Order/SAL-ORD-129': return Response.json({data: order})
        case '/api/resource/Delivery Note/DN-129':
          return Response.json({data: {...delivery, items: [{...delivery.items[0], name: 'delivery-line-129'}]}})
        case '/api/resource/Sales Invoice/INV-129': return Response.json({data: {...billed, ...overrides}})
        case '/api/resource/File/file129': return Response.json({data: {...file, attached_to_doctype: 'Sales Invoice', attached_to_name: 'INV-129'}})
        case '/private/files/recipient copy.pdf':
          pdfReads++
          return new Response(PDF, {headers: {'content-type': 'application/pdf'}})
        default: throw new Error('Unexpected ERP request.')
      }
    },
  })
  const result = await reader.readSalesInvoice(binding)
  assert.equal(result.contentId, contentId)
  assert.deepEqual(result.bytes, new Uint8Array(PDF))
  assert.equal(result.invoice.invoiceId, binding.salesInvoice)
  assert.equal(result.invoice.payableAmount, '129.00')
  assert.deepEqual(result.invoice.lines, [
    {lineId: 'sale-line-129', itemId: 'FEED', quantity: '2', unit: 'Nos', unitPrice: '64.50', lineAmount: '129.00'},
  ])
  for (overrides of [{docstatus: 0}, {docstatus: 2}, {customer: 'Other buyer'}, {grand_total: 0},
    {discount_amount: 1}, {posting_date: '2026-02-31'}, {total_taxes_and_charges: 4},
    {items: [{...billed.items[0], dn_detail: 'another-line'}]},
    {items: [{...billed.items[0], so_detail: 'another-order-line'}]},
    {items: [{...billed.items[0], qty: 4}]},
    {items: [{...billed.items[0], rate: 99}]},
    {items: [{...billed.items[0], rate: 64.501}]},
    {items: [...billed.items, {...billed.items[0], name: 'another-billed-line'}]},
  ]) {
    assert.equal(await reader.readSalesInvoice(binding), undefined, JSON.stringify(overrides))
  }
  assert.equal(pdfReads, 1)
  const sourceTax = {account_head: 'GST - Seller', charge_type: 'Actual', included_in_print_rate: 0,
    tax_amount: 6.45, tax_amount_after_discount_amount: 6.45}
  const taxedBinding = {...binding, taxAccounts: [{accountHead: 'GST - Seller', schemeId: 'GST', categoryId: 'standard'}]}
  overrides = {grand_total: 135.45, total_taxes_and_charges: 6.45, taxes: [sourceTax]}
  assert.equal(await reader.readSalesInvoice(binding), undefined)
  const taxed = await reader.readSalesInvoice(taxedBinding)
  assert.equal(taxed?.invoice.payableAmount, '135.45')
  assert.deepEqual(taxed.invoice.taxes, [{schemeId: 'GST', categoryId: 'standard', amount: '6.45'}])
  for (const badTax of [{...sourceTax, account_head: 'Other Account'}, {...sourceTax, included_in_print_rate: 1},
    {...sourceTax, tax_amount_after_discount_amount: 6}, {...sourceTax, tax_amount: 8}]) {
    overrides = {...overrides, taxes: [badTax]}
    assert.equal(await reader.readSalesInvoice(taxedBinding), undefined)
  }
  assert.equal(pdfReads, 2)
})
