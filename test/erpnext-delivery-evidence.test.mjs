// Flow contract: the approved ERP installation supplies a submitted order, its exact submitted delivery note and a private PDF attached to that note. Changed bytes, unrelated rows and lost ERP authority yield no evidence.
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
