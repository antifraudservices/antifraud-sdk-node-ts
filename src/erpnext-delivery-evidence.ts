import {createHash} from 'node:crypto'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import type {UblDeclaredTax} from './ubl-invoice.js'

export type ErpNextDeliveryBinding = Readonly<{
  /** Resolved from the enrolled ERP installation and explicit counterpart mapping. */
  company: string
  customer: string
  salesOrder: string
  deliveryNote: string
  fileReference: string
  contentId: string
}>

type SalesTaxAccount = Readonly<{accountHead: string; schemeId: string; categoryId: string}>

export type ErpNextSalesInvoiceBinding = ErpNextDeliveryBinding & Readonly<{
  salesInvoice: string
  /** Optional supplier-side classification of exact approved ERP tax accounts. */
  taxAccounts?: readonly SalesTaxAccount[]
}>

type ReaderConfiguration = Readonly<{
  endpoint: string
  /** Kept in the server-owned installation credential store as api_key:api_secret. */
  resolveToken(): Promise<string | undefined>
  fetch?: typeof fetch
  allowLoopbackTest?: boolean
}>

type Row = Record<string, unknown>
const reference = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,139}$/u
const businessReference = /^[^\p{Cc}\p{Cs}]{1,140}$/u
const tokenShape = /^[A-Za-z0-9_-]{1,128}:[A-Za-z0-9_-]{1,128}$/u
const privatePdf = '/private/files/'
const maximumFileBytes = 8 * 1024 * 1024
const maximumRecordBytes = 1024 * 1024

/** Read evidence for one order and delivery under already verified installation and counterpart bindings. */
export function createErpNextDeliveryEvidenceReader(config: ReaderConfiguration) {
  const base = new URL(config.endpoint)
  const test = config.allowLoopbackTest && process.env.NODE_ENV === 'test' && base.protocol === 'http:' && base.hostname === '127.0.0.1'
  if ((base.protocol !== 'https:' && !test) || base.username || base.password || base.pathname !== '/' || base.search || base.hash) {
    throw new TypeError('A configured HTTPS ERPNext installation is required.')
  }

  async function readContext(expected: ErpNextDeliveryBinding) {
    if (![expected.salesOrder, expected.deliveryNote, expected.fileReference].every(value =>
      typeof value === 'string' && reference.test(value))
      || ![expected.company, expected.customer].every(value =>
        typeof value === 'string' && value.trim() === value && businessReference.test(value))
      || typeof expected.contentId !== 'string' || expected.contentId.length > 80) return
    assertSha3_384EvidenceContentId(expected.contentId)
    const token = await config.resolveToken()
    if (typeof token !== 'string' || !tokenShape.test(token)) return
    const signal = AbortSignal.timeout(20_000)
    const get = (path: string, accept: string) => (config.fetch ?? fetch)(new URL(path, base), {
      method: 'GET', headers: {accept, authorization: 'token ' + token}, redirect: 'error', cache: 'no-store', signal,
    })
    const record = async (doctype: string, name: string) => {
      const response = await get('/api/resource/' + encodeURIComponent(doctype) + '/' + encodeURIComponent(name), 'application/json')
      const payload: unknown = JSON.parse(new TextDecoder('utf-8', {fatal: true})
        .decode(await boundedResponse(response, maximumRecordBytes, 'application/json')))
      if (!isObject(payload) || !isObject(payload.data) || payload.data.name !== name) throw new Error('Invalid ERPNext record.')
      return payload.data
    }
    const [order, delivery] = await Promise.all([
      record('Sales Order', expected.salesOrder), record('Delivery Note', expected.deliveryNote),
    ])
    if (!validDelivery(expected, order, delivery)) return
    return {
      record, delivery,
      async readPdf(doctype: string, id: string) {
        const attachment = await record('File', expected.fileReference)
        if (attachment.is_private !== 1 || attachment.attached_to_doctype !== doctype || attachment.attached_to_name !== id) return
        const leaf = fileLeaf(attachment.file_url)
        if (!leaf) return
        const bytes = await boundedResponse(await get(privatePdf + encodeURIComponent(leaf), 'application/pdf'), maximumFileBytes, 'application/pdf')
        if (!bytes.subarray(0, 5).equals(Buffer.from('%PDF-'))
          || buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest()) !== expected.contentId) return
        return {contentId: expected.contentId, bytes: new Uint8Array(bytes), fileName: leaf, mediaType: 'application/pdf' as const}
      },
    }
  }

  return Object.freeze({
    async read(input: ErpNextDeliveryBinding) {
      const expected = {...input}
      try {
        const context = await readContext(expected)
        const pdf = await context?.readPdf('Delivery Note', expected.deliveryNote)
        return pdf && Object.freeze(pdf)
      } catch {
        return undefined
      }
    },
    async readSalesInvoice(input: ErpNextSalesInvoiceBinding) {
      try {
        const expected = structuredClone(input)
        if (typeof expected.salesInvoice !== 'string' || !reference.test(expected.salesInvoice)) return
        const context = await readContext(expected)
        if (!context) return
        const record = await context.record('Sales Invoice', expected.salesInvoice)
        const invoice = projectSalesInvoice(expected, record, context.delivery)
        if (!invoice) return
        const pdf = await context.readPdf('Sales Invoice', expected.salesInvoice)
        return pdf && Object.freeze({...pdf, invoice})
      } catch {
        return undefined
      }
    },
  })
}

function projectSalesInvoice(expected: ErpNextSalesInvoiceBinding, invoice: Row, delivery: Row) {
  const {currency, posting_date: issueDate, due_date: dueDate} = invoice
  if (invoice.docstatus !== 1 || invoice.is_return !== 0 || invoice.return_against
    || invoice.company !== expected.company || invoice.customer !== expected.customer
    || (currency !== 'CAD' && currency !== 'USD') || !isDate(issueDate) || !isDate(dueDate)
    || invoice.discount_amount !== 0 || invoice.rounding_adjustment !== 0
    || !Array.isArray(invoice.taxes) || invoice.taxes.length > 64
    || !Array.isArray(invoice.items) || !invoice.items.length || invoice.items.length > 500) return

  const deliveries = new Map<string, Row>()
  for (const line of delivery.items as Row[]) {
    if (typeof line.name !== 'string' || deliveries.has(line.name)) return
    deliveries.set(line.name, line)
  }
  const lineIds = new Set<string>()
  let total = 0n
  const lines = []
  for (const line of invoice.items) {
    if (!isObject(line) || typeof line.name !== 'string' || !reference.test(line.name) || lineIds.has(line.name)
      || typeof line.dn_detail !== 'string' || line.delivery_note !== expected.deliveryNote
      || line.sales_order !== expected.salesOrder || typeof line.item_code !== 'string' || !businessReference.test(line.item_code)
      || typeof line.uom !== 'string' || !businessReference.test(line.uom) || line.amount !== line.net_amount
      || (line.discount_amount !== undefined && line.discount_amount !== 0)) return
    const delivered = deliveries.get(line.dn_detail)
    if (!delivered || delivered.so_detail !== line.so_detail || delivered.item_code !== line.item_code) return
    const quantity = scaled(line.qty, 6)
    const deliveredQuantity = scaled(delivered.qty, 6)
    const price = scaled(line.rate, 2)
    const amount = scaled(line.amount, 2)
    if (quantity <= 0n || quantity > deliveredQuantity || price < 0n || amount < 0n
      || quantity * price !== amount * 1_000_000n) return
    deliveries.delete(line.dn_detail)
    lineIds.add(line.name)
    total += amount
    lines.push({lineId: line.name, itemId: line.item_code, quantity: String(line.qty), unit: line.uom,
      unitPrice: (line.rate as number).toFixed(2), lineAmount: (line.amount as number).toFixed(2)})
  }
  const taxes = projectSalesTaxes(invoice.taxes, expected.taxAccounts ?? [])
  if (!taxes) return
  const taxTotal = taxes.reduce((sum, row) => sum + scaled(Number(row.amount), 2), 0n)
  if (total !== scaled(invoice.net_total, 2) || taxTotal !== scaled(invoice.total_taxes_and_charges, 2)
    || total + taxTotal !== scaled(invoice.grand_total, 2)) return
  return {invoiceId: expected.salesInvoice, issueDate, dueDate, currency,
    payableAmount: (invoice.grand_total as number).toFixed(2), lines, ...(taxes.length ? {taxes} : {})}
}

function projectSalesTaxes(rows: readonly unknown[], accounts: readonly SalesTaxAccount[]): UblDeclaredTax[] | undefined {
  const taxes = []
  const classifications = new Set<string>()
  for (const row of rows) {
    if (!isObject(row) || row.charge_type !== 'Actual' || row.included_in_print_rate !== 0
      || (row.tax_amount_after_discount_amount !== undefined && row.tax_amount_after_discount_amount !== row.tax_amount)) return
    const approved = accounts.filter(account => account.accountHead === row.account_head)
    if (approved.length !== 1 || typeof row.tax_amount !== 'number' || scaled(row.tax_amount, 2) < 0n) return
    const {schemeId, categoryId} = approved[0]!
    if (!reference.test(schemeId) || !reference.test(categoryId)) return
    const classification = JSON.stringify([schemeId, categoryId])
    if (classifications.has(classification)) return
    classifications.add(classification)
    taxes.push({schemeId, categoryId, amount: row.tax_amount.toFixed(2)})
  }
  return taxes
}

function isDate(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/u.test(value)) return false
  const date = new Date(value)
  return Number.isFinite(date.valueOf()) && date.toISOString().startsWith(value + 'T')
}

function scaled(value: unknown, places: number): bigint {
  if (typeof value !== 'number' || !Number.isFinite(value) || Math.abs(value) >= 1e9
    || Number(value.toFixed(places)) !== value) throw new Error('Unsupported ERPNext amount.')
  return BigInt(value.toFixed(places).replace('.', ''))
}

function validDelivery(expected: ErpNextDeliveryBinding, order: Row, delivery: Row): boolean {
  if (order.docstatus !== 1 || delivery.docstatus !== 1 || delivery.is_return !== 0 || delivery.return_against
    || [order, delivery].some(row => row.company !== expected.company || row.customer !== expected.customer)
    || !Array.isArray(order.items) || !Array.isArray(delivery.items)
    || !order.items.length || order.items.length > 500 || !delivery.items.length || delivery.items.length > 500) return false
  const ordered = new Map<string, string>()
  for (const item of order.items) {
    if (!isObject(item) || typeof item.name !== 'string' || typeof item.item_code !== 'string'
      || !item.name || !item.item_code || ordered.has(item.name)) return false
    ordered.set(item.name, item.item_code)
  }
  return delivery.items.every(item => isObject(item) && item.against_sales_order === expected.salesOrder
    && typeof item.so_detail === 'string' && typeof item.item_code === 'string' && ordered.get(item.so_detail) === item.item_code
    && typeof item.qty === 'number' && Number.isFinite(item.qty) && item.qty > 0)
}

function fileLeaf(raw: unknown): string | undefined {
  if (typeof raw !== 'string' || !raw.startsWith(privatePdf) || raw.length > 1024) return
  const leaf = decodeURIComponent(raw.slice(privatePdf.length))
  if (!/^[^/%\\?#\p{Cc}\p{Cs}]{1,180}[.]pdf$/iu.test(leaf) || leaf.trim() !== leaf) return
  return leaf
}

function isObject(value: unknown): value is Row {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

async function boundedResponse(response: Response, limit: number, mediaType: string): Promise<Buffer> {
  if (response.status !== 200 || response.headers.get('content-type')?.split(';')[0]?.trim() !== mediaType
    || Number(response.headers.get('content-length')) > limit || !response.body) {
    await response.body?.cancel().catch(() => undefined)
    throw new Error('ERPNext evidence is unavailable.')
  }
  const reader = response.body.getReader()
  const parts: Uint8Array[] = []
  let size = 0
  try {
    for (;;) {
      const result = await reader.read()
      if (result.done) return Buffer.concat(parts, size)
      size += result.value.byteLength
      if (size > limit) {
        await reader.cancel().catch(() => undefined)
        throw new Error('ERPNext evidence exceeded the configured limit.')
      }
      parts.push(result.value)
    }
  } finally {
    reader.releaseLock()
  }
}
