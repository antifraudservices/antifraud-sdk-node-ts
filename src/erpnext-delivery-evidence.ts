import {createHash} from 'node:crypto'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'

export type ErpNextDeliveryBinding = Readonly<{
  /** Resolved from the enrolled ERP installation and explicit counterpart mapping. */
  company: string
  customer: string
  salesOrder: string
  deliveryNote: string
  fileReference: string
  contentId: string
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

  return Object.freeze({
    async read(input: ErpNextDeliveryBinding) {
      const expected = {...input}
      if (![expected.salesOrder, expected.deliveryNote, expected.fileReference].every(value =>
        typeof value === 'string' && reference.test(value))
        || ![expected.company, expected.customer].every(value =>
          typeof value === 'string' && value.trim() === value && businessReference.test(value))
        || typeof expected.contentId !== 'string' || expected.contentId.length > 80) return
      try {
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
        const attachment = await record('File', expected.fileReference)
        if (attachment.is_private !== 1 || attachment.attached_to_doctype !== 'Delivery Note'
          || attachment.attached_to_name !== expected.deliveryNote) return
        const leaf = fileLeaf(attachment.file_url)
        if (!leaf) return
        const bytes = await boundedResponse(await get(privatePdf + encodeURIComponent(leaf), 'application/pdf'), maximumFileBytes, 'application/pdf')
        if (!bytes.subarray(0, 5).equals(Buffer.from('%PDF-'))
          || buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest()) !== expected.contentId) return
        return Object.freeze({contentId: expected.contentId, bytes: new Uint8Array(bytes), fileName: leaf, mediaType: 'application/pdf' as const})
      } catch {
        // A denied document, unavailable installation and invalid source reveal no ERP record.
        return undefined
      }
    },
  })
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
