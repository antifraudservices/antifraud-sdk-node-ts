import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {readDisclosedInvoiceForDraft} from './disclosed-invoice-discovery.js'

type InvoiceSource = Pick<Awaited<ReturnType<typeof readDisclosedInvoiceForDraft>>,
  'invoice' | 'sourceOrganizationReference' | 'manifestVersion'>

export type QuickBooksBillReviewProfile = Readonly<{
  sourceOrganizationReference: string
  companyId: string
  currency: 'CAD' | 'USD' | 'EUR'
  payableAccountId: string
  supplier: Readonly<{
    id: string
    scheme?: string
    vendorId: string
    items: readonly Readonly<{id: string; unit: string; itemId: string}>[]
  }>
}>

function numericId(value: string) {
  return typeof value === 'string' && /^[0-9]+$/u.test(value)
}

function scaledDecimal(text: string, scale: number) {
  if (typeof text !== 'string' || !/^\d{1,12}(?:\.\d{1,6})?$/u.test(text)) {
    throw new Error('Invalid QuickBooks amount or quantity.')
  }
  const [whole, fraction = ''] = text.split('.')
  const value = Number(text)
  const exact = BigInt(whole + fraction.padEnd(scale, '0'))
  if (fraction.length > scale || exact > BigInt(Number.MAX_SAFE_INTEGER)
    || BigInt(value.toFixed(scale).replace('.', '')) !== exact) {
    throw new Error('QuickBooks cannot represent the exact amount or quantity.')
  }
  return {value, exact}
}

/** Prepare a proposed bill from verified UBL. Intuit is not called. */
export function prepareQuickBooksBillReview(source: InvoiceSource, profile: QuickBooksBillReviewProfile) {
  if (!source.sourceOrganizationReference || source.sourceOrganizationReference !== profile.sourceOrganizationReference) {
    throw new Error('The source organization is not approved for this QuickBooks connection.')
  }
  assertSha3_384EvidenceContentId(source.manifestVersion)
  const {invoice} = source
  if (invoice.currency !== profile.currency || !['CAD', 'USD', 'EUR'].includes(profile.currency)) {
    throw new Error('The QuickBooks payable currency does not match the issued invoice.')
  }
  if (!numericId(profile.companyId) || !numericId(profile.payableAccountId)) {
    throw new Error('An approved QuickBooks company and payable account are required.')
  }
  const {supplier} = profile
  if (supplier.id !== invoice.supplierId || supplier.scheme !== invoice.supplierIdScheme || !numericId(supplier.vendorId)) {
    throw new Error('An approved QuickBooks vendor mapping is required.')
  }
  if (invoice.taxes?.length) throw new Error('A QuickBooks tax mapping is required for this invoice.')

  let sum = 0n
  const lines = invoice.lines.map(line => {
    const mappings = supplier.items.filter(item => item.id === line.itemId && item.unit === line.unit)
    const [mapping] = mappings
    if (mappings.length !== 1 || !mapping || !numericId(mapping.itemId)) throw new Error('An exact QuickBooks item mapping is required.')
    const amount = scaledDecimal(line.lineAmount, 2)
    const qty = scaledDecimal(line.quantity, 6)
    const unitPrice = scaledDecimal(line.unitPrice, 2)
    if (qty.exact <= 0n || qty.exact * unitPrice.exact !== amount.exact * 1_000_000n) {
      throw new Error('The QuickBooks line total does not match its quantity and price.')
    }
    sum += amount.exact
    return {Amount: amount.value, DetailType: 'ItemBasedExpenseLineDetail' as const,
      ItemBasedExpenseLineDetail: {ItemRef: {value: mapping.itemId}, Qty: qty.value, UnitPrice: unitPrice.value}}
  })
  if (!lines.length || sum !== scaledDecimal(invoice.payableAmount, 2).exact) {
    throw new Error('The QuickBooks total does not match the issued invoice.')
  }
  return {companyId: profile.companyId, sourceOrganizationReference: source.sourceOrganizationReference,
    invoiceReference: invoice.invoiceId, manifestVersion: source.manifestVersion, expectedTotalMinor: String(sum),
    bill: {VendorRef: {value: supplier.vendorId}, APAccountRef: {value: profile.payableAccountId},
      CurrencyRef: {value: profile.currency}, TxnDate: invoice.issueDate, ...(invoice.dueDate ? {DueDate: invoice.dueDate} : {}), Line: lines}}
}

/** Reuse the enrolled connector's exact, current Antifraud disclosure checks before mapping a bill. */
export async function readQuickBooksBillReview(
  client: Parameters<typeof readDisclosedInvoiceForDraft>[0], pair: Parameters<typeof readDisclosedInvoiceForDraft>[1],
  profile: QuickBooksBillReviewProfile,
) {
  if (pair.sourceOrganizationReference !== profile.sourceOrganizationReference) {
    throw new Error('The source organization is not approved for this QuickBooks connection.')
  }
  return prepareQuickBooksBillReview(await readDisclosedInvoiceForDraft(client, pair), profile)
}
