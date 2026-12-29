import {createRequire} from 'node:module'

// Saxes 6 declarations fail exactOptionalPropertyTypes checking. Only the
// namespace-aware runtime surface consumed by this adapter is described here.
type XmlTag = Readonly<{
  uri: string
  local: string
  attributes: Readonly<Record<string, {uri: string; value: string}>>
}>
type XmlEvents = {
  doctype: string
  xmldecl: {encoding?: string; version?: string}
  opentag: XmlTag
  text: string
  cdata: string
  closetag: XmlTag
}
type XmlParser = {
  on<K extends keyof XmlEvents>(event: K, callback: (value: XmlEvents[K]) => void): void
  write(input: string): XmlParser
  close(): void
}
const {SaxesParser} = createRequire(import.meta.url)('saxes') as {
  SaxesParser: new (options: {xmlns: true}) => XmlParser
}

const ublNamespace = 'urn:oasis:names:specification:ubl:schema:xsd:Invoice-2'
const basic = 'urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2'
const aggregate = 'urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2'
const unsupportedAmounts = new Set(['AllowanceCharge', 'WithholdingTaxTotal', 'PrepaidPayment', 'PricingExchangeRate', 'TaxExchangeRate', 'PaymentExchangeRate', 'PaymentAlternativeExchangeRate'])
const unsupportedBasicAmounts = new Set(['BaseQuantity', 'PrepaidAmount', 'PayableRoundingAmount', 'AllowanceTotalAmount', 'ChargeTotalAmount', 'RoundingAmount', 'TransactionCurrencyTaxAmount'])
const inputLimit = 512 * 1024
const draftCurrencies = new Set(['CAD', 'USD', 'EUR'])

type InvoiceElement = {
  tag: XmlTag
  text: string
  children: InvoiceElement[]
}

export type UblDeclaredTax = Readonly<{schemeId: string; categoryId: string; amount: string}>

export type UblInvoicePeriod = Readonly<{startDate?: string; endDate?: string}>
type UblServiceDates = Readonly<{
  invoicePeriods?: readonly UblInvoicePeriod[]
  actualDeliveryDates?: readonly string[]
}>

export type UblInvoiceDraft = UblServiceDates & Readonly<{
  invoiceId: string
  issueDate: string
  dueDate?: string
  currency: string
  supplierId: string
  supplierIdScheme?: string
  payableAmount: string
  taxes?: readonly UblDeclaredTax[]
  despatchReferences: readonly string[]
  receiptReferences: readonly string[]
  lines: readonly (UblServiceDates & Readonly<{
    lineId: string
    itemId: string
    quantity: string
    unit: string
    unitPrice: string
    lineAmount: string
  }>)[]
}>

/** Extracts a bounded UBL Invoice 2 projection for CAD, USD and EUR drafts, including reconciled additive header taxes. This is neither schema validation nor issuer authentication. */
export function readUblInvoiceForDraft(original: Uint8Array): UblInvoiceDraft {
  const root = parseInvoice(original)
  const currency = requiredText(root, basic, 'DocumentCurrencyCode')
  if (!draftCurrencies.has(currency)) throw new Error('Unsupported UBL draft currency.')
  const party = required(required(root, aggregate, 'AccountingSupplierParty'), aggregate, 'Party')
  const supplier = required(required(party, aggregate, 'PartyIdentification'), basic, 'ID')
  const totals = required(root, aggregate, 'LegalMonetaryTotal')
  const payable = required(totals, basic, 'PayableAmount')
  const issueDate = calendarDate(required(root, basic, 'IssueDate'))
  const due = one(root, basic, 'DueDate')
  const dueDate = due ? calendarDate(due) : undefined
  const lines = children(root, aggregate, 'InvoiceLine').map(line => {
    const quantity = required(line, basic, 'InvoicedQuantity')
    const price = required(required(line, aggregate, 'Price'), basic, 'PriceAmount')
    const amount = required(line, basic, 'LineExtensionAmount')
    const item = required(required(line, aggregate, 'Item'), aggregate, 'SellersItemIdentification')
    const quantityText = value(quantity)
    const unit = attribute(quantity, 'unitCode')
    if (!unit || !/^[A-Z0-9]{1,3}$/u.test(unit)) throw new Error('An unambiguous UBL invoice unit code is required.')
    const scaledQuantity = decimal(quantityText, 6)
    if (scaledQuantity <= 0n || scaledQuantity * money(price, currency) !== money(amount, currency) * 1_000_000n) {
      throw new Error('The UBL invoice line does not match its quantity and price.')
    }
    return {
      lineId: requiredText(line, basic, 'ID'), itemId: requiredText(item, basic, 'ID'),
      quantity: quantityText, unit, unitPrice: value(price), lineAmount: value(amount), ...readServiceDates(line),
    }
  })
  const declaredTaxes = readDeclaredTaxes(root, currency)
  const net = lines.reduce((sum, line) => sum + decimal(line.lineAmount, 2), 0n)
  const tax = sumTaxes(declaredTaxes)
  const gross = money(payable, currency)
  const exclusive = one(totals, basic, 'TaxExclusiveAmount')
  const inclusive = one(totals, basic, 'TaxInclusiveAmount')
  const lineTotal = one(totals, basic, 'LineExtensionAmount')
  if (!lines.length || new Set(lines.map(line => line.lineId)).size !== lines.length || net + tax !== gross
    || (exclusive && money(exclusive, currency) !== net) || (inclusive && money(inclusive, currency) !== gross)
    || (lineTotal && money(lineTotal, currency) !== net)) {
    throw new Error('The UBL invoice lines and declared taxes do not reconcile to its payable amount.')
  }
  const supplierIdScheme = attribute(supplier, 'schemeID')
  return {
    invoiceId: requiredText(root, basic, 'ID'), issueDate, ...(dueDate ? {dueDate} : {}), currency,
    supplierId: value(supplier), ...(supplierIdScheme ? {supplierIdScheme} : {}), payableAmount: value(payable),
    despatchReferences: children(root, aggregate, 'DespatchDocumentReference').map(reference => requiredText(reference, basic, 'ID')),
    receiptReferences: children(root, aggregate, 'ReceiptDocumentReference').map(reference => requiredText(reference, basic, 'ID')),
    lines, ...readServiceDates(root), ...(declaredTaxes.length ? {taxes: declaredTaxes} : {}),
  }
}

function readServiceDates(node: InvoiceElement): UblServiceDates {
  const invoicePeriods = children(node, aggregate, 'InvoicePeriod').flatMap(period => {
    const start = one(period, basic, 'StartDate')
    const end = one(period, basic, 'EndDate')
    const startDate = start && calendarDate(start)
    const endDate = end && calendarDate(end)
    if (startDate && endDate && startDate > endDate) throw new Error('The UBL invoice period ends before it starts.')
    if (!startDate && !endDate) return []
    return [{...(startDate ? {startDate} : {}), ...(endDate ? {endDate} : {})}]
  })
  const actualDeliveryDates = children(node, aggregate, 'Delivery').flatMap(delivery => {
    const actual = one(delivery, basic, 'ActualDeliveryDate')
    return actual ? [calendarDate(actual)] : []
  })
  return {...(invoicePeriods.length ? {invoicePeriods} : {}),
    ...(actualDeliveryDates.length ? {actualDeliveryDates} : {})}
}

function sumTaxes(taxes: readonly UblDeclaredTax[]): bigint {
  return taxes.reduce((sum, tax) => sum + decimal(tax.amount, 2), 0n)
}

function readDeclaredTaxes(root: InvoiceElement, currency: string): UblDeclaredTax[] {
  const taxCurrency = one(root, basic, 'TaxCurrencyCode')
  if (taxCurrency && value(taxCurrency) !== currency) throw new Error('A separate UBL tax currency is unsupported.')
  const taxes = children(root, aggregate, 'TaxTotal').flatMap(total => {
    const included = one(total, basic, 'TaxIncludedIndicator')
    if (included && !['false', '0'].includes(value(included))) throw new Error('Inclusive UBL tax is unsupported.')
    const entries = children(total, aggregate, 'TaxSubtotal').map(subtotal => {
      const category = required(subtotal, aggregate, 'TaxCategory')
      const taxable = one(subtotal, basic, 'TaxableAmount')
      if (taxable) money(taxable, currency)
      const amount = required(subtotal, basic, 'TaxAmount')
      money(amount, currency)
      return {schemeId: requiredText(required(category, aggregate, 'TaxScheme'), basic, 'ID'),
        categoryId: requiredText(category, basic, 'ID'), amount: value(amount)}
    })
    if (!entries.length || sumTaxes(entries) !== money(required(total, basic, 'TaxAmount'), currency)) {
      throw new Error('The UBL declared tax subtotals do not reconcile.')
    }
    return entries
  })
  if (new Set(taxes.map(entry => JSON.stringify([entry.schemeId, entry.categoryId]))).size !== taxes.length) {
    throw new Error('The UBL invoice contains an ambiguous tax scheme and category.')
  }
  return taxes
}

function parseInvoice(original: Uint8Array): InvoiceElement {
  if (!(original instanceof Uint8Array) || original.byteLength === 0 || original.byteLength > inputLimit) {
    throw new Error('The UBL invoice size is outside the supported range.')
  }
  const parser = new SaxesParser({xmlns: true})
  const stack: InvoiceElement[] = []
  let root: InvoiceElement | undefined
  parser.on('doctype', () => { throw new Error('Document type declarations are not supported.') })
  parser.on('xmldecl', declaration => {
    if ((declaration.encoding && declaration.encoding.toUpperCase() !== 'UTF-8') || declaration.version !== '1.0') {
      throw new Error('The UBL invoice must use XML 1.0 and UTF-8.')
    }
  })
  parser.on('opentag', tag => {
    if (stack.length >= 48) throw new Error('The UBL invoice exceeds the supported nesting depth.')
    if ((tag.uri === aggregate && unsupportedAmounts.has(tag.local))
      || (tag.uri === basic && unsupportedBasicAmounts.has(tag.local))) {
      throw new Error('The UBL invoice uses adjustments outside the supported draft profile.')
    }
    const parent = stack.at(-1)
    if (tag.uri === aggregate && tag.local === 'TaxTotal'
      && (parent?.tag.uri !== ublNamespace || parent.tag.local !== 'Invoice')) {
      throw new Error('Only invoice header tax totals are supported.')
    }
    const element = {tag, text: '', children: []}
    if (parent) parent.children.push(element)
    else root = element
    stack.push(element)
  })
  const appendText = (text: string) => {
    const element = stack.at(-1)
    if (element) element.text += text
  }
  parser.on('text', appendText)
  parser.on('cdata', appendText)
  parser.on('closetag', () => { stack.pop() })
  try {
    parser.write(new TextDecoder('utf-8', {fatal: true}).decode(original)).close()
  } catch {
    throw new Error('Invalid or unsupported UBL invoice XML.')
  }
  if (root?.tag.uri !== ublNamespace || root.tag.local !== 'Invoice') throw new Error('A UBL Invoice 2 document is required.')
  return root
}

function children(node: InvoiceElement, namespace: string, name: string): InvoiceElement[] {
  return node.children.filter(child => child.tag.uri === namespace && child.tag.local === name)
}

function one(node: InvoiceElement, namespace: string, name: string): InvoiceElement | undefined {
  const matches = children(node, namespace, name)
  if (matches.length > 1) throw new Error('The UBL invoice contains an ambiguous accounting field.')
  return matches[0]
}

function required(node: InvoiceElement, namespace: string, name: string): InvoiceElement {
  const match = one(node, namespace, name)
  if (!match) throw new Error('The UBL invoice is missing a required accounting field.')
  return match
}

function attribute(element: InvoiceElement, name: string): string | undefined {
  const attr = element.tag.attributes[name]
  return attr?.uri === '' ? attr.value : undefined
}

function value(element: InvoiceElement): string {
  const text = element.text.trim()
  if (element.children.length || !text || text.length > 256 || /[\p{Cc}]/u.test(text)) {
    throw new Error('The UBL invoice contains an unsupported accounting value.')
  }
  return text
}

function requiredText(node: InvoiceElement, namespace: string, name: string): string {
  return value(required(node, namespace, name))
}

function calendarDate(element: InvoiceElement): string {
  const text = value(element)
  const date = new Date(text)
  if (!/^\d{4}-\d{2}-\d{2}$/u.test(text) || text.startsWith('0000') || !Number.isFinite(date.valueOf())
    || date.toISOString().slice(0, 10) !== text) throw new Error('The UBL invoice date is invalid.')
  return text
}

function decimal(text: string, places: number): bigint {
  if (!/^\d{1,12}(\.\d{1,6})?$/u.test(text)) throw new Error('The UBL invoice decimal is invalid.')
  const [whole, fraction = ''] = text.split('.')
  if (fraction.length > places) throw new Error('The UBL invoice decimal has unsupported precision.')
  return BigInt(whole + fraction.padEnd(places, '0'))
}

function money(element: InvoiceElement, currency: string): bigint {
  if (attribute(element, 'currencyID') !== currency) throw new Error('The UBL invoice amounts use inconsistent currencies.')
  return decimal(value(element), 2)
}
