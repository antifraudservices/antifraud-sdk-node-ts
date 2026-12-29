import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'

export type InvoiceSettlementSelection = Readonly<{invoiceReference: string; invoiceVersion: string}>
type SettlementReceipt = InvoiceSettlementSelection & Readonly<{
  adjudicationReference: string
  receiptReference: string
  payerReference: string
  payeeReference: string
  amountMinor: number
  currency: string
  status: 'settled'
}>
type SettlementAllocation = Readonly<{
  invoiceTotalMinor: number
  ownerResponsibilityMinor: number
  insurerResponsibilityMinor: number
  ownerPayableToClinicMinor: number
  insurerPayableToClinicMinor: number
}>
export type InvoiceSettlementBalance = InvoiceSettlementSelection & Readonly<{
  currency: string
  mode: 'direct-payment' | 'owner-reimbursement'
  invoiceBalanceMinor: number
  ownerReimbursementBalanceMinor: number
}> & (SettlementAllocation | Partial<Record<keyof SettlementAllocation, never>>)

export type InvoiceSettlement = InvoiceSettlementBalance & Readonly<{
  adjudicationReference: string
  receipts: readonly SettlementReceipt[]
}>

export const invoiceSettlementReceiptReference = /^[^\s\p{Cc}]{1,256}$/u

const invalid = () => new Error('Invalid Gateway invoice settlement response.')
const isReference = (value: unknown): value is string =>
  typeof value === 'string' && invoiceSettlementReceiptReference.test(value)
const isMinor = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0

export function parseInvoiceSettlement(
  expected: InvoiceSettlementSelection, payload: Record<string, unknown>,
): InvoiceSettlement {
  const {invoiceReference, invoiceVersion} = expected
  const balance = parseInvoiceSettlementBalance(expected, payload)
  const {currency} = balance
  const {adjudicationReference, receipts} = payload
  if (!isReference(adjudicationReference) || !Array.isArray(receipts) || receipts.length > 64) throw invalid()

  const seen = new Set<string>()
  const checked = receipts.map((receipt: unknown): SettlementReceipt => {
    if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) throw invalid()
    const entry = receipt as Partial<SettlementReceipt>
    const {receiptReference, payerReference, payeeReference, amountMinor, status} = entry
    if (entry.invoiceReference !== invoiceReference || entry.invoiceVersion !== invoiceVersion ||
      entry.adjudicationReference !== adjudicationReference || entry.currency !== currency ||
      !isReference(receiptReference) || seen.has(receiptReference) ||
      !isReference(payerReference) || !isReference(payeeReference) || payerReference === payeeReference ||
      !isMinor(amountMinor) || amountMinor < 1 || status !== 'settled') throw invalid()
    seen.add(receiptReference)
    return {invoiceReference, invoiceVersion, adjudicationReference, receiptReference, payerReference,
      payeeReference, amountMinor, currency, status}
  })
  return {...balance, adjudicationReference, receipts: checked}
}

export function parseRegisteredInvoiceSettlementBalance(expected: InvoiceSettlementSelection, payload: Record<string, unknown>) {
  const balance = parseInvoiceSettlementBalance(expected, payload)
  if (balance.invoiceTotalMinor === undefined || Object.keys(payload).length !== Object.keys(balance).length) throw invalid()
  return balance
}

function parseInvoiceSettlementBalance(expected: InvoiceSettlementSelection,
  payload: Record<string, unknown>): InvoiceSettlementBalance {
  const {invoiceReference, invoiceVersion} = expected
  const {currency, mode, invoiceBalanceMinor, ownerReimbursementBalanceMinor} = payload
  if (payload.invoiceReference !== invoiceReference || payload.invoiceVersion !== invoiceVersion ||
    typeof currency !== 'string' || !/^[A-Z]{3}$/u.test(currency) ||
    (mode !== 'direct-payment' && mode !== 'owner-reimbursement') ||
    !isMinor(invoiceBalanceMinor) || !isMinor(ownerReimbursementBalanceMinor) ||
    (mode === 'direct-payment' && ownerReimbursementBalanceMinor !== 0)) throw invalid()
  assertSha3_384EvidenceContentId(invoiceVersion)
  const settlement: InvoiceSettlementBalance = {invoiceReference, invoiceVersion, currency, mode, invoiceBalanceMinor, ownerReimbursementBalanceMinor}
  const {invoiceTotalMinor, ownerResponsibilityMinor, insurerResponsibilityMinor,
    ownerPayableToClinicMinor, insurerPayableToClinicMinor} = payload
  if ([invoiceTotalMinor, ownerResponsibilityMinor, insurerResponsibilityMinor,
    ownerPayableToClinicMinor, insurerPayableToClinicMinor].every(value => value === undefined)) {
    return settlement
  }
  if (!isMinor(invoiceTotalMinor) || !isMinor(ownerResponsibilityMinor) || !isMinor(insurerResponsibilityMinor) ||
    !isMinor(ownerPayableToClinicMinor) || !isMinor(insurerPayableToClinicMinor) ||
    ownerResponsibilityMinor !== invoiceTotalMinor - insurerResponsibilityMinor ||
    ownerPayableToClinicMinor !== invoiceBalanceMinor - insurerPayableToClinicMinor) throw invalid()
  if (mode === 'direct-payment') {
    if (ownerPayableToClinicMinor > ownerResponsibilityMinor ||
      insurerPayableToClinicMinor > insurerResponsibilityMinor) throw invalid()
  } else if (insurerPayableToClinicMinor !== 0 || ownerPayableToClinicMinor > invoiceTotalMinor ||
    ownerReimbursementBalanceMinor > insurerResponsibilityMinor) throw invalid()

  return {...settlement, invoiceTotalMinor, ownerResponsibilityMinor, insurerResponsibilityMinor,
    ownerPayableToClinicMinor, insurerPayableToClinicMinor}
}
