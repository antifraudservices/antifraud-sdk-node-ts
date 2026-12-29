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
export type InvoiceSettlement = InvoiceSettlementSelection & Readonly<{
  adjudicationReference: string
  currency: string
  mode: 'direct-payment' | 'owner-reimbursement'
  invoiceBalanceMinor: number
  ownerReimbursementBalanceMinor: number
  receipts: readonly SettlementReceipt[]
}> & (SettlementAllocation | Partial<Record<keyof SettlementAllocation, never>>)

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
  const {adjudicationReference, currency, mode, invoiceBalanceMinor, ownerReimbursementBalanceMinor, receipts} = payload
  if (payload.invoiceReference !== invoiceReference || payload.invoiceVersion !== invoiceVersion ||
    !isReference(adjudicationReference) || typeof currency !== 'string' || !/^[A-Z]{3}$/u.test(currency) ||
    (mode !== 'direct-payment' && mode !== 'owner-reimbursement') ||
    !isMinor(invoiceBalanceMinor) || !isMinor(ownerReimbursementBalanceMinor) ||
    (mode === 'direct-payment' && ownerReimbursementBalanceMinor !== 0) ||
    !Array.isArray(receipts) || receipts.length > 64) throw invalid()

  assertSha3_384EvidenceContentId(invoiceVersion)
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
  const settlement: Omit<InvoiceSettlement, keyof SettlementAllocation> = {
    invoiceReference, invoiceVersion, adjudicationReference, currency, mode,
    invoiceBalanceMinor, ownerReimbursementBalanceMinor, receipts: checked}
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
