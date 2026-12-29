import {createRequire} from 'node:module'
import {isAbsolute} from 'node:path'
import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {AntifraudGatewayClient, fulfillmentRequestShape, GatewayProtectedRequestError,
  type InvoiceSettlementBalance, type InvoiceSettlementSelection, type RegisteredInvoiceCommunication} from './antifraud-gateway-client.js'

type AuthorizedInvoiceSelection = InvoiceSettlementSelection & Readonly<{gatewayAccessToken: string}>
type Configuration = Readonly<{
  portalOrigin: string
  gatewayEndpoint: string
  resolveSelection(cookie: string, invoiceReference: string, version?: string): Promise<AuthorizedInvoiceSelection | undefined>
  allowLoopbackTest?: boolean
  fetch?: typeof fetch
}>
type SettlementCustody = Readonly<{
  resolveSettlementCommunication?(cookie: string, selection: AuthorizedInvoiceSelection): Promise<RegisteredInvoiceCommunication | undefined>
}>
type VersionedConfiguration = Omit<Configuration, 'resolveSelection'> & Readonly<{
  resolveSelection(cookie: string, invoiceReference: string, version: string): Promise<AuthorizedInvoiceSelection | undefined>
}> & SettlementCustody

const respond = (body: object, status: number) => Response.json(body, {
  status, headers: {'cache-control': 'private, no-store', 'x-content-type-options': 'nosniff'},
})
const unavailable = () => respond({error: 'Invoice settlement is unavailable.'}, 404)

/** Private read-only route for an invoice selected and authorized by the hosting portal. */
export function createInvoiceSettlementRoute(config: Configuration) {
  return createSettlementReadRoute(config, false)
}

/** Show the authorized invoice's balances and payments without releasing internal receipt identities. */
export function createVersionedInvoiceBalanceRoute(config: VersionedConfiguration) {
  return createSettlementReadRoute({
    ...config,
    async resolveSelection(cookie, reference, version) {
      return version ? config.resolveSelection(cookie, reference, version) : undefined
    },
  }, true)
}

/** Use the private deployment authority for the expected portal and require its separate settlement decision. */
export function openConfiguredVersionedInvoiceBalanceRoute(authorityPath: string, accessKind: 'indexed' | 'disclosed') {
  if (!isAbsolute(authorityPath) || !authorityPath.endsWith('.cjs')) {
    throw new Error('Invoice settlement portal configuration is invalid.')
  }
  const authority = createRequire(authorityPath)(authorityPath) as Omit<VersionedConfiguration, 'fetch' | 'resolveSelection'> & {
    accessKind: 'indexed' | 'disclosed'
    resolveSettlementSelection: VersionedConfiguration['resolveSelection']
  }
  if (authority?.accessKind !== accessKind || typeof authority.resolveSettlementSelection !== 'function'
    || (authority.resolveSettlementCommunication !== undefined && typeof authority.resolveSettlementCommunication !== 'function')) {
    throw new Error('Invoice settlement portal configuration is invalid.')
  }
  return createVersionedInvoiceBalanceRoute({
    portalOrigin: authority.portalOrigin,
    gatewayEndpoint: authority.gatewayEndpoint,
    allowLoopbackTest: authority.allowLoopbackTest === true,
    resolveSelection: authority.resolveSettlementSelection.bind(authority),
    ...(authority.resolveSettlementCommunication && {
      resolveSettlementCommunication: authority.resolveSettlementCommunication.bind(authority),
    }),
  })
}

function createSettlementReadRoute(config: Configuration & SettlementCustody, versioned: boolean) {
  const portal = new URL(config.portalOrigin)
  const gateway = new URL(config.gatewayEndpoint)
  const loopback = config.allowLoopbackTest === true && process.env.NODE_ENV === 'test'
  if ([portal, gateway].some(url => url.username || url.password || url.pathname !== '/' || url.search || url.hash ||
    (url.protocol !== 'https:' && !(loopback && url.protocol === 'http:' && url.hostname === '127.0.0.1')))) {
    throw new Error('Invoice settlement portal configuration is invalid.')
  }

  return async (request: Request): Promise<Response> => {
    if (request.method !== 'GET') return respond({error: 'Method unavailable.'}, 405)
    const url = new URL(request.url)
    if (url.origin !== portal.origin || request.headers.get('sec-fetch-site') !== 'same-origin') {
      return respond({error: 'This request must come from the portal.'}, 403)
    }
    const cookie = request.headers.get('cookie')
    if (!cookie) return respond({error: 'Sign in to view the invoice.'}, 401)
    const reference = url.searchParams.get('invoice')
    const requestedVersion = versioned ? url.searchParams.get('version') : undefined
    if (url.searchParams.size !== (versioned ? 2 : 1) || !reference || !fulfillmentRequestShape.test(reference)) {
      return respond({error: 'Invalid invoice reference.'}, 400)
    }
    if (versioned) {
      if (!requestedVersion) return respond({error: 'An invoice version is required.'}, 400)
      try {
        assertSha3_384EvidenceContentId(requestedVersion)
      } catch {
        return respond({error: 'Invalid invoice version.'}, 400)
      }
    }
    const version = requestedVersion ?? undefined
    try {
      const selected = await config.resolveSelection(cookie, reference, version)
      if (!selected?.gatewayAccessToken || selected.invoiceReference !== reference
        || (versioned && selected.invoiceVersion !== version)) return unavailable()
      const {invoiceReference, invoiceVersion, gatewayAccessToken} = selected
      const selectedVersion = {invoiceReference, invoiceVersion}
      const invoiceCommunication = await config.resolveSettlementCommunication?.(cookie, {...selectedVersion, gatewayAccessToken})
      if (config.resolveSettlementCommunication && !invoiceCommunication) return unavailable()
      const client = new AntifraudGatewayClient({baseUrl: gateway.origin, bearerCredential: async () => gatewayAccessToken,
        ...(invoiceCommunication && {invoiceCommunication}), allowLocalTestEndpoint: loopback, ...(config.fetch ? {fetch: config.fetch} : {})})
      const result = invoiceCommunication
        ? await client.readRegisteredInvoiceSettlement(selectedVersion) : await client.readInvoiceSettlement(selectedVersion)
      const current = await config.resolveSelection(cookie, reference, version)
      if (!current || current.invoiceReference !== invoiceReference || current.invoiceVersion !== invoiceVersion ||
        current.gatewayAccessToken !== gatewayAccessToken) return unavailable()
      return respond(versioned ? invoiceBalance(result) : result, 200)
    } catch (error) {
      if (error instanceof GatewayProtectedRequestError && [401, 403, 404].includes(error.status)) return unavailable()
      return respond({error: 'The invoice settlement could not be loaded.'}, 502)
    }
  }
}

function invoiceBalance(result: InvoiceSettlementBalance) {
  const {invoiceReference, invoiceVersion, currency, mode, invoiceBalanceMinor, ownerReimbursementBalanceMinor,
    invoiceTotalMinor, ownerResponsibilityMinor, insurerResponsibilityMinor, ownerPayableToClinicMinor,
    insurerPayableToClinicMinor} = result
  const balance = {invoiceReference, invoiceVersion, currency, mode, invoiceBalanceMinor, ownerReimbursementBalanceMinor}
  if (invoiceTotalMinor === undefined) return balance
  const reimbursement = mode === 'owner-reimbursement'
  return {
    ...balance, invoiceTotalMinor, ownerResponsibilityMinor, insurerResponsibilityMinor,
    ownerPayableToClinicMinor, insurerPayableToClinicMinor,
    ownerPaidToClinicMinor: (reimbursement ? invoiceTotalMinor : ownerResponsibilityMinor) - ownerPayableToClinicMinor,
    insurerPaidToClinicMinor: reimbursement ? 0 : insurerResponsibilityMinor - insurerPayableToClinicMinor,
    ownerReimbursedMinor: reimbursement ? insurerResponsibilityMinor - ownerReimbursementBalanceMinor : 0,
  }
}
