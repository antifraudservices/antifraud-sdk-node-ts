import {createRequire} from 'node:module'
import {isAbsolute} from 'node:path'
import {AntifraudGatewayClient, GatewayProtectedRequestError, invoiceIndexCursorShape,
  type RegisteredInvoiceCommunication} from './antifraud-gateway-client.js'

type Authority = Readonly<{
  accessKind: 'indexed'
  portalOrigin: string
  gatewayEndpoint: string
  allowLoopbackTest?: boolean
  resolveInvoiceIndexSession(cookie: string): Promise<string | undefined>
  resolveInvoiceIndexCommunication(cookie: string): Promise<RegisteredInvoiceCommunication | undefined>
  resolveDocument(cookie: string, invoiceReference: string, invoiceVersion: string): Promise<Readonly<{
    issuerReference: string
    pdf: Readonly<{kind: string; artifactId: string; invoiceReference: string; manifestVersion: string; issuerReference: string}>
  }> | undefined>
}>

const reply = (body: object, status: number) => Response.json(body, {status,
  headers: {'cache-control': 'private, no-store', 'x-content-type-options': 'nosniff'}})
const unavailable = () => reply({error: 'The invoice index is unavailable.'}, 404)

export function openConfiguredIndexedInvoiceDiscoveryRoute(authorityPath: string) {
  if (!isAbsolute(authorityPath) || !authorityPath.endsWith('.cjs')) throw new Error('The invoice index authority is invalid.')
  const authority = createRequire(authorityPath)(authorityPath) as Authority
  if (authority?.accessKind !== 'indexed' || typeof authority.resolveInvoiceIndexSession !== 'function'
    || typeof authority.resolveInvoiceIndexCommunication !== 'function'
    || typeof authority.resolveDocument !== 'function') throw new Error('The invoice index authority is invalid.')
  const portal = new URL(authority.portalOrigin)
  const gateway = new URL(authority.gatewayEndpoint)
  const loopback = authority.allowLoopbackTest === true && process.env.NODE_ENV === 'test'
  if ([portal, gateway].some(url => url.username || url.password || url.pathname !== '/' || url.search || url.hash
    || (url.protocol !== 'https:' && !(loopback && url.protocol === 'http:' && url.hostname === '127.0.0.1')))) {
    throw new Error('The invoice index portal configuration is invalid.')
  }

  return async (request: Request): Promise<Response> => {
    const url = new URL(request.url)
    if (request.method !== 'GET') return reply({error: 'Method unavailable.'}, 405)
    if (url.origin !== portal.origin || request.headers.get('sec-fetch-site') !== 'same-origin') {
      return reply({error: 'This request must come from the portal.'}, 403)
    }
    const cookie = request.headers.get('cookie')
    if (!cookie) return reply({error: 'Sign in to see your invoices.'}, 401)
    const cursor = url.searchParams.get('cursor')
    if (url.searchParams.size !== (cursor === null ? 0 : 1) || (cursor !== null && !invoiceIndexCursorShape.test(cursor))) {
      return reply({error: 'Invalid invoice index cursor.'}, 400)
    }
    try {
      const token = await authority.resolveInvoiceIndexSession(cookie)
      if (!token) return unavailable()
      const invoiceCommunication = await authority.resolveInvoiceIndexCommunication(cookie)
      if (!invoiceCommunication) return unavailable()
      const client = new AntifraudGatewayClient({baseUrl: gateway.origin, allowLocalTestEndpoint: loopback,
        bearerCredential: async () => token, invoiceCommunication})
      const sessionStillCurrent = async () => await authority.resolveInvoiceIndexSession(cookie) === token
        && Boolean(await authority.resolveInvoiceIndexCommunication(cookie))
      try {
        const page = await client.listIndexedInvoicePdfCandidates(cursor ?? undefined)
        const entries = []
        for (let offset = 0; offset < page.entries.length; offset += 5) {
          const candidates = await Promise.all(page.entries.slice(offset, offset + 5).map(async ({artifactId, indexedAt}) => {
            const proof = await client.readIndexedInvoicePdfProof(artifactId).catch(error => {
              if (error instanceof GatewayProtectedRequestError && error.status === 404) return undefined
              throw error
            })
            if (!proof) return
            const {invoiceReference, invoiceVersion, issuerReference} = proof
            const selection = await authority.resolveDocument(cookie, invoiceReference, invoiceVersion)
            if (selection?.issuerReference === issuerReference && selection.pdf.kind === 'indexed'
              && selection.pdf.issuerReference === issuerReference && selection.pdf.artifactId === artifactId
              && selection.pdf.invoiceReference === invoiceReference && selection.pdf.manifestVersion === invoiceVersion) {
              return {invoiceReference, invoiceVersion, indexedAt}
            }
          }))
          entries.push(...candidates.filter(item => item !== undefined))
        }
        if (!await sessionStillCurrent()) return unavailable()
        return reply({entries, ...(page.nextCursor ? {nextCursor: page.nextCursor} : {})}, 200)
      } catch (error) {
        if (!await sessionStillCurrent()
          || (error instanceof GatewayProtectedRequestError && [401, 403, 404].includes(error.status))) return unavailable()
        throw error
      }
    } catch {
      return reply({error: 'The invoice index could not be loaded.'}, 502)
    }
  }
}
