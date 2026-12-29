import {
  GatewayProtectedRequestError, type AntifraudGatewayClient, type DocumentDisclosure,
} from './antifraud-gateway-client.js'
import {readUblInvoiceForDraft} from './ubl-invoice.js'

type DiscoveryClient = Pick<AntifraudGatewayClient, 'listDocumentDisclosures' | 'checkDisclosedInvoiceProof'>
  & Partial<Pick<AntifraudGatewayClient, 'listDocumentDisclosurePage'>>
type Representation = 'invoice-pdf' | 'invoice-ubl'

export type DisclosedInvoicePair = Readonly<{
  sourceOrganizationReference: string
  manifestVersion: string
  acceptedFulfillmentOriginals: number
  pdf: DocumentDisclosure
  ubl: DocumentDisclosure
}>

type InvoiceGroup = Omit<DisclosedInvoicePair, 'pdf' | 'ubl'> & {
  pdf?: DocumentDisclosure
  ubl?: DocumentDisclosure
  ambiguous?: boolean
}

async function* authorizedDisclosures(client: DiscoveryClient): AsyncGenerator<DocumentDisclosure> {
  if (!client.listDocumentDisclosurePage) {
    yield* await client.listDocumentDisclosures()
    return
  }
  const seen = new Set<string>()
  let cursor: string | undefined
  do {
    let page
    try {
      page = await client.listDocumentDisclosurePage(cursor)
    } catch (error) {
      if (cursor !== undefined || !(error instanceof GatewayProtectedRequestError) || error.status !== 400) throw error
      // Older Gateways reject the first pagination query before doing any work.
      yield* await client.listDocumentDisclosures()
      return
    }
    if (page.nextCursor && seen.has(page.nextCursor)) throw new Error('The Gateway repeated an accounting disclosure cursor.')
    if (page.nextCursor) seen.add(page.nextCursor)
    yield* page.items
    cursor = page.nextCursor
  } while (cursor !== undefined)
}

/** Discover exact invoice pairs for the installation's current disclosure grants. */
export async function discoverDisclosedInvoicePairs(client: DiscoveryClient): Promise<readonly DisclosedInvoicePair[]> {
  const groups = new Map<string, InvoiceGroup>()
  for await (const entry of authorizedDisclosures(client)) {
    const proof = await client.checkDisclosedInvoiceProof(entry, true).catch(error => {
      if (error instanceof GatewayProtectedRequestError && error.status === 404) return undefined
      throw error
    })
    if (proof?.status !== 'verified' || !proof.representation || proof.acceptedFulfillmentOriginals === undefined) continue
    const {sourceOrganizationReference} = entry
    const {manifestVersion, acceptedFulfillmentOriginals} = proof
    const key = JSON.stringify([sourceOrganizationReference, manifestVersion])
    let group = groups.get(key)
    if (!group) {
      group = {sourceOrganizationReference, manifestVersion, acceptedFulfillmentOriginals}
      groups.set(key, group)
    }
    const slot = proof.representation === 'invoice-pdf' ? 'pdf' : 'ubl'
    const previous = group[slot]
    if (group.acceptedFulfillmentOriginals !== acceptedFulfillmentOriginals
      || (previous && previous.artifactId !== entry.artifactId)) group.ambiguous = true
    if (!previous || entry.expiresAt > previous.expiresAt) group[slot] = entry
  }

  const pairs: DisclosedInvoicePair[] = []
  for (const {ambiguous, pdf, ubl, ...context} of groups.values()) {
    if (!ambiguous && pdf && ubl && pdf.artifactId !== ubl.artifactId) pairs.push({...context, pdf, ubl})
  }
  return pairs
}

/** Verify both exact authorized originals and recheck the grants before returning a draft projection. */
export async function readDisclosedInvoiceForDraft(
  client: DiscoveryClient & Pick<AntifraudGatewayClient, 'readDisclosedArtifact'>,
  pair: DisclosedInvoicePair,
) {
  const {pdf, ubl, manifestVersion, sourceOrganizationReference, acceptedFulfillmentOriginals} = structuredClone(pair)
  if (pdf.sourceOrganizationReference !== sourceOrganizationReference || ubl.sourceOrganizationReference !== sourceOrganizationReference
    || pdf.artifactId === ubl.artifactId || pdf.id === ubl.id || !Number.isInteger(acceptedFulfillmentOriginals)
    || acceptedFulfillmentOriginals < 0 || acceptedFulfillmentOriginals > 62) throw new Error('Invalid invoice disclosure pair.')
  const required = new Map([[pdf.id, pdf.artifactId], [ubl.id, ubl.artifactId]])
  for await (const grant of authorizedDisclosures(client)) {
    if (grant.sourceOrganizationReference === sourceOrganizationReference && required.get(grant.id) === grant.artifactId) {
      required.delete(grant.id)
    }
    if (!required.size) break
  }
  if (required.size) throw new Error('Both originals require a current authorized disclosure.')

  async function recheck(entry: DocumentDisclosure, role: Representation) {
    const proof = await client.checkDisclosedInvoiceProof(entry, true)
    if (proof.status !== 'verified' || proof.representation !== role || proof.manifestVersion !== manifestVersion
      || proof.acceptedFulfillmentOriginals !== acceptedFulfillmentOriginals) {
      throw new Error('Current invoice proof and receiver acceptance are required.')
    }
  }

  const check = () => Promise.all([recheck(pdf, 'invoice-pdf'), recheck(ubl, 'invoice-ubl')])
  await check()
  const [pdfOriginal, ublOriginal] = await Promise.all([
    client.readDisclosedArtifact(pdf, 8 * 1024 * 1024, {manifestVersion, representation: 'invoice-pdf'}),
    client.readDisclosedArtifact(ubl, 512 * 1024, {manifestVersion, representation: 'invoice-ubl'}),
  ])
  if (pdfOriginal.mediaType !== 'application/pdf' || ublOriginal.mediaType !== 'application/xml') {
    throw new Error('The disclosed original media type does not match its invoice representation.')
  }
  const invoice = readUblInvoiceForDraft(ublOriginal.bytes)
  await check()
  return {invoice, pdf: pdfOriginal, ubl: ublOriginal, sourceOrganizationReference, manifestVersion}
}
