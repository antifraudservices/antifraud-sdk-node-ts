import {
  GatewayProtectedRequestError, type AntifraudGatewayClient, type DocumentDisclosure,
} from './antifraud-gateway-client.js'
import {readUblInvoiceForDraft} from './ubl-invoice.js'

type DiscoveryClient = Pick<AntifraudGatewayClient, 'listDocumentDisclosures' | 'checkDisclosedInvoiceProof'>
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

/** Discover exact invoice pairs for the installation's current disclosure grants. */
export async function discoverDisclosedInvoicePairs(client: DiscoveryClient): Promise<readonly DisclosedInvoicePair[]> {
  const groups = new Map<string, InvoiceGroup>()
  for (const entry of await client.listDocumentDisclosures()) {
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
  const current = await client.listDocumentDisclosures()
  if (![pdf, ubl].every(entry => current.some(grant => grant.id === entry.id && grant.artifactId === entry.artifactId
    && grant.sourceOrganizationReference === sourceOrganizationReference))) {
    throw new Error('Both originals require a current authorized disclosure.')
  }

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
    client.readDisclosedArtifact(pdf, 8 * 1024 * 1024),
    client.readDisclosedArtifact(ubl, 512 * 1024),
  ])
  if (pdfOriginal.mediaType !== 'application/pdf' || ublOriginal.mediaType !== 'application/xml') {
    throw new Error('The disclosed original media type does not match its invoice representation.')
  }
  const invoice = readUblInvoiceForDraft(ublOriginal.bytes)
  await check()
  return {invoice, pdf: pdfOriginal, ubl: ublOriginal, sourceOrganizationReference, manifestVersion}
}
