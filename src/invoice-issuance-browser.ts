import type {InvoiceIssuanceRequestSummary} from './antifraud-gateway-client.js'

type Original = Readonly<{contentId: string; documentReference: string; mediaType: string; role: string}>
type InvoiceReview = Readonly<{
  requestId: string
  manifestVersion: string
  issuerReference: string
  invoiceReference: string
  reviewBinding: string
  walletAvailable: boolean
  originals: readonly Original[]
}>

export function createInvoiceIssuanceClient(transport: typeof fetch, endpoint: string) {
  async function request<T>(url: string, init?: RequestInit): Promise<T> {
    const result = await transport(url, {...init, credentials: 'same-origin', cache: 'no-store', redirect: 'error'})
    if (!result.ok) throw new Error('The invoice review could not complete.')
    return result.json() as Promise<T>
  }

  return {
    stage: (invoiceReference: string) => request<InvoiceIssuanceRequestSummary>(endpoint, {
      method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({invoiceReference}),
    }),
    list: (after?: string) => request<Readonly<{entries: readonly InvoiceIssuanceRequestSummary[]; nextCursor?: string}>>(
      endpoint + '?inbox=1' + (after ? '&after=' + encodeURIComponent(after) : ''),
    ),
    async load(requestId: string) {
      const query = new URLSearchParams({request: requestId})
      const review = await request<InvoiceReview>(endpoint + '?' + query)
      const originals = review.originals.map(document => {
        const file = new URLSearchParams({request: requestId, original: document.contentId, review: review.reviewBinding})
        return {...document, href: endpoint + '?' + file}
      })
      return {...review, originals}
    },
    approve: (command: Pick<InvoiceReview, 'requestId' | 'reviewBinding'>) =>
      request<Readonly<{status: 'registered'; manifestVersion: string}>>(endpoint, {
        method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify(command),
      }),
  }
}
