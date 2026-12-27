import type {FulfillmentRequestSummary} from './antifraud-gateway-client.js'

export function createFulfillmentApprovalClient(transport: typeof fetch, endpoint: string) {
  async function read<ResponseBody>(url: string, init?: RequestInit): Promise<ResponseBody> {
    const response = await transport(url, {...init, cache: 'no-store', redirect: 'error', credentials: 'same-origin'})
    if (!response.ok) throw new Error('The fulfillment review could not complete.')
    return response.json() as Promise<ResponseBody>
  }

  return {
    issue: (orderReference: string) => read<FulfillmentRequestSummary>(endpoint, {
      method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({orderReference}),
    }),
    list: (after?: string) => read<Readonly<{entries: readonly FulfillmentRequestSummary[]; nextCursor?: string}>>(
      endpoint + '?inbox=1' + (after ? '&after=' + encodeURIComponent(after) : ''),
    ),
    async load(requestId: string) {
      const query = new URLSearchParams({request: requestId})
      const review = await read<Readonly<{
        requestId: string; contentId: string; documentReference: string; role: 'receipt' | 'service-acceptance'
        supplierReference: string; receiverReference: string; reviewBinding: string; walletAvailable: boolean
      }>>(endpoint + '?' + query.toString())
      query.set('original', '1')
      return {...review, originalHref: endpoint + '?' + query.toString()}
    },
    approve: (command: Readonly<{requestId: string; reviewBinding: string}>) =>
      read<Readonly<{status: 'registered'; contentId: string; documentReference: string}>>(endpoint, {
        method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify(command),
      }),
  }
}
