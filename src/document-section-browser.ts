import {readDocumentUploadRejection} from './document-upload-feedback.js'
import type {DocumentSectionSummary, SectionDocumentEntry} from './antifraud-gateway-client.js'

type Catalog = Readonly<{
  sections: readonly DocumentSectionSummary[]
  providers: readonly Readonly<{reference: string; label: string}>[]
}>
type Page = Readonly<{entries: readonly SectionDocumentEntry[]; nextCursor?: string}>
type Selection = Readonly<{documentReference: string; classification: string}>

/** Browser-safe transport for a same-origin document section BFF. */
export function createDocumentSectionPortalClient(transport: typeof fetch, endpoint: string) {
  function address(params: Record<string, string>): string {
    return endpoint + '?' + new URLSearchParams(params).toString()
  }

  async function json<T>(url: string, init?: RequestInit, upload = false): Promise<T> {
    const response = await transport(url, {...init, credentials: 'same-origin', cache: 'no-store', redirect: 'error'})
    if (!response.ok) {
      const rejection = upload && readDocumentUploadRejection(response)
      await response.body?.cancel().catch(() => undefined)
      throw rejection || new Error('The document section request could not complete.')
    }
    return response.json() as Promise<T>
  }

  return {
    catalog: () => json<Catalog>(endpoint),
    list: (section: string, cursor?: string) => json<Page>(address(cursor ? {section, cursor} : {section})),
    async upload(section: string, selection: Selection, file: File): Promise<SectionDocumentEntry> {
      const {entry} = await json<{entry: SectionDocumentEntry}>(address({section}), {
        method: 'POST', body: file,
        headers: {'content-type': file.type || 'application/octet-stream', 'x-document-reference': selection.documentReference,
          'x-document-classification': selection.classification, 'x-document-filename': file.name.replace(/[^A-Za-z0-9_(). -]/gu, '_').slice(0, 160)},
      }, true)
      return entry
    },
    async link(section: string, selection: Selection & Readonly<{providerReference: string; providerDocumentReference: string}>) {
      const {entry} = await json<{entry: SectionDocumentEntry}>(address({section}), {
        method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify(selection),
      })
      return entry
    },
    download: (section: string, entry: Pick<SectionDocumentEntry, 'entryId' | 'artifactId'>) =>
      address({section, entry: entry.entryId, version: entry.artifactId}),
  }
}
