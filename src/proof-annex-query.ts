export type ProofAnnexPaper = 'a4' | 'letter'

type ProofDownload = Readonly<{format?: 'proof-annex'; paper?: ProofAnnexPaper}>

/** Parse an offline download query with its route's required resource selectors. */
export function readProofDownloadQuery(params: URLSearchParams, selectors: readonly string[] = []): ProofDownload | undefined {
  const format = params.get('format')
  const paper = params.get('paper')
  if ((format !== null && format !== 'proof-annex')
    || (paper !== null && (format !== 'proof-annex' || (paper !== 'a4' && paper !== 'letter')))
    || selectors.some(selector => params.getAll(selector).length !== 1)
    || params.size !== selectors.length + Number(format !== null) + Number(paper !== null)) return undefined
  return {...(format ? {format} : {}), ...(paper ? {paper} : {})}
}

export function proofAnnexQuery(format?: 'proof-annex', paper?: ProofAnnexPaper): URLSearchParams | undefined {
  if ((format !== undefined && format !== 'proof-annex')
    || (paper !== undefined && (format !== 'proof-annex' || (paper !== 'a4' && paper !== 'letter')))) {
    throw new TypeError('Invalid proof annex format or paper size.')
  }
  return format ? new URLSearchParams({format, ...(paper ? {paper} : {})}) : undefined
}
