const rejections = new Map([
  ['quota-limit', {status: 409, message: 'Your document storage limit has been reached.'}],
  ['file-rejected', {status: 422, message: 'This file did not pass the safety check.'}],
  ['file-check-unavailable', {status: 503, message: 'The file safety check is temporarily unavailable. Try again later.'}],
  ['quota-unavailable', {status: 503, message: 'Document storage is temporarily unavailable. Try again later.'}],
])

export const documentUploadReasonHeader = 'x-antifraud-upload-reason'

export class DocumentUploadAdmissionError extends Error {
  constructor(readonly status: number, readonly reason: string, message: string) {
    super(message)
    this.name = 'DocumentUploadAdmissionError'
  }
}

/** Accept only known upload reasons paired with their expected HTTP status. */
export function readDocumentUploadRejection(response: Response): DocumentUploadAdmissionError | undefined {
  if (response.ok) return undefined
  const reason = response.headers.get(documentUploadReasonHeader)
  if (!reason) return undefined
  const rejection = rejections.get(reason)
  if (rejection?.status === response.status) {
    return new DocumentUploadAdmissionError(rejection.status, reason, rejection.message)
  }
}
