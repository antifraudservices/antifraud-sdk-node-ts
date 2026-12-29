// Flow contract: a scoped invoice upload reports the known storage or file safety control, omits upstream diagnostics and never reads a rejected upload. Success requires authoritative readback of the exact submitted bytes. A current Gateway confirms the readback on the upload POST without a generic GET.
import assert from 'node:assert/strict'
import test from 'node:test'
import * as sdk from '../dist/index.js'

const bytes = Buffer.from('%PDF-1.4\n%%EOF\n')
const baseUrl = 'https://documents.example.invalid'
const file = {bytes, mediaType: 'application/pdf', extension: 'pdf'}

test('pins upload admission reasons to the response status and redacts upstream details', async () => {
  for (const [status, reason, expectedStatus, message] of [
    [409, 'quota-limit', 409, 'Your document storage limit has been reached.'],
    [422, 'file-rejected', 422, 'This file did not pass the safety check.'],
    [503, 'file-check-unavailable', 503, 'The file safety check is temporarily unavailable. Try again later.'],
    [503, 'quota-unavailable', 503, 'Document storage is temporarily unavailable. Try again later.'],
    [409, 'file-rejected', 502, 'The Gateway did not confirm the original.'],
    [409, 'untrusted-reason', 502, 'The Gateway did not confirm the original.'],
  ]) {
    let calls = 0
    const result = await sdk.uploadInvoiceOriginal(file, {baseUrl, bearerCredential: async () => 'scoped',
      async fetch(url, init) {
        calls++
        assert.equal(url, baseUrl + '/v1/confidential-artifacts')
        assert.equal(init.method, 'POST')
        return Response.json({error: 'private provider and account information'},
          {status, headers: {'x-antifraud-upload-reason': reason}})
      }})
    assert.deepEqual(result, {status: expectedStatus, body: {error: message}})
    assert.equal(calls, 1)
  }
})

test('uses the exact POST readback confirmation without a generic GET fallback', async () => {
  for (const mode of ['verified', 'wrong-version', 'wrong-size', 'malformed']) {
    let calls = 0
    let expectedId
    const result = await sdk.uploadInvoiceOriginal(file, {baseUrl, bearerCredential: async () => 'scoped',
      async fetch(url, init) {
        calls++
        assert.equal(url, baseUrl + '/v1/confidential-artifacts')
        assert.equal(init.method, 'POST')
        const {document} = JSON.parse(init.body)
        expectedId = document.documents[0].attachment.contentId
        const artifact = {artifactId: expectedId, byteCount: bytes.length}
        const indexEntry = {artifactId: expectedId, classification: 'https://schema.org/Invoice',
          mediaType: file.mediaType, origin: 'uploaded', indexedAt: '2026-12-29T00:00:00.000Z'}
        const originalReadback = mode === 'malformed' ? null : {
          artifactId: mode === 'wrong-version' ? 'another-content-id' : expectedId,
          byteCount: mode === 'wrong-size' ? 1 : bytes.length,
        }
        return Response.json({artifact, indexEntry, originalReadback}, {status:201})
      }})
    assert.equal(calls, 1)
    assert.deepEqual(result, mode === 'verified' ? {status:201, body:{artifactId:expectedId,fileSize:bytes.length}}
      : {status:502, body:{error:'The Gateway did not confirm the original.'}})
  }
})
