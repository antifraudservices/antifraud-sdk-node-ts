/** Small commands carry identifiers only. Read a bounded body before decoding. */
export async function readDocumentPortalJson(request: Request): Promise<Record<string, unknown> | undefined> {
  if (request.headers.get('content-type') !== 'application/json') return undefined
  const reader = request.body?.getReader()
  if (!reader) return undefined
  try {
    const chunks: Uint8Array[] = []
    let size = 0
    for (;;) {
      const part = await reader.read()
      if (part.done) break
      size += part.value.length
      if (size > 2048) {
        await reader.cancel()
        return undefined
      }
      chunks.push(part.value)
    }
    const value: unknown = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(Buffer.concat(chunks)))
    return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined
  } catch {
    return undefined
  } finally {
    reader.releaseLock()
  }
}
