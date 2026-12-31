import { createHash } from 'node:crypto'
import { isPortalSupportEnvironment } from './portal-support-browser.js'

export type PortalSupportIdentity = Readonly<{
  issuer: string
  subject: string
  verifiedEmail?: string
}>

export type PortalSupportRouteOptions = Readonly<{
  origin: string
  endpoint: string
  token: string
  authenticate(token: string, request: Request): Promise<PortalSupportIdentity | null>
  authenticateBrowser?(request: Request): Promise<PortalSupportIdentity | null>
  allowGuest?: boolean
  allowLoopback?: boolean
  fetch?: typeof fetch
}>

const bodyLimit = Math.ceil(5 * 1024 * 1024 / 3) * 4 + 64 * 1024
const headers = { 'cache-control': 'private, no-store', 'x-content-type-options': 'nosniff' }

function error(status: number, code: string) {
  return Response.json({ error: code }, { status, headers })
}

function supportOrigin(value: string, allowLoopback: boolean) {
  const url = new URL(value)
  const loopback = allowLoopback && url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if ((!loopback && url.protocol !== 'https:') || url.href !== `${url.origin}/`) {
    throw new Error('portal_support_origin_invalid')
  }
  return url.origin
}

function object(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined
}

async function readBody(request: Request) {
  if (Number(request.headers.get('content-length')) > bodyLimit) return undefined
  const reader = request.body?.getReader()
  if (!reader) return undefined
  const chunks: Uint8Array[] = []
  let count = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      count += value.byteLength
      if (count > bodyLimit) {
        await reader.cancel()
        return undefined
      }
      chunks.push(value)
    }
    return object(JSON.parse(Buffer.concat(chunks, count).toString('utf8')))
  } catch {
    return undefined
  } finally {
    reader.releaseLock()
  }
}

export function portalSupportSettings(environment: unknown, env: Readonly<Record<string, string | undefined>>) {
  if (!isPortalSupportEnvironment(environment)) return undefined
  const suffix = environment.replace('-', '_').toUpperCase()
  const token = env[`PORTAL_SUPPORT_${suffix}_TOKEN`]?.trim()
  const origin = env.PORTAL_SUPPORT_ORIGIN?.trim()
  const endpoint = env.PORTAL_SUPPORT_URL?.trim()
  if (!token || !origin || !endpoint) return undefined
  return {
    origin, endpoint, token,
    allowGuest: env[`PORTAL_SUPPORT_${suffix}_GUEST_ENABLED`] === 'true',
    allowLoopback: env.NODE_ENV === 'development' || env.NODE_ENV === 'test' ||
      (environment !== 'production' && env.PORTAL_SUPPORT_LOCAL_TEST === 'true'),
  }
}

export function createPortalSupportRoute(options: PortalSupportRouteOptions): (request: Request) => Promise<Response> {
  const origin = supportOrigin(options.origin, options.allowLoopback === true)
  const endpoint = supportOrigin(options.endpoint, options.allowLoopback === true)
  if (!options.token.trim()) throw new Error('portal_support_token_required')
  const transport = options.fetch ?? fetch

  async function call(path: string, payload: object) {
    try {
      const response = await transport(new URL(path, endpoint), {
        method: 'POST',
        redirect: 'error',
        cache: 'no-store',
        signal: AbortSignal.timeout(20000),
        headers: { authorization: `Bearer ${options.token}`, 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      })
      if (response.ok) return Response.json(await response.json(), { status: response.status, headers })
      if (response.status === 400 || response.status === 413) return error(response.status, 'portal_support_input_invalid')
      if (response.status === 404) return error(404, 'portal_support_ticket_unavailable')
      return error(503, 'portal_support_unavailable')
    } catch {
      return error(503, 'portal_support_unavailable')
    }
  }

  return async request => {
    if (request.method !== 'POST') return error(405, 'portal_support_method_invalid')
    if (request.headers.get('origin') !== origin) return error(403, 'portal_support_origin_denied')
    if (!/^application\/json(?:;|$)/i.test(request.headers.get('content-type') ?? '')) {
      return error(415, 'portal_support_content_type_invalid')
    }
    const authorization = request.headers.get('authorization')
    let identity: PortalSupportIdentity | null = null
    if (authorization !== null) {
      const supplied = authorization.match(/^Bearer (\S+)$/i)?.[1]
      if (supplied) identity = await options.authenticate(supplied, request).catch(() => null)
      if (!identity?.issuer || !identity.subject) return error(401, 'portal_support_auth_required')
    } else if (options.authenticateBrowser) {
      identity = await options.authenticateBrowser(request).catch(() => null)
      if (!identity?.issuer || !identity.subject) identity = null
    }
    if (!identity && !options.allowGuest) return error(401, 'portal_support_auth_required')

    const body = await readBody(request)
    if (!body) return error(400, 'portal_support_input_invalid')
    const account = identity
      ? `acct:${createHash('sha256').update(JSON.stringify([identity.issuer, identity.subject])).digest('hex')}`
      : undefined

    if (body.action === 'create') {
      const report = object(body.report)
      if (!report) return error(400, 'portal_support_input_invalid')
      const screenshot = object(report.screenshot)
      const email = identity?.verifiedEmail ?? report.contactEmail
      return call('/v1/reports', {
        reporter: { account, email, ...(account ? { emailVerified: Boolean(identity?.verifiedEmail) } : {}) },
        report: {
          requestId: report.requestId, subject: report.subject, description: report.description, replyLanguage: report.replyLanguage,
          ...(screenshot ? { screenshot: { mimeType: screenshot.mimeType, data: screenshot.data } } : {}),
        },
      })
    }
    if (!account) return error(401, 'portal_support_auth_required')
    if (body.action === 'list') return call('/v1/tickets', { account })
    if (body.action === 'reply' && typeof body.ticketId === 'string' && /^[1-9]\d{0,14}$/.test(body.ticketId)) {
      return call(`/v1/tickets/${body.ticketId}/replies`, { account, body: body.body })
    }
    return error(400, 'portal_support_input_invalid')
  }
}
