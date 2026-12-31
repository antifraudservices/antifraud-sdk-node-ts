export const portalSupportEnvironments = ['demo', 'test-network', 'production'] as const
export type PortalSupportEnvironment = (typeof portalSupportEnvironments)[number]

export function isPortalSupportEnvironment(value: unknown): value is PortalSupportEnvironment {
  return portalSupportEnvironments.some(environment => environment === value)
}

export type PortalSupportDraft = Readonly<{
  requestId: string
  subject: string
  description: string
  replyLanguage: string
  contactEmail?: string
  screenshot?: File
}>

type PortalSupportMessage = Readonly<{
  id: string
  sender: 'user' | 'support'
  body: string
  sentAt: string
}>

export type PortalSupportTicket = Readonly<{
  id: string
  number: string
  subject: string
  status: 'open' | 'awaiting-reply' | 'resolved' | 'closed'
  updatedAt: string
  messages: readonly PortalSupportMessage[]
}>

function isMessage(value: unknown): value is PortalSupportMessage {
  if (!value || typeof value !== 'object') return false
  const item = value as Partial<PortalSupportMessage>
  return typeof item.id === 'string' && (item.sender === 'user' || item.sender === 'support') &&
    typeof item.body === 'string' && typeof item.sentAt === 'string' && Number.isFinite(Date.parse(item.sentAt))
}

function isTicket(value: unknown): value is PortalSupportTicket {
  if (!value || typeof value !== 'object') return false
  const item = value as Partial<PortalSupportTicket>
  return typeof item.id === 'string' && typeof item.number === 'string' && typeof item.subject === 'string' &&
    (item.status === 'open' || item.status === 'awaiting-reply' || item.status === 'resolved' || item.status === 'closed') &&
    typeof item.updatedAt === 'string' && Number.isFinite(Date.parse(item.updatedAt)) &&
    Array.isArray(item.messages) && item.messages.every(isMessage)
}

async function screenshotPayload(screenshot: File) {
  if (!screenshot.size || screenshot.size > 5 * 1024 * 1024 || !['image/png', 'image/jpeg', 'image/webp'].includes(screenshot.type)) {
    throw new Error('portal_support_screenshot_invalid')
  }
  const bytes = new Uint8Array(await screenshot.arrayBuffer())
  const chunks: string[] = []
  for (let offset = 0; offset < bytes.length; offset += 8192) {
    chunks.push(String.fromCharCode(...bytes.subarray(offset, offset + 8192)))
  }
  return { mimeType: screenshot.type, data: btoa(chunks.join('')) }
}

export function createPortalSupportBrowser(options: Readonly<{
  environment: PortalSupportEnvironment
  getToken(): Promise<string | undefined>
  fetch?: typeof fetch
}>) {
  if (!isPortalSupportEnvironment(options.environment)) throw new Error('portal_support_environment_invalid')
  const path = `/api/support/${options.environment}`
  const transport = options.fetch ?? fetch

  async function call(body: object) {
    const token = await options.getToken()
    const headers = new Headers({ 'content-type': 'application/json' })
    if (token) headers.set('authorization', `Bearer ${token}`)
    const response = await transport(path, {
      method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
      headers, body: JSON.stringify(body), signal: AbortSignal.timeout(25000),
    })
    if (!response.ok) throw new Error(response.status === 401 ? 'portal_support_auth_required' : 'portal_support_unavailable')
    return response.json() as Promise<unknown>
  }

  return {
    async create(draft: PortalSupportDraft): Promise<{ number: string }> {
      const { screenshot, requestId, subject, description, replyLanguage, contactEmail } = draft
      const payload = await call({ action: 'create', report: {
        requestId, subject, description, replyLanguage, contactEmail,
        ...(screenshot ? { screenshot: await screenshotPayload(screenshot) } : {}),
      } }) as { number?: unknown } | null
      if (typeof payload?.number !== 'string' || !payload.number.trim()) throw new Error('portal_support_receipt_invalid')
      return { number: payload.number }
    },
    async list(): Promise<readonly PortalSupportTicket[]> {
      const payload = await call({ action: 'list' }) as { tickets?: unknown } | null
      if (!Array.isArray(payload?.tickets) || !payload.tickets.every(isTicket)) throw new Error('portal_support_history_invalid')
      return payload.tickets
    },
    async reply(ticketId: string, body: string): Promise<void> {
      await call({ action: 'reply', ticketId, body })
    },
  }
}
