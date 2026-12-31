// Flow contract: A same-origin portal request uses verified account identity and the backend credential. Public intake is create-only, and failed account verification cannot downgrade to public intake.
import assert from 'node:assert/strict'
import test from 'node:test'
import { createPortalSupportRoute } from '../dist/portal-support-route.js'

const origin = 'https://portal.example.test'
const endpoint = 'https://support.example.test'
const draft = { requestId: '4cf5d23d-2803-4900-8d91-c8ffe988de88', subject: 'Blank screen', description: 'It happened again', replyLanguage: 'en' }

function setup({ allowGuest = false } = {}) {
  const calls = []
  const route = createPortalSupportRoute({
    origin, endpoint, token: 'portal-support-token', allowGuest,
    authenticate: async token => token === 'valid' ? { issuer: 'account-provider', subject: 'uid-1', verifiedEmail: 'member@example.test' } : null,
    fetch: async (url, init) => {
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer portal-support-token')
      assert.equal(init.redirect, 'error')
      calls.push([new URL(url).pathname, JSON.parse(init.body)])
      return Response.json({ number: 'SUP-42' }, { status: 201 })
    },
  })
  const call = (body, { token, requestOrigin = origin } = {}) => route(new Request(`${origin}/api/support`, {
    method: 'POST', headers: {
      origin: requestOrigin, 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}),
    }, body: JSON.stringify(body),
  }))
  return { call, calls }
}

test('forwards the verified identity and ignores browser-provided account, email and scope overrides', async () => {
  const { call, calls } = setup()
  const response = await call({ action: 'create', report: { ...draft, contactEmail: 'other@example.test', environment: 'production' }, account: 'victim' }, { token: 'valid' })
  assert.equal(response.status, 201)
  assert.deepEqual(await response.json(), { number: 'SUP-42' })
  const [[path, body]] = calls
  assert.equal(path, '/v1/reports')
  assert.deepEqual(body.report, draft)
  assert.match(body.reporter.account, /^acct:[a-f0-9]{64}$/)
  assert.equal(body.reporter.email, 'member@example.test')
  assert.equal(body.reporter.emailVerified, true)
})

test('rejects cross-origin requests and failed login without calling support', async () => {
  const { call, calls } = setup({ allowGuest: true })
  const body = { action: 'create', report: { ...draft, contactEmail: 'guest@example.test' } }
  assert.equal((await call(body, { token: 'invalid' })).status, 401)
  assert.equal((await call(body, { token: 'valid', requestOrigin: 'https://untrusted.example.test' })).status, 403)
  assert.equal(calls.length, 0)
})

test('a configured guest may submit while history and replies still require authentication', async () => {
  const { call, calls } = setup({ allowGuest: true })
  assert.equal((await call({ action: 'list' })).status, 401)
  assert.equal((await call({ action: 'reply', ticketId: '1', body: 'Reply' })).status, 401)
  assert.equal((await call({ action: 'create', report: { ...draft, contactEmail: 'guest@example.test' } })).status, 201)
  assert.deepEqual(calls[0][1].reporter, { email: 'guest@example.test' })
})

test('requires an explicit opt-in for guest intake', async () => {
  const { call, calls } = setup()
  assert.equal((await call({ action: 'create', report: { ...draft, contactEmail: 'guest@example.test' } })).status, 401)
  assert.equal(calls.length, 0)
})

test('accepts a portal-verified browser session without a JavaScript bearer token', async () => {
  const calls = []
  const route = createPortalSupportRoute({
    origin, endpoint, token: 'portal-support-token',
    authenticate: async () => null,
    authenticateBrowser: async request => request.headers.get('cookie') === 'session=known'
      ? { issuer: 'verified-session', subject: 'phone-uid' } : null,
    fetch: async (url, init) => {
      calls.push([new URL(url).pathname, JSON.parse(init.body)])
      return Response.json({ tickets: [] })
    },
  })
  const response = await route(new Request(`${origin}/api/support`, {
    method: 'POST', headers: { origin, 'content-type': 'application/json', cookie: 'session=known' },
    body: JSON.stringify({ action: 'list' }),
  }))
  assert.equal(response.status, 200)
  assert.equal(calls[0][0], '/v1/tickets')
  assert.match(calls[0][1].account, /^acct:[a-f0-9]{64}$/)
})

test('configuration selects an explicit credential for each approved environment', async () => {
  const { portalSupportSettings } = await import('../dist/portal-support-route.js')
  const env = {
    PORTAL_SUPPORT_ORIGIN: origin,
    PORTAL_SUPPORT_URL: endpoint,
    PORTAL_SUPPORT_DEMO_TOKEN: 'demo-credential',
    PORTAL_SUPPORT_PRODUCTION_TOKEN: 'production-credential',
    PORTAL_SUPPORT_DEMO_GUEST_ENABLED: 'true',
    PORTAL_SUPPORT_LOCAL_TEST: 'true',
    NODE_ENV: 'production',
  }
  assert.equal(portalSupportSettings('demo', env).token, 'demo-credential')
  assert.equal(portalSupportSettings('demo', env).allowGuest, true)
  assert.equal(portalSupportSettings('production', env).token, 'production-credential')
  assert.equal(portalSupportSettings('production', env).allowGuest, false)
  assert.equal(portalSupportSettings('demo', env).allowLoopback, true)
  assert.equal(portalSupportSettings('production', env).allowLoopback, false)
  assert.equal(portalSupportSettings('test-network', env), undefined)
  assert.equal(portalSupportSettings('untrusted', env), undefined)
})
