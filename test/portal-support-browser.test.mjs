// Flow contract: The browser submits a report and screenshot to its selected same-origin portal environment, then reads and replies with the current account token.
import assert from 'node:assert/strict'
import test from 'node:test'
import { createPortalSupportBrowser } from '../dist/portal-support-browser.js'

test('keeps the selected BFF route and encodes attachments without sending a local filename', async () => {
  let token
  const calls = []
  const client = createPortalSupportBrowser({
    environment: 'test-network', getToken: async () => token,
    fetch: async (path, init) => {
      calls.push([path, init, JSON.parse(init.body)])
      return Response.json(calls.length === 1 ? { number: 'SUP-42' } : { tickets: [] })
    },
  })
  await client.create({
    requestId: 'test', subject: 'Subject', description: 'Body', replyLanguage: 'es', contactEmail: 'guest@example.test',
    screenshot: new File([new Uint8Array([0, 255, 1])], 'private-name.png', { type: 'image/png' }),
  })
  assert.equal(calls[0][0], '/api/support/test-network')
  assert.equal(calls[0][1].credentials, 'same-origin')
  assert.equal(new Headers(calls[0][1].headers).get('authorization'), null)
  assert.deepEqual(calls[0][2].report.screenshot, { mimeType: 'image/png', data: 'AP8B' })

  token = 'current-account'
  assert.deepEqual(await client.list(), [])
  assert.equal(new Headers(calls[1][1].headers).get('authorization'), 'Bearer current-account')
  assert.deepEqual(calls[1][2], { action: 'list' })
  await client.reply('42', 'Follow-up')
  assert.deepEqual(calls[2][2], { action: 'reply', ticketId: '42', body: 'Follow-up' })
})

test('refuses an unsupported environment and invalid provider receipts', async () => {
  assert.throws(() => createPortalSupportBrowser({ environment: '//external.test', getToken: async () => undefined }), /portal_support_environment_invalid/)
  const client = createPortalSupportBrowser({
    environment: 'demo', getToken: async () => undefined, fetch: async () => Response.json({ number: '' }),
  })
  await assert.rejects(client.create({ requestId: 'test', subject: 'Subject', description: 'Body', replyLanguage: 'en' }), /portal_support_receipt_invalid/)
})
