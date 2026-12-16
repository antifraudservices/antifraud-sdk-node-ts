// Flow contract: submit an exact booking decision without caller-supplied authority and expose only the matching Gateway receipt.
import assert from 'node:assert/strict'
import test from 'node:test'
import {SyntheticManagedSignatureRequestFixture as fixture} from 'antifraud-data-utils-ts'
import {BookingStatuses} from 'antifraud-data-utils-ts/booking-transitions'
import {AntifraudGatewayClient} from '../dist/index.js'

const command = {
  bookingReference: fixture.draft.requestId,
  slotReference: fixture.draft.operationId,
  expectedRevision: 1,
  action: 'accept',
}
const receipt = {
  bookingReference: command.bookingReference,
  slotReference: command.slotReference,
  revision: 2,
  status: BookingStatuses.Confirmed,
}
const options = {baseUrl: fixture.trustedContext.relyingParty, bearerCredential: async () => fixture.trustedContext.authenticatedUserId}

test('sends the exact decision on authenticated protected transport and returns only the bound receipt', async () => {
  const client = new AntifraudGatewayClient({...options, async fetch(url, request) {
    assert.equal(new URL(url).pathname, '/v1/service-bookings/decisions')
    assert.equal(request.method, 'POST')
    assert.equal(request.redirect, 'error')
    assert.ok(request.signal instanceof AbortSignal)
    assert.equal(request.headers.authorization, `Bearer ${await options.bearerCredential()}`)
    assert.deepEqual(JSON.parse(request.body), command)
    return Response.json({...receipt, organizationReference: fixture.trustedContext.relyingParty})
  }})
  assert.deepEqual(await client.decideServiceBooking(command), receipt)
})

test('rejects authority fields, malformed decisions and insecure endpoints before transport', async () => {
  const fetch = async () => assert.fail('invalid decision must not reach transport')
  const client = new AntifraudGatewayClient({...options, fetch})
  for (const input of [
    {...command, party: 'provider'},
    {...command, organizationReference: fixture.trustedContext.relyingParty},
    {...command, expectedRevision: Number.MAX_SAFE_INTEGER},
    {...command, slotReference: ' invalid-reference'},
    {...command, action: 'replace'},
  ]) {
    await assert.rejects(client.decideServiceBooking(input), /invalid booking decision/i)
  }

  const insecure = new AntifraudGatewayClient({...options, baseUrl: options.baseUrl.replace('https:', 'http:'), fetch})
  await assert.rejects(insecure.decideServiceBooking(command), /HTTPS/)
})

test('refuses substituted receipts and returns only the HTTP status from rejected responses', async () => {
  for (const result of [
    {...receipt, bookingReference: fixture.draft.manifest.id},
    {...receipt, slotReference: fixture.draft.manifest.id},
    {...receipt, revision: 3},
    {...receipt, status: BookingStatuses.Cancelled},
    null,
  ]) {
    const client = new AntifraudGatewayClient({...options, fetch: async () => Response.json(result)})
    await assert.rejects(client.decideServiceBooking(command), /invalid booking decision receipt/i)
  }

  const conflict = new AntifraudGatewayClient({...options, fetch: async () =>
    Response.json({error: fixture.trustedContext.authenticatedUserId}, {status: 409})})
  await assert.rejects(conflict.decideServiceBooking(command), error =>
    error.status === 409 && !error.message.includes(fixture.trustedContext.authenticatedUserId))
})
