// Flow contract: 1. A signed recipient session calls the Gateway through the Node SDK. 2. The Gateway commits the selected booking and slot. 3. An exact retry reads the same receipt. 4. A competing decision and a revoked session are denied. Authorization and persistence invariants: the server owns organization and party, the booking revision advances once, and the committed slot remains occupied.
import assert from 'node:assert/strict'
import {createPrivateKey, randomUUID, sign} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {SyntheticManagedSignatureRequestFixture as fixture} from 'antifraud-data-utils-ts'
import {BookingSlotStatuses, BookingStatuses} from 'antifraud-data-utils-ts/booking-transitions'
import {verifyPinnedJwt} from 'antifraud-data-utils-ts/clearing-house'
import {AntifraudGatewayClient} from '../dist/index.js'
import {deriveDeterministicEcJwkPair} from '../dist/examples/deterministic-signing-key.js'

const gatewayModule = process.env.ANTIFRAUD_GATEWAY_TEST_MODULE
if (!gatewayModule || new URL(gatewayModule).protocol !== 'file:') {
  throw new Error('ANTIFRAUD_GATEWAY_TEST_MODULE must identify the compiled local gateway artifact.')
}
const {createAntifraudGatewayHttpHandler, InMemoryBookingRepository} = await import(gatewayModule)

test('commits and replays a signed SDK booking decision through the real Gateway HTTP handler', async t => {
  assert.equal(process.env.NODE_ENV, 'test')
  const organizationReference = fixture.trustedContext.relyingParty
  const actorReference = fixture.trustedContext.signerReference
  const bookingReference = fixture.draft.requestId
  const slotReference = fixture.draft.operationId
  const selected = {bookingReference, slotReference, expectedRevision: 1, action: 'accept'}
  const now = Math.floor(Date.now() / 1000)
  const signing = deriveDeterministicEcJwkPair({seed: fixture.trustedContext.authenticatedUserId, purpose: bookingReference})
  const repository = new InMemoryBookingRepository({
    bookings: [{reference: bookingReference, slotReference, organizationReference,
      recipientReference: actorReference, revision: 1, status: BookingStatuses.Offered}],
    slots: [{reference: slotReference, bookingReference, organizationReference,
      startsAt: (now + 3600) * 1000, status: BookingSlotStatuses.Tentative}],
  })
  let active = true
  let origin
  const server = createServer(createAntifraudGatewayHttpHandler({
    gateway: {}, resolveActor: async () => undefined,
    booking: {
      repository, now: () => now * 1000,
      async authenticate(bearer) {
        try {
          const claims = await verifyPinnedJwt(bearer, {keys: [signing.publicJwk]}, organizationReference, now, {audience: origin})
          if (claims.sub !== actorReference) return undefined
          return async ({bookingReference: reference}) => active && reference === bookingReference
            ? {organizationReference, actorReference, party: 'recipient'} : undefined
        } catch {return undefined}
      },
    },
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => { server.closeAllConnections(); server.close() })
  origin = `http://127.0.0.1:${server.address().port}`

  const toBase64Url = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  const header = toBase64Url({alg: signing.alg, kid: signing.publicJwk.kid})
  const claims = toBase64Url({iss: organizationReference, sub: actorReference, aud: origin, iat: now, exp: now + 300, jti: randomUUID()})
  const signed = `${header}.${claims}`
  const proof = sign('sha384', Buffer.from(signed, 'ascii'),
    {key: createPrivateKey({key: signing.privateJwk, format: 'jwk'}), dsaEncoding: 'ieee-p1363'}).toString('base64url')
  const client = new AntifraudGatewayClient({
    baseUrl: origin, allowLocalTestEndpoint: true, bearerCredential: async () => `${signed}.${proof}`,
  })
  const unauthorized = new AntifraudGatewayClient({
    baseUrl: origin, allowLocalTestEndpoint: true, bearerCredential: async () => fixture.draft.requestId,
  })

  await assert.rejects(unauthorized.decideServiceBooking(selected), {status: 401})
  const receipt = await client.decideServiceBooking(selected)
  assert.deepEqual(receipt, {bookingReference, slotReference, revision: 2, status: BookingStatuses.Confirmed})
  assert.deepEqual(await client.decideServiceBooking(selected), receipt)
  await assert.rejects(client.decideServiceBooking({...selected, action: 'decline'}), {status: 409})
  active = false
  await assert.rejects(client.decideServiceBooking(selected), {status: 403})
  await repository.transact(organizationReference, async transaction => {
    assert.equal((await transaction.readBooking(bookingReference)).revision, 2)
    assert.equal((await transaction.readSlot(slotReference)).status, BookingSlotStatuses.Occupied)
  })
})
