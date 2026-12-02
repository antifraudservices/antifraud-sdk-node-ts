// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// A pinned resource accepts a signed authorization-server access token and a bound
// DPoP proof once. Issuance reuses the authenticated context, exact approval and
// the issuer's signed nonce, then atomically consumes the grant and nonce.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT} from 'jose'
import {credentialIssuanceRequestFixture} from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'

const issuer = 'https://as.example.com/realms/test'
const audience = 'https://resource.example.com/tenant/wallet'
const endpoint = audience + '/credential'
const jwksUri = 'https://as.example.com/static/jwks.json'
const scope = 'credential'

async function fixture() {
  const signer = await generateKeyPair('ES256')
  const holder = await generateKeyPair('ES256')
  const jwk = await exportJWK(holder.publicKey)
  const signingJwk = {...await exportJWK(signer.publicKey), alg: 'ES256', kid: 'issuer-key'}
  const subject = randomUUID()
  const clientId = randomUUID()
  const consumed = new Set()
  const signToken = async ({tokenIssuer = issuer, tokenAudience = audience, ...overrides} = {}) => new SignJWT({
    scope, client_id: clientId, cnf: {jkt: await calculateJwkThumbprint(jwk)},
    ...overrides,
  }).setProtectedHeader({alg: 'ES256', typ: 'at+jwt', kid: signingJwk.kid})
    .setIssuer(tokenIssuer).setAudience(tokenAudience).setSubject(subject).setJti(randomUUID())
    .setIssuedAt().setExpirationTime('5m').sign(signer.privateKey)
  const request = async ({token, target = endpoint, proofTarget = endpoint, issuedAt, scheme = 'DPoP', key = holder, proofId = randomUUID(), body} = {}) => {
    token ??= await signToken()
    const proof = await new SignJWT({htm: 'POST', htu: proofTarget, ath: createHash('sha256').update(token).digest('base64url')})
      .setProtectedHeader({alg: 'ES256', typ: 'dpop+jwt', jwk: await exportJWK(key.publicKey)})
      .setIssuedAt(issuedAt).setJti(proofId).sign(key.privateKey)
    return new Request(target, {method: 'POST', headers: {authorization: scheme + ' ' + token, dpop: proof,
      ...(body && {'content-type': 'application/json'})}, body})
  }
  const verification = {
    policy: {authorizationServerIssuer: issuer, resourceAudience: audience, jwksUri, credentialScope: scope},
    credentialEndpoint: endpoint,
    accessTokenSigningAlgorithm: 'ES256',
    async fetch(input, options) {
      assert.equal(String(input), jwksUri)
      assert.equal(options.redirect, 'error')
      return Response.json({keys: [signingJwk]})
    },
    async reserveProof(reference, ttlSeconds) {
      assert.match(reference, /^[a-f0-9]{64}$/u)
      assert.ok(ttlSeconds > 0 && ttlSeconds <= 120)
      if (consumed.has(reference)) return false
      consumed.add(reference)
      return true
    },
  }
  const verify = sdk.createCredentialAuthorizationCodeVerifier(verification)
  return {verify, request, signToken, subject, clientId, consumed, verification}
}

test('releases only the verified access context and reserves each signed DPoP proof once', async () => {
  const {verify, request, subject, clientId} = await fixture()
  const input = await request()
  const [first, second] = await Promise.all([verify(input), verify(input)])
  const accepted = first ?? second
  assert.ok(accepted)
  assert.equal(first === undefined || second === undefined, true)
  assert.deepEqual(Object.keys(accepted).sort(), ['clientId', 'expiresAt', 'issuer', 'subject', 'tokenId'])
  assert.deepEqual({subject: accepted.subject, clientId: accepted.clientId, issuer: accepted.issuer}, {subject, clientId, issuer})
})

test('denies alternate targets, scope, bearer scheme, stale proof and a foreign holder key', async () => {
  const {verify, request, signToken, consumed} = await fixture()
  const wrongScope = await signToken({scope: scope + '.other'})
  for (const input of [
    await request({target: endpoint + '/elsewhere', proofTarget: endpoint + '/elsewhere'}),
    await request({proofTarget: endpoint + '/elsewhere'}),
    await request({token: wrongScope}),
    await request({token: await signToken({tokenIssuer: issuer + '-other'})}),
    await request({token: await signToken({tokenAudience: audience + '-other'})}),
    await request({scheme: 'Bearer'}),
    await request({issuedAt: Math.floor(Date.now() / 1000) - 120}),
    await request({key: await generateKeyPair('ES256')}),
  ]) assert.equal(await verify(input), undefined)
  assert.equal(consumed.size, 0)
})

test('redeems a verified external grant once across configurations and shares issuer nonce use with pre-authorized issuance', async () => {
  const {request, signToken, subject, clientId, verification} = await fixture()
  const records = new Map()
  let pending = Promise.resolve()
  const repository = {
    runTransaction(operation) {
      const current = pending.then(() => operation({
        get: async (_collection, id) => structuredClone(records.get(id)),
        put: async (_collection, writes) => {
          for (const row of writes) records.set(row.id, structuredClone(row))
          return true
        },
      }))
      pending = current.then(() => undefined, () => undefined)
      return current
    },
  }
  const configurations = {
    first: {format: 'dc+sd-jwt', vct: audience + '/types/first', scope},
    second: {format: 'dc+sd-jwt', vct: audience + '/types/second', scope},
    legacy: {format: 'dc+sd-jwt', vct: audience + '/types/legacy'},
  }
  const command = {...credentialIssuanceRequestFixture, actorReference: 'urn:actor:fixture'}
  const wallet = await generateKeyPair('ES256')
  const walletKey = await exportJWK(wallet.publicKey)
  let resolveCount = 0
  let issueCount = 0
  let permit = false
  const options = {
    credentialIssuer: audience,
    secret: randomBytes(32),
    credentialConfigurations: configurations,
    store: sdk.createTransactionalWalletOfferStore({credentialIssuer: audience, repository}),
    authorizationCode: {
      verification,
      configurationIds: ['first', 'second'],
      async resolveCommand(access, configurationId) {
        assert.deepEqual({subject: access.subject, clientId: access.clientId, issuer: access.issuer}, {subject, clientId, issuer})
        assert.ok(configurationId === 'first' || configurationId === 'second')
        resolveCount++
        return permit ? command : undefined
      },
    },
    async issue(resolved, holderKey) {
      assert.deepEqual(resolved, command)
      assert.deepEqual(holderKey, walletKey)
      issueCount++
      return 'synthetic-signed-credential~'
    },
  }
  const resource = new URL(audience)
  const metadataUrl = resource.origin + '/.well-known/openid-credential-issuer' + resource.pathname
  const unpublished = sdk.createOpenId4VciIssuer(options)
  assert.deepEqual((await (await unpublished.handle(new Request(metadataUrl))).json()).authorization_servers, [audience])
  const discovery = {
    authorizationServer: {issuer, jwks_uri: jwksUri, authorization_endpoint: issuer + '/authorize',
      token_endpoint: issuer + '/token', pushed_authorization_request_endpoint: issuer + '/par',
      response_types_supported: ['code'], grant_types_supported: ['authorization_code'],
      code_challenge_methods_supported: ['S256'], dpop_signing_alg_values_supported: ['ES256']},
    protectedResource: {resource: audience, authorization_servers: [issuer], scopes_supported: [scope],
      dpop_bound_access_tokens_required: true, dpop_signing_alg_values_supported: ['ES256']},
  }
  const offeredOptions = {...options, authorizationCode: {...options.authorizationCode, discovery}}
  const service = sdk.createOpenId4VciIssuer(offeredOptions)
  const dispatch = (url, init) => service.handle(new Request(url, init))
  const metadata = await (await dispatch(metadataUrl)).json()
  assert.deepEqual(metadata.authorization_servers, [audience, issuer])
  const state = randomUUID()
  assert.deepEqual(service.createAuthorizationCodeOffer('first', state), {
    credential_issuer: audience, credential_configuration_ids: ['first'],
    grants: {authorization_code: {authorization_server: issuer, issuer_state: state}},
  })
  assert.deepEqual(service.createAuthorizationCodeOffer('second').grants, {
    authorization_code: {authorization_server: issuer},
  })
  assert.throws(() => service.createAuthorizationCodeOffer('legacy'), /not configured/i)
  assert.throws(() => unpublished.createAuthorizationCodeOffer('first'), /not configured/i)
  assert.throws(() => sdk.createOpenId4VciIssuer({...offeredOptions, authorizationCode: {...offeredOptions.authorizationCode,
    discovery: {...discovery, authorizationServer: {...discovery.authorizationServer, code_challenge_methods_supported: ['plain']}},
  }}), /capabilities/i)
  const nonce = async () => (await (await dispatch(audience + '/nonce', {method: 'POST'})).json()).c_nonce
  const token = await signToken()
  const packBody = async (challenge, configurationId) => JSON.stringify({
    credential_configuration_id: configurationId,
    proofs: {jwt: [await new SignJWT({nonce: challenge}).setAudience(audience).setIssuedAt()
      .setProtectedHeader({alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: walletKey}).sign(wallet.privateKey)]},
  })
  const external = async (challenge, configurationId = 'first', accessToken = token) => service.handle(await request({
    token: accessToken, body: await packBody(challenge, configurationId),
  }))
  assert.equal((await external(await nonce(), 'legacy')).status, 400)
  assert.equal((await external('unsigned-nonce')).status, 400)
  assert.equal(resolveCount, 0)
  const issuerNonce = await nonce()
  assert.deepEqual(await (await external(issuerNonce)).json(), {error: 'credential_request_denied'})
  assert.equal(issueCount, 0)
  permit = true
  const attempts = await Promise.all([external(issuerNonce), external(issuerNonce)])
  assert.deepEqual(attempts.map(response => response.status).sort(), [200, 400])
  assert.equal(issueCount, 1)
  assert.equal((await external(await nonce(), 'second')).status, 400)

  const prepared = await service.prepare(command, 'legacy')
  const offer = await (await dispatch(prepared.offerUri)).json()
  const [grantType] = Object.keys(offer.grants)
  assert.equal(offer.grants[grantType].authorization_server, audience)
  const {access_token: accessToken} = await (await dispatch(audience + '/token', {method: 'POST', body: new URLSearchParams({
    grant_type: grantType, 'pre-authorized_code': offer.grants[grantType]['pre-authorized_code'], tx_code: prepared.transactionCode,
  })})).json()
  const preAuthorized = async challenge => dispatch(endpoint, {method: 'POST',
    headers: {authorization: 'Bearer ' + accessToken, 'content-type': 'application/json'}, body: await packBody(challenge, 'legacy')})
  assert.deepEqual(await (await preAuthorized(issuerNonce)).json(), {error: 'invalid_nonce'})
  const legacyNonce = await nonce()
  assert.equal((await preAuthorized(legacyNonce)).status, 200)
  assert.deepEqual(await (await external(legacyNonce, 'first', await signToken())).json(), {error: 'invalid_nonce'})
  assert.equal(issueCount, 2)

  const rotated = sdk.createOpenId4VciIssuer({...options, secret: randomBytes(32)})
  const rotatedResponse = await rotated.handle(new Request(audience + '/nonce', {method: 'POST'}))
  const rotatedNonce = (await rotatedResponse.json()).c_nonce
  const replayAfterRotation = await rotated.handle(await request({token, body: await packBody(rotatedNonce, 'second')}))
  assert.equal(replayAfterRotation.status, 400)
  assert.equal(issueCount, 2)

  const {consumeExternalForIssuance, ...legacyOnlyStore} = options.store
  assert.throws(() => sdk.createOpenId4VciIssuer({...options, store: legacyOnlyStore}), /atomic/i)
  assert.throws(() => sdk.createOpenId4VciIssuer({...options,
    authorizationCode: {...options.authorizationCode, configurationIds: ['legacy']},
  }), /configured credential scope/)
})
