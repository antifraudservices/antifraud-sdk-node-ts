// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// A pinned resource accepts a signed authorization-server access token and a bound
// DPoP proof once. Cross-resource, stale and replayed requests convey no authority.
import assert from 'node:assert/strict'
import {createHash, randomUUID} from 'node:crypto'
import test from 'node:test'
import {calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT} from 'jose'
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
  const request = async ({token, target = endpoint, proofTarget = endpoint, issuedAt, scheme = 'DPoP', key = holder, proofId = randomUUID()} = {}) => {
    token ??= await signToken()
    const proof = await new SignJWT({htm: 'POST', htu: proofTarget, ath: createHash('sha256').update(token).digest('base64url')})
      .setProtectedHeader({alg: 'ES256', typ: 'dpop+jwt', jwk: await exportJWK(key.publicKey)})
      .setIssuedAt(issuedAt).setJti(proofId).sign(key.privateKey)
    return new Request(target, {method: 'POST', headers: {authorization: scheme + ' ' + token, dpop: proof}})
  }
  const verify = sdk.createCredentialAuthorizationCodeVerifier({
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
  })
  return {verify, request, signToken, subject, clientId, consumed}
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
