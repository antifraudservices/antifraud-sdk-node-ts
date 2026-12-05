// Flow contract: reuse shared synthetic fixtures. The tenant URL owns metadata,
// offer, code exchange, nonce and credential. The proof algorithm must match
// the issuer configuration and exact holder key. No other issuer can redeem it.
import assert from 'node:assert/strict'
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import test from 'node:test'
import { credentialIssuanceRequestFixture } from 'antifraud-data-utils-ts'
import * as sdk from '../dist/index.js'
import { createMdocIssuanceFixture } from './fixtures/mdoc-issuance.mjs'

test('the tenant advertises SD-JWT VC, authenticates a wallet proof and issues once', () => verifyIssuance('dc+sd-jwt'))
for (const algorithm of ['ES384', 'Ed25519', 'ML-DSA-44', 'ML-DSA-65']) {
  test(`an opted-in SD-JWT issuer accepts ${algorithm} and advertises its proof algorithms`, () =>
    verifyIssuance('dc+sd-jwt', false, algorithm))
}
test('the tenant advertises mdoc, authenticates a wallet proof and issues once', () => verifyIssuance('mso_mdoc'))
test('a review superseded before wallet redemption cannot be signed', () => verifyIssuance('mso_mdoc', true))

async function verifyIssuance(format, supersedeReview = false, algorithm = 'ES256') {
  const issuer = 'https://gateway.example/synthetic-tenant/identity/wallet'
  const profile = 'test-professional'
  const mdoc = format === 'mso_mdoc' ? await createMdocIssuanceFixture() : undefined
  const sdJwtFixture = 'synthetic-issuer-signed-jwt~'
  const configuration = mdoc
    ? {format, doctype: mdoc.docType}
    : {format, vct: issuer + '/type'}
  if (algorithm !== 'ES256') configuration.holderProofAlgorithms = ['ES256', algorithm]
  const rawSignature = algorithm === 'Ed25519' || algorithm.startsWith('ML-DSA-')
  const curve = algorithm === 'ES384' ? 'P-384' : 'P-256'
  const digest = algorithm === 'ES384' ? 'sha384' : 'sha256'
  const generateProofKey = () => rawSignature ? generateKeyPairSync(algorithm.toLowerCase()) : generateKeyPairSync('ec', {namedCurve: curve})
  const proofKey = generateProofKey()
  const publicKey = proofKey.publicKey.export({ format: 'jwk' })
  const command = { ...credentialIssuanceRequestFixture, actorReference: 'urn:actor:fixture' }
  const records = new Map()
  let pending = Promise.resolve()
  let issuanceCount = 0
  const repository = {
    runTransaction(operation) {
      const result = pending.then(() => operation({
        get: async (collection, id) => structuredClone(records.get(collection)?.get(id)),
        put: async (collection, recordsToWrite) => {
          const entries = records.get(collection) ?? new Map()
          for (const record of recordsToWrite) entries.set(record.id, structuredClone(record))
          records.set(collection, entries)
          return true
        },
      }))
      pending = result.then(() => undefined, () => undefined)
      return result
    },
  }
  const issuerOptions = {
    credentialIssuer: issuer, credentialConfigurations: {[profile]: configuration},
    secret: randomBytes(32),
    store: sdk.createTransactionalWalletOfferStore({credentialIssuer:issuer,repository}),
  }
  const authorizationReference = randomBytes(32).toString('base64url')
  const preparedMdoc = mdoc?.command(publicKey)
  let revision = randomBytes(32).toString('base64url')
  const service = mdoc ? sdk.createReviewedMdocWalletIssuer({
    ...issuerOptions, configurationId: profile, docType: mdoc.docType,
    readReview: async reference => reference === authorizationReference ? {
      revision, validUntil: preparedMdoc.validUntil.getTime(), namespaces: preparedMdoc.namespaces,
    } : undefined,
    sign: async (input) => {
      assert.deepEqual(input.holderKey, publicKey)
      issuanceCount++
      return mdoc.signMdoc(input)
    },
  }) : sdk.createOpenId4VciIssuer({
    ...issuerOptions,
    issue: async (authorized, holderKey, configurationId) => {
      assert.deepEqual(authorized, command)
      assert.deepEqual(holderKey, publicKey)
      assert.equal(configurationId, profile)
      issuanceCount++
      return mdoc ? mdoc.signMdoc(mdoc.command(holderKey)) : sdJwtFixture
    },
  })
  const dispatch = (href, options = {}) => service.handle(new Request(href, options))
  const url = new URL(issuer)
  const metadata = await dispatch(url.origin + '/.well-known/openid-credential-issuer' + url.pathname)
  const published = await metadata.json()
  assert.equal(published.credential_issuer, issuer)
  for (const [key, value] of Object.entries(configuration)) {
    if (key !== 'holderProofAlgorithms') assert.equal(published.credential_configurations_supported[profile][key], value)
  }
  assert.deepEqual(published.credential_configurations_supported[profile].cryptographic_binding_methods_supported,
    [format === 'mso_mdoc' ? 'cose_key' : 'jwk'])
  assert.equal(await dispatch(url.origin + '/.well-known/openid-credential-issuer'), undefined)
  const prepared = mdoc ? await service.prepare(authorizationReference) : await service.prepare(command, profile)
  assert.ok(prepared.offerUri.startsWith(issuer + '/credential-offers/'))
  const offer = await (await dispatch(prepared.offerUri)).json()
  assert.equal(offer.credential_issuer, issuer)
  const [grant] = Object.keys(offer.grants)
  const tokenResponse = await dispatch(issuer + '/token', {method: 'POST', body: new URLSearchParams({
    grant_type: grant, tx_code: prepared.transactionCode, 'pre-authorized_code': offer.grants[grant]['pre-authorized_code'],
  })})
  assert.equal(tokenResponse.status, 200)
  const {access_token} = await tokenResponse.json()
  const {c_nonce} = await (await dispatch(issuer + '/nonce', {method: 'POST'})).json()
  function redeem(audience, signingKey = proofKey.privateKey, proofAlgorithm = algorithm) {
    const encode = input => Buffer.from(JSON.stringify(input)).toString('base64url')
    const unsigned = `${encode({ typ: 'openid4vci-proof+jwt', alg: proofAlgorithm, jwk: publicKey })}.${encode({
      aud: audience, iat: Math.floor(Date.now()/1000), nonce: c_nonce,
    })}`
    const signature = sign(rawSignature ? null : digest, Buffer.from(unsigned),
      rawSignature ? signingKey : {key: signingKey, dsaEncoding: 'ieee-p1363'}).toString('base64url')
    return dispatch(issuer + '/credential', { method: 'POST', headers: {
      authorization: `Bearer ${access_token}`, 'content-type': 'application/json',
    }, body: JSON.stringify({credential_configuration_id: profile, proofs: {jwt: [`${unsigned}.${signature}`]}})})
  }
  assert.equal((await redeem(url.origin)).status, 400)
  const unrelatedWallet = generateProofKey()
  assert.equal((await redeem(issuer, proofKey.privateKey, algorithm === 'ES384' ? 'ES256' : 'ES384')).status, 400)
  assert.equal((await redeem(issuer, unrelatedWallet.privateKey)).status, 400)
  assert.equal(issuanceCount, 0)
  if (supersedeReview) {
    revision = randomBytes(32).toString('base64url')
    const response = await redeem(issuer)
    assert.equal(response.status, 400)
    assert.deepEqual(await response.json(), {error:'credential_request_denied'})
    assert.equal(issuanceCount, 0)
    return
  }
  const attempts = await Promise.all([redeem(issuer), redeem(issuer)])
  const successes = attempts.filter(response => response.status === 200)
  assert.equal(successes.length, 1)
  const issued = successes[0]
  const denied = attempts.find(response => response !== issued)
  assert.deepEqual(await denied.json(), {error: denied.status === 401 ? 'invalid_token' : 'invalid_nonce'})
  assert.ok(denied.status === 400 || denied.status === 401)
  assert.equal(issued.status, 200)
  assert.equal(issued.headers.get('cache-control'), 'no-store')
  const result = await issued.json()
  if (mdoc) {
    assert.equal(result.credentials.length, 1)
    mdoc.assertCredential(result.credentials[0].credential, publicKey)
  } else assert.deepEqual(result, {credentials: [{credential: sdJwtFixture}]})
  assert.equal((await redeem(issuer)).status, 401)
  assert.equal(issuanceCount, 1)
  const advertised = published.credential_configurations_supported[profile]
  assert.deepEqual(advertised.proof_types_supported.jwt.proof_signing_alg_values_supported, configuration.holderProofAlgorithms ?? ['ES256'])
  assert.equal(Object.hasOwn(advertised, 'holderProofAlgorithms'), false)
}
