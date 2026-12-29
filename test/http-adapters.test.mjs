// Flow contract: authenticate through the Node adapters and verify original confidential document bytes against the content identifier before delivering them to callers. A disclosure verification receipt is bound to the requested original and current recipient connection. The checkout receipt download binds two exact disclosure references and checks the received content identifier. An authorized owner gets an exact signed invoice original only while its issuer proof, version and index authority remain current. A professional reads a verified original through a current exact disclosure. The index reader rejects a verified pair which omits the selected original. A buyer receipt must match the exact indexed pair and remain authorized throughout download.
import assert from 'node:assert/strict'
import {createHash, generateKeyPairSync, randomUUID, sign} from 'node:crypto'
import test from 'node:test'
import {exportJWK, generateKeyPair, SignJWT} from 'jose'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {toJwkThumbprintSha256Urn} from 'antifraud-data-utils-ts/jwk-thumbprints'

import {
  AntifraudGatewayClient,
  AuthoritativeCredentialProviderClient,
  createAuthoritativeCredentialIssuanceController,
  EudiVerifierClient,
  prepareConfidentialArtifactUpload,
} from '../dist/index.js'

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {'content-type': 'application/json'},
  })
}

test('initializes a by-reference HAIP presentation and returns opaque continuity', async () => {
  const requests = []
  const client = new EudiVerifierClient({
    baseUrl: 'https://verifier.example',
    fetch: async (url, init) => {
      requests.push({url, init})
      return jsonResponse(200, {
        transaction_id: 'opaque-transaction',
        client_id: 'x509_san_dns:verifier.example',
        request_uri: 'https://verifier.example/request/opaque',
        request_uri_method: 'get',
      })
    },
  })

  const transaction = await client.initialize({
    dcqlQuery: {credentials: []},
    nonce: 'opaque-nonce',
  })

  assert.equal(transaction.transaction_id, 'opaque-transaction')
  assert.equal(requests[0].init.redirect, 'error')
  assert.deepEqual(JSON.parse(requests[0].init.body), {
    type: 'vp_token',
    dcql_query: {credentials: []},
    nonce: 'opaque-nonce',
    response_mode: 'direct_post.jwt',
    jar_mode: 'by_reference',
    request_uri_method: 'get',
    authorization_request_scheme: 'haip-vp',
    profile: 'haip',
  })
})

test('maps a wallet response to verified without returning the presentation', async () => {
  const client = new EudiVerifierClient({
    baseUrl: 'https://verifier.example',
    fetch: async () => jsonResponse(200, {
      vp_token: {credential: ['sensitive-wallet-presentation']},
    }),
  })

  const result = await client.getResult('opaque-transaction')

  assert.deepEqual(result, {outcome: 'verified'})
  assert.equal(JSON.stringify(result).includes('sensitive-wallet-presentation'), false)
})

test('binds a verified SD-JWT response to the expected credential, enrolled key and transaction', async () => {
  const issuerKeys = await generateKeyPair('ES256')
  const holder = await generateKeyPair('ES256')
  const stranger = await generateKeyPair('ES256')
  const jwk = await exportJWK(holder.publicKey)
  const otherJwk = await exportJWK(stranger.publicKey)
  const expectation = {
    queryId: 'workforce', issuer: 'https://issuer.example', vct: 'https://issuer.example/types/qualification',
    holderThumbprint: toJwkThumbprintSha256Urn(jwk), clientId: 'x509_san_dns:verifier.example',
    nonce: randomUUID(),
  }
  const presentation = async ({
    credential = {}, proof = {}, privateKey = holder.privateKey,
  } = {}) => {
    const issued = await new SignJWT({vct: expectation.vct, cnf: {jwk}, ...credential})
      .setProtectedHeader({alg: 'ES256', typ: 'dc+sd-jwt'}).setIssuer(credential.iss ?? expectation.issuer)
      .sign(issuerKeys.privateKey)
    // Requesting no claims still requires the signed credential and key binding.
    const sdJwt = issued + '~'
    const kb = await new SignJWT({
      nonce: expectation.nonce, sd_hash: createHash('sha256').update(sdJwt).digest('base64url'), ...proof,
    }).setProtectedHeader({alg: 'ES256', typ: 'kb+jwt'}).setAudience(proof.aud ?? expectation.clientId)
      .setIssuedAt().sign(privateKey)
    return sdJwt + kb
  }
  let body
  const client = new EudiVerifierClient({
    baseUrl: 'https://verifier.example',
    fetch: async () => jsonResponse(200, {vp_token: body}),
  })
  const valid = await presentation()
  body = {workforce: [valid]}
  const result = await client.getBoundSdJwtResult('opaque-transaction', expectation)
  assert.deepEqual(result, {outcome: 'verified'})
  assert.equal(JSON.stringify(result).includes(valid), false)

  for (const response of [
    {other: [valid]},
    {workforce: [valid, valid]},
    {workforce: [valid], extra: [valid]},
    {workforce: [await presentation({credential: {iss: 'https://other-issuer.example'}})]},
    {workforce: [await presentation({credential: {vct: 'https://issuer.example/types/identity'}})]},
    {workforce: [await presentation({credential: {cnf: {jwk: otherJwk}}, privateKey: stranger.privateKey})]},
    {workforce: [await presentation({privateKey: stranger.privateKey})]},
    {workforce: [await presentation({proof: {nonce: randomUUID()}})]},
    {workforce: [await presentation({proof: {aud: 'x509_san_dns:other.example'}})]},
    {workforce: [await presentation({proof: {sd_hash: 'other-credential'}})]},
    {workforce: [valid.split('~')[0] + '~']},
  ]) {
    body = response
    assert.deepEqual(await client.getBoundSdJwtResult('opaque-transaction', expectation), {
      outcome: 'denied', reason: 'UnexpectedPresentation',
    })
  }
})

test('binds an SD-JWT presentation to an enrolled ML-DSA-65 holder', async () => {
  const issuerKey = await generateKeyPair('ES384')
  const holder = generateKeyPairSync('ml-dsa-65')
  const jwk = holder.publicKey.export({format: 'jwk'})
  const expected = {
    queryId: 'workforce', issuer: 'https://issuer.example', vct: 'https://issuer.example/types/qualification',
    holderThumbprint: toJwkThumbprintSha256Urn(jwk), clientId: 'x509_san_dns:verifier.example', nonce: randomUUID(),
  }
  const issued = await new SignJWT({vct: expected.vct, cnf: {jwk}})
    .setProtectedHeader({alg: 'ES384', typ: 'dc+sd-jwt'}).setIssuer(expected.issuer).sign(issuerKey.privateKey)
  const sdJwt = `${issued}~`
  const encode = input => Buffer.from(JSON.stringify(input)).toString('base64url')
  const protectedHeader = encode({alg: 'ML-DSA-65', typ: 'kb+jwt'})
  const payload = encode({aud: expected.clientId, iat: Math.floor(Date.now() / 1000), nonce: expected.nonce,
    sd_hash: createHash('sha256').update(sdJwt).digest('base64url')})
  const message = `${protectedHeader}.${payload}`
  const signature = sign(null, Buffer.from(message), holder.privateKey).toString('base64url')
  const token = `${sdJwt}${message}.${signature}`
  const client = new EudiVerifierClient({baseUrl: 'https://verifier.example',
    fetch: async () => jsonResponse(200, {vp_token: {workforce: [token]}})})
  assert.deepEqual(await client.getBoundSdJwtResult('opaque-transaction', expected), {outcome: 'verified'})
  assert.deepEqual(await client.getBoundSdJwtResult('opaque-transaction', {...expected, nonce: randomUUID()}),
    {outcome: 'denied', reason: 'UnexpectedPresentation'})
})

test('preserves the official EUDI Verifier pending, unknown, response code and wallet denial states', async () => {
  const responses = [
    jsonResponse(400, {error: 'PresentationNotSubmitted'}),
    jsonResponse(400, {error: 'InvalidResponseCode'}),
    new Response(null, {status: 404}),
    jsonResponse(200, {error: 'access_denied', error_description: 'private wallet details'}),
    jsonResponse(200, {error: 'invalid_request', error_description: 'private wallet details'}),
  ]
  const client = new EudiVerifierClient({baseUrl: 'https://verifier.example', fetch: async () => responses.shift()})
  assert.deepEqual(await client.getResult('opaque-transaction'), {outcome: 'pending'})
  assert.deepEqual(await client.getResult('opaque-transaction'), {outcome: 'failed', reason: 'InvalidResponseCode'})
  assert.deepEqual(await client.getResult('opaque-transaction'), {outcome: 'failed', reason: 'TransactionNotFound'})
  assert.deepEqual(await client.getResult('opaque-transaction'), {outcome: 'denied'})
  assert.deepEqual(await client.getResult('opaque-transaction'), {outcome: 'failed'})
})

test('rejects malformed or contradictory results without returning wallet data', async () => {
  const invalid = [
    {vp_token: null},
    {vp_token: {}},
    {vp_token: {credential: []}},
    {vp_token: {credential: [null]}},
    {vp_token: {credential: [' ']}},
    {vp_token: {'bad/query': ['opaque-presentation']}},
    {vp_token: {credential: ['opaque-presentation']}, error: 'access_denied'},
    {outcome: 'verified'},
  ]
  for (const body of invalid) {
    const client = new EudiVerifierClient({baseUrl: 'https://verifier.example', fetch: async () => jsonResponse(200, body)})
    await assert.rejects(client.getResult('opaque-transaction'), /Invalid EUDI verifier result/u)
  }
})

test('returns only continuity values for the configured wallet-facing verifier origin', async () => {
  const input = {dcqlQuery: {credentials: []}, nonce: 'opaque-nonce'}
  const response = {
    transaction_id: 'opaque-transaction',
    client_id: 'x509_san_dns:wallet-facing.example',
    request_uri: 'https://wallet-facing.example/wallet/request.jwt/opaque',
    request_uri_method: 'get',
  }
  const options = {
    baseUrl: 'https://verifier.example/api',
    fetch: async () => jsonResponse(200, {...response, vp_token: {credential: ['private']}}),
  }
  await assert.rejects(new EudiVerifierClient(options).initialize(input), /request URI/u)
  const client = new EudiVerifierClient({...options, requestUriOrigin: 'https://wallet-facing.example'})
  assert.deepEqual(await client.initialize(input), response)
  assert.throws(() => new EudiVerifierClient({...options, baseUrl: 'http://verifier.example'}), /HTTPS/u)
})

test('requests provider issuance with references and rejects caller claims', async () => {
  const requests = []
  const client = new AuthoritativeCredentialProviderClient({
    baseUrl: 'https://provider.example',
    fetch: async (url, init) => {
      requests.push({url, init})
      return jsonResponse(202, {
        issuance_id: 'opaque-issuance',
        status: 'pending',
      })
    },
  })

  await assert.rejects(
    client.requestIssuance({
      subjectReference: 'urn:subject:opaque',
      capability: 'identity.relationship.attest',
      verificationTransactionId: 'opaque-transaction',
      claims: {name: 'caller supplied'},
    }),
    /Caller-supplied claims are not accepted/,
  )

  const result = await client.requestIssuance({
    subjectReference: 'urn:subject:opaque',
    capability: 'identity.relationship.attest',
    verificationTransactionId: 'opaque-transaction',
  })

  assert.deepEqual(result, {issuanceId: 'opaque-issuance', status: 'pending'})
  assert.deepEqual(JSON.parse(requests[0].init.body), {
    subject_reference: 'urn:subject:opaque',
    capability: 'identity.relationship.attest',
    verification_transaction_id: 'opaque-transaction',
  })
})

test('composes the Node HTTP adapter with Core issuance orchestration', async () => {
  const responses = [
    {issuance_id: 'opaque-issuance', status: 'pending'},
    {issuance_id: 'opaque-issuance', status: 'issued', credential_reference: 'urn:credential:opaque'},
  ]
  const requests = []
  const controller = createAuthoritativeCredentialIssuanceController({
    baseUrl: 'https://provider.example',
    bearerCredential: async () => 'provider-bearer',
    fetch: async (url, init) => {
      requests.push({url: String(url), init})
      return jsonResponse(init?.method === 'POST' ? 202 : 200, responses.shift())
    },
    wait: async () => {},
  })

  const receipt = await controller.issue({
    subjectReference: 'urn:subject:opaque',
    capability: 'identity.relationship.attest',
    verificationTransactionId: 'opaque-transaction',
  })

  assert.deepEqual(receipt, {
    issuanceId: 'opaque-issuance',
    status: 'issued',
    credentialReference: 'urn:credential:opaque',
  })
  assert.deepEqual(requests.map(request => [request.init?.method ?? 'GET', request.url]), [
    ['POST', 'https://provider.example/credential-issuances'],
    ['GET', 'https://provider.example/credential-issuances/opaque-issuance'],
  ])
  assert.deepEqual(requests.map(request => request.init.headers.authorization), [
    'Bearer provider-bearer',
    'Bearer provider-bearer',
  ])
})

test('calls neutral identity and qualification gateway routes without client-owned actor or infrastructure', async () => {
  const requests = []
  const client = new AntifraudGatewayClient({
    baseUrl: 'https://gateway.example',
    bearerCredential: async () => 'opaque-bearer',
    fetch: async (url, init) => {
      requests.push({url, init})
      if (String(url).endsWith('/v1/identity/evidence')) return jsonResponse(201, {
        channel: 'identity-global', transactionId: 'tx:identity:1',
        anchor: {evidenceId: 'identity-evidence:001', targetKinds: ['predicate']},
      })
      return jsonResponse(201, {
        channel: 'qualification-education-eu', transactionId: 'tx:qualification:1',
        status: 'pending-issuer-confirmation', anchor: {evidenceId: 'qualification-evidence:001'},
      })
    },
  })

  await assert.rejects(() => client.recordIdentityEvidence({
    operationId: 'identity-evidence:bad', subjectReference: 'person:opaque', targets: [], evidence: [],
    encryptedClaims: 'jwe', actor: {employeeReference: 'browser-injected'},
  }), /server-owned actor/i)

  const identity = await client.recordIdentityEvidence({
    operationId: 'identity-evidence:001', subjectReference: 'person:employee:opaque',
    targets: [{kind: 'predicate', predicate: 'age-over', sourceSubjectReference: 'person:employee:opaque', sourceClaimPath: 'org.schema.Person.birthDate', threshold: 21, result: true}],
    evidence: [{id: 'check:001', type: 'document', observedAt: '2026-10-17T20:00:00.000Z', checks: [{checkMethod: 'document-review', checkId: 'review:001'}]}],
    encryptedClaims: 'jwe.identity.001',
  })
  assert.equal(identity.channel, 'identity-global')

  const qualification = await client.recordQualificationEvidence({
    evidenceId: 'qualification-evidence:001', subjectReference: 'person:employee:opaque',
    issuer: {legalIdentifier: 'EXAMPLE-UNIVERSITY', jurisdiction: 'ES'},
    qualificationReference: 'qualification:opaque', documentCid: 'zQmOpaque',
    encryptedClaims: 'jwe.qualification.001',
  })
  assert.equal(qualification.channel, 'qualification-education-eu')
  assert.deepEqual(requests.map(request => request.url), [
    'https://gateway.example/v1/identity/evidence',
    'https://gateway.example/v1/education/qualification-evidence',
  ])
  for (const request of requests) {
    assert.equal(request.init.headers.authorization, 'Bearer opaque-bearer')
    assert.equal(request.init.body.includes('actor'), false)
    assert.equal(request.init.body.includes('channel'), false)
    assert.equal(request.init.body.includes('smartContract'), false)
  }
})

test('reads and mutates controller administration without caller-owned organization authority', async () => {
  const requests = []
  const client = new AntifraudGatewayClient({
    baseUrl: 'https://gateway.example',
    bearerCredential: async () => 'controller-bearer',
    fetch: async (url, init) => {
      requests.push({url: String(url), init})
      if (!init || init.method === 'GET') return jsonResponse(200, {organization: {reference: 'organization:one'}, departments: []})
      return jsonResponse(init.method === 'POST' ? 201 : 200, {ok: true})
    },
  })

  await client.readControllerWorkspace()
  await client.createControllerDepartment({name: 'Operations'})
  await client.createControllerPlace({name: 'Main campus', departmentReference: 'department:one'})
  await client.createControllerClientService({
    name: 'Assessment', serviceType: 'assessment', departmentReference: 'department:one', placeReferences: ['place:one'],
  })
  await client.setControllerPlaceCatalogPublication('place:one', true)
  await client.setControllerClientServiceCatalogPublication('service:one', true)
  await client.readControllerServiceCatalog()
  await client.readPublicOrganizationServiceCatalog('organization:one')
  await client.createControllerGroup({name: 'Reviewers', capabilities: ['identity.evidence.record']})
  await client.createControllerInvitation({email: 'reviewer@example.invalid', role: 'Reviewer', groupReferences: [], departmentReferences: []})
  await client.setControllerEmployeeStatus('employee:one', 'inactive')
  await client.setControllerEmployeeMemberships('employee:one', {groupReferences: [], departmentReferences: []})
  await client.purgeControllerEmployee('employee:one')
  await client.listClearingHouseInbox()
  await client.readClearingHouseEvidence('evidence:one')
  await client.decideClearingHouseEvidence('evidence:one', {decision: 'confirmed', issuerProofReference: 'proof:issuer:one'})

  await assert.rejects(
    client.createControllerDepartment({name: 'Injected', organizationReference: 'organization:other'}),
    /server-owned actor and organization authority/i,
  )
  assert.deepEqual(requests.map(request => [request.init?.method ?? 'GET', request.url]), [
    ['GET', 'https://gateway.example/v1/controller/workspace'],
    ['POST', 'https://gateway.example/v1/controller/departments'],
    ['POST', 'https://gateway.example/v1/controller/places'],
    ['POST', 'https://gateway.example/v1/controller/services'],
    ['PUT', 'https://gateway.example/v1/controller/places/place%3Aone/catalog-publication'],
    ['PUT', 'https://gateway.example/v1/controller/services/service%3Aone/catalog-publication'],
    ['GET', 'https://gateway.example/v1/controller/service-catalog'],
    ['GET', 'https://gateway.example/v1/public/organization-service-catalog/organization%3Aone'],
    ['POST', 'https://gateway.example/v1/controller/groups'],
    ['POST', 'https://gateway.example/v1/controller/invitations'],
    ['PUT', 'https://gateway.example/v1/controller/employees/employee%3Aone/status'],
    ['PUT', 'https://gateway.example/v1/controller/employees/employee%3Aone/memberships'],
    ['DELETE', 'https://gateway.example/v1/controller/employees/employee%3Aone'],
    ['GET', 'https://gateway.example/v1/clearing-house/inbox'],
    ['GET', 'https://gateway.example/v1/clearing-house/evidence/evidence%3Aone'],
    ['POST', 'https://gateway.example/v1/clearing-house/evidence/evidence%3Aone/decision'],
  ])
})

test('stores and retrieves a confidential DIDComm attachment through the gateway', async () => {
  const requests = []
  const pdfBytes = Buffer.from('%PDF-1.4\n%%EOF\n')
  let contentId
  let returnedBytes = pdfBytes
  const client = new AntifraudGatewayClient({
    baseUrl: 'https://gateway.example',
    bearerCredential: async () => 'artifact-bearer',
    fetch: async (url, init) => {
      requests.push({url: String(url), init})
      if (init?.method === 'POST') return jsonResponse(201, {
        document: {jsonapi: {version: '1.1'}, data: []},
        artifact: {artifactId: contentId, objectName: 'opaque', byteCount: pdfBytes.byteLength},
      })
      return new Response(returnedBytes, {
        status: 200,
        headers: {
          'content-type': 'application/pdf',
          'content-disposition': 'attachment; filename="synthetic.pdf"',
        },
      })
    },
  })

  const upload = prepareConfidentialArtifactUpload({
    bytes: pdfBytes,
    fileName: 'synthetic.pdf',
    mediaType: 'application/pdf',
    attachmentId: 'attachment:one',
    manifest: {id: 'manifest:one', name: 'Evidence set', additionalType: 'evidence-set', version: '1'},
    document: {id: 'document:one', name: 'Synthetic PDF', additionalType: 'identity-evidence', version: '1'},
  })
  contentId = upload.document.documents[0].attachment.contentId
  const stored = await client.storeConfidentialArtifact(upload)
  assert.equal(stored.artifact.artifactId, contentId)
  assert.match(upload.document.documents[0].attachment.contentId, /^z/)
  assert.equal(upload.attachment.byte_count, pdfBytes.byteLength)

  const retrieved = await client.readConfidentialArtifact(contentId)
  assert.equal(retrieved.mediaType, 'application/pdf')
  assert.equal(retrieved.fileName, 'synthetic.pdf')
  assert.deepEqual(Buffer.from(retrieved.bytes), pdfBytes)
  assert.deepEqual(requests.map(request => [request.init?.method ?? 'GET', request.url]), [
    ['POST', 'https://gateway.example/v1/confidential-artifacts'],
    ['GET', `https://gateway.example/v1/confidential-artifacts/${contentId}`],
  ])
  returnedBytes = Buffer.from(pdfBytes)
  returnedBytes[5] = 0x39
  await assert.rejects(client.readConfidentialArtifact(contentId), /content id|content identifier|digest/i)
  const requestCount = requests.length
  await assert.rejects(client.readConfidentialArtifact('unbound-identifier'), /content id|content identifier|CID/i)
  assert.equal(requests.length, requestCount)
})

test('records and reloads a signed social publication through the authoritative Gateway', async () => {
  const requests = []
  const record = {
    id: 'urn:request:publication:one', environment: 'demo', status: 'demo-recorded',
    content: {mediaId: 'synthetic-coastline-001', caption: 'Synthetic post'},
    proof: {status: 'verified'},
    receipt: {adapter: 'in-memory-fabric-demo', transactionId: 'demo-memory-opaque', cryptographicProof: true},
  }
  const client = new AntifraudGatewayClient({
    baseUrl: 'https://gateway.example',
    bearerCredential: async () => 'social-bearer',
    fetch: async (url, init) => {
      requests.push({url: String(url), init})
      return jsonResponse(init?.method === 'POST' ? 201 : 200, record)
    },
  })

  const submitted = await client.recordSocialPublication({
    content: record.content,
    proof: {
      proofId: 'urn:proof:one', requestId: record.id, operationId: 'urn:operation:one',
      manifest: {id: 'urn:manifest:one', version: '1', digestAlgorithm: 'sha3-384', digest: 'A'.repeat(64)},
      relyingParty: 'https://social-demo.antifraud.services', purpose: 'synthetic-publication-manifest-signing',
      signerReference: 'urn:user:synthetic', algorithm: 'ML-DSA-65',
      verificationMethod: 'did:key:synthetic#actor-signing', createdAt: '2026-10-18T12:00:00.000Z',
      signature: 'c2lnbmF0dXJl', status: 'verified',
    },
  })
  const reloaded = await client.readSocialPublication(record.id)

  assert.deepEqual(submitted, record)
  assert.deepEqual(reloaded, record)
  assert.deepEqual(requests.map(request => [request.init?.method ?? 'GET', request.url]), [
    ['POST', 'https://gateway.example/v1/social/publications'],
    ['GET', 'https://gateway.example/v1/social/publications/urn%3Arequest%3Apublication%3Aone'],
  ])
  assert.equal(requests[0].init.headers.authorization, 'Bearer social-bearer')
  assert.equal(Object.hasOwn(JSON.parse(requests[0].init.body), 'actor'), false)
})

test('requests an individual controller resource and encodes its filters', async () => {
  const requests = []
  const client = new AntifraudGatewayClient({
    baseUrl: 'https://gateway.example',
    bearerCredential: async () => 'test-controller',
    fetch: async (url, init) => {
      requests.push([new URL(url), init])
      return jsonResponse(200, [])
    },
  })
  const role = 'Organization manager'
  assert.deepEqual(await client.readControllerResource('employees', { role }), [])
  assert.equal(requests[0][0].pathname, '/v1/controller/employees')
  assert.equal(requests[0][0].searchParams.get('role'), role)
  assert.equal(requests[0][1].headers.authorization, 'Bearer test-controller')
})

test('prepares a wallet offer using only an authenticated opaque authorization reference', async () => {
  const {AuthoritativeCredentialProviderClient} = await import('../dist/index.js')
  const origin = 'https://provider.example'
  const issuer = `${origin}/synthetic-tenant/identity`
  const reference = 'synthetic-authorization-reference'
  const secret = 'synthetic-provider-bearer'
  const offerUri = `${issuer}/credential-offers/${'A'.repeat(43)}`
  const transactionCode = '123456'
  const client = new AuthoritativeCredentialProviderClient({baseUrl: issuer, bearerCredential: async () => secret,
    fetch: async (address, init) => {
      assert.equal(address, `${issuer}/credential-offers`)
      assert.equal(init.method, 'POST')
      assert.equal(init.redirect, 'error')
      assert.equal(init.headers.authorization, `Bearer ${secret}`)
      assert.deepEqual(JSON.parse(init.body), {authorization_reference: reference})
      return Response.json({offerUri, transactionCode}, {status: 201})
    }})
  assert.deepEqual(await client.requestWalletCredentialOffer(reference), {offerUri, transactionCode})
  const unconfigured = new AuthoritativeCredentialProviderClient({baseUrl: issuer,
    fetch: async () => assert.fail('Do not contact the provider without backend authentication')})
  await assert.rejects(unconfigured.requestWalletCredentialOffer(reference), /backend authentication/)
  const substituted = new AuthoritativeCredentialProviderClient({baseUrl: issuer, bearerCredential: async () => secret,
    fetch: async () => Response.json({offerUri: offerUri.replace('provider.example', 'other.example'), transactionCode}, {status: 201})})
  await assert.rejects(substituted.requestWalletCredentialOffer(reference), /trusted issuer/)
  const neighboringTenant = new AuthoritativeCredentialProviderClient({baseUrl: issuer, bearerCredential: async () => secret,
    fetch: async () => Response.json({offerUri: offerUri.replace('synthetic-tenant', 'neighbor-tenant'), transactionCode}, {status: 201})})
  await assert.rejects(neighboringTenant.requestWalletCredentialOffer(reference), /trusted issuer/)
})

test('creates, discovers, verifies and revokes an exact disclosure with separate credentials', async () => {
  const bytes = Buffer.from('the authorized original')
  const artifactId = prepareConfidentialArtifactUpload({
    bytes, fileName: 'invoice.pdf', mediaType: 'application/pdf', attachmentId: 'attachment:x',
    manifest: {id: 'manifest:x', name: 'Evidence', additionalType: 'evidence-set', version: '1'},
    document: {id: 'document:x', name: 'Invoice', additionalType: 'invoice', version: '1'},
  }).document.documents[0].attachment.contentId
  const entry = {id: randomUUID(), artifactId, sourceOrganizationReference: 'org:source', expiresAt: 4_000_000_000_000}
  const command = {artifactId, recipientReference: 'connection:accounting', expiresAt: entry.expiresAt}
  let returned = bytes
  const requests = []
  const fetch = async (url, init) => {
    assert.equal(init.redirect, 'error')
    requests.push([init.method, new URL(url).pathname, init.headers.authorization])
    if (init.method === 'POST') {
      assert.deepEqual(JSON.parse(init.body), command)
      return jsonResponse(201, entry)
    }
    if (init.method === 'DELETE') return new Response(null, {status: 204})
    if (url.endsWith('/file')) return new Response(returned, {headers: {'content-type': 'application/pdf'}})
    return jsonResponse(200, {items: [entry]})
  }
  const client = bearer => new AntifraudGatewayClient({
    baseUrl: 'https://gateway.example', bearerCredential: async () => bearer, fetch,
  })
  const source = client('source')
  const recipient = client('recipient')
  assert.deepEqual(await source.createDocumentDisclosure(command), entry)
  assert.deepEqual(await recipient.listDocumentDisclosures(), [entry])
  const original = await recipient.readDisclosedArtifact(entry)
  assert.deepEqual(Buffer.from(original.bytes), bytes)
  returned = Buffer.from(bytes)
  returned[0] = 0x41
  await assert.rejects(recipient.readDisclosedArtifact(entry), /content identifier|content id|digest/i)
  await source.revokeDocumentDisclosure(entry.id)
  const before = requests.length
  await assert.rejects(source.revokeDocumentDisclosure('../invalid'))
  await assert.rejects(source.createDocumentDisclosure({...command, tenantId: 'caller-supplied'}))
  assert.equal(requests.length, before)
  assert.deepEqual(requests, [
    ['POST', '/v1/document-disclosures', 'Bearer source'],
    ['GET', '/v1/document-disclosures', 'Bearer recipient'],
    ['GET', `/v1/document-disclosures/${entry.id}/file`, 'Bearer recipient'],
    ['GET', `/v1/document-disclosures/${entry.id}/file`, 'Bearer recipient'],
    ['DELETE', `/v1/document-disclosures/${entry.id}`, 'Bearer source'],
  ])
})

test('registers exact provider references without transmitting URLs or connection authority', async () => {
  const artifactId = prepareConfidentialArtifactUpload({
    bytes: Buffer.from('synthetic linked file'), fileName: 'invoice.pdf', mediaType: 'application/pdf', attachmentId: 'attachment:linked',
    manifest: {id: 'manifest:linked', name: 'Evidence', additionalType: 'evidence-set', version: '1'},
    document: {id: 'document:linked', name: 'Invoice', additionalType: 'invoice', version: '1'},
  }).document.documents[0].attachment.contentId
  const command = {artifactId, providerReference: 'provider:accounting', documentReference: 'document:invoice-014'}
  let calls = 0
  const client = new AntifraudGatewayClient({
    baseUrl: 'https://gateway.example', bearerCredential: async () => 'source',
    fetch: async (url, init) => {
      calls++
      assert.equal(url, 'https://gateway.example/v1/linked-documents')
      assert.equal(init.redirect, 'error')
      assert.equal(init.headers.authorization, 'Bearer source')
      assert.deepEqual(JSON.parse(init.body), command)
      return jsonResponse(201, {artifactId, mediaType: 'application/pdf', fileName: 'invoice.pdf'})
    },
  })
  assert.deepEqual(await client.registerLinkedDocument(command), {artifactId, mediaType: 'application/pdf', fileName: 'invoice.pdf'})
  await assert.rejects(client.registerLinkedDocument({...command, providerUrl: 'https://example.invalid/file'}))
  await assert.rejects(client.registerLinkedDocument({...command, documentReference: 'https://example.invalid/file'}))
  assert.equal(calls, 1)
})

test('reads only a proof receipt for the requested disclosure and exact invoice original', async () => {
  const digest = value => 'urn:example:' + value
  const contentId = value => prepareConfidentialArtifactUpload({
    bytes: Buffer.from(value), fileName: 'invoice.pdf', mediaType: 'application/pdf', attachmentId: 'attachment:invoice',
    manifest: {id: digest('manifest'), name: 'Evidence', additionalType: 'evidence-set', version: '1'},
    document: {id: digest('document'), name: 'Invoice', additionalType: 'invoice', version: '1'},
  }).document.documents[0].attachment.contentId
  const entry = {id: randomUUID(), artifactId: contentId('original')}
  const manifestVersion = contentId('manifest version')
  const verified = {status: 'verified', artifactId: entry.artifactId, manifestVersion}
  let payload = verified
  let status = 200
  const sdk = new AntifraudGatewayClient({
    baseUrl: 'https://gateway.example', bearerCredential: async () => 'recipient',
    fetch: async (url, init) => {
      assert.equal(new URL(url).pathname, `/v1/document-disclosures/${entry.id}/verification`)
      assert.equal(init.method, 'GET')
      assert.equal(init.headers.authorization, 'Bearer recipient')
      assert.equal(init.redirect, 'error')
      return Response.json(payload, {status})
    },
  })
  assert.deepEqual(await sdk.checkDisclosedInvoiceProof(entry), verified)
  payload = {...verified, acceptedFulfillmentOriginals: 1}
  assert.deepEqual(await sdk.checkDisclosedInvoiceProof(entry), payload)
  await assert.rejects(sdk.checkDisclosedInvoiceProof(entry, true), /invoice proof receipt/)
  payload = {...payload, representation: 'receipt'}
  await assert.rejects(sdk.checkDisclosedInvoiceProof(entry, true), /invoice proof receipt/)
  payload = {...payload, representation: 'invoice-ubl'}
  await assert.rejects(sdk.checkDisclosedInvoiceProof(entry), /invoice proof receipt/)
  assert.deepEqual(await sdk.checkDisclosedInvoiceProof(entry, true), payload)
  for (const state of ['no-proof', 'unavailable', 'verification-failed']) {
    payload = {status: state, artifactId: entry.artifactId}
    assert.deepEqual(await sdk.checkDisclosedInvoiceProof(entry), payload)
  }
  for (const value of [
    {...verified, artifactId: contentId('other')},
    {...verified, manifestVersion: 'invented'},
    {...verified, status: 'valid'},
    {...verified, status: 'no-proof'},
    {...verified, issuerReference: 'private'},
    {...verified, acceptedFulfillmentOriginals: -1},
    {...verified, acceptedFulfillmentOriginals: '1'},
    {...verified, acceptedFulfillmentOriginals: 63},
  ]) {
    payload = value
    await assert.rejects(sdk.checkDisclosedInvoiceProof(entry), /invoice proof receipt/)
  }
  status = 404
  await assert.rejects(sdk.checkDisclosedInvoiceProof(entry), {status})
})

test('requests and verifies an exact checkout receipt using both disclosure identifiers', async () => {
  const pdf = '1b344e46-e26c-4154-b572-1eb5282dc51d'
  const ubl = '1f139272-559c-48a0-869b-a9e68cd1b609'
  const bytes = Buffer.from('{"invoiceReference":"invoice-a"}\n')
  const artifactId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
  let body = bytes
  const client = new AntifraudGatewayClient({
    baseUrl: 'https://gateway.example.test',
    bearerCredential: async () => 'test-accounting-token',
    fetch: async (input, init) => {
      assert.equal(String(input), `https://gateway.example.test/v1/document-disclosures/${pdf}/checkout-receipt?ubl=${ubl}`)
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer test-accounting-token')
      return new Response(body, {headers: {'content-type': 'application/json', 'x-antifraud-content-id': artifactId}})
    },
  })
  const original = await client.readDisclosedCheckoutReceipt(pdf, ubl)
  assert.deepEqual(Buffer.from(original.bytes), bytes)
  body = Buffer.from('replaced')
  await assert.rejects(client.readDisclosedCheckoutReceipt(pdf, ubl), /content identifier|content id|digest/i)
  await assert.rejects(client.readDisclosedCheckoutReceipt(pdf, pdf), /distinct/)
})

test('reads the buyer checkout receipt through the exact signed invoice pair', async () => {
  const bytes = Buffer.from('{"invoiceReference":"license-invoice"}\n')
  const id = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
  const selection = {artifactId: id('pdf'), invoiceReference: 'license-invoice',
    issuerReference: 'org:issuer', manifestVersion: id('manifest')}
  const receiptId = id(bytes)
  const proof = {status: 'verified', ...selection, invoiceOriginals: {pdfArtifactId: selection.artifactId, ublArtifactId: id('ubl')},
    checkoutReceiptArtifactId: receiptId}
  const verificationPath = '/v1/document-index/invoices/' + selection.artifactId + '/verification?originals=1'
  const artifactPath = '/v1/confidential-artifacts/' + receiptId
  let mode = 'valid'
  const requests = []
  const client = new AntifraudGatewayClient({baseUrl: 'https://gateway.example.test',
    bearerCredential: async () => 'buyer-token',
    fetch: async (url, init) => {
      const endpoint = new URL(url)
      const route = endpoint.pathname + endpoint.search
      requests.push(route)
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer buyer-token')
      if (route === artifactPath) {
        if (mode === 'changed-during-read') mode = 'wrong-version'
        return new Response(mode === 'changed-bytes' ? Buffer.from('{}') : bytes,
          {headers: {'content-type': 'application/json', 'content-disposition': 'attachment; filename="receipt.json"'}})
      }
      assert.equal(route, verificationPath)
      return Response.json({...proof,
        ...(mode === 'wrong-version' ? {manifestVersion: id('wrong')} : {}),
        ...(mode === 'unbound' ? {checkoutReceiptArtifactId: undefined} : {}),
      })
    },
  })
  assert.deepEqual(await client.readVerifiedIndexedInvoiceCheckoutReceipt(selection), {
    mediaType: 'application/json', fileName: 'receipt.json', bytes,
  })
  assert.deepEqual(requests, [verificationPath, artifactPath, verificationPath])
  for (const invalid of ['wrong-version', 'unbound', 'changed-bytes', 'changed-during-read']) {
    requests.length = 0
    mode = invalid
    await assert.rejects(client.readVerifiedIndexedInvoiceCheckoutReceipt(selection))
    if (invalid === 'wrong-version' || invalid === 'unbound') assert.deepEqual(requests, [verificationPath])
  }
})

test('returns the exact indexed invoice PDF only for the expected current issuer proof', async () => {
  const bytes = Buffer.from('%PDF-1.4\nAuthorized clinic original\n%%EOF')
  const id = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
  const binding = {artifactId: id(bytes), invoiceReference: 'clinic-invoice-1',
    issuerReference: 'org:clinic', manifestVersion: id('signed manifest:1'), representation: 'invoice-pdf'}
  const receipt = {status: 'verified', artifactId: binding.artifactId, invoiceReference: binding.invoiceReference,
    issuerReference: binding.issuerReference, manifestVersion: binding.manifestVersion,
    verifiedOriginals: 2, fulfillmentOriginals: 0}
  const requested = []
  let mode = 'valid'
  const client = new AntifraudGatewayClient({baseUrl: 'https://gateway.example',
    bearerCredential: async () => 'authorized-index-account',
    fetch: async (url, init) => {
      const path = new URL(url).pathname
      requested.push(path)
      assert.equal(init.headers.authorization, 'Bearer authorized-index-account')
      assert.equal(init.redirect, 'error')
      if (path.endsWith('/file')) {
        if (mode === 'withdraw-during-read') mode = 'denied'
        if (mode === 'replace-proof-during-read') mode = 'wrong-proof'
        return new Response(mode === 'changed-bytes' ? Buffer.concat([bytes, Buffer.from('changed')]) : bytes,
          {headers: {'content-type': mode === 'wrong-type' ? 'application/xml' : 'application/pdf',
            'content-disposition': 'attachment; filename="clinic.pdf"'}})
      }
      if (mode === 'denied') return Response.json({}, {status: 404})
      if (mode === 'wrong-proof') return Response.json({...receipt, manifestVersion: id('signed manifest:2')})
      if (mode === 'wrong-issuer') return Response.json({...receipt, issuerReference: 'org:other'})
      return Response.json(receipt)
    },
  })
  const path = '/v1/document-index/invoices/' + binding.artifactId
  const result = await client.readVerifiedIndexedInvoiceOriginal(binding)
  assert.deepEqual(result, {mediaType: 'application/pdf', fileName: 'clinic.pdf', bytes})
  assert.deepEqual(requested, [path + '/verification', path + '/file', path + '/verification'])
  for (const invalid of ['wrong-issuer', 'wrong-proof', 'denied', 'changed-bytes', 'wrong-type',
    'withdraw-during-read', 'replace-proof-during-read']) {
    mode = invalid
    await assert.rejects(client.readVerifiedIndexedInvoiceOriginal(binding), undefined, invalid)
  }
  const sent = requested.length
  await assert.rejects(client.readVerifiedIndexedInvoiceOriginal({...binding, artifactId: '../foreign'}))
  assert.equal(requested.length, sent)
})

test('reads a signed original under the current exact professional disclosure', async () => {
  const bytes = Buffer.from('%PDF-1.4\nOriginal disclosed to an authorized clinician\n%%EOF')
  const id = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
  const grant = {id: randomUUID(), artifactId: id(bytes)}
  const selection = {grant, manifestVersion: id('signed clinic proof'), representation: 'invoice-pdf'}
  const receipt = {status: 'verified', artifactId: grant.artifactId,
    manifestVersion: selection.manifestVersion, representation: selection.representation}
  const routes = []
  let mode = 'valid'
  const client = new AntifraudGatewayClient({
    baseUrl: 'https://gateway.example', bearerCredential: async () => 'clinician-delegated-account',
    fetch: async (url, init) => {
      const endpoint = new URL(url)
      routes.push(endpoint.pathname + endpoint.search)
      assert.equal(init.headers.authorization, 'Bearer clinician-delegated-account')
      if (endpoint.pathname.endsWith('/file')) {
        if (mode === 'withdraw-during-file') mode = 'withdrawn'
        return new Response(bytes, {headers: {'content-type': 'application/pdf'}})
      }
      if (mode === 'withdrawn') return Response.json({}, {status: 404})
      return Response.json(mode === 'different-role' ? {...receipt, representation: 'invoice-ubl'} : receipt)
    },
  })
  assert.deepEqual(Buffer.from((await client.readVerifiedDisclosedInvoiceOriginal(selection)).bytes), bytes)
  const path = '/v1/document-disclosures/' + grant.id
  assert.deepEqual(routes.splice(0), [path + '/verification?representation=1', path + '/file', path + '/verification?representation=1'])
  mode = 'different-role'
  await assert.rejects(client.readVerifiedDisclosedInvoiceOriginal(selection), /expected/)
  assert.deepEqual(routes.splice(0), [path + '/verification?representation=1'])
  mode = 'withdraw-during-file'
  await assert.rejects(client.readVerifiedDisclosedInvoiceOriginal(selection), /404/)
  assert.deepEqual(routes, [path + '/verification?representation=1', path + '/file', path + '/verification?representation=1'])
})

test('discovers the exact PDF and UBL for a verified index entry', async () => {
  const id = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
  const pdfArtifactId = id('exact pdf')
  const ublArtifactId = id('exact ubl')
  const manifestVersion = id('exact manifest')
  const receipt = {status: 'verified', artifactId: pdfArtifactId, invoiceReference: 'invoice:clinic',
    issuerReference: 'org:clinic', manifestVersion, invoiceOriginals: {pdfArtifactId, ublArtifactId}}
  let result = receipt
  const client = new AntifraudGatewayClient({
    baseUrl: 'https://gateway.example', bearerCredential: async () => 'authorized-index-reader',
    fetch: async (url, init) => {
      const endpoint = new URL(url)
      assert.equal(endpoint.pathname, '/v1/document-index/invoices/' + pdfArtifactId + '/verification')
      assert.equal(endpoint.search, '?originals=1')
      assert.equal(init.headers.authorization, 'Bearer authorized-index-reader')
      return Response.json(result)
    },
  })
  assert.deepEqual(await client.readVerifiedIndexedInvoiceRepresentations(pdfArtifactId), {
    invoiceReference: receipt.invoiceReference, issuerReference: receipt.issuerReference, manifestVersion, pdfArtifactId, ublArtifactId,
  })
  result = {...receipt, invoiceOriginals: {pdfArtifactId: id('another pdf'), ublArtifactId}}
  await assert.rejects(client.readVerifiedIndexedInvoiceRepresentations(pdfArtifactId), /expected/)
  result = {...receipt, invoiceOriginals: {pdfArtifactId, ublArtifactId: pdfArtifactId}}
  await assert.rejects(client.readVerifiedIndexedInvoiceRepresentations(pdfArtifactId), /expected/)
})
