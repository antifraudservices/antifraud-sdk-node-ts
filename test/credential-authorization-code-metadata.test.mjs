// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// The configured issuer, credential resource audience and scope govern the
// discovery result. Metadata alone conveys capability and performs no issuance.
import assert from 'node:assert/strict'
import test from 'node:test'
import * as sdk from '../dist/index.js'

// Each synthetic URL models one of the two independent RFC 8414 and RFC 9728 identifiers.
const policy = Object.freeze({
  authorizationServerIssuer: 'https://as.example.com/realms/test',
  resourceAudience: 'https://resource.example.com/tenant/wallet',
  credentialScope: 'credential',
  // The reference authorization server publishes its keys outside the realm path.
  jwksUri: 'https://as.example.com/static/jwks.json',
})
const issuer = policy.authorizationServerIssuer
const authorizationServer = Object.freeze({
  issuer,
  authorization_endpoint: issuer + '/protocol/openid-connect/auth',
  token_endpoint: issuer + '/protocol/openid-connect/token',
  pushed_authorization_request_endpoint: issuer + '/protocol/openid-connect/ext/par/request',
  jwks_uri: policy.jwksUri,
  response_types_supported: ['code'],
  grant_types_supported: ['authorization_code'],
  code_challenge_methods_supported: ['S256'],
  dpop_signing_alg_values_supported: ['ES256', 'ES384'],
})
const protectedResource = Object.freeze({
  resource: policy.resourceAudience,
  authorization_servers: [issuer],
  scopes_supported: [policy.credentialScope],
  dpop_signing_alg_values_supported: ['ES256'],
  dpop_bound_access_tokens_required: true,
})

test('validates capability metadata against the exact configured authorization server and credential audience', () => {
  const validated = sdk.validateCredentialAuthorizationCodeDiscovery(policy, {authorizationServer, protectedResource})
  assert.deepEqual(validated, {
    ...policy,
    authorizationEndpoint: authorizationServer.authorization_endpoint,
    tokenEndpoint: authorizationServer.token_endpoint,
    pushedAuthorizationRequestEndpoint: authorizationServer.pushed_authorization_request_endpoint,
    dpopSigningAlgorithm: 'ES256',
  })
})

test('rejects discovery for another issuer realm or credential resource on the same hosts', () => {
  assert.throws(() => sdk.validateCredentialAuthorizationCodeDiscovery(policy, {
    authorizationServer: {...authorizationServer, issuer: issuer + '-other'},
    protectedResource,
  }), /authorization server issuer/)
  assert.throws(() => sdk.validateCredentialAuthorizationCodeDiscovery(policy, {
    authorizationServer,
    protectedResource: {...protectedResource, resource: policy.resourceAudience + '-other'},
  }), /resource audience/)
  assert.throws(() => sdk.validateCredentialAuthorizationCodeDiscovery(policy, {
    authorizationServer,
    protectedResource: {...protectedResource, authorization_servers: [issuer + '-other']},
  }), /resource authorization server/)
})

test('requires code, S256 PKCE, a pinned PAR endpoint and compatible ES256 DPoP', () => {
  for (const [member, value] of Object.entries({
    grant_types_supported: [],
    response_types_supported: ['token'],
    code_challenge_methods_supported: ['plain'],
    dpop_signing_alg_values_supported: ['ES384'],
    pushed_authorization_request_endpoint: undefined,
  })) {
    assert.throws(() => sdk.validateCredentialAuthorizationCodeDiscovery(policy, {
      authorizationServer: {...authorizationServer, [member]: value}, protectedResource,
    }), /authorization server capabilities/)
  }
  for (const invalid of [
    {dpop_bound_access_tokens_required: 'true'},
    {dpop_signing_alg_values_supported: ['ES384']},
    {scopes_supported: [policy.credentialScope + '-other']},
  ]) {
    assert.throws(() => sdk.validateCredentialAuthorizationCodeDiscovery(policy, {
      authorizationServer, protectedResource: {...protectedResource, ...invalid},
    }), /protected resource capabilities/)
  }
})

test('rejects insecure, redirected-realm or cross-origin authorization metadata endpoints', () => {
  for (const token_endpoint of [
    authorizationServer.token_endpoint.replace('https:', 'http:'),
    authorizationServer.token_endpoint.replace('/realms/test/', '/realms/test-other/'),
    protectedResource.resource + '/token',
  ]) {
    assert.throws(() => sdk.validateCredentialAuthorizationCodeDiscovery(policy, {
      authorizationServer: {...authorizationServer, token_endpoint}, protectedResource,
    }), /authorization server endpoint/)
  }
  assert.throws(() => sdk.validateCredentialAuthorizationCodeDiscovery(policy, {
    authorizationServer: {...authorizationServer, jwks_uri: issuer + '/other-keys'},
    protectedResource,
  }), /authorization server key location/)
})
