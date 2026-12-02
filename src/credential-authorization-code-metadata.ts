import {parseOpenIdIssuerUrl} from './openid-issuer-url.js'

/** Identifiers selected by trusted service configuration for one credential resource. */
export interface CredentialAuthorizationCodePolicy {
  readonly authorizationServerIssuer: string
  readonly resourceAudience: string
  readonly credentialScope: string
  readonly jwksUri: string
}

export interface CredentialAuthorizationCodeDiscovery extends CredentialAuthorizationCodePolicy {
  readonly authorizationEndpoint: string
  readonly tokenEndpoint: string
  readonly pushedAuthorizationRequestEndpoint: string
  readonly dpopSigningAlgorithm: 'ES256'
}

function isMetadata(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value))
}

function lists(value: unknown, required: string): boolean {
  return Array.isArray(value) && value.every(member => typeof member === 'string') && value.includes(required)
}

function requireRealmEndpoint(value: unknown, issuer: URL): string {
  const invalid = () => new TypeError('Invalid authorization server endpoint for the configured issuer realm')
  if (typeof value !== 'string') throw invalid()
  let endpoint: URL
  try {
    endpoint = parseOpenIdIssuerUrl(value)
  } catch {
    throw invalid()
  }
  const realmPrefix = issuer.pathname === '/' ? '/' : issuer.pathname + '/'
  if (endpoint.origin !== issuer.origin || endpoint.pathname === issuer.pathname
    || !endpoint.pathname.startsWith(realmPrefix)) throw invalid()
  return value
}

/** Checks RFC 8414 and RFC 9728 metadata obtained through trusted backend discovery. */
export function validateCredentialAuthorizationCodeDiscovery(
  policy: CredentialAuthorizationCodePolicy,
  metadata: Readonly<{authorizationServer: unknown; protectedResource: unknown}>,
): CredentialAuthorizationCodeDiscovery {
  const {authorizationServerIssuer, resourceAudience, credentialScope, jwksUri} = policy
  const issuer = parseOpenIdIssuerUrl(authorizationServerIssuer)
  parseOpenIdIssuerUrl(resourceAudience)
  parseOpenIdIssuerUrl(jwksUri)
  // RFC 6749 scope-token syntax. This configuration selects exactly one scope value.
  if (typeof credentialScope !== 'string' || !/^[\x21\x23-\x5B\x5D-\x7E]+$/u.test(credentialScope)) {
    throw new TypeError('A single credential scope is required')
  }

  const {authorizationServer, protectedResource} = metadata
  if (!isMetadata(authorizationServer) || authorizationServer.issuer !== authorizationServerIssuer) {
    throw new TypeError('Unexpected authorization server issuer')
  }
  if (authorizationServer.jwks_uri !== jwksUri) {
    throw new TypeError('Unexpected authorization server key location')
  }
  if (!isMetadata(protectedResource) || protectedResource.resource !== resourceAudience) {
    throw new TypeError('Unexpected credential resource audience')
  }
  if (!lists(protectedResource.authorization_servers, authorizationServerIssuer)) {
    throw new TypeError('Unexpected protected resource authorization server')
  }
  if (!lists(authorizationServer.response_types_supported, 'code')
    || !lists(authorizationServer.grant_types_supported, 'authorization_code')
    || !lists(authorizationServer.code_challenge_methods_supported, 'S256')
    || !lists(authorizationServer.dpop_signing_alg_values_supported, 'ES256')
    || typeof authorizationServer.pushed_authorization_request_endpoint !== 'string') {
    throw new TypeError('Required authorization server capabilities are missing')
  }
  if (protectedResource.dpop_bound_access_tokens_required !== true
    || !lists(protectedResource.dpop_signing_alg_values_supported, 'ES256')
    || !lists(protectedResource.scopes_supported, credentialScope)) {
    throw new TypeError('Required protected resource capabilities are missing')
  }
  return Object.freeze({
    authorizationServerIssuer,
    resourceAudience,
    credentialScope,
    authorizationEndpoint: requireRealmEndpoint(authorizationServer.authorization_endpoint, issuer),
    tokenEndpoint: requireRealmEndpoint(authorizationServer.token_endpoint, issuer),
    pushedAuthorizationRequestEndpoint: requireRealmEndpoint(authorizationServer.pushed_authorization_request_endpoint, issuer),
    jwksUri,
    dpopSigningAlgorithm: 'ES256',
  })
}
