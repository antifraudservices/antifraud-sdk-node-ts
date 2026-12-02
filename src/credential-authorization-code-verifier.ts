import {createHash} from 'node:crypto'
import {decodeJwt, decodeProtectedHeader} from 'jose'
import {customFetch, validateJwtAccessToken} from 'oauth4webapi'
import type {CredentialAuthorizationCodePolicy} from './credential-authorization-code-metadata.js'
import {parseOpenIdIssuerUrl} from './openid-issuer-url.js'

export interface CredentialAuthorizationCodeVerifierOptions {
  readonly policy: CredentialAuthorizationCodePolicy
  readonly credentialEndpoint: string
  readonly accessTokenSigningAlgorithm: 'ES256' | 'RS256'
  readonly fetch?: typeof fetch
  /** Atomically reserve a proof reference across every issuer process for the given lifetime. */
  reserveProof(reference: string, ttlSeconds: number): Promise<boolean>
}

export interface VerifiedCredentialAccess {
  readonly issuer: string
  readonly subject: string
  readonly clientId: string
  readonly tokenId: string
  /** Unix time in seconds. */
  readonly expiresAt: number
}

const proofLifetimeSeconds = 60
const clockToleranceSeconds = 5
const maxHeaderBytes = 16_384

/**
 * Verifies the configured authorization server's access token at the credential
 * endpoint. The host still resolves current issuance authority for the returned
 * subject, enforces credential proof nonce policy and signs under tenant custody.
 */
export function createCredentialAuthorizationCodeVerifier(options: CredentialAuthorizationCodeVerifierOptions) {
  const {authorizationServerIssuer, resourceAudience, jwksUri, credentialScope} = options.policy
  const {credentialEndpoint, accessTokenSigningAlgorithm} = options
  parseOpenIdIssuerUrl(authorizationServerIssuer)
  parseOpenIdIssuerUrl(jwksUri)
  if (parseOpenIdIssuerUrl(resourceAudience).origin !== parseOpenIdIssuerUrl(credentialEndpoint).origin
    || !/^[\x21\x23-\x5B\x5D-\x7E]+$/u.test(credentialScope)
    || !['ES256', 'RS256'].includes(accessTokenSigningAlgorithm)) {
    throw new TypeError('Invalid credential resource policy')
  }

  return async function verify(request: Request): Promise<VerifiedCredentialAccess | undefined> {
    if (request.method !== 'POST' || request.url !== credentialEndpoint) return undefined

    const authorization = request.headers.get('authorization')
    const proof = request.headers.get('dpop')
    if (!authorization || !proof || authorization.length > maxHeaderBytes || proof.length > maxHeaderBytes) return undefined
    const token = /^DPoP ([A-Za-z0-9._-]+)$/iu.exec(authorization)?.[1]
    if (!token) return undefined

    try {
      if (decodeProtectedHeader(token).alg !== accessTokenSigningAlgorithm
        || decodeProtectedHeader(proof).alg !== 'ES256') return undefined
      const claims = await validateJwtAccessToken(
        {issuer: authorizationServerIssuer, jwks_uri: jwksUri},
        request,
        resourceAudience,
        {
          requireDPoP: true,
          signingAlgorithms: [accessTokenSigningAlgorithm, 'ES256'],
          [customFetch]: async (url, init) => {
            if (url !== jwksUri) throw new Error('Unapproved authorization server key location')
            return (options.fetch ?? fetch)(url, {
              method: init.method,
              headers: init.headers,
              redirect: 'error',
              ...(init.signal && {signal: init.signal}),
            })
          },
        },
      )
      if (!claims.sub || !claims.client_id || !claims.jti
        || typeof claims.scope !== 'string' || !claims.scope.split(' ').includes(credentialScope)) return undefined

      // Decode only after the access token and its sender-constrained proof have been verified.
      const {iat, jti} = decodeJwt(proof)
      const now = Math.floor(Date.now() / 1000)
      if (!Number.isSafeInteger(iat) || iat === undefined || iat > now + clockToleranceSeconds
        || now - iat >= proofLifetimeSeconds || claims.exp <= now
        || typeof jti !== 'string' || !jti || jti.length > 256) return undefined

      const reference = createHash('sha256')
        .update(JSON.stringify(['credential-dpop-proof', authorizationServerIssuer, claims.cnf?.jkt, jti]))
        .digest('hex')
      if (!await options.reserveProof(reference, iat + proofLifetimeSeconds - now)) return undefined

      return Object.freeze({
        issuer: claims.iss,
        subject: claims.sub,
        clientId: claims.client_id,
        tokenId: claims.jti,
        expiresAt: claims.exp,
      })
    } catch {
      return undefined
    }
  }
}
