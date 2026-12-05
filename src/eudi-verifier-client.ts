import {createHash} from 'node:crypto'
import {decodeJwt, decodeProtectedHeader} from 'jose'
import {isJwkThumbprintSha256Urn, toJwkThumbprintSha256Urn} from 'antifraud-data-utils-ts/jwk-thumbprints'
import {parseOpenIdIssuerUrl} from './openid-issuer-url.js'
import {verifyWalletHolderSignature, walletHolderProofAlgorithms} from './wallet-holder-signature.js'

export interface PresentationTransaction {
  transaction_id: string
  client_id: string
  request_uri: string
  request_uri_method: 'get' | 'post' | 'post_get'
}

export type PresentationResult =
  | { outcome: 'pending' }
  | { outcome: 'verified' }
  | { outcome: 'denied'; reason?: string }
  | { outcome: 'failed'; reason?: string }

export interface PresentationInitialization {
  dcqlQuery: unknown
  nonce: string
}

/** Server-owned expectations for one enrolled P-256 wallet and one verifier transaction. */
export interface BoundSdJwtExpectation {
  readonly queryId: string
  readonly issuer: string
  readonly vct: string
  readonly holderThumbprint: string
  readonly clientId: string
  readonly nonce: string
}

export interface EudiVerifierClientOptions {
  baseUrl: string
  /** Wallet-facing HTTPS origin when it differs from the internal verifier API origin. */
  requestUriOrigin?: string
  fetch?: typeof globalThis.fetch
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0
}

function isObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

function parseTransaction(value: unknown, requestUriOrigin: string): PresentationTransaction {
  if (!isObject(value)) {
    throw new Error('Invalid EUDI verifier transaction response')
  }
  const {transaction_id, client_id, request_uri, request_uri_method} = value
  if (
    typeof transaction_id !== 'string' || !/^[A-Za-z0-9_-]+$/u.test(transaction_id)
    || !isNonEmptyString(client_id)
    || !isNonEmptyString(request_uri)
    || (request_uri_method !== 'get' && request_uri_method !== 'post' && request_uri_method !== 'post_get')
  ) {
    throw new Error('Invalid EUDI verifier transaction response')
  }
  const requestUrl = URL.parse(request_uri)
  if (!requestUrl || requestUrl.protocol !== 'https:' || requestUrl.origin !== requestUriOrigin
    || requestUrl.username || requestUrl.password || requestUrl.hash) {
    throw new Error('EUDI verifier request URI must use the configured wallet-facing HTTPS origin')
  }
  return {transaction_id, client_id, request_uri: requestUrl.href, request_uri_method}
}

function hasDcqlPresentations(value: unknown): boolean {
  if (!isObject(value)) return false
  const entries = Object.entries(value)
  return entries.length > 0 && entries.every(([queryId, presentations]) =>
    /^[A-Za-z0-9_-]+$/u.test(queryId) && Array.isArray(presentations) && presentations.length > 0
    && presentations.every(presentation => isNonEmptyString(presentation)
      || (isObject(presentation) && Object.keys(presentation).length > 0)))
}

async function matchesBoundSdJwt(presentations: Record<string, unknown>, expected: BoundSdJwtExpectation): Promise<boolean> {
  const tokens = presentations[expected.queryId]
  if (Object.keys(presentations).length !== 1 || !Array.isArray(tokens) || tokens.length !== 1
    || typeof tokens[0] !== 'string') return false
  const token = tokens[0]
  const separator = token.lastIndexOf('~')
  if (separator < 0 || separator === token.length - 1) return false
  const issuedJwt = token.slice(0, token.indexOf('~'))
  try {
    const issued = decodeJwt(issuedJwt)
    if (decodeProtectedHeader(issuedJwt).typ !== 'dc+sd-jwt' || issued.iss !== expected.issuer
      || issued.vct !== expected.vct || (issued._sd_alg ?? 'sha-256') !== 'sha-256'
      || !isObject(issued.cnf) || !isObject(issued.cnf.jwk)) return false
    const binding = token.slice(separator + 1)
    const bindingHeader = decodeProtectedHeader(binding)
    if (bindingHeader.typ !== 'kb+jwt' || bindingHeader.b64 === false || 'crit' in bindingHeader) return false
    const jwk = verifyWalletHolderSignature(binding, walletHolderProofAlgorithms, bindingHeader, issued.cnf.jwk)
    if (Object.keys(issued.cnf.jwk).length !== Object.keys(jwk).length
      || toJwkThumbprintSha256Urn(jwk) !== expected.holderThumbprint) return false
    const payload = decodeJwt(binding)
    const now = Math.floor(Date.now() / 1000)
    if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat)
      || (payload.nbf !== undefined && (typeof payload.nbf !== 'number' || payload.nbf > now))
      || (payload.exp !== undefined && (typeof payload.exp !== 'number' || payload.exp <= now))) return false
    const sdHash = createHash('sha256').update(token.slice(0, separator + 1), 'ascii').digest('base64url')
    return payload.aud === expected.clientId && payload.nonce === expected.nonce && payload.sd_hash === sdHash
  } catch {
    return false
  }
}

export class EudiVerifierClient {
  private readonly baseUrl: string
  private readonly requestUriOrigin: string
  private readonly fetch: typeof globalThis.fetch

  constructor(options: EudiVerifierClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/$/u, '')
    const api = parseOpenIdIssuerUrl(this.baseUrl)
    const wallet = parseOpenIdIssuerUrl(options.requestUriOrigin?.replace(/\/$/u, '') ?? api.origin)
    if (wallet.pathname !== '/') throw new Error('The EUDI wallet request URI configuration must be an HTTPS origin')
    this.requestUriOrigin = wallet.origin
    this.fetch = options.fetch ?? globalThis.fetch.bind(globalThis)
  }

  async initialize(input: PresentationInitialization): Promise<PresentationTransaction> {
    const response = await this.fetch(`${this.baseUrl}/ui/presentations`, {
      method: 'POST',
      redirect: 'error',
      headers: { accept: 'application/json', 'content-type': 'application/json' },
      body: JSON.stringify({
        type: 'vp_token',
        dcql_query: input.dcqlQuery,
        nonce: input.nonce,
        response_mode: 'direct_post.jwt',
        jar_mode: 'by_reference',
        request_uri_method: 'get',
        authorization_request_scheme: 'haip-vp',
        profile: 'haip',
      }),
    })
    if (!response.ok) {
      throw new Error(`EUDI verifier initialization failed with HTTP ${response.status}`)
    }
    return parseTransaction(await response.json(), this.requestUriOrigin)
  }

  async getResult(transactionId: string): Promise<PresentationResult> {
    return this.#readResult(transactionId)
  }

  /** Binds the trusted verifier's response to the enrolled key without returning wallet data. */
  async getBoundSdJwtResult(transactionId: string, expectation: BoundSdJwtExpectation): Promise<PresentationResult> {
    if (!/^[A-Za-z0-9_-]+$/u.test(expectation.queryId)
      || ![expectation.issuer, expectation.vct, expectation.clientId, expectation.nonce].every(isNonEmptyString)
      || !isJwkThumbprintSha256Urn(expectation.holderThumbprint)) {
      throw new TypeError('Invalid EUDI presentation binding')
    }
    return this.#readResult(transactionId, expectation)
  }

  async #readResult(transactionId: string, expectation?: BoundSdJwtExpectation): Promise<PresentationResult> {
    if (!/^[A-Za-z0-9_-]+$/u.test(transactionId)) throw new TypeError('Invalid EUDI verifier transaction ID')
    const response = await this.fetch(
      `${this.baseUrl}/ui/presentations/${encodeURIComponent(transactionId)}`,
      { redirect: 'error', headers: { accept: 'application/json' } },
    )
    if (response.status === 404) return {outcome: 'failed', reason: 'TransactionNotFound'}
    if (response.status === 400) {
      const error: unknown = await response.json().catch(() => undefined)
      if (isObject(error) && error.error === 'PresentationNotSubmitted') return {outcome: 'pending'}
      if (isObject(error) && error.error === 'InvalidResponseCode') return {outcome: 'failed', reason: 'InvalidResponseCode'}
    }
    if (!response.ok) {
      throw new Error(`EUDI verifier response lookup failed with HTTP ${response.status}`)
    }

    const value: unknown = await response.json()
    if (isObject(value)) {
      if (value.error == null && isObject(value.vp_token) && hasDcqlPresentations(value.vp_token)) {
        if (expectation && !await matchesBoundSdJwt(value.vp_token, expectation)) {
          return {outcome: 'denied', reason: 'UnexpectedPresentation'}
        }
        return {outcome: 'verified'}
      }
      if (value.vp_token == null && isNonEmptyString(value.error)) {
        return {outcome: value.error === 'access_denied' ? 'denied' : 'failed'}
      }
    }
    throw new Error('Invalid EUDI verifier result')
  }
}
