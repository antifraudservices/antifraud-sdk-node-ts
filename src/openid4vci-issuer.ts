import type {JsonWebKey} from 'node:crypto'
import {defineCredentialIssuanceRequest} from 'antifraud-data-utils-ts'
import {
  createCredentialAuthorizationCodeVerifier,
  type CredentialAuthorizationCodeVerifierOptions,
  type VerifiedCredentialAccess,
} from './credential-authorization-code-verifier.js'
import {validateCredentialAuthorizationCodeDiscovery} from './credential-authorization-code-metadata.js'
import {parseOpenIdIssuerUrl} from './openid-issuer-url.js'
import {verifyWalletProof} from './openid4vci-holder-proof.js'
import {isWalletHolderProofAlgorithm, type WalletHolderProofAlgorithm} from './wallet-holder-signature.js'
import {
  createPreAuthorizedWalletOffers, preAuthorizedCodeGrantType,
  type PreAuthorizedWalletOfferOptions, type WalletIssuanceCommand,
} from './preauthorized-wallet-offers.js'

type CredentialConfiguration = Readonly<{scope?: string} & (
  | {format: 'dc+sd-jwt'; vct: string; holderProofAlgorithms?: readonly WalletHolderProofAlgorithm[]}

  | {format: 'mso_mdoc'; doctype: string}
)>

function holderProofAlgorithms(configuration: CredentialConfiguration): readonly WalletHolderProofAlgorithm[] {
  return configuration.format === 'dc+sd-jwt' ? configuration.holderProofAlgorithms ?? ['ES256'] : ['ES256']
}

export type OpenId4VciIssuerOptions = Readonly<PreAuthorizedWalletOfferOptions & {
  credentialConfigurations: Readonly<Record<string, CredentialConfiguration>>
  authorizationCode?: Readonly<{
    verification: Omit<CredentialAuthorizationCodeVerifierOptions, 'credentialEndpoint'>
    configurationIds: readonly string[]
    /** Metadata retrieved by the trusted host before it advertises the external server. */
    discovery?: Parameters<typeof validateCredentialAuthorizationCodeDiscovery>[1]
    /** Read current approved issuance authority for this verified access token and configuration. */
    resolveCommand(access: VerifiedCredentialAccess, configurationId: string): Promise<WalletIssuanceCommand | undefined>
  }>
  /** Recheck issuer policy against current authoritative state, then sign. */
  issue(command: WalletIssuanceCommand, holderKey: JsonWebKey, configurationId: string): Promise<string | undefined>
}>

const noStore = {'cache-control': 'no-store', pragma: 'no-cache'}
const requestError = (status: number, error: string) => Response.json({error}, {status, headers: noStore})

async function boundedBody(request: Request, maxBytes: number): Promise<string | undefined> {
  const reader = request.body?.getReader()
  if (!reader) return undefined
  const chunks: Uint8Array[] = []
  let received = 0
  try {
    for (;;) {
      const chunk = await reader.read()
      if (chunk.done) return received ? Buffer.concat(chunks, received).toString('utf8') : undefined
      received += chunk.value.byteLength
      if (received > maxBytes) {
        await reader.cancel()
        return undefined
      }
      chunks.push(chunk.value)
    }
  } finally {
    reader.releaseLock()
  }
}

function readCredentialRequest(raw: string | undefined) {
  try {
    const value: unknown = JSON.parse(raw ?? '')
    if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 2) return undefined
    const {credential_configuration_id: configurationId, proofs} = value as Record<string, unknown>
    if (typeof configurationId !== 'string' || !proofs || typeof proofs !== 'object'
      || Object.keys(proofs).length !== 1 || !('jwt' in proofs) || !Array.isArray(proofs.jwt)
      || proofs.jwt.length !== 1 || typeof proofs.jwt[0] !== 'string') return undefined
    return {configurationId, proof: proofs.jwt[0]}
  } catch {
    return undefined
  }
}

/** Serves one tenant issuer. Account authorization and key custody are supplied by its host. */
export function createOpenId4VciIssuer(options: OpenId4VciIssuerOptions) {
  const {credentialIssuer, credentialConfigurations} = options
  const issuerUrl = parseOpenIdIssuerUrl(credentialIssuer)
  const issuerPath = issuerUrl.pathname === '/' ? '' : issuerUrl.pathname
  const offerPath = `${issuerPath}/credential-offers`
  const offers = createPreAuthorizedWalletOffers(options)
  const now = options.now ?? Date.now
  const configurations = Object.entries(credentialConfigurations)
  if (!configurations.length || configurations.some(([id, configuration]) => {
    return !id || !(configuration.format === 'dc+sd-jwt'
      ? configuration.vct?.trim()
      : configuration.format === 'mso_mdoc' && configuration.doctype?.trim())
  })) {
    throw new TypeError('At least one configured credential is required')
  }
  const proofAlgorithmsByConfiguration = new Map(configurations.map(([id, configuration]) => {
    const algorithms = holderProofAlgorithms(configuration)
    if (!Array.isArray(algorithms) || !algorithms.length || !algorithms.every(isWalletHolderProofAlgorithm)
      || new Set(algorithms).size !== algorithms.length) throw new TypeError('Invalid holder proof algorithms')
    return [id, Object.freeze([...algorithms])]
  }))
  const authorizationCode = options.authorizationCode
  const codeConfigurations = new Set(authorizationCode?.configurationIds)
  const discovery = authorizationCode?.discovery
    && validateCredentialAuthorizationCodeDiscovery(authorizationCode.verification.policy, authorizationCode.discovery)
  const externalIssuer = discovery?.authorizationServerIssuer
  if (externalIssuer === credentialIssuer) {
    throw new TypeError('External authorization server must have a distinct issuer identifier')
  }
  let verifyExternal: ReturnType<typeof createCredentialAuthorizationCodeVerifier> | undefined
  if (authorizationCode) {
    if (typeof options.store.consumeExternalForIssuance !== 'function') {
      throw new TypeError('Authorization-code issuance requires atomic external grant and nonce consumption')
    }
    if (!codeConfigurations.size || [...codeConfigurations].some(id =>
      !Object.hasOwn(credentialConfigurations, id)
      || credentialConfigurations[id]?.scope !== authorizationCode.verification.policy.credentialScope)) {
      throw new TypeError('Authorization-code configurations must declare the configured credential scope')
    }
    verifyExternal = createCredentialAuthorizationCodeVerifier({
      ...authorizationCode.verification, credentialEndpoint: credentialIssuer + '/credential',
    })
  }

  async function redeem(request: Request) {
    const authorization = request.headers.get('authorization') ?? ''
    const dpop = /^DPoP /iu.test(authorization)
    const external = dpop ? await verifyExternal?.(request) : undefined
    const token = /^Bearer (\S+)$/iu.exec(authorization)?.[1]
    const grant = token ? await offers.resolveGrant(token) : undefined
    if (!grant && !external) return Response.json({error: 'invalid_token'}, {
      status: 401, headers: {...noStore, 'www-authenticate': (dpop && verifyExternal ? 'DPoP' : 'Bearer') + ' error="invalid_token"'},
    })
    if (request.headers.get('content-type')?.split(';')[0]?.trim() !== 'application/json') {
      return requestError(400, 'invalid_credential_request')
    }
    const input = readCredentialRequest(await boundedBody(request, 16 * 1024))
    if (!input || !Object.hasOwn(credentialConfigurations, input.configurationId)
      || (grant ? input.configurationId !== grant.configurationId : !codeConfigurations.has(input.configurationId))) {
      return requestError(400, 'invalid_credential_request')
    }
    const configuration = credentialConfigurations[input.configurationId]
    if (!configuration) return requestError(400, 'invalid_credential_request')
    let proof: ReturnType<typeof verifyWalletProof>
    try {
      proof = verifyWalletProof(input.proof, credentialIssuer, now(), proofAlgorithmsByConfiguration.get(input.configurationId))
    } catch {
      return requestError(400, 'invalid_proof')
    }
    let command: WalletIssuanceCommand
    if (grant) {
      if (!await grant.consumeNonce(proof.nonce, grant.command)) return requestError(400, 'invalid_nonce')
      command = grant.command
    } else {
      if (!external || !authorizationCode || !offers.isIssuerNonce(proof.nonce)) return requestError(400, 'invalid_nonce')
      try {
        const approved = await authorizationCode.resolveCommand(external, input.configurationId)
        if (!approved || typeof approved.actorReference !== 'string' || !approved.actorReference.trim()) {
          return requestError(400, 'credential_request_denied')
        }
        command = {...defineCredentialIssuanceRequest(approved), actorReference: approved.actorReference}
      } catch {
        return requestError(400, 'credential_request_denied')
      }
      if (!await offers.consumeExternalGrant(external, proof.nonce)) return requestError(400, 'invalid_nonce')
    }
    const credential = await options.issue(command, proof.holderKey, input.configurationId)
    if (!credential) return requestError(400, 'credential_request_denied')
    if (configuration.format === 'mso_mdoc') {
      if (Buffer.from(credential, 'base64url').toString('base64url') !== credential) {
        throw new Error('The signer must return a base64url-encoded mdoc IssuerSigned structure')
      }
    } else if (!credential.endsWith('~')) {
      throw new Error('The signer must return a serialized SD-JWT credential')
    }
    return Response.json({credentials: [{credential}]}, {headers: noStore})
  }

  async function exchange(request: Request) {
    if (request.headers.get('content-type')?.split(';')[0]?.trim() !== 'application/x-www-form-urlencoded') {
      return requestError(400, 'invalid_request')
    }
    const raw = await boundedBody(request, 8192)
    const form = new URLSearchParams(raw)
    const required = ['grant_type', 'pre-authorized_code', 'tx_code']
    if (required.some(key => form.getAll(key).length !== 1) || form.getAll('client_id').length > 1) {
      return requestError(400, 'invalid_request')
    }
    if (form.get('grant_type') !== preAuthorizedCodeGrantType) return requestError(400, 'unsupported_grant_type')
    const token = await offers.exchange(form.get('pre-authorized_code')!, form.get('tx_code')!)
    return token ? Response.json(token, {headers: noStore}) : requestError(400, 'invalid_grant')
  }

  return {
    /** Build the standard offer object. The host can serve it by reference or encode it by value. */
    createAuthorizationCodeOffer(configurationId: string, issuerState?: string) {
      if (!externalIssuer || !codeConfigurations.has(configurationId)) {
        throw new TypeError('Authorization-code offer is not configured for this credential')
      }
      if (issuerState !== undefined && (typeof issuerState !== 'string' || !issuerState.trim()
        || issuerState.length > 4096 || /[\u0000-\u001f\u007f]/u.test(issuerState))) {
        throw new TypeError('Invalid authorization-code offer state')
      }
      return {
        credential_issuer: credentialIssuer,
        credential_configuration_ids: [configurationId],
        grants: {authorization_code: {
          authorization_server: externalIssuer,
          ...(issuerState !== undefined && {issuer_state: issuerState}),
        }},
      }
    },
    async prepare(command: WalletIssuanceCommand, configurationId: string) {
      if (!Object.hasOwn(credentialConfigurations, configurationId)) throw new TypeError('Unknown credential configuration')
      const validated = defineCredentialIssuanceRequest(command)
      return offers.prepare({...validated, actorReference: command.actorReference}, configurationId)
    },
    /** Unrelated routes are left to the owning gateway. */
    async handle(request: Request): Promise<Response | undefined> {
      const url = new URL(request.url)
      if (url.origin !== issuerUrl.origin) return undefined
      const {pathname} = url
      if (request.method === 'GET') {
        if (pathname === `/.well-known/openid-credential-issuer${issuerPath}`) return Response.json({
          credential_issuer: credentialIssuer, authorization_servers: [credentialIssuer, ...(externalIssuer ? [externalIssuer] : [])],
          credential_endpoint: `${credentialIssuer}/credential`, nonce_endpoint: `${credentialIssuer}/nonce`,
          credential_configurations_supported: Object.fromEntries(configurations
            .map(([id, configuration]) => {
              const metadata = {...configuration}
              if (metadata.format === 'dc+sd-jwt') delete metadata.holderProofAlgorithms
              return [id, {...metadata,
                cryptographic_binding_methods_supported: [configuration.format === 'mso_mdoc' ? 'cose_key' : 'jwk'],
                proof_types_supported: {jwt: {proof_signing_alg_values_supported: proofAlgorithmsByConfiguration.get(id)}},
              }]
            })),
        })
        if (pathname === `/.well-known/oauth-authorization-server${issuerPath}`) return Response.json({
          issuer: credentialIssuer, token_endpoint: `${credentialIssuer}/token`,
          grant_types_supported: [preAuthorizedCodeGrantType], token_endpoint_auth_methods_supported: ['none'],
          'pre-authorized_grant_anonymous_access_supported': true,
        })
        if (pathname.startsWith(offerPath + '/')) {
          const offer = await offers.readOffer(pathname.slice(offerPath.length + 1))
          if (!offer) return requestError(404, 'not_found')
          if (externalIssuer) {
            return Response.json({...offer, grants: {[preAuthorizedCodeGrantType]: {
              ...offer.grants[preAuthorizedCodeGrantType], authorization_server: credentialIssuer,
            }}}, {headers: noStore})
          }
          return Response.json(offer, {headers: noStore})
        }
      }
      if (request.method === 'POST') {
        if (pathname === `${issuerPath}/token`) return exchange(request)
        if (pathname === `${issuerPath}/nonce`) return Response.json({c_nonce: await offers.issueNonce()}, {headers: noStore})
        if (pathname === `${issuerPath}/credential`) return redeem(request)
      }
      return undefined
    },
  }
}
