import { extname, isAbsolute } from 'node:path'
import { pathToFileURL } from 'node:url'
import { validateCredentialAuthorizationCodeDiscovery } from './credential-authorization-code-metadata.js'
import type { CredentialAuthorizationCodeVerifierOptions, VerifiedCredentialAccess } from './credential-authorization-code-verifier.js'
import type { WalletIssuanceCommand } from './preauthorized-wallet-offers.js'

/** Deployment-owned link between an authorization server and an approved issuance command. */
export interface OpenId4VciAuthorizationProvider<Context> {
  readonly configurationIds: readonly string[]
  readonly discovery: Parameters<typeof validateCredentialAuthorizationCodeDiscovery>[1]
  readonly verification: Pick<CredentialAuthorizationCodeVerifierOptions, 'policy' | 'accessTokenSigningAlgorithm'>
  prepareLaunch(context: Context, command: WalletIssuanceCommand): Promise<string | undefined>
  resolveCommand(access: VerifiedCredentialAccess, context: Context): Promise<WalletIssuanceCommand | undefined>
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

/** Load an operator-owned module. The host supplies reviewed profile IDs and replay storage. */
export async function loadOpenId4VciAuthorizationProvider<Context>(
  modulePath: string | undefined,
  allowedConfigurations: readonly string[],
): Promise<OpenId4VciAuthorizationProvider<Context> | undefined> {
  if (modulePath === undefined) return undefined
  if (!isAbsolute(modulePath) || extname(modulePath) !== '.mjs' || modulePath !== modulePath.trim()) {
    throw new TypeError('An absolute local .mjs authorization provider path is required')
  }
  if (!allowedConfigurations.length) throw new TypeError('A configured review authority is required')
  const invalid = () => new TypeError('Invalid authorization-code provider configuration')

  let module: unknown
  try { module = await import(pathToFileURL(modulePath).href) }
  catch { throw new Error('Failed to load the configured authorization-code provider') }
  if (!isObject(module) || typeof module.createWalletAuthorizationCodeProvider !== 'function') throw invalid()

  let value: unknown
  try { value = await module.createWalletAuthorizationCodeProvider() }
  catch { throw new Error('Failed to initialize the configured authorization-code provider') }
  if (!isObject(value)) throw invalid()
  const provider = value as Partial<OpenId4VciAuthorizationProvider<Context>>
  const { configurationIds, discovery, prepareLaunch, resolveCommand, verification } = provider
  const policy = verification?.policy
  const algorithm = verification?.accessTokenSigningAlgorithm
  if (!Array.isArray(configurationIds) || !configurationIds.length
    || new Set(configurationIds).size !== configurationIds.length
    || configurationIds.some(id => !allowedConfigurations.includes(id))
    || typeof prepareLaunch !== 'function' || typeof resolveCommand !== 'function'
    || !policy || !discovery || (algorithm !== 'ES256' && algorithm !== 'RS256')) throw invalid()

  const discoverySnapshot = structuredClone(discovery)
  const policySnapshot = { authorizationServerIssuer: policy.authorizationServerIssuer,
    resourceAudience: policy.resourceAudience, credentialScope: policy.credentialScope, jwksUri: policy.jwksUri }
  try { validateCredentialAuthorizationCodeDiscovery(policySnapshot, discoverySnapshot) }
  catch { throw new TypeError('Invalid authorization server discovery for the configured provider') }

  return {
    configurationIds: [...configurationIds],
    discovery: discoverySnapshot,
    verification: { policy: policySnapshot, accessTokenSigningAlgorithm: algorithm },
    prepareLaunch: prepareLaunch.bind(provider),
    resolveCommand: resolveCommand.bind(provider),
  }
}
