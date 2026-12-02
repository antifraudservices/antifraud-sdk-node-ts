// Flow contract: both server products can load the same locally configured
// standards adapter. The host supplies allowed profiles and keeps replay protection.
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { loadOpenId4VciAuthorizationProvider } from '../dist/index.js'

const issuer = 'https://issuer.example/authorization'
const resource = 'https://resource.example/wallet'
const configurationIds = ['reviewed-identity', 'reviewed-qualification']
const policy = { authorizationServerIssuer: issuer, resourceAudience: resource,
  credentialScope: 'wallet_credential', jwksUri: issuer + '/jwks' }
const discovery = {
  authorizationServer: {
    issuer, jwks_uri: policy.jwksUri, authorization_endpoint: issuer + '/authorize',
    token_endpoint: issuer + '/token', pushed_authorization_request_endpoint: issuer + '/par',
    response_types_supported: ['code'], grant_types_supported: ['authorization_code'],
    code_challenge_methods_supported: ['S256'], dpop_signing_alg_values_supported: ['ES256'],
  },
  protectedResource: { resource, authorization_servers: [issuer], scopes_supported: [policy.credentialScope],
    dpop_bound_access_tokens_required: true, dpop_signing_alg_values_supported: ['ES256'] },
}

async function writeProvider(t, overrides = '') {
  const directory = await mkdtemp(join(tmpdir(), 'wallet-provider-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const path = join(directory, 'authorization provider.mjs')
  await writeFile(path, `
    export function createWalletAuthorizationCodeProvider() {
      return {
        configurationIds: ${JSON.stringify(configurationIds)},
        discovery: ${JSON.stringify(discovery)},
        verification: { policy: ${JSON.stringify(policy)}, accessTokenSigningAlgorithm: 'ES256',
          fetch() { throw new Error('unexpected alternate transport') } },
        async prepareLaunch(context) { return context.state },
        async resolveCommand() { return undefined },
        ${overrides}
      }
    }
  `)
  return path
}

test('loads both authorized configurations and leaves token transport to the host', async t => {
  const provider = await loadOpenId4VciAuthorizationProvider(await writeProvider(t), configurationIds)
  assert.deepEqual(provider.configurationIds, configurationIds)
  assert.deepEqual(provider.verification, { policy, accessTokenSigningAlgorithm: 'ES256' })
  assert.equal(await provider.prepareLaunch({ state: 'opaque-state' }, {}), 'opaque-state')
  assert.equal(await provider.resolveCommand({}, {}), undefined)
})

test('rejects untrusted module paths, unauthorized credential types and mismatched discovery', async t => {
  assert.equal(await loadOpenId4VciAuthorizationProvider(undefined, []), undefined)
  for (const path of ['', './provider.mjs', issuer + '/provider.mjs']) {
    await assert.rejects(loadOpenId4VciAuthorizationProvider(path, configurationIds), /absolute local .mjs/iu)
  }
  await assert.rejects(loadOpenId4VciAuthorizationProvider(await writeProvider(t), configurationIds.slice(0, 1)),
    /invalid authorization-code provider/iu)
  await assert.rejects(loadOpenId4VciAuthorizationProvider(await writeProvider(t, 'discovery: {}'), configurationIds),
    /invalid authorization server discovery/iu)
  await assert.rejects(loadOpenId4VciAuthorizationProvider(await writeProvider(t, 'resolveCommand: undefined'), configurationIds),
    /invalid authorization-code provider/iu)
})
