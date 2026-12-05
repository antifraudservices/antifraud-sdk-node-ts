import {createPublicKey, verify, type JsonWebKey} from 'node:crypto'

const proofProfiles = {
  ES256: {curve: 'P-256', coordinateSize: 32, signatureSize: 64, digest: 'sha256'},
  ES384: {curve: 'P-384', coordinateSize: 48, signatureSize: 96, digest: 'sha384'},
  Ed25519: {publicKeySize: 32, signatureSize: 64},
  'ML-DSA-44': {publicKeySize: 1312, signatureSize: 2420},
  'ML-DSA-65': {publicKeySize: 1952, signatureSize: 3309},
} as const

// ML-DSA-65 OpenID4VCI proofs carry the public key and can exceed 8 KiB.
export const walletProofMaxLength = 12 * 1024

export type WalletHolderProofAlgorithm = keyof typeof proofProfiles
export const walletHolderProofAlgorithms = Object.freeze(Object.keys(proofProfiles) as WalletHolderProofAlgorithm[])

export function isWalletHolderProofAlgorithm(value: unknown): value is WalletHolderProofAlgorithm {
  return typeof value === 'string' && Object.hasOwn(proofProfiles, value)
}

function isBase64UrlOfSize(value: unknown, size: number): value is string {
  if (typeof value !== 'string' || value.length !== Math.ceil(size * 8 / 6) || !/^[A-Za-z0-9_-]+$/u.test(value)) return false
  const decoded = Buffer.from(value, 'base64url')
  return decoded.length === size && decoded.toString('base64url') === value
}

/** Verifies compact JWT bytes with the public JWK family and algorithm carried by the protected header. */
export function verifyWalletHolderSignature(jwt: string, algorithms: readonly WalletHolderProofAlgorithm[],
  header: Record<string, unknown>, input: unknown): JsonWebKey {
  if (typeof jwt !== 'string' || jwt.length > walletProofMaxLength || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u.test(jwt)) {
    throw new Error('Invalid wallet proof JWT')
  }
  const algorithm = header.alg
  if (!isWalletHolderProofAlgorithm(algorithm) || !algorithms.includes(algorithm)) {
    throw new Error('Unsupported wallet proof algorithm')
  }
  const candidate = input as (JsonWebKey & {pub?: string; priv?: string}) | undefined
  if (!candidate || candidate.d !== undefined || candidate.priv !== undefined) throw new Error('Wallet proof requires a public JWK')
  const profile = proofProfiles[algorithm]
  const [protectedHeader, payload, signaturePart] = jwt.split('.')
  if (!isBase64UrlOfSize(signaturePart, profile.signatureSize)) throw new Error('Invalid wallet proof signature')
  const signingInput = Buffer.from(`${protectedHeader}.${payload}`, 'ascii')
  const signature = Buffer.from(signaturePart, 'base64url')
  if ('curve' in profile) {
    const {kty, crv, x, y} = candidate
    if (kty !== 'EC' || crv !== profile.curve || !isBase64UrlOfSize(x, profile.coordinateSize)
      || !isBase64UrlOfSize(y, profile.coordinateSize)) throw new Error(`Wallet proof requires a public ${profile.curve} JWK`)
    const holderKey = {kty, crv, x, y}
    const key = createPublicKey({key: holderKey, format: 'jwk'})
    if (!verify(profile.digest, signingInput, {key, dsaEncoding: 'ieee-p1363'}, signature)) throw new Error('Invalid wallet proof signature')
    return holderKey
  }
  if (algorithm === 'Ed25519') {
    const {kty, crv, x} = candidate
    if (kty !== 'OKP' || crv !== 'Ed25519' || !isBase64UrlOfSize(x, profile.publicKeySize)) {
      throw new Error('Wallet proof requires a public Ed25519 JWK')
    }
    const holderKey = {kty, crv, x}
    const key = createPublicKey({key: holderKey, format: 'jwk'})
    if (!verify(null, signingInput, key, signature)) throw new Error('Invalid wallet proof signature')
    return holderKey
  }
  const {kty, alg, pub} = candidate
  if (kty !== 'AKP' || alg !== algorithm || !isBase64UrlOfSize(pub, profile.publicKeySize)) {
    throw new Error(`Wallet proof requires a public ${algorithm} AKP JWK`)
  }
  const holderKey = {kty, alg, pub}
  const key = createPublicKey({key: holderKey, format: 'jwk'})
  if (!verify(null, signingInput, key, signature)) throw new Error('Invalid wallet proof signature')
  return holderKey
}
