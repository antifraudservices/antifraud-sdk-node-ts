import type {JsonWebKey} from 'node:crypto'
import {verifyWalletHolderSignature, walletProofMaxLength, type WalletHolderProofAlgorithm} from './wallet-holder-signature.js'

function decodeProofPart(part: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'))
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Invalid wallet proof object')
  return parsed as Record<string, unknown>
}

export function verifyWalletProof(proof: string, issuer: string, now: number, algorithms: readonly WalletHolderProofAlgorithm[] = ['ES256']): {holderKey: JsonWebKey; nonce: string} {
  if (typeof proof !== 'string' || proof.length > walletProofMaxLength) throw new Error('Invalid wallet proof JWT')
  const [headerPart = '', payloadPart = ''] = proof.split('.')
  const header = decodeProofPart(headerPart)
  if (header.typ !== 'openid4vci-proof+jwt'
    || header.b64 === false || 'crit' in header || 'kid' in header || 'x5c' in header || 'jku' in header || 'x5u' in header) {
    throw new Error('Unsupported wallet proof header')
  }
  const holderKey = verifyWalletHolderSignature(proof, algorithms, header, header.jwk)
  const payload = decodeProofPart(payloadPart)
  if (payload.aud !== issuer) throw new Error('Invalid wallet proof audience')
  if (typeof payload.iat !== 'number' || !Number.isSafeInteger(payload.iat) || !Number.isFinite(now)
    || payload.iat < now / 1000 - 300 || payload.iat > now / 1000 + 30) throw new Error('Wallet proof is outside its validity window')
  if (typeof payload.nonce !== 'string' || !payload.nonce) throw new Error('Wallet proof nonce is required')
  return {holderKey, nonce: payload.nonce}
}
