// TS verifier of Hub access tokens: the same checks, in the same order, with
// the same reasons as oort_shared.verifier.JwksVerifier (D15, D115, D123),
// proven by the S8 token vectors (test/tokenVectors.test.ts). Signatures by jose.
//
// Order: shape → forbidden headers → key row (alg/kid; HS window) → signature
// (ES256 raw r‖s, 0 < r,s < n) → time (60 s leeway) → iss → typ/type → aud → claims.

import { compactVerify } from 'jose'

import { b64urlDecode, bytesToBigInt, decodeJsonSegment } from './b64'
import { ClaimError, claimsFromPayload, type TokenClaims } from './claims'
import { HS_LEGACY_KID, KID_RE, KeyLookupError, type KeySource, type VerifyKey } from './jwks'

export const LEEWAY_SECONDS = 60
export const MAX_TOKEN_BYTES = 8192
const FORBIDDEN_HEADERS = ['jku', 'x5u', 'jwk', 'x5c', 'crit']
const ACCEPTED_TYP = new Set(['at+jwt', 'application/at+jwt'])
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n

export type FailureReason =
  | 'malformed' | 'token_too_large' | 'forbidden_header' | 'alg_not_allowed' | 'bad_kid'
  | 'alg_kid_mismatch' | 'unknown_kid' | 'jwks_unavailable' | 'hs_disabled' | 'hs_expired'
  | 'bad_signature' | 'missing_claim' | 'expired' | 'iat_future' | 'nbf_future' | 'bad_iss'
  | 'bad_typ' | 'bad_type_claim' | 'missing_aud' | 'bad_aud' | 'malformed_claim'

/** Message is always the generic "Invalid token"; `reason` goes to metrics, never to clients. */
export class TokenVerificationError extends Error {
  constructor (readonly reason: FailureReason) {
    super('Invalid token')
  }
}

export interface VerifierConfig {
  issuer: string
  audience: string
  /** Legacy HS secret while the leaf is in F1; null = HS off (F3). */
  hsSecret: string | null
  /** Epoch seconds; HS refused from then on (t_F2 + 60 min + leeway, D116). */
  hsAcceptUntil: number | null
}

export interface VerifiedToken {
  payload: Record<string, unknown>
  claims: TokenClaims
  alg: 'ES256' | 'HS256'
  kid: string
}

function reject (reason: FailureReason): never {
  throw new TokenVerificationError(reason)
}

function isNumber (value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value)
}

function isObject (value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function checkEsSignatureShape (token: string): void {
  let signature: Uint8Array
  try {
    signature = b64urlDecode(token.slice(token.lastIndexOf('.') + 1))
  } catch {
    return reject('malformed')
  }
  if (signature.length !== 64) reject('bad_signature')
  const r = bytesToBigInt(signature.slice(0, 32))
  const s = bytesToBigInt(signature.slice(32))
  if (!(r > 0n && r < P256_N && s > 0n && s < P256_N)) reject('bad_signature')
}

export async function verifyAccessToken (
  token: unknown,
  options: { config: VerifierConfig, keys: KeySource, now: number },
): Promise<VerifiedToken> {
  const { config, keys, now } = options
  // 1. shape
  if (typeof token !== 'string' || token.length === 0) return reject('malformed')
  if (new TextEncoder().encode(token).length > MAX_TOKEN_BYTES) return reject('token_too_large')
  if (token.split('.').length !== 3) return reject('malformed')
  let header: unknown
  try {
    header = decodeJsonSegment(token.split('.')[0] ?? '')
  } catch {
    return reject('malformed')
  }
  if (!isObject(header)) return reject('malformed')
  // 2. forbidden headers
  if (FORBIDDEN_HEADERS.some((name) => name in header)) return reject('forbidden_header')
  // 3. key row
  const alg = header.alg
  const kid = header.kid
  let key: VerifyKey
  let resolvedKid: string
  if (alg === 'ES256') {
    if (typeof kid !== 'string' || !KID_RE.test(kid)) return reject('bad_kid')
    if (kid === HS_LEGACY_KID) return reject('alg_kid_mismatch')
    try {
      key = await keys.lookup(kid)
    } catch (err) {
      return reject(err instanceof KeyLookupError ? err.reason : 'jwks_unavailable')
    }
    resolvedKid = kid
    checkEsSignatureShape(token)
  } else if (alg === 'HS256') {
    if (kid !== undefined && kid !== null && kid !== HS_LEGACY_KID) return reject('alg_kid_mismatch')
    if (config.hsSecret === null) return reject('hs_disabled')
    if (config.hsAcceptUntil !== null && now >= config.hsAcceptUntil) return reject('hs_expired')
    key = new TextEncoder().encode(config.hsSecret)
    resolvedKid = HS_LEGACY_KID
  } else {
    return reject('alg_not_allowed')
  }
  // 4. signature
  let payload: unknown
  try {
    const result = await compactVerify(token, key, { algorithms: [alg] })
    payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(result.payload))
  } catch (err) {
    const code = (err as { code?: unknown } | null)?.code
    return reject(code === 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED' ? 'bad_signature' : 'malformed')
  }
  if (!isObject(payload)) return reject('malformed')
  const es = alg === 'ES256'
  // 5. time
  const { exp, iat, nbf } = payload
  if (exp === undefined || exp === null || iat === undefined || iat === null) return reject('missing_claim')
  if (!isNumber(exp) || !isNumber(iat)) return reject('malformed_claim')
  if (now > exp + LEEWAY_SECONDS) return reject('expired')
  if (iat > now + LEEWAY_SECONDS) return reject('iat_future')
  if (nbf !== undefined && nbf !== null) {
    if (!isNumber(nbf)) return reject('malformed_claim')
    if (nbf > now + LEEWAY_SECONDS) return reject('nbf_future')
  }
  // 6. iss
  const iss = payload.iss
  if (!((iss === undefined || iss === null) && !es) && iss !== config.issuer) return reject('bad_iss')
  // 7. typ / type
  if (es) {
    const typ = header.typ
    if (typeof typ !== 'string' || !ACCEPTED_TYP.has(typ.toLowerCase())) return reject('bad_typ')
  }
  if (payload.type !== undefined && payload.type !== null && payload.type !== 'access') return reject('bad_type_claim')
  // 8. aud
  if (!('aud' in payload)) {
    if (es) return reject('missing_aud')
  } else {
    const aud = payload.aud
    const audiences = typeof aud === 'string' ? [aud] : aud
    if (!Array.isArray(audiences) || !audiences.every((a) => typeof a === 'string')) return reject('bad_aud')
    if (!audiences.includes(config.audience)) return reject('bad_aud')
  }
  // 9. claims
  let claims: TokenClaims
  try {
    claims = claimsFromPayload(payload)
  } catch (err) {
    return reject(err instanceof ClaimError ? err.kind : 'malformed_claim')
  }
  return { payload, claims, alg, kid: resolvedKid }
}
