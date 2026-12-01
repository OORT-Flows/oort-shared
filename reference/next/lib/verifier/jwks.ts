// JWKS of the Hub for the TS verifier (mirror of oort_shared.jwks; D15, D37).
// Only EC P-256 / ES256 keys whose kid is their RFC 7638 thumbprint and whose
// point is on the curve; no private members; `hs-legacy` never comes from here.
// Cache: fresh for max-age clamped to [30, 300] s; unknown kid → refetch at
// most every 30 s; JWKS down → a kid of the last good set for ≤ 15 min.

import { calculateJwkThumbprint, importJWK } from 'jose'

import { b64urlDecode, bytesToBigInt } from './b64'

export const HS_LEGACY_KID = 'hs-legacy'
export const KID_RE = /^[A-Za-z0-9_-]{1,128}$/
const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k']
const MIN_TTL = 30
const MAX_TTL = 300
const REFETCH_INTERVAL = 30
const STALE_IF_ERROR = 15 * 60
export const JWKS_FETCH_TIMEOUT_MS = 3_000
export const JWKS_MAX_BYTES = 64 * 1024

// P-256: y² = x³ − 3x + b (mod p).
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn

export type VerifyKey = CryptoKey | Uint8Array

export class KeyLookupError extends Error {
  constructor (readonly reason: 'unknown_kid' | 'jwks_unavailable') {
    super(reason)
  }
}

export interface KeySource {
  lookup: (kid: string) => Promise<VerifyKey>
}

export interface JwksFetchResult {
  document: unknown
  maxAge: number | null
}

export type JwksFetcher = (uri: string) => Promise<JwksFetchResult>

function onCurve (x: bigint, y: bigint): boolean {
  if (x >= P || y >= P) return false
  const lhs = (y * y) % P
  const rhs = (((x * x % P) * x - 3n * x + B) % P + P) % P
  return lhs === rhs
}

export async function parseJwk (jwk: unknown): Promise<[string, CryptoKey]> {
  if (typeof jwk !== 'object' || jwk === null || Array.isArray(jwk)) throw new Error('JWK is not an object')
  const j = jwk as Record<string, unknown>
  if (PRIVATE_MEMBERS.some((m) => m in j)) throw new Error('JWK carries private members')
  if (j.kty !== 'EC' || j.crv !== 'P-256') throw new Error('JWK is not EC P-256')
  if ((j.use ?? 'sig') !== 'sig') throw new Error('JWK use is not sig')
  if ((j.alg ?? 'ES256') !== 'ES256') throw new Error('JWK alg is not ES256')
  const { kid, x, y } = j
  if (typeof kid !== 'string' || !KID_RE.test(kid) || kid === HS_LEGACY_KID) throw new Error('JWK kid is invalid')
  if (typeof x !== 'string' || typeof y !== 'string') throw new Error('JWK coordinates missing')
  const xb = b64urlDecode(x)
  const yb = b64urlDecode(y)
  if (xb.length !== 32 || yb.length !== 32) throw new Error('JWK coordinates have the wrong length')
  if (await calculateJwkThumbprint({ kty: 'EC', crv: 'P-256', x, y }, 'sha256') !== kid) {
    throw new Error('JWK kid is not its RFC 7638 thumbprint')
  }
  if (!onCurve(bytesToBigInt(xb), bytesToBigInt(yb))) throw new Error('JWK point is off the curve')
  const key = await importJWK({ kty: 'EC', crv: 'P-256', x, y }, 'ES256')
  if (key instanceof Uint8Array) throw new Error('unexpected key type')
  return [kid, key]
}

/** Valid keys of a JWKS document; invalid entries are dropped (never fatal). */
export async function parseJwks (document: unknown): Promise<Map<string, CryptoKey>> {
  const keys = new Map<string, CryptoKey>()
  const list = (document as { keys?: unknown } | null)?.keys
  if (!Array.isArray(list)) throw new Error('JWKS has no keys array')
  for (const jwk of list) {
    try {
      const [kid, key] = await parseJwk(jwk)
      keys.set(kid, key)
    } catch {
      // dropped
    }
  }
  return keys
}

export function staticKeySource (keys: Map<string, CryptoKey>): KeySource {
  return {
    lookup: async (kid) => {
      const key = keys.get(kid)
      if (key === undefined) throw new KeyLookupError('unknown_kid')
      return key
    },
  }
}

const MAX_AGE_RE = /(?:^|,)\s*max-age\s*=\s*(\d+)\s*(?:,|$)/i

/** Pinned fetch: no redirects, 3 s, 64 KiB, no content-encoding. */
export function pinnedJwksFetcher (fetchImpl: typeof fetch = fetch): JwksFetcher {
  return async (uri) => {
    const response = await fetchImpl(uri, {
      redirect: 'error',
      headers: { Accept: 'application/json', 'Accept-Encoding': 'identity' },
      signal: AbortSignal.timeout(JWKS_FETCH_TIMEOUT_MS),
      cache: 'no-store',
    })
    if (response.status !== 200) throw new Error(`JWKS answered ${response.status}`)
    const encoding = response.headers.get('content-encoding')
    if (encoding !== null && encoding.toLowerCase() !== 'identity') throw new Error('JWKS is content-encoded')
    const body = await response.arrayBuffer()
    if (body.byteLength > JWKS_MAX_BYTES) throw new Error('JWKS too large')
    const match = MAX_AGE_RE.exec(response.headers.get('cache-control') ?? '')
    return {
      document: JSON.parse(new TextDecoder().decode(body)),
      maxAge: match?.[1] !== undefined ? Number(match[1]) : null,
    }
  }
}

export class JwksKeySet implements KeySource {
  private keys: Map<string, CryptoKey> | null = null
  private fetchedAt = -Infinity
  private freshUntil = -Infinity
  private lastAttempt = -Infinity
  private inflight: Promise<void> | null = null

  constructor (
    private readonly jwksUri: string,
    private readonly fetcher: JwksFetcher = pinnedJwksFetcher(),
    private readonly clock: () => number = () => Date.now() / 1000,
  ) {}

  private refresh (): Promise<void> {
    if (this.inflight !== null) return this.inflight
    this.lastAttempt = this.clock()
    this.inflight = (async () => {
      try {
        const result = await this.fetcher(this.jwksUri)
        const keys = await parseJwks(result.document)
        const now = this.clock()
        const ttl = Math.min(MAX_TTL, Math.max(MIN_TTL, result.maxAge ?? MAX_TTL))
        this.keys = keys
        this.fetchedAt = now
        this.freshUntil = now + ttl
      } finally {
        this.inflight = null
      }
    })()
    return this.inflight
  }

  async lookup (kid: string): Promise<CryptoKey> {
    const now = this.clock()
    if (this.keys !== null && now < this.freshUntil) {
      const key = this.keys.get(kid)
      if (key !== undefined) return key
      if (now - this.lastAttempt < REFETCH_INTERVAL) throw new KeyLookupError('unknown_kid')
    }
    try {
      await this.refresh()
    } catch {
      const stale = this.keys?.get(kid)
      if (stale !== undefined && now - this.fetchedAt <= STALE_IF_ERROR) return stale
      throw new KeyLookupError('jwks_unavailable')
    }
    const key = this.keys?.get(kid)
    if (key === undefined) throw new KeyLookupError('unknown_kid')
    return key
  }
}
