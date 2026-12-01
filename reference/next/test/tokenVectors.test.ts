// The Next reference's verifier passes 100% of the S8 token vectors, with the
// normative reasons (OH-393: verification in the BFF backend, D37).
import { describe, expect, it } from 'vitest'

import { parseJwks, staticKeySource } from '@/lib/verifier/jwks'
import { TokenVerificationError, verifyAccessToken, type VerifierConfig } from '@/lib/verifier/verify'

import { loadVectorFile } from './vectors'

interface VectorDoc {
  now: number
  issuers: Record<string, string>
  hs_secret: string
  jwks: Record<string, unknown>
  default_config: Record<string, unknown>
  vectors: Array<{
    id: string
    token: string
    expect: 'accept' | 'reject'
    reason?: string
    config?: Record<string, unknown>
    claims?: { sub?: string }
  }>
}

const doc = loadVectorFile<VectorDoc>('token_vectors.json')

describe('S8 token vectors', () => {
  it('has the full set', () => {
    expect(doc.vectors.length).toBeGreaterThanOrEqual(72)
  })

  it.each(doc.vectors.map((v) => [v.id, v] as const))('%s', async (_id, vector) => {
    const cfg = { ...doc.default_config, ...(vector.config ?? {}) } as Record<string, unknown>
    const hs = cfg.hs_secret === true ? doc.hs_secret : (cfg.hs_secret as string | null)
    const config: VerifierConfig = {
      issuer: doc.issuers[cfg.issuer_ref as string] ?? '',
      audience: cfg.audience as string,
      hsSecret: hs,
      hsAcceptUntil: (cfg.hs_accept_until as number | null) ?? null,
    }
    const keys = staticKeySource(await parseJwks(doc.jwks[cfg.jwks_ref as string]))
    const outcome = await verifyAccessToken(vector.token, { config, keys, now: doc.now }).then(
      (verified) => ({ verified, reason: null as string | null }),
      (err: unknown) => {
        if (!(err instanceof TokenVerificationError)) throw err
        expect(err.message).toBe('Invalid token')
        return { verified: null, reason: err.reason as string }
      },
    )
    if (vector.expect === 'accept') {
      expect(outcome.reason).toBeNull()
      if (vector.claims?.sub !== undefined) expect(outcome.verified?.claims.sub).toBe(vector.claims.sub)
    } else {
      expect(outcome.verified).toBeNull()
      expect(outcome.reason).toBe(vector.reason)
    }
  })
})
