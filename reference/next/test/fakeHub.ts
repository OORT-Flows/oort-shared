// An in-process Hub for the reference's tests: mints ES256 access tokens
// (jose), rotates refresh tokens, answers refresh_superseded / invalid_grant.
import { createHash, randomBytes, randomUUID } from 'node:crypto'

import { SignJWT, calculateJwkThumbprint, exportJWK, generateKeyPair } from 'jose'

import { HubRefreshSuperseded, HubRejected, HubUnavailable, type HubClient, type TokenPair } from '@/lib/bff/hub'
import { parseJwks, staticKeySource, type KeySource } from '@/lib/verifier/jwks'

export const ISSUER = 'https://hub.example.invalid'
export const AUDIENCE = 'oort_flows'

export class FakeClock {
  constructor (public now = 1_900_000_000) {}
  readonly read = (): number => this.now
  advance (seconds: number): void { this.now += seconds }
}

export type Outcome = 'ok' | 'refresh_superseded' | 'invalid_grant' | 'unavailable'

export class FakeHub implements HubClient {
  refreshCalls = 0
  exchangeCalls = 0
  logouts: string[] = []
  outcome: Outcome = 'ok'
  liveRefresh = new Set<string>()
  codes = new Map<string, string | null>()
  lastVerifier: string | null = null
  beforeRefresh: (() => Promise<void>) | null = null
  beforeExchange: (() => Promise<void>) | null = null
  private serial = 0

  private constructor (
    readonly clock: FakeClock,
    readonly accessTtl: number,
    private readonly privateKey: CryptoKey,
    readonly jwk: Record<string, unknown>,
    readonly keys: KeySource,
  ) {}

  static async create (clock: FakeClock, accessTtl = 900): Promise<FakeHub> {
    const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true })
    const pub = await exportJWK(publicKey)
    const kid = await calculateJwkThumbprint({ kty: 'EC', crv: 'P-256', x: pub.x ?? '', y: pub.y ?? '' }, 'sha256')
    const jwk = { ...pub, kid, use: 'sig', alg: 'ES256' }
    return new FakeHub(clock, accessTtl, privateKey, jwk, staticKeySource(await parseJwks({ keys: [jwk] })))
  }

  async mintAccess (overrides: Record<string, unknown> = {}): Promise<string> {
    const now = Math.floor(this.clock.now)
    this.serial += 1
    const claims: Record<string, unknown> = {
      sub: randomUUID(),
      email: 'pessoa@example.invalid',
      role: 'member',
      roles: ['User'],
      tenant_id: randomUUID(),
      group_ids: [],
      product_access: [AUDIENCE],
      iat: now,
      exp: now + this.accessTtl,
      jti: `jti-${this.serial}`,
      type: 'access',
      iss: ISSUER,
      aud: AUDIENCE,
      client_id: AUDIENCE,
      ...overrides,
    }
    return await new SignJWT(claims)
      .setProtectedHeader({ alg: 'ES256', kid: String(this.jwk.kid), typ: 'at+jwt' })
      .sign(this.privateKey)
  }

  async newPair (overrides: Record<string, unknown> = {}): Promise<TokenPair> {
    this.serial += 1
    const refreshToken = `rt-${this.serial}-${randomBytes(6).toString('base64url')}`
    this.liveRefresh.add(refreshToken)
    return { accessToken: await this.mintAccess(overrides), refreshToken, expiresAt: null }
  }

  issueCode (challenge: string | null): string {
    const code = randomBytes(18).toString('base64url')
    this.codes.set(code, challenge)
    return code
  }

  async exchange (code: string, codeVerifier: string | null): Promise<TokenPair> {
    this.exchangeCalls += 1
    if (this.beforeExchange !== null) await this.beforeExchange()
    if (!this.codes.has(code)) throw new HubRejected('unknown code')
    const challenge = this.codes.get(code) ?? null
    this.codes.delete(code)
    this.lastVerifier = codeVerifier
    // RFC 9700 §2.1.1: no PKCE downgrade. A code minted without a challenge
    // (Portal launch) is refused when a verifier comes along.
    if (challenge === null && codeVerifier !== null) throw new HubRejected('pkce downgrade')
    if (challenge !== null) {
      if (codeVerifier === null) throw new HubRejected('verifier required')
      if (createHash('sha256').update(codeVerifier).digest('base64url') !== challenge) throw new HubRejected('bad verifier')
    }
    return await this.newPair()
  }

  async refresh (refreshToken: string): Promise<TokenPair> {
    this.refreshCalls += 1
    if (this.beforeRefresh !== null) await this.beforeRefresh()
    if (this.outcome === 'refresh_superseded') throw new HubRefreshSuperseded('refresh_superseded')
    if (this.outcome === 'unavailable') throw new HubUnavailable('down')
    if (this.outcome === 'invalid_grant' || !this.liveRefresh.has(refreshToken)) throw new HubRejected('invalid_grant')
    this.liveRefresh.delete(refreshToken)
    return await this.newPair()
  }

  async logout (refreshToken: string): Promise<void> {
    this.logouts.push(refreshToken)
    this.liveRefresh.delete(refreshToken)
  }
}
