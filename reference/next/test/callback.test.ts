// Login start and callback (D85, D93).
import { createHash, randomBytes } from 'node:crypto'

import { describe, expect, it } from 'vitest'

import { digest, sessionKey } from '@/lib/bff/vault'

import { NextReferenceBff, SESSION_COOKIE, STATE_COOKIE, ACCESS_COOKIE } from './adapter'
import { parseSetCookie } from './harness'

async function startLogin (ref: NextReferenceBff): Promise<{ state: string, challenge: string }> {
  const start = await ref.send('GET', '/auth/login?next=/app')
  const state = cookiesOf(start)[STATE_COOKIE]?.value ?? ''
  const challenge = new URL(start.headers.get('location') ?? '').searchParams.get('code_challenge') ?? ''
  return { state, challenge }
}

async function victimSession (ref: NextReferenceBff): Promise<{ sid: string, record: unknown }> {
  const sid = ref.sessionValue(await ref.loginRaw(null)) ?? ''
  const record = await ref.rt.vault.getSession(digest(sid))
  expect(record).not.toBeNull()
  return { sid, record }
}

const cookiesOf = (r: Response) => Object.fromEntries(r.headers.getSetCookie().map(parseSetCookie).map((c) => [c.name, c]))

describe('login and callback', () => {
  it('starts with state cookie + PKCE S256 towards the Hub launch', async () => {
    const ref = await NextReferenceBff.create()
    const start = await ref.send('GET', '/auth/login?next=/app/x')
    expect(start.status).toBe(303)
    const target = new URL(start.headers.get('location') ?? '')
    expect(`${target.origin}${target.pathname}`).toBe(ref.rt.settings.hubLaunchUrl)
    expect(target.searchParams.get('code_challenge_method')).toBe('S256')
    expect(target.searchParams.get('code_challenge')).toHaveLength(43)
    const state = cookiesOf(start)[STATE_COOKIE]
    expect(state?.attributes['max-age']).toBe('600')
    expect(state?.attributes.httponly).toBe(true)
  })

  it('happy path: session + access cookies, state cleared, verifier sent', async () => {
    const ref = await NextReferenceBff.create()
    const response = await ref.loginRaw(null, '/app/x')
    expect(response.status).toBe(303)
    expect(response.headers.get('location')).toBe('/app/x')
    const c = cookiesOf(response)
    expect(c[SESSION_COOKIE]?.value.length).toBeGreaterThanOrEqual(43)
    expect(c[ACCESS_COOKIE]?.value.split('.')[0]).toBe(String(Math.floor(ref.clock.now) + 900))
    expect(c[STATE_COOKIE]?.attributes['max-age']).toBe('0')
    expect(ref.hub.lastVerifier).not.toBeNull()
  })

  it('[SEC D85] never keeps a planted sid; the store has only the hash of the new one', async () => {
    const ref = await NextReferenceBff.create()
    const planted = 'X'.repeat(43)
    const sid = ref.sessionValue(await ref.loginRaw(planted))
    expect(sid).not.toBeNull()
    expect(sid).not.toBe(planted)
    expect(await ref.storeHas(planted)).toBe(false)
    expect(await ref.storeHas(sid ?? '')).toBe(true)
    expect(ref.store.keys().some((k) => k.includes(sid ?? '#'))).toBe(false)
    expect(ref.store.keys()).toContain(sessionKey(digest(sid ?? '')))
  })

  it('[D93] order: state consumed before the exchange, new sid after, old deleted at the end', async () => {
    const ref = await NextReferenceBff.create()
    const planted = 'P'.repeat(43)
    await ref.rt.vault.saveSession(digest(planted), { refreshToken: 'rt-planted', generation: 1 })
    let seen: { state: string[], sessions: string[] } | null = null
    ref.hub.beforeExchange = async () => {
      const keys = ref.store.keys()
      seen = { state: keys.filter((k) => k.includes(':st:')), sessions: keys.filter((k) => k.includes(':s:')) }
    }
    expect((await ref.loginRaw(planted)).status).toBe(303)
    expect(seen).toEqual({ state: [], sessions: [sessionKey(digest(planted))] })
    expect(await ref.storeHas(planted)).toBe(false)
    expect(ref.hub.logouts).toEqual(['rt-planted'])
  })

  it('state is single use and expires in 10 min', async () => {
    const ref = await NextReferenceBff.create()
    const start = await ref.send('GET', '/auth/login')
    const state = cookiesOf(start)[STATE_COOKIE]?.value
    const challenge = new URL(start.headers.get('location') ?? '').searchParams.get('code_challenge')
    const ok = await ref.send('GET', `/auth/callback?code=${ref.hub.issueCode(challenge)}`, {}, { [STATE_COOKIE]: state })
    expect(ok.status).toBe(303)
    const replay = await ref.send('GET', `/auth/callback?code=${ref.hub.issueCode(null)}`, {}, { [STATE_COOKIE]: state })
    expect(replay.status).toBe(400)
    const late = cookiesOf(await ref.send('GET', '/auth/login'))[STATE_COOKIE]?.value
    ref.clock.advance(601)
    expect((await ref.send('GET', `/auth/callback?code=${ref.hub.issueCode(null)}`, {}, { [STATE_COOKIE]: late })).status).toBe(400)
  })

  it('[SEC B-14] callback without state restarts login, never exchanges, keeps the victim session', async () => {
    for (const settings of [{}, { clientType: 'public' as const, serviceToken: null }]) {
      const ref = await NextReferenceBff.create({ settings })
      const { sid: victimSid, record: victim } = await victimSession(ref)
      const callsBefore = ref.hub.exchangeCalls
      const attackerCode = ref.hub.issueCode(null)
      const response = await ref.send('GET', `/auth/callback?code=${attackerCode}&next=/app/runs`, {}, { [SESSION_COOKIE]: victimSid })
      expect(response.status).toBe(303)
      expect(response.headers.get('location')).toBe('/auth/login?next=%2Fapp%2Fruns')
      expect(ref.hub.exchangeCalls).toBe(callsBefore)
      expect(cookiesOf(response)[SESSION_COOKIE]).toBeUndefined()
      expect(cookiesOf(response)[ACCESS_COOKIE]).toBeUndefined()
      expect(await ref.rt.vault.getSession(digest(victimSid))).toEqual(victim)
      expect(ref.hub.logouts).toEqual([])
      expect(ref.hub.codes.has(attackerCode)).toBe(true) // discarded, never redeemed
    }
    const ref = await NextReferenceBff.create()
    const sanitized = await ref.send('GET', `/auth/callback?code=${ref.hub.issueCode(null)}&next=//evil.com`)
    expect(sanitized.headers.get('location')).toBe('/auth/login?next=%2F')
    expect(ref.hub.exchangeCalls).toBe(0)
  })

  it('[SEC B-14] PKCE downgrade: a code minted without a challenge is refused with the victim verifier', async () => {
    const ref = await NextReferenceBff.create()
    const { sid: victimSid, record: victim } = await victimSession(ref)
    const { state } = await startLogin(ref)
    const response = await ref.send('GET', `/auth/callback?code=${ref.hub.issueCode(null)}`, {}, { [SESSION_COOKIE]: victimSid, [STATE_COOKIE]: state })
    expect(response.status).toBe(401)
    expect(ref.hub.lastVerifier).not.toBeNull()
    expect(cookiesOf(response)[SESSION_COOKIE]).toBeUndefined()
    expect(await ref.rt.vault.getSession(digest(victimSid))).toEqual(victim)
    expect(ref.hub.logouts).toEqual([])
  })

  it('[SEC B-14] an attacker code bound to the attacker challenge is refused with the victim state', async () => {
    const ref = await NextReferenceBff.create()
    const { sid: victimSid, record: victim } = await victimSession(ref)
    const { state, challenge: victimChallenge } = await startLogin(ref)
    const attackerVerifier = randomBytes(48).toString('base64url')
    const attackerChallenge = createHash('sha256').update(attackerVerifier).digest('base64url')
    expect(attackerChallenge).not.toBe(victimChallenge)
    const response = await ref.send('GET', `/auth/callback?code=${ref.hub.issueCode(attackerChallenge)}`, {}, { [SESSION_COOKIE]: victimSid, [STATE_COOKIE]: state })
    expect(response.status).toBe(401)
    expect(ref.hub.lastVerifier).not.toBeNull()
    expect(ref.hub.lastVerifier).not.toBe(attackerVerifier)
    expect(cookiesOf(response)[SESSION_COOKIE]).toBeUndefined()
    expect(cookiesOf(response)[ACCESS_COOKIE]).toBeUndefined()
    expect(await ref.rt.vault.getSession(digest(victimSid))).toEqual(victim)
    expect(ref.hub.logouts).toEqual([])
    // single-use state: a replay with a fresh code is refused
    const replay = await ref.send('GET', `/auth/callback?code=${ref.hub.issueCode(victimChallenge)}`, {}, { [STATE_COOKIE]: state })
    expect(replay.status).toBe(400)
  })

  it('refused exchange, bad code and unverifiable access create no session', async () => {
    const ref = await NextReferenceBff.create()
    const refused = await ref.send('GET', '/auth/callback?code=unknown', {}, { [STATE_COOKIE]: (await startLogin(ref)).state })
    expect(refused.status).toBe(401)
    expect(cookiesOf(refused)[SESSION_COOKIE]).toBeUndefined()
    expect((await ref.send('GET', '/auth/callback')).status).toBe(400)
    expect((await ref.send('GET', `/auth/callback?code=${'c'.repeat(257)}`)).status).toBe(400)
    ref.hub.exchange = async () => await ref.hub.newPair({ aud: 'another_leaf' })
    const unverified = await ref.send('GET', '/auth/callback?code=x', {}, { [STATE_COOKIE]: (await startLogin(ref)).state })
    expect(unverified.status).toBe(502)
    expect(cookiesOf(unverified)[SESSION_COOKIE]).toBeUndefined()
    expect(ref.hub.logouts).toHaveLength(1)
    expect(ref.store.keys()).toEqual([])
  })
})
