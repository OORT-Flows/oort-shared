// Refresh API and middleware (D30, D54, D72, D82, D84, D92, D98, D102).
import { describe, expect, it } from 'vitest'

import { accessCookieValue } from '@/lib/bff/accessCookie'
import { LOCK_TTL_MS, LOSER_POLL_MS } from '@/lib/bff/constants'
import { storePair } from '@/lib/bff/handlers'
import { digest, lockKey, type AccessRecord } from '@/lib/bff/vault'

import { ACCESS_COOKIE, NextReferenceBff, OWN_ORIGIN, SESSION_COOKIE } from './adapter'
import { parseSetCookie } from './harness'

const SAME = { Origin: OWN_ORIGIN }

async function expired (ref: NextReferenceBff): Promise<string> {
  const sid = ref.sessionValue(await ref.loginRaw(null))
  if (sid === null) throw new Error('no sid')
  ref.clock.advance(900 + 61)
  return sid
}

const post = async (ref: NextReferenceBff, sid: string, headers: Record<string, string> = SAME) =>
  await ref.send('POST', '/api/auth/refresh', headers, { [SESSION_COOKIE]: sid })

const setCookies = (r: Response) => r.headers.getSetCookie().map(parseSetCookie)

describe('refresh API', () => {
  it('happy path: one Hub call, new access cookie, generation bumped', async () => {
    const ref = await NextReferenceBff.create()
    const sid = await expired(ref)
    const response = await post(ref, sid)
    expect(response.status).toBe(200)
    expect(await response.json()).toEqual({ expires_in: 900 })
    expect(response.headers.get('cache-control')).toContain('no-store')
    expect(setCookies(response).map((c) => c.name)).toEqual([ACCESS_COOKIE])
    expect(ref.hub.refreshCalls).toBe(1)
    expect((await ref.rt.vault.getSession(digest(sid)))?.generation).toBe(2)
  })

  it('a usable access in the store is served without calling the Hub', async () => {
    const ref = await NextReferenceBff.create()
    const sid = ref.sessionValue(await ref.loginRaw(null)) ?? ''
    expect((await post(ref, sid)).status).toBe(200)
    expect(ref.hub.refreshCalls).toBe(0)
  })

  it.each(['GET', 'PUT', 'DELETE'])('[SEC D98] %s → 405 with Allow: POST', async (method) => {
    const ref = await NextReferenceBff.create()
    const sid = await expired(ref)
    const response = await ref.send(method, '/api/auth/refresh', SAME, { [SESSION_COOKIE]: sid })
    expect(response.status).toBe(405)
    expect(response.headers.get('allow')).toBe('POST')
    expect(ref.hub.refreshCalls).toBe(0)
  })

  it.each<Record<string, string>>([{}, { Origin: 'null' }, { Origin: 'https://evil.example' }, { Origin: 'http://leaf.example.invalid' }])(
    '[SEC D102] POST with %j → 403', async (headers: Record<string, string>) => {
      const ref = await NextReferenceBff.create()
      const sid = await expired(ref)
      expect((await post(ref, sid, headers)).status).toBe(403)
      expect(ref.hub.refreshCalls).toBe(0)
    })

  it('no session cookie → 401 without a Hub call', async () => {
    const ref = await NextReferenceBff.create()
    expect((await ref.send('POST', '/api/auth/refresh', SAME)).status).toBe(401)
    expect(ref.hub.refreshCalls).toBe(0)
  })

  it('[SEC D30] Hub refusal → 401, store purged, cookies cleared', async () => {
    const ref = await NextReferenceBff.create()
    const sid = await expired(ref)
    ref.hub.outcome = 'invalid_grant'
    const response = await post(ref, sid)
    expect(response.status).toBe(401)
    expect(setCookies(response).every((c) => c.attributes['max-age'] === '0')).toBe(true)
    expect(ref.store.keys()).toEqual([])
  })

  it('Hub unavailable → 503 Retry-After, session kept', async () => {
    const ref = await NextReferenceBff.create()
    const sid = await expired(ref)
    ref.hub.outcome = 'unavailable'
    const response = await post(ref, sid)
    expect(response.status).toBe(503)
    expect(response.headers.get('retry-after')).toBe('1')
    expect(setCookies(response)).toEqual([])
    expect(await ref.storeHas(sid)).toBe(true)
  })

  it('[SEC D54] refresh_superseded → re-read the store and serve the winner', async () => {
    const ref = await NextReferenceBff.create()
    const sid = await expired(ref)
    const h = digest(sid)
    ref.hub.outcome = 'refresh_superseded'
    const winner: AccessRecord[] = []
    // The loser already re-read the store once and found nothing. The request that
    // won the rotation writes now, inside the loser's poll interval, so the next
    // re-read must find it. Awaited, not raced against a fixed number of yields:
    // the winner's verify (a JWKS refetch after the clock jump) has no bounded duration.
    ref.rt.sleep = async (ms) => {
      ref.clock.advance(ms / 1000)
      if (winner.length > 0) return
      const record = await ref.rt.vault.getSession(h)
      if (record === null) throw new Error('no session to rotate')
      const stored = await storePair(ref.rt, h, await ref.hub.newPair(), record.generation + 1)
      if (stored === null) throw new Error('the winner access did not verify')
      winner.push(stored)
    }
    const response = await post(ref, sid)
    expect(winner).toHaveLength(1) // the loser polled, and the winner wrote during that poll
    expect(response.status).toBe(200)
    const cookies = setCookies(response)
    expect(cookies.map((c) => c.name)).toEqual([ACCESS_COOKIE]) // never a logout
    expect(cookies[0]?.value).toBe(accessCookieValue(winner[0]!.exp, winner[0]!.handle)) // the winner's access
    expect(ref.hub.refreshCalls).toBe(1)
    expect((await ref.rt.vault.getSession(h))?.generation).toBe(2) // the winner's rotation kept
  })

  it('[SEC D54] refresh_superseded with nothing to read → 503, never a logout (≤ ~2 s)', async () => {
    const ref = await NextReferenceBff.create()
    const sid = await expired(ref)
    ref.hub.outcome = 'refresh_superseded'
    const start = ref.clock.now
    const response = await post(ref, sid)
    expect(response.status).toBe(503)
    expect(setCookies(response)).toEqual([])
    expect(await ref.storeHas(sid)).toBe(true)
    const waited = ref.clock.now - start
    expect(waited).toBeGreaterThanOrEqual(LOSER_POLL_MS / 1000)
    expect(waited).toBeLessThanOrEqual(LOSER_POLL_MS / 1000 + 0.5)
  })

  it('[D72] two concurrent refreshes of one session → one Hub call; the loser reads the store', async () => {
    const ref = await NextReferenceBff.create()
    const sid = await expired(ref)
    const signal = (): { promise: Promise<void>, fire: () => void } => {
      let fire: () => void = () => undefined
      const promise = new Promise<void>((resolve) => { fire = resolve })
      return { promise, fire }
    }
    const winnerInHub = signal() // the first request holds the lock, inside the Hub call
    const loserPolling = signal() // the second request lost the lock and is polling
    const releaseHub = signal()
    ref.hub.beforeRefresh = async () => {
      winnerInHub.fire()
      await releaseHub.promise
    }
    let first: Promise<Response> | null = null
    // The loser's 2 s budget runs in fake time; it waits on the winner's completion
    // instead of a real-time sleep, so scheduling never decides the outcome.
    ref.rt.sleep = async (ms) => {
      ref.clock.advance(ms / 1000)
      loserPolling.fire()
      await first
    }
    first = post(ref, sid)
    await winnerInHub.promise
    const second = post(ref, sid)
    await loserPolling.promise
    releaseHub.fire()
    const responses = await Promise.all([first, second])
    expect(responses.map((r) => r.status)).toEqual([200, 200])
    expect(ref.hub.refreshCalls).toBe(1)
    const values = new Set(responses.map((r) => r.headers.getSetCookie()[0]?.split(';')[0]))
    expect(values.size).toBe(1) // the loser read the winner's access from the store
    expect(await ref.store.get(lockKey(digest(sid)))).toBeNull() // lock released
  })

  it('[D84] lock with owner: compare-and-delete, 8 s TTL', async () => {
    const ref = await NextReferenceBff.create()
    expect(await ref.store.acquireLock('L', 'a', LOCK_TTL_MS)).toBe(true)
    expect(await ref.store.acquireLock('L', 'b', LOCK_TTL_MS)).toBe(false)
    expect(await ref.store.releaseLock('L', 'b')).toBe(false)
    ref.clock.advance(LOCK_TTL_MS / 1000)
    expect(await ref.store.acquireLock('L', 'b', LOCK_TTL_MS)).toBe(true)
    expect(await ref.store.releaseLock('L', 'a')).toBe(false)
    expect(await ref.store.releaseLock('L', 'b')).toBe(true)
  })

  it('a lock held by another instance makes this request a loser (no Hub call, no logout)', async () => {
    const ref = await NextReferenceBff.create()
    const sid = await expired(ref)
    await ref.store.acquireLock(lockKey(digest(sid)), 'other', LOCK_TTL_MS)
    expect((await post(ref, sid)).status).toBe(503)
    expect(ref.hub.refreshCalls).toBe(0)
    expect(await ref.storeHas(sid)).toBe(true)
  })

  it('an unverifiable refreshed access keeps the rotated refresh (502)', async () => {
    const ref = await NextReferenceBff.create()
    const sid = await expired(ref)
    ref.hub.refresh = async () => { ref.hub.refreshCalls += 1; return await ref.hub.newPair({ iss: 'https://other.example.invalid' }) }
    expect((await post(ref, sid)).status).toBe(502)
    expect((await ref.rt.vault.getSession(digest(sid)))?.generation).toBe(2)
  })
})

describe('middleware (D82, D92)', () => {
  it('navigation → 303 to the refresh page with next, no Hub call', async () => {
    const ref = await NextReferenceBff.create()
    const sid = await expired(ref)
    const response = await ref.send('GET', '/app/runs?tab=1', { 'Sec-Fetch-Mode': 'navigate' }, { [SESSION_COOKIE]: sid })
    expect(response.status).toBe(303)
    expect(response.headers.get('location')).toBe(`${OWN_ORIGIN}/auth/refreshing?next=%2Fapp%2Fruns%3Ftab%3D1`)
    expect(ref.hub.refreshCalls).toBe(0)
  })

  it.each<Record<string, string>>([
    { RSC: '1', 'Sec-Fetch-Mode': 'cors' },
    { 'Next-Router-Prefetch': '1', RSC: '1' },
    { Purpose: 'prefetch', 'Sec-Fetch-Mode': 'navigate' },
    { 'Sec-Fetch-Mode': 'cors', Accept: 'application/json' },
  ])('RSC/fetch/prefetch %j → 401 access_expired', async (headers: Record<string, string>) => {
    const ref = await NextReferenceBff.create()
    const sid = await expired(ref)
    const response = await ref.send('GET', '/app', headers, { [SESSION_COOKIE]: sid })
    expect(response.status).toBe(401)
    expect(await response.json()).toEqual({ code: 'access_expired' })
    expect(ref.hub.refreshCalls).toBe(0)
  })

  it('uses the 60 s leeway', async () => {
    const ref = await NextReferenceBff.create()
    const jar = await ref.jarFrom(await ref.loginRaw(null))
    ref.clock.advance(900 - 61)
    expect((await ref.send('GET', '/app', { 'Sec-Fetch-Mode': 'navigate' }, jar)).status).toBe(200)
    ref.clock.advance(2)
    expect((await ref.send('GET', '/app', { 'Sec-Fetch-Mode': 'navigate' }, jar)).status).toBe(303)
  })

  it('no session: navigation → login, fetch → 401', async () => {
    const ref = await NextReferenceBff.create()
    const nav = await ref.send('GET', '/app', { 'Sec-Fetch-Mode': 'navigate' })
    expect(nav.status).toBe(303)
    expect(nav.headers.get('location')).toBe(`${OWN_ORIGIN}/auth/login?next=%2Fapp`)
    expect((await ref.send('GET', '/api/me', { 'Sec-Fetch-Mode': 'cors' })).status).toBe(401)
  })
})

describe('end to end in-process (AC happy path)', () => {
  it('login → callback → expired navigation from a cross-site link → refresh page → destination, no login', async () => {
    const ref = await NextReferenceBff.create()
    const sid = await expired(ref)
    const trace = await ref.navigate('/app/runs', { headers: { 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Site': 'cross-site' }, sid, acceptCookies: true })
    expect(trace.endedOnLogin).toBe(false)
    expect(trace.hops).toEqual(['/app/runs', `${OWN_ORIGIN}/auth/refreshing?next=%2Fapp%2Fruns`, '/app/runs'])
    expect(ref.hub.refreshCalls).toBe(1)
  })

  it('[SEC D102] refresh 200 with the cookie blocked → login after exactly one attempt', async () => {
    const ref = await NextReferenceBff.create()
    const sid = await expired(ref)
    const trace = await ref.navigate('/app', { headers: { 'Sec-Fetch-Mode': 'navigate' }, sid, acceptCookies: false })
    expect(trace.endedOnLogin).toBe(true)
    expect(trace.hops.at(-1)).toBe('/auth/login?next=%2Fapp')
    expect(ref.hub.refreshCalls).toBe(1)
  })

  it('/api/me verifies in the BFF backend and returns no PII; a forged handle is refused', async () => {
    const ref = await NextReferenceBff.create()
    const jar = await ref.jarFrom(await ref.loginRaw(null))
    const me = await ref.send('GET', '/api/me', { 'Sec-Fetch-Mode': 'cors' }, jar)
    expect(me.status).toBe(200)
    expect(Object.keys(await me.json() as object).sort()).toEqual(['product_access', 'roles', 'tenant_id'])
    const forged = { ...jar, [ACCESS_COOKIE]: `${(jar[ACCESS_COOKIE] ?? '').split('.')[0]}.wrong` }
    expect((await ref.send('GET', '/api/me', { 'Sec-Fetch-Mode': 'cors' }, forged)).status).toBe(401)
  })

  it('logout: same-origin only; purges and ends the Hub session', async () => {
    const ref = await NextReferenceBff.create()
    const sid = ref.sessionValue(await ref.loginRaw(null)) ?? ''
    const record = await ref.rt.vault.getSession(digest(sid))
    expect((await ref.send('POST', '/api/auth/logout', {}, { [SESSION_COOKIE]: sid })).status).toBe(403)
    const out = await ref.send('POST', '/api/auth/logout', SAME, { [SESSION_COOKIE]: sid })
    expect(out.status).toBe(200)
    expect(await ref.storeHas(sid)).toBe(false)
    expect(ref.hub.logouts).toEqual([record?.refreshToken])
  })
})
