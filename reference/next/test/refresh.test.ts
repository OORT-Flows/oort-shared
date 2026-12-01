// Refresh API and middleware (D30, D54, D72, D82, D84, D92, D98, D102).
import { describe, expect, it } from 'vitest'

import { LOCK_TTL_MS, LOSER_POLL_MS } from '@/lib/bff/constants'
import { digest, lockKey } from '@/lib/bff/vault'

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
    ref.hub.outcome = 'refresh_superseded'
    ref.hub.beforeRefresh = async () => {
      setImmediate(() => { void ref.rotateConcurrently(sid) }) // the race winner writes during the poll
    }
    const response = await post(ref, sid)
    expect(response.status).toBe(200)
    expect(setCookies(response).map((c) => c.name)).toEqual([ACCESS_COOKIE])
    expect(await ref.storeHas(sid)).toBe(true)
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
    let release: () => void = () => undefined
    const gate = new Promise<void>((resolve) => { release = resolve })
    ref.hub.beforeRefresh = async () => { await gate }
    ref.rt.sleep = async (ms) => {
      ref.clock.advance(ms / 1000)
      await new Promise((resolve) => setTimeout(resolve, ms / 10))
    }
    const first = post(ref, sid)
    await new Promise((resolve) => setTimeout(resolve, 5))
    const second = post(ref, sid)
    await new Promise((resolve) => setTimeout(resolve, 5))
    release()
    const responses = await Promise.all([first, second])
    expect(responses.map((r) => r.status)).toEqual([200, 200])
    expect(ref.hub.refreshCalls).toBe(1)
    const values = new Set(responses.map((r) => r.headers.getSetCookie()[0]?.split(';')[0]))
    expect(values.size).toBe(1)
    expect(await ref.store.get(lockKey(digest(sid)))).toBeNull()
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
