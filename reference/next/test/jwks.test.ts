// JWKS cache of the TS verifier (D15, D37): TTL clamp, 30 s refetch limit,
// stale-if-error ≤ 15 min for a known kid, unknown kid never accepted.
import { describe, expect, it } from 'vitest'

import { JwksKeySet, KeyLookupError, pinnedJwksFetcher, type JwksFetchResult } from '@/lib/verifier/jwks'

import { FakeClock, FakeHub } from './fakeHub'

async function setup (): Promise<{ clock: FakeClock, hub: FakeHub, calls: () => number, fail: (v: boolean) => void, set: JwksKeySet }> {
  const clock = new FakeClock()
  const hub = await FakeHub.create(clock)
  let n = 0
  let failing = false
  const fetcher = async (): Promise<JwksFetchResult> => {
    n++
    if (failing) throw new Error('down')
    return { document: { keys: [hub.jwk] }, maxAge: 3600 }
  }
  return { clock, hub, calls: () => n, fail: (v) => { failing = v }, set: new JwksKeySet('https://hub.example.invalid/.well-known/jwks.json', fetcher, clock.read) }
}

describe('JwksKeySet', () => {
  it('caches for max-age clamped to 300 s', async () => {
    const { clock, hub, calls, set } = await setup()
    await set.lookup(String(hub.jwk.kid))
    clock.advance(299)
    await set.lookup(String(hub.jwk.kid))
    expect(calls()).toBe(1)
    clock.advance(2)
    await set.lookup(String(hub.jwk.kid))
    expect(calls()).toBe(2)
  })

  it('unknown kid: refetch at most every 30 s, never accepted', async () => {
    const { clock, hub, calls, set } = await setup()
    await set.lookup(String(hub.jwk.kid))
    await expect(set.lookup('unknownkid')).rejects.toBeInstanceOf(KeyLookupError)
    await expect(set.lookup('unknownkid')).rejects.toMatchObject({ reason: 'unknown_kid' })
    expect(calls()).toBe(1)
    clock.advance(30)
    await expect(set.lookup('unknownkid')).rejects.toMatchObject({ reason: 'unknown_kid' })
    expect(calls()).toBe(2)
  })

  it('JWKS down: known kid for ≤ 15 min after the last good fetch, then unavailable', async () => {
    const { clock, hub, fail, set } = await setup()
    await set.lookup(String(hub.jwk.kid))
    fail(true)
    clock.advance(600)
    expect(await set.lookup(String(hub.jwk.kid))).toBeDefined()
    await expect(set.lookup('otherkid')).rejects.toMatchObject({ reason: 'jwks_unavailable' })
    clock.advance(301)
    await expect(set.lookup(String(hub.jwk.kid))).rejects.toMatchObject({ reason: 'jwks_unavailable' })
  })

  it('pinned fetcher: no redirects, size cap, no content-encoding, max-age parsed', async () => {
    let init: RequestInit | undefined
    const ok = pinnedJwksFetcher(async (_u, i) => { init = i; return new Response('{"keys":[]}', { headers: { 'cache-control': 'public, max-age=120' } }) })
    expect((await ok('https://hub.example.invalid/.well-known/jwks.json')).maxAge).toBe(120)
    expect(init?.redirect).toBe('error')
    const big = pinnedJwksFetcher(async () => new Response('x'.repeat(70_000)))
    await expect(big('u')).rejects.toThrow('too large')
    const gz = pinnedJwksFetcher(async () => new Response('{}', { headers: { 'content-encoding': 'gzip' } }))
    await expect(gz('u')).rejects.toThrow('content-encoded')
    const moved = pinnedJwksFetcher(async () => new Response(null, { status: 302 }))
    await expect(moved('u')).rejects.toThrow('302')
  })
})
