// Store contract on memory and Redis (D72, D83, D84) and the vault's records (D30, D85).
import { describe, expect, it } from 'vitest'

import { MemoryStore, RELEASE_LOCK_LUA, RedisStore, type RedisLike, type Store } from '@/lib/bff/store'
import { Sealer, Vault, accessKey, digest, sessionKey } from '@/lib/bff/vault'

import { NextReferenceBff } from './adapter'
import { FakeClock } from './fakeHub'

/** Enough of Redis for the store: PX TTLs, NX, GETDEL and our compare-and-delete script. */
class FakeRedis implements RedisLike {
  readonly data = new Map<string, { value: string, expiresAt: number }>()
  constructor (private readonly clock: FakeClock) {}
  private live (key: string): string | null {
    const item = this.data.get(key)
    if (item === undefined) return null
    if (this.clock.now * 1000 >= item.expiresAt) { this.data.delete(key); return null }
    return item.value
  }

  pttl (key: string): number { const item = this.data.get(key); return item === undefined ? -2 : item.expiresAt - this.clock.now * 1000 }
  async get (key: string): Promise<string | null> { return this.live(key) }
  async set (key: string, value: string, _px: 'PX', ttlMs: number, nx?: 'NX'): Promise<'OK' | null> {
    if (nx === 'NX' && this.live(key) !== null) return null
    this.data.set(key, { value, expiresAt: this.clock.now * 1000 + ttlMs })
    return 'OK'
  }

  async del (...keys: string[]): Promise<number> { let n = 0; for (const k of keys) if (this.data.delete(k)) n++; return n }
  async getdel (key: string): Promise<string | null> { const v = this.live(key); this.data.delete(key); return v }
  async eval (script: string, _n: number, key: string, owner: string): Promise<unknown> {
    if (script !== RELEASE_LOCK_LUA) throw new Error('unexpected script')
    if (this.live(key) !== owner) return 0
    this.data.delete(key)
    return 1
  }
}

describe('store', () => {
  it('[SEC D83] MemoryStore needs a declared single instance', () => {
    expect(() => new MemoryStore({ singleInstanceDeclared: false, clock: () => 0 })).toThrow('1 process and 1 replica')
  })

  const stores: Array<[string, () => { store: Store, clock: FakeClock }]> = [
    ['memory', () => { const clock = new FakeClock(); return { clock, store: new MemoryStore({ singleInstanceDeclared: true, clock: clock.read }) } }],
    ['redis', () => { const clock = new FakeClock(); return { clock, store: new RedisStore(new FakeRedis(clock)) } }],
  ]

  it.each(stores)('%s: set/get/del/take, TTL', async (_name, make) => {
    const { store, clock } = make()
    await store.set('k', 'v', 10_000)
    expect(await store.get('k')).toBe('v')
    expect(await store.take('k')).toBe('v')
    expect(await store.take('k')).toBeNull()
    await store.set('a', '1', 1000)
    clock.advance(1)
    expect(await store.get('a')).toBeNull()
    await store.set('b', '1', 1000)
    await store.del('b', 'missing')
    expect(await store.get('b')).toBeNull()
  })

  it.each(stores)('%s: lock with owner and compare-and-delete', async (_name, make) => {
    const { store } = make()
    expect(await store.acquireLock('L', 'me', 8000)).toBe(true)
    expect(await store.acquireLock('L', 'you', 8000)).toBe(false)
    expect(await store.releaseLock('L', 'you')).toBe(false)
    expect(await store.get('L')).toBe('me')
    expect(await store.releaseLock('L', 'me')).toBe(true)
  })

  it('redis: TTLs are passed as PX', async () => {
    const clock = new FakeClock()
    const redis = new FakeRedis(clock)
    const store = new RedisStore(redis)
    await store.acquireLock('L', 'me', 8000)
    expect(redis.pttl('L')).toBe(8000)
    await store.set('k', 'v', 0)
    expect(await redis.get('k')).toBeNull()
  })
})

describe('vault (D30, D85)', () => {
  it('[SEC D30] session record: sealed, no claims, bound to its key', async () => {
    const clock = new FakeClock()
    const store = new MemoryStore({ singleInstanceDeclared: true, clock: clock.read })
    const vault = new Vault(store, new Sealer(Buffer.alloc(32, 1)), clock.read)
    const h = digest('sid')
    await vault.saveSession(h, { refreshToken: 'rt-secret', generation: 1 })
    const raw = await store.get(sessionKey(h))
    expect(raw).not.toContain('rt-secret')
    expect(await vault.getSession(h)).toEqual({ refreshToken: 'rt-secret', generation: 1 })
    await store.set(sessionKey(digest('other')), raw ?? '', 10_000)
    expect(await vault.getSession(digest('other'))).toBeNull()
  })

  it('[SEC D30] the access lives only until exp; the leeway applies', async () => {
    const clock = new FakeClock()
    const store = new MemoryStore({ singleInstanceDeclared: true, clock: clock.read })
    const vault = new Vault(store, new Sealer(Buffer.alloc(32, 1)), clock.read)
    expect(await vault.putAccess('h', 'a.b.c', clock.now + 120)).not.toBeNull()
    expect(await store.get(accessKey('h'))).not.toContain('a.b.c')
    clock.advance(61)
    expect(await vault.getAccess('h')).toBeNull()
    expect(await vault.getAccess('h', false)).not.toBeNull()
    clock.advance(60)
    expect(await store.get(accessKey('h'))).toBeNull()
    expect(await vault.putAccess('h', 'x', clock.now - 1)).toBeNull()
  })

  it('[SEC D30] on the reference: claims while alive, none after exp, refresh kept', async () => {
    const ref = await NextReferenceBff.create()
    const sid = ref.sessionValue(await ref.loginRaw(null)) ?? ''
    expect(await ref.storeClaims(sid)).not.toBeNull()
    ref.clock.advance(901)
    expect(await ref.storeClaims(sid)).toBeNull()
    expect(await ref.storeHas(sid)).toBe(true)
  })
})
