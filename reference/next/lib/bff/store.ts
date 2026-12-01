// Server-side store of the BFF (D72, D83, D84). Node runtime only.
//
// get / set(ttl) / del / take (atomic get-and-delete) / acquireLock (SET NX PX
// with a random owner) / releaseLock (compare-and-delete). MemoryStore exists
// only when the deploy declared 1 process and 1 replica (D83); a serverless
// deploy (Vercel) is never that: use Redis.

export interface Store {
  get: (key: string) => Promise<string | null>
  set: (key: string, value: string, ttlMs: number) => Promise<void>
  del: (...keys: string[]) => Promise<void>
  take: (key: string) => Promise<string | null>
  acquireLock: (key: string, owner: string, ttlMs: number) => Promise<boolean>
  releaseLock: (key: string, owner: string) => Promise<boolean>
}

/** Compare-and-delete: only the lock's owner releases it (D84). */
export const RELEASE_LOCK_LUA = `
if redis.call('get', KEYS[1]) == ARGV[1] then
  return redis.call('del', KEYS[1])
end
return 0
`

export class MemoryStore implements Store {
  private readonly data = new Map<string, { value: string, expiresAt: number }>()

  constructor (options: { singleInstanceDeclared: boolean, clock: () => number }) {
    if (!options.singleInstanceDeclared) {
      throw new Error('MemoryStore needs 1 process and 1 replica declared (D83)')
    }
    this.clock = options.clock
  }

  private readonly clock: () => number

  private live (key: string): string | null {
    const item = this.data.get(key)
    if (item === undefined) return null
    if (this.clock() >= item.expiresAt) {
      this.data.delete(key)
      return null
    }
    return item.value
  }

  keys (): string[] {
    for (const key of [...this.data.keys()]) this.live(key)
    return [...this.data.keys()]
  }

  async get (key: string): Promise<string | null> {
    return this.live(key)
  }

  async set (key: string, value: string, ttlMs: number): Promise<void> {
    if (ttlMs <= 0) {
      this.data.delete(key)
      return
    }
    this.data.set(key, { value, expiresAt: this.clock() + ttlMs / 1000 })
  }

  async del (...keys: string[]): Promise<void> {
    for (const key of keys) this.data.delete(key)
  }

  async take (key: string): Promise<string | null> {
    const value = this.live(key)
    this.data.delete(key)
    return value
  }

  async acquireLock (key: string, owner: string, ttlMs: number): Promise<boolean> {
    if (this.live(key) !== null) return false
    this.data.set(key, { value: owner, expiresAt: this.clock() + ttlMs / 1000 })
    return true
  }

  async releaseLock (key: string, owner: string): Promise<boolean> {
    if (this.live(key) !== owner) return false
    this.data.delete(key)
    return true
  }
}

/** The subset of an ioredis client the store uses. */
export interface RedisLike {
  get: (key: string) => Promise<string | null>
  set: (key: string, value: string, px: 'PX', ttlMs: number, nx?: 'NX') => Promise<'OK' | null>
  del: (...keys: string[]) => Promise<number>
  getdel: (key: string) => Promise<string | null>
  eval: (script: string, numKeys: number, ...args: string[]) => Promise<unknown>
}

export class RedisStore implements Store {
  constructor (private readonly redis: RedisLike) {}

  async get (key: string): Promise<string | null> {
    return await this.redis.get(key)
  }

  async set (key: string, value: string, ttlMs: number): Promise<void> {
    if (ttlMs <= 0) {
      await this.redis.del(key)
      return
    }
    await this.redis.set(key, value, 'PX', Math.ceil(ttlMs))
  }

  async del (...keys: string[]): Promise<void> {
    if (keys.length > 0) await this.redis.del(...keys)
  }

  async take (key: string): Promise<string | null> {
    return await this.redis.getdel(key)
  }

  async acquireLock (key: string, owner: string, ttlMs: number): Promise<boolean> {
    return (await this.redis.set(key, owner, 'PX', ttlMs, 'NX')) === 'OK'
  }

  async releaseLock (key: string, owner: string): Promise<boolean> {
    return Number(await this.redis.eval(RELEASE_LOCK_LUA, 1, key, owner)) === 1
  }
}
