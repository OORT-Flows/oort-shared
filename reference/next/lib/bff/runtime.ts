// Wiring of the Node side of the BFF: store, Hub client, verifier, clock.
// Built lazily from the environment at the first request (never at build time).

import { nowSeconds } from './clock'
import { FetchHubClient, type HubClient } from './hub'
import { settingsFromEnv, type BffSettings } from './settings'
import { MemoryStore, RedisStore, type RedisLike, type Store } from './store'
import { Sealer, Vault } from './vault'
import { JwksKeySet, type KeySource } from '../verifier/jwks'
import { TokenVerificationError, verifyAccessToken, type VerifiedToken } from '../verifier/verify'

export interface BffRuntime {
  settings: BffSettings
  vault: Vault
  hub: HubClient
  verify: (token: string) => Promise<VerifiedToken | null>
  now: () => number
  sleep: (ms: number) => Promise<void>
}

export function createRuntime (options: {
  settings: BffSettings
  store: Store
  hub: HubClient
  keys: KeySource
  now?: () => number
  sleep?: (ms: number) => Promise<void>
}): BffRuntime {
  const now = options.now ?? nowSeconds
  const { settings } = options
  const config = {
    issuer: settings.hubIssuer,
    audience: settings.productSlug,
    hsSecret: settings.hsSecret,
    hsAcceptUntil: settings.hsAcceptUntil,
  }
  return {
    settings,
    vault: new Vault(options.store, new Sealer(settings.sealingKey), now),
    hub: options.hub,
    now,
    sleep: options.sleep ?? (async (ms) => await new Promise((resolve) => setTimeout(resolve, ms))),
    verify: async (token) => {
      try {
        return await verifyAccessToken(token, { config, keys: options.keys, now: now() })
      } catch (err) {
        if (!(err instanceof TokenVerificationError)) throw err
        // Metric source for the F1 cohort gate (D141): reason only, no token, no PII.
        console.warn(JSON.stringify({ event: 'oort_shared.token_verification_failed', oort_reason: err.reason }))
        return null
      }
    },
  }
}

async function buildStore (settings: BffSettings): Promise<Store> {
  if (settings.redisUrl !== null) {
    const { default: Redis } = await import('ioredis')
    return new RedisStore(new Redis(settings.redisUrl) as unknown as RedisLike)
  }
  return new MemoryStore({ singleInstanceDeclared: settings.singleInstanceDeclared, clock: nowSeconds })
}

async function buildFromEnv (): Promise<BffRuntime> {
  const settings = settingsFromEnv(process.env)
  return createRuntime({
    settings,
    store: await buildStore(settings),
    hub: new FetchHubClient(settings.hubApiUrl, settings.serviceToken),
    keys: new JwksKeySet(`${settings.hubIssuer}/.well-known/jwks.json`),
  })
}

let current: Promise<BffRuntime> | null = null

export async function getRuntime (): Promise<BffRuntime> {
  current ??= buildFromEnv().catch((err: unknown) => {
    current = null
    throw err
  })
  return await current
}

export function setRuntimeForTests (runtime: BffRuntime | null): void {
  current = runtime === null ? null : Promise.resolve(runtime)
}
