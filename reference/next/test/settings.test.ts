// Boot-time configuration rules (D34, D83).
import { describe, expect, it } from 'vitest'

import { ConfigError, settingsFromEnv, type BffSettings } from '@/lib/bff/settings'

import { makeSettings } from './adapter'

const ENV: Record<string, string> = {
  BFF_OWN_ORIGIN: 'https://leaf.example.invalid',
  HUB_API_URL: 'https://hub.example.invalid/api/v1',
  HUB_TOKEN_ISSUER: 'https://hub.example.invalid',
  HUB_LAUNCH_URL: 'https://hub.example.invalid/launch/oort_flows',
  OORT_PRODUCT_SLUG: 'oort_flows',
  BFF_SEALING_KEY: Buffer.alloc(32, 3).toString('base64url'),
  OORT_TOKEN_CLIENT: 'ost_abc',
  BFF_REDIS_URL: 'redis://cache.internal:6379/0',
}

describe('settings', () => {
  it('reads the env (Redis store)', () => {
    const s = settingsFromEnv(ENV)
    expect(s.clientType).toBe('confidential')
    expect(s.redisUrl).toBe('redis://cache.internal:6379/0')
    expect(s.hsAcceptUntil).toBeNull()
  })

  it('memory store only when 1 instance is declared (D83)', () => {
    const { BFF_REDIS_URL: _drop, ...env } = ENV
    expect(() => settingsFromEnv(env)).toThrow(/BFF_SINGLE_INSTANCE/)
    expect(settingsFromEnv({ ...env, BFF_SINGLE_INSTANCE: '1' }).singleInstanceDeclared).toBe(true)
  })

  it('hs_accept_until is parsed as UTC when no offset is given', () => {
    expect(settingsFromEnv({ ...ENV, OORT_HS_ACCEPT_UNTIL: '2027-01-10T12:00:00' }).hsAcceptUntil).toBe(Date.UTC(2027, 0, 10, 12) / 1000)
    expect(() => settingsFromEnv({ ...ENV, OORT_HS_ACCEPT_UNTIL: 'soon' })).toThrow(ConfigError)
  })

  it.each<[Partial<BffSettings>, RegExp]>([
    [{ serviceToken: null }, /token_client/],
    [{ serviceToken: 'nope' }, /token_client/],
    [{ clientType: 'public' }, /public client/],
    [{ sealingKey: Buffer.alloc(8) }, /32 bytes/],
    [{ ownOrigin: 'http://leaf.example.invalid' }, /https/],
    [{ ownOrigin: 'https://leaf.example.invalid/x' }, /bare origin/],
    [{ singleInstanceDeclared: false }, /BFF_SINGLE_INSTANCE/],
    [{ redisUrl: 'redis://:ost_test_token_client@r:6379', singleInstanceDeclared: false }, /D34/],
  ])('refuses %j', (overrides, message) => {
    expect(() => makeSettings(overrides)).toThrow(message)
  })

  it('missing sealing key', () => {
    const { BFF_SEALING_KEY: _drop, ...env } = ENV
    expect(() => settingsFromEnv(env)).toThrow(/BFF_SEALING_KEY/)
  })
})
