// The Hub client: credential, 4 s timeout and error mapping (D34, D54, D84).
import { describe, expect, it } from 'vitest'

import { HUB_TIMEOUT_MS } from '@/lib/bff/constants'
import { FetchHubClient, HubRefreshSuperseded, HubRejected, HubUnavailable } from '@/lib/bff/hub'

const PAIR = { access_token: 'a', refresh_token: 'r', expires_at: '2030-01-01T00:00:00Z' }

function client (handler: (url: string, init: RequestInit) => Response | Promise<Response>, token: string | null = 'ost_tc'): FetchHubClient {
  return new FetchHubClient('https://hub.example.invalid/api/v1', token, async (url, init) => await handler(String(url), init ?? {}))
}

describe('FetchHubClient', () => {
  it('exchange sends the token_client and the verifier', async () => {
    let seen: { url: string, init: RequestInit } | null = null
    const pair = await client((url, init) => { seen = { url, init }; return Response.json(PAIR) }).exchange('c', 'v'.repeat(43))
    expect(pair.refreshToken).toBe('r')
    const s = seen as unknown as { url: string, init: RequestInit }
    expect(s.url).toBe('https://hub.example.invalid/api/v1/auth/launch/exchange')
    expect((s.init.headers as Record<string, string>).Authorization).toBe('Bearer ost_tc')
    expect(JSON.parse(String(s.init.body))).toEqual({ code: 'c', code_verifier: 'v'.repeat(43) })
    expect(s.init.redirect).toBe('manual')
  })

  it.each<[number, unknown, new (...a: never[]) => Error]>([
    [401, { detail: 'refresh_superseded' }, HubRefreshSuperseded],
    [401, { code: 'refresh_superseded' }, HubRefreshSuperseded],
    [401, { detail: 'Invalid credentials' }, HubRejected],
    [400, { detail: 'nope' }, HubRejected],
    [429, {}, HubUnavailable],
    [500, {}, HubUnavailable],
    [200, { access_token: 1 }, HubUnavailable],
  ])('refresh %i %j → %o', async (status, body, error) => {
    await expect(client(() => Response.json(body, { status })).refresh('r')).rejects.toBeInstanceOf(error)
  })

  it('timeout (4 s) → unavailable', async () => {
    expect(HUB_TIMEOUT_MS).toBe(4000)
    expect(client(() => Response.json(PAIR)).timeoutMs).toBe(4000)
    const slow = client(async (_url, init) => await new Promise<Response>((_resolve, reject) => {
      init.signal?.addEventListener('abort', () => reject(new Error('aborted')))
    }))
    // Shrink the timeout for the test; the mapping is what is under test.
    const fast = new FetchHubClient('https://hub.example.invalid/api/v1', 'ost_tc', async (url, init) => await (slow as unknown as { fetchImpl: typeof fetch }).fetchImpl(url, init), 20)
    await expect(fast.refresh('r')).rejects.toBeInstanceOf(HubUnavailable)
  })

  it('logout is best effort; a public client sends no Authorization', async () => {
    await client(() => { throw new Error('down') }).logout('r')
    let headers: Record<string, string> = {}
    await client((_u, init) => { headers = init.headers as Record<string, string>; return Response.json(PAIR) }, null).exchange('c', null)
    expect(headers.Authorization).toBeUndefined()
  })
})
