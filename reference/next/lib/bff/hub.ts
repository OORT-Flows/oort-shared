// The BFF's client of the Hub (docs/BFF_GUIDE.md §5). Server-to-server only,
// 4 s timeout (D84), `Authorization: Bearer ost_…` (purpose=token_client) for
// a confidential client (D34). A 401 `refresh_superseded` is the 30 s grace
// of D54: not a logout.

import { HUB_TIMEOUT_MS } from './constants'

export interface TokenPair { accessToken: string, refreshToken: string, expiresAt: string | null }

export class HubError extends Error {}
/** 401 refresh_superseded: another request of this session already rotated (D54). */
export class HubRefreshSuperseded extends HubError {}
/** The Hub refused the code or the refresh (invalid_grant, revoked, burned). */
export class HubRejected extends HubError {}
/** Timeout, network error, 429 or 5xx: retry later, never log out. */
export class HubUnavailable extends HubError {}

export interface HubClient {
  exchange: (code: string, codeVerifier: string | null) => Promise<TokenPair>
  refresh: (refreshToken: string) => Promise<TokenPair>
  logout: (refreshToken: string) => Promise<void>
}

async function errorCode (response: Response): Promise<string | null> {
  try {
    const body: unknown = await response.json()
    if (typeof body !== 'object' || body === null) return null
    for (const key of ['code', 'detail', 'error']) {
      const value = (body as Record<string, unknown>)[key]
      if (typeof value === 'string') return value
    }
  } catch {
    // not JSON
  }
  return null
}

async function pair (response: Response): Promise<TokenPair> {
  let body: unknown
  try {
    body = await response.json()
  } catch {
    throw new HubUnavailable('malformed token response')
  }
  const b = body as Record<string, unknown> | null
  if (typeof b?.access_token !== 'string' || typeof b.refresh_token !== 'string') {
    throw new HubUnavailable('malformed token response')
  }
  return {
    accessToken: b.access_token,
    refreshToken: b.refresh_token,
    expiresAt: typeof b.expires_at === 'string' ? b.expires_at : null,
  }
}

export class FetchHubClient implements HubClient {
  constructor (
    private readonly apiUrl: string,
    private readonly serviceToken: string | null,
    private readonly fetchImpl: typeof fetch = fetch,
    readonly timeoutMs: number = HUB_TIMEOUT_MS,
  ) {}

  private async post (path: string, body: Record<string, unknown>): Promise<Response> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json', Accept: 'application/json' }
    if (this.serviceToken !== null) headers.Authorization = `Bearer ${this.serviceToken}`
    let response: Response
    try {
      response = await this.fetchImpl(`${this.apiUrl.replace(/\/+$/, '')}${path}`, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        redirect: 'manual',
        cache: 'no-store',
        signal: AbortSignal.timeout(this.timeoutMs),
      })
    } catch {
      throw new HubUnavailable('hub unreachable')
    }
    if (response.status >= 500) throw new HubUnavailable(`hub answered ${response.status}`)
    return response
  }

  async exchange (code: string, codeVerifier: string | null): Promise<TokenPair> {
    const body: Record<string, unknown> = { code }
    if (codeVerifier !== null) body.code_verifier = codeVerifier
    const response = await this.post('/auth/launch/exchange', body)
    if (response.status !== 200) throw new HubRejected(`exchange refused (${response.status})`)
    return await pair(response)
  }

  async refresh (refreshToken: string): Promise<TokenPair> {
    const response = await this.post('/auth/refresh', { refresh_token: refreshToken })
    if (response.status === 200) return await pair(response)
    if (response.status === 401 && await errorCode(response) === 'refresh_superseded') {
      throw new HubRefreshSuperseded('refresh_superseded')
    }
    if (response.status === 429) throw new HubUnavailable('rate limited')
    throw new HubRejected(`refresh refused (${response.status})`)
  }

  async logout (refreshToken: string): Promise<void> {
    try {
      await this.post('/auth/logout/session', { refresh_token: refreshToken })
    } catch {
      // best effort: the local session is gone either way
    }
  }
}
