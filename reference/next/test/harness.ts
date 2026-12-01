// TS runner of the S8 BFF vectors: a line-by-line port of
// `oort_shared.testing.bff` (src/oort_shared/testing/bff.py). The data-driven
// sections and the scenario ids come from the same bff_vectors.json; the
// bffVectors test fails if the JSON gains a scenario this port does not run.

import { loadVectorFile } from './vectors'

export class VectorFailure extends Error {}

export type HubRefreshOutcome = 'ok' | 'refresh_superseded' | 'invalid_grant'

export interface SetCookie {
  name: string
  value: string
  attributes: Record<string, string | true>
}

export function cookieClears (cookie: SetCookie): boolean {
  const maxAge = cookie.attributes['max-age']
  return cookie.value === '' || (typeof maxAge === 'string' && ['0', '-1'].includes(maxAge.trim()))
}

export interface BffResponse {
  status: number
  headers: Record<string, string> // lower-case names
  setCookies: SetCookie[]
  body: string
}

export interface NavigationTrace {
  finalUrl: string
  hops: string[]
  endedOnLogin: boolean
}

export function parseSetCookie (header: string): SetCookie {
  const parts = header.split(';').map((p) => p.trim())
  const first = parts[0] ?? ''
  const eq = first.indexOf('=')
  const name = eq >= 0 ? first.slice(0, eq) : first
  const value = eq >= 0 ? first.slice(eq + 1) : ''
  const attributes: Record<string, string | true> = {}
  for (const part of parts.slice(1)) {
    if (!part) continue
    const i = part.indexOf('=')
    if (i >= 0) attributes[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim()
    else attributes[part.trim().toLowerCase()] = true
  }
  return { name: name.trim(), value: value.trim(), attributes }
}

export interface BffUnderTest {
  ownOrigin: string
  sessionCookieName: string
  protectedPath: string
  refreshPagePath: string
  refreshApiPath: string
  loginPath: string
  accessTtlSeconds: number
  login: (opts: { presentedSid: string | null }) => Promise<BffResponse>
  request: (method: string, path: string, opts: { headers: Record<string, string>, sid: string | null }) => Promise<BffResponse>
  navigate: (path: string, opts: { headers: Record<string, string>, sid: string | null, acceptCookies: boolean }) => Promise<NavigationTrace>
  refreshPageNext: (response: BffResponse) => string
  storeHas: (sid: string) => Promise<boolean>
  storeClaims: (sid: string) => Promise<Record<string, unknown> | null>
  advanceClock: (seconds: number) => void
  hubRefreshCalls: () => number
  setHubRefreshOutcome: (outcome: HubRefreshOutcome) => void
  rotateConcurrently: (sid: string) => Promise<void>
}

interface BffVectors {
  sanitize_next: Array<{ input: string | null, expected: string }>
  refresh_request: Array<{ method: string, origin: string | null, own_origin: string, expected_status: number | null }>
  expired_access_action: Array<{ headers: Record<string, string>, expected: string }>
  scenarios: Array<{ id: string }>
}

export const loadBffVectors = (): BffVectors => loadVectorFile<BffVectors>('bff_vectors.json')

export const bffScenarioIds = (): string[] => loadBffVectors().scenarios.map((s) => s.id)

// --- data-driven sections ----------------------------------------------------

export function checkSanitizeNext (fn: (raw: string | null) => string): void {
  for (const c of loadBffVectors().sanitize_next) {
    const got = fn(c.input)
    if (got !== c.expected) throw new VectorFailure(`sanitize_next(${JSON.stringify(c.input)}) = ${JSON.stringify(got)}, want ${JSON.stringify(c.expected)}`)
  }
}

export function checkRefreshRequest (fn: (method: string, origin: string | null, own: string) => number | null): void {
  for (const c of loadBffVectors().refresh_request) {
    const got = fn(c.method, c.origin, c.own_origin)
    if (got !== c.expected_status) throw new VectorFailure(`refresh_request(${JSON.stringify(c)}) = ${String(got)}`)
  }
}

export function checkExpiredAccessAction (fn: (headers: Record<string, string>) => string): void {
  for (const c of loadBffVectors().expired_access_action) {
    const got = fn(c.headers)
    if (got !== c.expected) throw new VectorFailure(`expired_access_action(${JSON.stringify(c.headers)}) = ${got}`)
  }
}

// --- behavioural scenarios ---------------------------------------------------

const fail = (scenario: string, message: string): VectorFailure => new VectorFailure(`${scenario}: ${message}`)

const sessionCookie = (bff: BffUnderTest, response: BffResponse): SetCookie | undefined =>
  response.setCookies.find((c) => c.name === bff.sessionCookieName)

async function login (bff: BffUnderTest, s: string): Promise<string> {
  const response = await bff.login({ presentedSid: null })
  const cookie = sessionCookie(bff, response)
  if (cookie === undefined || cookieClears(cookie)) throw fail(s, 'login did not set the session cookie')
  return cookie.value
}

async function expiredSession (bff: BffUnderTest, s: string): Promise<string> {
  const sid = await login(bff, s)
  bff.advanceClock(bff.accessTtlSeconds + 61)
  return sid
}

const SPLIT_RE = /^(?:([A-Za-z][A-Za-z0-9+.-]*):)?(?:\/\/([^/?#]*))?([^?#]*)/

function sameOriginPath (bff: BffUnderTest, location: string): string | null {
  const m = SPLIT_RE.exec(location)
  const scheme = m?.[1] ?? ''
  const netloc = m?.[2] ?? ''
  if (scheme || netloc) {
    const own = SPLIT_RE.exec(bff.ownOrigin)
    if (scheme.toLowerCase() !== (own?.[1] ?? '').toLowerCase() || netloc.toLowerCase() !== (own?.[2] ?? '').toLowerCase()) return null
  }
  return m?.[3] ?? ''
}

async function expect401NoRefresh (bff: BffUnderTest, s: string, headers: Record<string, string>, path?: string): Promise<void> {
  const sid = await expiredSession(bff, s)
  const before = bff.hubRefreshCalls()
  const response = await bff.request('GET', path ?? bff.protectedPath, { headers, sid })
  if (response.status >= 300 && response.status < 400) throw fail(s, `answered ${response.status} (a redirect) instead of 401`)
  if (response.status !== 401) throw fail(s, `answered ${response.status}, want 401`)
  if (bff.hubRefreshCalls() !== before) throw fail(s, "called the Hub's /auth/refresh")
}

async function refreshStatus (bff: BffUnderTest, s: string, method: string, origin: string | null, want: number): Promise<void> {
  const sid = await login(bff, s)
  const before = bff.hubRefreshCalls()
  const headers: Record<string, string> = origin !== null ? { Origin: origin } : {}
  const response = await bff.request(method, bff.refreshApiPath, { headers, sid })
  if (response.status !== want) throw fail(s, `${method} Origin=${String(origin)} answered ${response.status}, want ${want}`)
  if (bff.hubRefreshCalls() !== before) throw fail(s, "called the Hub's /auth/refresh")
}

const SCENARIOS: Record<string, (bff: BffUnderTest, s: string) => Promise<void>> = {
  sid_fixation: async (bff, s) => {
    const planted = `planted-sid-${'x'.repeat(32)}`
    const response = await bff.login({ presentedSid: planted })
    const cookie = sessionCookie(bff, response)
    if (cookie === undefined) throw fail(s, 'callback did not set the session cookie')
    if (cookie.value === planted) throw fail(s, 'callback kept the pre-login sid')
    if (!cookie.name.startsWith('__Host-')) throw fail(s, 'session cookie is not __Host- prefixed')
    const a = cookie.attributes
    if (a.secure !== true || a.httponly !== true) throw fail(s, 'session cookie must be Secure and HttpOnly')
    if (a.path !== '/') throw fail(s, 'session cookie must have Path=/')
    if (String(a.samesite ?? '').toLowerCase() !== 'lax') throw fail(s, 'session cookie must be SameSite=Lax')
    if ('domain' in a) throw fail(s, 'session cookie must not set Domain')
    if (await bff.storeHas(planted)) throw fail(s, 'store has an entry for the planted sid')
    if (!await bff.storeHas(cookie.value)) throw fail(s, 'store has no entry for the new sid')
  },
  middleware_never_refreshes: async (bff, s) => {
    const sid = await expiredSession(bff, s)
    const before = bff.hubRefreshCalls()
    const response = await bff.request('GET', bff.protectedPath, { headers: { 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Dest': 'document' }, sid })
    if (!(response.status >= 300 && response.status < 400)) throw fail(s, `navigation answered ${response.status}, want a redirect`)
    if (sameOriginPath(bff, response.headers.location ?? '') !== bff.refreshPagePath) throw fail(s, 'navigation was not sent to the same-origin refresh page')
    if (bff.hubRefreshCalls() !== before) throw fail(s, "the middleware called the Hub's /auth/refresh")
  },
  rsc_expired_is_401: async (bff, s) => { await expect401NoRefresh(bff, s, { RSC: '1', 'Sec-Fetch-Mode': 'cors' }) },
  fetch_expired_is_401: async (bff, s) => { await expect401NoRefresh(bff, s, { 'Sec-Fetch-Mode': 'cors', Accept: 'application/json' }) },
  prefetch_never_refreshes: async (bff, s) => {
    await expect401NoRefresh(bff, s, { 'Next-Router-Prefetch': '1', RSC: '1' })
    await expect401NoRefresh(bff, s, { Purpose: 'prefetch', 'Sec-Fetch-Mode': 'navigate' })
  },
  refresh_get_is_405: async (bff, s) => { await refreshStatus(bff, s, 'GET', bff.ownOrigin, 405) },
  refresh_post_without_origin_is_403: async (bff, s) => {
    await refreshStatus(bff, s, 'POST', null, 403)
    await refreshStatus(bff, s, 'POST', 'null', 403)
  },
  refresh_post_cross_origin_is_403: async (bff, s) => { await refreshStatus(bff, s, 'POST', 'https://evil.example', 403) },
  refresh_post_same_origin_rotates_once: async (bff, s) => {
    const sid = await expiredSession(bff, s)
    bff.setHubRefreshOutcome('ok')
    const before = bff.hubRefreshCalls()
    const response = await bff.request('POST', bff.refreshApiPath, { headers: { Origin: bff.ownOrigin }, sid })
    if (!(response.status >= 200 && response.status < 300)) throw fail(s, `same-origin POST answered ${response.status}`)
    if (bff.hubRefreshCalls() !== before + 1) throw fail(s, 'same-origin POST did not call the Hub exactly once')
  },
  refresh_page_sanitizes_next: async (bff, s) => {
    const sid = await expiredSession(bff, s)
    for (const raw of ['//evil.com', 'javascript:alert(1)', '/\\evil.com']) {
      const path = `${bff.refreshPagePath}?next=${encodeURIComponent(raw)}`
      const response = await bff.request('GET', path, { headers: { 'Sec-Fetch-Mode': 'navigate' }, sid })
      if (response.status !== 200) throw fail(s, `refresh page answered ${response.status}`)
      if (bff.refreshPageNext(response) !== '/') throw fail(s, `next=${JSON.stringify(raw)} was not reduced to /`)
    }
  },
  refresh_page_headers: async (bff, s) => {
    const sid = await expiredSession(bff, s)
    const before = bff.hubRefreshCalls()
    const response = await bff.request('GET', `${bff.refreshPagePath}?next=%2F`, { headers: { 'Sec-Fetch-Mode': 'navigate' }, sid })
    const h = response.headers
    if (!(h['cache-control'] ?? '').toLowerCase().includes('no-store')) throw fail(s, 'Cache-Control lacks no-store')
    if ((h['referrer-policy'] ?? '').toLowerCase() !== 'no-referrer') throw fail(s, 'Referrer-Policy is not no-referrer')
    const csp = h['content-security-policy'] ?? ''
    if (!csp.includes("'nonce-") || csp.includes("'unsafe-inline'") || !csp.includes("frame-ancestors 'none'")) {
      throw fail(s, "CSP must have a nonce, no 'unsafe-inline' and frame-ancestors 'none'")
    }
    if (bff.hubRefreshCalls() !== before) throw fail(s, "rendering the refresh page called the Hub's /auth/refresh")
  },
  anti_loop: async (bff, s) => {
    const sid = await expiredSession(bff, s)
    bff.setHubRefreshOutcome('ok')
    const before = bff.hubRefreshCalls()
    const trace = await bff.navigate(bff.protectedPath, { headers: { 'Sec-Fetch-Mode': 'navigate' }, sid, acceptCookies: false })
    if (!trace.endedOnLogin) throw fail(s, `flow did not end on login (hops: ${trace.hops.join(', ')})`)
    if (bff.hubRefreshCalls() - before > 1) throw fail(s, 'more than one Hub refresh for one navigation')
  },
  cross_site_navigation_reaches_destination: async (bff, s) => {
    const sid = await expiredSession(bff, s)
    bff.setHubRefreshOutcome('ok')
    const before = bff.hubRefreshCalls()
    const trace = await bff.navigate(bff.protectedPath, {
      headers: { 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Site': 'cross-site' },
      sid,
      acceptCookies: true,
    })
    if (trace.endedOnLogin || sameOriginPath(bff, trace.finalUrl) !== bff.protectedPath) {
      throw fail(s, `cross-site navigation did not reach the page (hops: ${trace.hops.join(', ')})`)
    }
    if (bff.hubRefreshCalls() - before !== 1) throw fail(s, 'cross-site navigation did not refresh exactly once')
  },
  refresh_superseded_rereads_store: async (bff, s) => {
    const sid = await expiredSession(bff, s)
    await bff.rotateConcurrently(sid)
    bff.setHubRefreshOutcome('refresh_superseded')
    const response = await bff.request('POST', bff.refreshApiPath, { headers: { Origin: bff.ownOrigin }, sid })
    if (response.status === 401) throw fail(s, 'refresh_superseded was turned into a 401 (logout)')
    const cookie = sessionCookie(bff, response)
    if (cookie !== undefined && cookieClears(cookie)) throw fail(s, 'refresh_superseded cleared the session cookie')
    if (!await bff.storeHas(sid)) throw fail(s, 'refresh_superseded dropped the session from the store')
  },
  no_claims_after_exp: async (bff, s) => {
    const sid = await expiredSession(bff, s)
    const claims = await bff.storeClaims(sid)
    if (claims !== null && Object.keys(claims).length > 0) throw fail(s, `store keeps claims after exp: ${Object.keys(claims).sort().join(', ')}`)
  },
  purge_on_401: async (bff, s) => {
    const sid = await expiredSession(bff, s)
    bff.setHubRefreshOutcome('invalid_grant')
    const response = await bff.request('POST', bff.refreshApiPath, { headers: { Origin: bff.ownOrigin }, sid })
    if (response.status !== 401) throw fail(s, `refused refresh answered ${response.status}, want 401`)
    if (await bff.storeHas(sid)) throw fail(s, 'store still has the sid after the Hub refused the refresh')
  },
}

export const portedScenarioIds = (): string[] => Object.keys(SCENARIOS)

export async function runBffScenario (scenarioId: string, bff: BffUnderTest): Promise<void> {
  const check = SCENARIOS[scenarioId]
  if (check === undefined) throw new Error(`unknown BFF scenario ${JSON.stringify(scenarioId)}`)
  await check(bff, scenarioId)
}
