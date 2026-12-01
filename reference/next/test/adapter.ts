// BffUnderTest adapter for the Next reference: drives middleware.ts and the
// route handlers in-process (NextRequest, no server, no browser). `navigate`
// runs the refresh page's REAL script in a node:vm sandbox whose fetch is
// routed back to the handlers, with a per-tab sessionStorage.
import vm from 'node:vm'

import { NextRequest } from 'next/server'

import { setClockForTests } from '@/lib/bff/clock'
import {
  ACCESS_COOKIE,
  LOGIN_PATH,
  REFRESH_API_PATH,
  REFRESH_PAGE_PATH,
  SESSION_COOKIE,
  STATE_COOKIE,
} from '@/lib/bff/constants'
import * as handlers from '@/lib/bff/handlers'
import { createRuntime, setRuntimeForTests, type BffRuntime } from '@/lib/bff/runtime'
import { validateSettings, type BffSettings } from '@/lib/bff/settings'
import { MemoryStore } from '@/lib/bff/store'
import { digest } from '@/lib/bff/vault'
import { middleware } from '@/middleware'

import { AUDIENCE, FakeClock, FakeHub, ISSUER } from './fakeHub'
import { parseSetCookie, type BffResponse, type BffUnderTest, type HubRefreshOutcome, type NavigationTrace } from './harness'

export const OWN_ORIGIN = 'https://leaf.example.invalid'

export type Defect = 'middleware_refreshes' | 'rsc_redirects' | 'ignore_origin' | 'raw_next'

export function makeSettings (overrides: Partial<BffSettings> = {}): BffSettings {
  return validateSettings({
    ownOrigin: OWN_ORIGIN,
    hubApiUrl: 'https://hub.example.invalid/api/v1',
    hubIssuer: ISSUER,
    hubLaunchUrl: `https://hub.example.invalid/launch/${AUDIENCE}`,
    productSlug: AUDIENCE,
    clientType: 'confidential',
    sealingKey: Buffer.alloc(32, 7),
    serviceToken: 'ost_test_token_client',
    redisUrl: null,
    singleInstanceDeclared: true,
    hsSecret: null,
    hsAcceptUntil: null,
    ...overrides,
  })
}

export async function toBffResponse (response: Response): Promise<BffResponse> {
  const headers: Record<string, string> = {}
  response.headers.forEach((value, key) => { if (key !== 'set-cookie') headers[key.toLowerCase()] = value })
  return {
    status: response.status,
    headers,
    setCookies: response.headers.getSetCookie().map(parseSetCookie),
    body: await response.text(),
  }
}

const CONFIG_RE = /<script type="application\/json" id="oort-resume">([\s\S]*?)<\/script>/
const SCRIPT_RE = /<script nonce="[^"]+">([\s\S]*?)<\/script>/

export function pageConfig (body: string): { next: string, login: string, refresh: string, session: string } {
  const match = CONFIG_RE.exec(body)
  if (match?.[1] === undefined) throw new Error('refresh page has no embedded config')
  return JSON.parse(match[1]) as { next: string, login: string, refresh: string, session: string }
}

type Jar = Map<string, string>

export class NextReferenceBff implements BffUnderTest {
  readonly ownOrigin = OWN_ORIGIN
  readonly sessionCookieName = SESSION_COOKIE
  readonly protectedPath = '/app'
  readonly refreshPagePath = REFRESH_PAGE_PATH
  readonly refreshApiPath = REFRESH_API_PATH
  readonly loginPath = LOGIN_PATH
  readonly accessTtlSeconds = 900

  private constructor (
    readonly clock: FakeClock,
    readonly hub: FakeHub,
    readonly store: MemoryStore,
    readonly rt: BffRuntime,
    private readonly defects: Set<Defect>,
  ) {}

  static async create (options: { settings?: Partial<BffSettings>, defects?: Defect[] } = {}): Promise<NextReferenceBff> {
    const clock = new FakeClock()
    const hub = await FakeHub.create(clock, 900)
    const store = new MemoryStore({ singleInstanceDeclared: true, clock: clock.read })
    const rt = createRuntime({
      settings: makeSettings(options.settings),
      store,
      hub,
      keys: hub.keys,
      now: clock.read,
      sleep: async (ms) => {
        clock.advance(ms / 1000)
        await new Promise((resolve) => setImmediate(resolve))
      },
    })
    setClockForTests(clock.read)
    setRuntimeForTests(rt)
    return new NextReferenceBff(clock, hub, store, rt, new Set(options.defects ?? []))
  }

  // --- in-process HTTP ---------------------------------------------------------

  async send (method: string, path: string, headers: Record<string, string> = {}, cookies: Record<string, string | null | undefined> = {}): Promise<Response> {
    const hdrs = new Headers(headers)
    const jar = Object.entries(cookies).filter(([, v]) => v)
    if (jar.length > 0) hdrs.set('cookie', jar.map(([k, v]) => `${k}=${String(v)}`).join('; '))
    const url = new URL(path, OWN_ORIGIN)
    const isProtected = url.pathname === '/app' || url.pathname.startsWith('/app/') || url.pathname.startsWith('/api/me')
    if (isProtected && this.defects.has('rsc_redirects') && hdrs.has('rsc')) {
      hdrs.delete('rsc')
      hdrs.set('sec-fetch-mode', 'navigate')
    }
    if (url.pathname === REFRESH_API_PATH && this.defects.has('ignore_origin')) hdrs.set('origin', OWN_ORIGIN)
    const request = new NextRequest(url, { method, headers: hdrs })
    if (isProtected) {
      if (this.defects.has('middleware_refreshes')) await this.rt.hub.refresh('from-middleware').catch(() => undefined)
      const decision = middleware(request)
      if (decision.headers.get('x-middleware-next') === null) return decision
    }
    return await this.route(request, url)
  }

  private async route (request: NextRequest, url: URL): Promise<Response> {
    const rt = this.rt
    switch (url.pathname) {
      case '/auth/login': return await handlers.loginStart(request, rt)
      case '/auth/callback': return await handlers.callback(request, rt)
      case REFRESH_PAGE_PATH: {
        const response = handlers.refreshPage(request)
        if (!this.defects.has('raw_next')) return response
        const raw = url.searchParams.get('next') ?? '/'
        const body = (await response.text()).replace(CONFIG_RE, `<script type="application/json" id="oort-resume">${JSON.stringify({ next: raw })}</script>`)
        return new Response(body, { status: response.status, headers: response.headers })
      }
      case REFRESH_API_PATH: return await handlers.refreshApi(request, rt)
      case '/api/auth/session': return await handlers.sessionApi(request, rt)
      case '/api/auth/logout': return await handlers.logoutApi(request, rt)
      case '/api/ws/ticket': return await handlers.wsTicket(request, rt)
      case '/api/me': return await handlers.me(request, rt)
      default:
        if (url.pathname === '/app' || url.pathname.startsWith('/app/')) return await handlers.protectedPage(request, rt)
        return new Response('not found', { status: 404 })
    }
  }

  // --- BffUnderTest ------------------------------------------------------------

  async loginRaw (presentedSid: string | null, next = '/app'): Promise<Response> {
    const start = await this.send('GET', `${LOGIN_PATH}?next=${encodeURIComponent(next)}`)
    const state = start.headers.getSetCookie().map(parseSetCookie).find((c) => c.name === STATE_COOKIE)?.value
    const challenge = new URL(start.headers.get('location') ?? '').searchParams.get('code_challenge')
    const code = this.hub.issueCode(challenge)
    return await this.send('GET', `/auth/callback?code=${code}`, {}, { [SESSION_COOKIE]: presentedSid, [STATE_COOKIE]: state })
  }

  async login (opts: { presentedSid: string | null }): Promise<BffResponse> {
    return await toBffResponse(await this.loginRaw(opts.presentedSid))
  }

  async request (method: string, path: string, opts: { headers: Record<string, string>, sid: string | null }): Promise<BffResponse> {
    return await toBffResponse(await this.send(method, path, opts.headers, { [SESSION_COOKIE]: opts.sid }))
  }

  private keep (response: Response, jar: Jar, accept: boolean): void {
    if (!accept) return
    for (const c of response.headers.getSetCookie().map(parseSetCookie)) {
      if (c.value === '' || c.attributes['max-age'] === '0') jar.delete(c.name)
      else jar.set(c.name, c.value)
    }
  }

  /** Runs the page's own script; resolves with the URL it `location.replace`s to. */
  async runPageScript (html: string, jar: Jar, storage: Map<string, string>, acceptCookies: boolean): Promise<string> {
    const configText = CONFIG_RE.exec(html)?.[1]
    const script = SCRIPT_RE.exec(html)?.[1]
    if (configText === undefined || script === undefined) throw new Error('refresh page lacks its config or script')
    return await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('page script never navigated')), 5_000)
      const sandbox = {
        document: { getElementById: (id: string) => (id === 'oort-resume' ? { textContent: configText } : null) },
        sessionStorage: {
          getItem: (k: string) => storage.get(k) ?? null,
          setItem: (k: string, v: string) => { storage.set(k, String(v)) },
          removeItem: (k: string) => { storage.delete(k) },
        },
        location: {
          replace: (target: string) => { clearTimeout(timer); resolve(target) },
          get search (): string { throw new Error('the page must never read location.search') },
        },
        fetch: async (target: string, init?: { method?: string }) => {
          const method = init?.method ?? 'GET'
          // A browser sends Origin on every POST, same-origin included.
          const response = await this.send(method, target, method === 'POST' ? { Origin: OWN_ORIGIN } : {}, Object.fromEntries(jar))
          this.keep(response, jar, acceptCookies)
          return { ok: response.status >= 200 && response.status < 300, status: response.status }
        },
        Date: { now: () => this.clock.now * 1000 },
        JSON,
        Error,
      }
      try {
        vm.runInNewContext(script, sandbox)
      } catch (err) {
        clearTimeout(timer)
        reject(err as Error)
      }
    })
  }

  async navigate (path: string, opts: { headers: Record<string, string>, sid: string | null, acceptCookies: boolean }): Promise<NavigationTrace> {
    const jar: Jar = new Map()
    if (opts.sid !== null) jar.set(SESSION_COOKIE, opts.sid)
    const storage = new Map<string, string>() // one tab
    const hops: string[] = []
    let current = path
    let headers = { ...opts.headers }
    const sameOriginNav = { 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Site': 'same-origin' }
    for (let i = 0; i < 10; i++) {
      hops.push(current)
      const url = new URL(current, OWN_ORIGIN)
      if (url.origin !== OWN_ORIGIN) return { finalUrl: current, hops, endedOnLogin: false }
      if (url.pathname === LOGIN_PATH) return { finalUrl: current, hops, endedOnLogin: true }
      const response = await this.send('GET', `${url.pathname}${url.search}`, headers, Object.fromEntries(jar))
      this.keep(response, jar, opts.acceptCookies)
      if (response.status >= 300 && response.status < 400) {
        current = response.headers.get('location') ?? ''
        headers = sameOriginNav
        continue
      }
      if (url.pathname !== REFRESH_PAGE_PATH) return { finalUrl: current, hops, endedOnLogin: false }
      current = await this.runPageScript(await response.text(), jar, storage, opts.acceptCookies)
      headers = sameOriginNav
    }
    return { finalUrl: current, hops, endedOnLogin: false }
  }

  refreshPageNext (response: BffResponse): string {
    return pageConfig(response.body).next
  }

  async storeHas (sid: string): Promise<boolean> {
    return await this.rt.vault.getSession(digest(sid)) !== null
  }

  async storeClaims (sid: string): Promise<Record<string, unknown> | null> {
    const record = await this.rt.vault.getAccess(digest(sid), false)
    if (record === null) return null
    const payload = record.accessToken.split('.')[1] ?? ''
    return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as Record<string, unknown>
  }

  advanceClock (seconds: number): void { this.clock.advance(seconds) }
  hubRefreshCalls (): number { return this.hub.refreshCalls }
  setHubRefreshOutcome (outcome: HubRefreshOutcome): void { this.hub.outcome = outcome }

  /** What the race winner does: writes the rotated refresh and the new access. */
  async rotateConcurrently (sid: string): Promise<void> {
    const h = digest(sid)
    const record = await this.rt.vault.getSession(h)
    if (record === null) throw new Error('no session to rotate')
    await handlers.storePair(this.rt, h, await this.hub.newPair(), record.generation + 1)
  }

  // --- conveniences for the reference's own tests ---------------------------------

  sessionValue (response: Response, name = SESSION_COOKIE): string | null {
    return response.headers.getSetCookie().map(parseSetCookie).find((c) => c.name === name)?.value ?? null
  }

  async jarFrom (response: Response): Promise<Record<string, string>> {
    const out: Record<string, string> = {}
    for (const c of response.headers.getSetCookie().map(parseSetCookie)) if (c.value !== '' && c.attributes['max-age'] !== '0') out[c.name] = c.value
    return out
  }
}

export { ACCESS_COOKIE, SESSION_COOKIE, STATE_COOKIE }
