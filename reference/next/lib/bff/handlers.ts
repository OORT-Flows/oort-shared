// Route handler logic of the reference BFF (Node runtime). The files under
// app/ are one-line wrappers, so the vectors drive exactly this code in-process.
// Mirror of reference/fastapi/oort_bff_reference/app.py.

import { createHash, randomBytes } from 'node:crypto'

import { accessCookieValue } from './accessCookie'
import {
  ACCESS_COOKIE,
  LOCK_TTL_MS,
  LOGIN_PATH,
  LOSER_POLL_MS,
  NO_STORE,
  POLL_INTERVAL_MS,
  REFRESH_PAGE_PATH,
  SECURITY_HEADERS,
  SESSION_COOKIE,
  SESSION_TTL_SECONDS,
  STATE_COOKIE,
  STATE_TTL_SECONDS,
  WS_TICKET_TTL_SECONDS,
} from './constants'
import { clearCookie, setCookie } from './cookies'
import { refreshRequestVerdict, sanitizeNext } from './decisions'
import { HubRefreshSuperseded, HubRejected, HubUnavailable, type TokenPair } from './hub'
import { newNonce, refreshPageHeaders, renderRefreshPage } from './resumePage'
import type { BffRuntime } from './runtime'
import { digest, lockKey, newSecret, type AccessRecord } from './vault'

/** What the handlers need from a request (NextRequest satisfies it). */
export interface BffRequest {
  method: string
  url: string
  headers: Headers
  cookies: { get: (name: string) => { value: string } | undefined }
}

const cookie = (req: BffRequest, name: string): string | undefined => req.cookies.get(name)?.value || undefined

function json (body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...SECURITY_HEADERS, 'Content-Type': 'application/json', 'Cache-Control': NO_STORE, ...headers },
  })
}

function html (body: string, status: number, headers: Record<string, string> = {}): Response {
  return new Response(body, { status, headers: { ...SECURITY_HEADERS, 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': NO_STORE, ...headers } })
}

function redirect (location: string, setCookies: string[] = []): Response {
  const headers = new Headers({ ...SECURITY_HEADERS, Location: location, 'Cache-Control': NO_STORE })
  for (const value of setCookies) headers.append('Set-Cookie', value)
  return new Response(null, { status: 303, headers })
}

function withCookies (response: Response, setCookies: string[]): Response {
  for (const value of setCookies) response.headers.append('Set-Cookie', value)
  return response
}

export function pkceChallenge (verifier: string): string {
  return createHash('sha256').update(verifier, 'ascii').digest('base64url')
}

function accessSetCookie (rt: BffRuntime, record: AccessRecord): string {
  return setCookie(ACCESS_COOKIE, accessCookieValue(record.exp, record.handle), record.exp - rt.now())
}

function serveAccess (rt: BffRuntime, record: AccessRecord): Response {
  return withCookies(json({ expires_in: Math.max(0, Math.floor(record.exp - rt.now())) }), [accessSetCookie(rt, record)])
}

/** Session over: both cookies cleared (the caller already purged the store). */
function ended (status: number, code: string): Response {
  return withCookies(json({ code }, status), [clearCookie(SESSION_COOKIE), clearCookie(ACCESS_COOKIE)])
}

/** Never a logout: the browser keeps its session and may try again (D54, D72). */
const retryLater = (): Response => json({ code: 'refresh_pending' }, 503, { 'Retry-After': '1' })

/** Persist a pair the Hub just issued: the refresh always (already rotated), the access once it verifies. */
export async function storePair (rt: BffRuntime, h: string, pair: TokenPair, generation: number): Promise<AccessRecord | null> {
  await rt.vault.saveSession(h, { refreshToken: pair.refreshToken, generation })
  const verified = await rt.verify(pair.accessToken)
  if (verified === null) return null
  return await rt.vault.putAccess(h, pair.accessToken, verified.claims.exp)
}

// --- refresh (D72, D84, D54) ---------------------------------------------------

async function awaitWinner (rt: BffRuntime, h: string): Promise<Response> {
  const deadline = rt.now() + LOSER_POLL_MS / 1000
  for (;;) {
    if (await rt.vault.getSession(h) === null) return ended(401, 'session_ended')
    const live = await rt.vault.getAccess(h)
    if (live !== null) return serveAccess(rt, live)
    if (rt.now() >= deadline) return retryLater()
    await rt.sleep(POLL_INTERVAL_MS)
  }
}

async function refresh (rt: BffRuntime, sid: string | undefined): Promise<Response> {
  if (!sid) return ended(401, 'no_session')
  const h = digest(sid)
  if (await rt.vault.getSession(h) === null) return ended(401, 'no_session')
  const owner = newSecret()
  const key = lockKey(h)
  if (!await rt.vault.store.acquireLock(key, owner, LOCK_TTL_MS)) return await awaitWinner(rt, h)
  try {
    const record = await rt.vault.getSession(h)
    if (record === null) return ended(401, 'no_session')
    const live = await rt.vault.getAccess(h)
    if (live !== null) return serveAccess(rt, live) // a concurrent winner already rotated
    let pair: TokenPair
    try {
      pair = await rt.hub.refresh(record.refreshToken)
    } catch (err) {
      if (err instanceof HubRefreshSuperseded) return await awaitWinner(rt, h) // D54
      if (err instanceof HubRejected) {
        await rt.vault.deleteSession(h) // D30: purge on 401
        return ended(401, 'session_ended')
      }
      if (err instanceof HubUnavailable) return retryLater()
      throw err
    }
    const access = await storePair(rt, h, pair, record.generation + 1)
    if (access === null) return json({ code: 'access_unverified' }, 502)
    return serveAccess(rt, access)
  } finally {
    await rt.vault.store.releaseLock(key, owner)
  }
}

export async function refreshApi (req: BffRequest, rt: BffRuntime): Promise<Response> {
  const verdict = refreshRequestVerdict(req.method, req.headers.get('origin'), rt.settings.ownOrigin)
  if (verdict === 405) return json({ code: 'method_not_allowed' }, 405, { Allow: 'POST' })
  if (verdict !== null) return json({ code: 'forbidden_origin' }, verdict)
  return await refresh(rt, cookie(req, SESSION_COOKIE))
}

// --- login (D93, D85) ----------------------------------------------------------

export async function loginStart (req: BffRequest, rt: BffRuntime): Promise<Response> {
  const state = newSecret()
  const codeVerifier = randomBytes(48).toString('base64url') // 64 chars, within 43..128
  const next = sanitizeNext(new URL(req.url).searchParams.get('next'))
  await rt.vault.putState(state, { codeVerifier, next })
  const target = new URL(rt.settings.hubLaunchUrl)
  target.searchParams.set('code_challenge', pkceChallenge(codeVerifier))
  target.searchParams.set('code_challenge_method', 'S256')
  return redirect(target.toString(), [setCookie(STATE_COOKIE, state, STATE_TTL_SECONDS)])
}

export async function callback (req: BffRequest, rt: BffRuntime): Promise<Response> {
  const params = new URL(req.url).searchParams
  const code = params.get('code') ?? ''
  if (!code || code.length > 256) return html('Link de acesso inválido.', 400)
  // (1) consume state + verifier (single use). B-14 (login CSRF, RFC 9700
  // §2.1.1): a callback that this browser did not start never exchanges a code.
  // A Hub-initiated launch (Portal) or a planted link carries no state: the
  // code is discarded and the browser restarts the PKCE flow, which is silent
  // while it holds a Hub session. The existing session is untouched.
  const stateCookie = cookie(req, STATE_COOKIE)
  const state = stateCookie !== undefined ? await rt.vault.takeState(stateCookie) : null
  if (state === null || !state.codeVerifier) {
    if (stateCookie === undefined) {
      return redirect(`${LOGIN_PATH}?next=${encodeURIComponent(sanitizeNext(params.get('next')))}`)
    }
    return withCookies(html('Sessão de login expirada.', 400), [clearCookie(STATE_COOKIE)])
  }
  const { codeVerifier, next } = state
  // (2) exchange the code.
  let pair: TokenPair
  try {
    pair = await rt.hub.exchange(code, codeVerifier)
  } catch (err) {
    if (err instanceof HubRejected) return html('Não foi possível entrar.', 401)
    if (err instanceof HubUnavailable) return html('Tente novamente.', 503, { 'Retry-After': '1' })
    throw err
  }
  const verified = await rt.verify(pair.accessToken)
  if (verified === null) {
    await rt.hub.logout(pair.refreshToken)
    return html('Não foi possível entrar.', 502)
  }
  // (3) a brand-new 256-bit sid; the pre-login one is never promoted (D85).
  const sid = newSecret()
  const h = digest(sid)
  await rt.vault.saveSession(h, { refreshToken: pair.refreshToken, generation: 1 })
  const access = await rt.vault.putAccess(h, pair.accessToken, verified.claims.exp)
  // (4) only now, with the flow proven to be this browser's (state + PKCE),
  // delete the old sid's entry (and end its Hub session, best effort).
  const oldSid = cookie(req, SESSION_COOKIE)
  if (oldSid) {
    const oldH = digest(oldSid)
    const old = await rt.vault.getSession(oldH)
    await rt.vault.deleteSession(oldH)
    if (old !== null) await rt.hub.logout(old.refreshToken)
  }
  const setCookies = [setCookie(SESSION_COOKIE, sid, SESSION_TTL_SECONDS)]
  if (access !== null) setCookies.push(accessSetCookie(rt, access))
  setCookies.push(clearCookie(STATE_COOKIE))
  return redirect(next, setCookies)
}

// --- the intermediate page (D98, D102) ------------------------------------------

export function refreshPage (req: BffRequest): Response {
  const nonce = newNonce()
  let next = sanitizeNext(new URL(req.url).searchParams.get('next'))
  if (next === REFRESH_PAGE_PATH || next.startsWith(`${REFRESH_PAGE_PATH}?`)) next = '/'
  return new Response(renderRefreshPage(next, nonce), { status: 200, headers: refreshPageHeaders(nonce) })
}

// --- session check, logout, WS ticket, protected examples ------------------------

async function usableAccess (req: BffRequest, rt: BffRuntime): Promise<{ h: string, access: AccessRecord } | null> {
  const sid = cookie(req, SESSION_COOKIE)
  if (!sid) return null
  const h = digest(sid)
  const access = await rt.vault.accessForCookie(h, cookie(req, ACCESS_COOKIE))
  return access === null ? null : { h, access }
}

export async function sessionApi (req: BffRequest, rt: BffRuntime): Promise<Response> {
  if (await usableAccess(req, rt) !== null) return new Response(null, { status: 204, headers: { ...SECURITY_HEADERS, 'Cache-Control': NO_STORE } })
  return json({ code: 'access_expired' }, 401)
}

export async function logoutApi (req: BffRequest, rt: BffRuntime): Promise<Response> {
  const verdict = refreshRequestVerdict('POST', req.headers.get('origin'), rt.settings.ownOrigin)
  if (verdict !== null) return json({ code: 'forbidden_origin' }, verdict)
  const sid = cookie(req, SESSION_COOKIE)
  if (sid) {
    const h = digest(sid)
    const record = await rt.vault.getSession(h)
    await rt.vault.deleteSession(h)
    if (record !== null) await rt.hub.logout(record.refreshToken)
  }
  return ended(200, 'logged_out')
}

export async function wsTicket (req: BffRequest, rt: BffRuntime): Promise<Response> {
  const verdict = refreshRequestVerdict('POST', req.headers.get('origin'), rt.settings.ownOrigin)
  if (verdict !== null) return json({ code: 'forbidden_origin' }, verdict)
  if (!cookie(req, SESSION_COOKIE)) return json({ code: 'not_authenticated' }, 401)
  const session = await usableAccess(req, rt)
  if (session === null) return json({ code: 'access_expired' }, 401)
  const ticket = await rt.vault.issueWsTicket(session.h)
  return json({ ticket, expires_in: WS_TICKET_TTL_SECONDS })
}

/**
 * For the WS server (D36): call at the handshake with the `ticket` query
 * parameter and the `Origin` header. Single use: a second call with the same
 * ticket gets null. Never accept the access token here.
 */
export async function consumeWsTicket (rt: BffRuntime, ticket: string | null, origin: string | null): Promise<string | null> {
  // B-48: burn the ticket before the Origin check, so a handshake refused for
  // its Origin (and logged with ?ticket=) leaves no live ticket to replay.
  const h = await rt.vault.consumeWsTicket(ticket)
  if ((origin ?? '').toLowerCase() !== rt.settings.ownOrigin) return null
  if (h === null || await rt.vault.getSession(h) === null) return null
  return h
}

/** The same check the protected page (app/app/page.tsx) makes before rendering. */
export async function protectedPage (req: BffRequest, rt: BffRuntime): Promise<Response> {
  if (await usableAccess(req, rt) === null) return redirect(LOGIN_PATH)
  return html('<!doctype html><title>OORT</title><p>Sessão ativa.</p>', 200)
}

/** Data API example: the access is verified in the BFF backend (D37); no PII out. */
export async function me (req: BffRequest, rt: BffRuntime): Promise<Response> {
  const session = await usableAccess(req, rt)
  const verified = session !== null ? await rt.verify(session.access.accessToken) : null
  if (verified === null) return json({ code: 'access_expired' }, 401)
  const { claims } = verified
  return json({ tenant_id: claims.tenantId, roles: claims.roles, product_access: claims.productAccess })
}
