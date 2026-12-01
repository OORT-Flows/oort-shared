// The middleware's decision (D82, D92). Edge-safe: no store, no Hub, no
// signature check (D37, D38) — only the access cookie's presence and `exp`.

import { accessCookieUsable } from './accessCookie'
import { nowSeconds } from './clock'
import { ACCESS_COOKIE, LOGIN_PATH, NO_STORE, PROTECTED_PREFIXES, REFRESH_PAGE_PATH, SECURITY_HEADERS, SESSION_COOKIE } from './constants'
import { expiredAccessAction } from './decisions'

export interface GateRequest {
  url: string
  headers: Headers
  cookie: (name: string) => string | undefined
}

export function isProtected (pathname: string): boolean {
  return PROTECTED_PREFIXES.some((prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`))
}

function json (status: number, code: string): Response {
  return new Response(JSON.stringify({ code }), {
    status,
    headers: { ...SECURITY_HEADERS, 'Content-Type': 'application/json', 'Cache-Control': NO_STORE },
  })
}

function redirect (location: URL): Response {
  return new Response(null, { status: 303, headers: { ...SECURITY_HEADERS, Location: location.toString(), 'Cache-Control': NO_STORE } })
}

/** null = let the request through; otherwise the response to send. Never refreshes. */
export function gate (request: GateRequest): Response | null {
  const url = new URL(request.url)
  if (!isProtected(url.pathname)) return null
  if (accessCookieUsable(request.cookie(ACCESS_COOKIE), nowSeconds())) return null
  const target = `${url.pathname}${url.search}`
  const navigation = expiredAccessAction(request.headers) === 'redirect_to_refresh_page'
  if (!request.cookie(SESSION_COOKIE)) {
    if (navigation) return redirect(new URL(`${LOGIN_PATH}?next=${encodeURIComponent(target)}`, url))
    return json(401, 'not_authenticated')
  }
  if (navigation) return redirect(new URL(`${REFRESH_PAGE_PATH}?next=${encodeURIComponent(target)}`, url))
  return json(401, 'access_expired') // D92: RSC, fetch and prefetch never get a 3xx
}
