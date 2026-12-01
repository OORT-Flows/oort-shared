// Names, routes and timings of the reference BFF (docs/BFF_GUIDE.md). Edge-safe.

/** `__Host-`: Secure, Path=/, no Domain enforced by the browser (D85). */
export const SESSION_COOKIE = '__Host-oort_sid'
export const ACCESS_COOKIE = '__Host-oort_at'
export const STATE_COOKIE = '__Host-oort_state'

export const LOGIN_PATH = '/auth/login'
export const CALLBACK_PATH = '/auth/callback'
export const REFRESH_PAGE_PATH = '/auth/refreshing'
export const REFRESH_API_PATH = '/api/auth/refresh'
export const SESSION_API_PATH = '/api/auth/session'
export const LOGOUT_API_PATH = '/api/auth/logout'
export const WS_TICKET_PATH = '/api/ws/ticket'

/** Paths the middleware guards (pages and the BFF's own data API). */
export const PROTECTED_PREFIXES = ['/app', '/api/me'] as const

export const LOCK_TTL_MS = 8_000 // D84
export const HUB_TIMEOUT_MS = 4_000 // D84
export const LOSER_POLL_MS = 2_000 // D72, D84
export const POLL_INTERVAL_MS = 100
export const STATE_TTL_SECONDS = 600 // D93: ≤ 10 min
export const WS_TICKET_TTL_SECONDS = 30 // D36
export const ACCESS_LEEWAY_SECONDS = 60 // D102
export const SESSION_TTL_SECONDS = 30 * 24 * 3600 // the Hub's refresh lifetime

export const NO_STORE = 'no-store, private'

/**
 * Baseline headers on every BFF response (pages, callback errors, APIs). The
 * intermediate page ships its own stricter, nonce'd CSP (D102). Leaves extend
 * the CSP for their own assets.
 */
export const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'Content-Security-Policy': "frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
}
