// TS mirror of `oort_shared.bff` (OH-88 S8), checked against the same
// `bff_vectors.json` sections. Pure and Edge-safe: the middleware uses them.

export const MAX_NEXT_LENGTH = 2048
const ENCODED_SLASH_PREFIXES = ['/%2f', '/%5c']

/**
 * `raw` when it is a same-origin relative path, else `fallback` (D95, D102).
 * Refused: empty, too long, control characters, any backslash, `//`, any
 * scheme, and a leading percent-encoded slash/backslash.
 */
export function sanitizeNext (raw: string | null | undefined, fallback = '/'): string {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > MAX_NEXT_LENGTH) return fallback
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i)
    if (code < 0x20 || code === 0x7f) return fallback
  }
  if (raw.includes('\\')) return fallback
  if (!raw.startsWith('/') || raw.startsWith('//')) return fallback
  const lowered = raw.toLowerCase()
  if (ENCODED_SLASH_PREFIXES.some((prefix) => lowered.startsWith(prefix))) return fallback
  return raw
}

// Same split as Python's urlsplit for `scheme://netloc/path?query#fragment`.
const ORIGIN_RE = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/

function originOf (value: string): string | null {
  const match = ORIGIN_RE.exec(value)
  if (match === null) return null
  const scheme = (match[1] ?? '').toLowerCase()
  const netloc = match[2] ?? ''
  const path = match[3] ?? ''
  if ((scheme !== 'http' && scheme !== 'https') || netloc === '') return null
  if ((path !== '' && path !== '/') || (match[4] ?? '').length > 1 || (match[5] ?? '').length > 1) return null
  return `${scheme}://${netloc.toLowerCase()}`
}

/**
 * HTTP status to answer instead of refreshing, or null to proceed (D98, D102).
 * Non-POST → 405. POST without Origin, `Origin: null` or another origin → 403.
 */
export function refreshRequestVerdict (method: string, origin: string | null | undefined, ownOrigin: string): number | null {
  if (method.toUpperCase() !== 'POST') return 405
  if (origin === null || origin === undefined || origin.trim().toLowerCase() === 'null') return 403
  const expected = originOf(ownOrigin)
  const presented = originOf(origin.trim())
  if (expected === null || presented === null || presented !== expected) return 403
  return null
}

export type ExpiredAccessAction = 'redirect_to_refresh_page' | 'respond_401'

type HeaderSource = Headers | Record<string, string>

function lowerHeaders (headers: HeaderSource): Map<string, string> {
  const out = new Map<string, string>()
  if (headers instanceof Headers) {
    headers.forEach((value, key) => out.set(key.toLowerCase(), value))
    return out
  }
  for (const [key, value] of Object.entries(headers as Record<string, string>)) out.set(key.toLowerCase(), value)
  return out
}

/**
 * What the middleware does with an absent/expired access token (D82, D92).
 * Only a document navigation goes to the refresh page; RSC, fetch, prefetch
 * and anything unknown get 401. The middleware never refreshes.
 */
export function expiredAccessAction (headers: HeaderSource): ExpiredAccessAction {
  const lowered = lowerHeaders(headers)
  if (lowered.has('rsc') || lowered.has('next-router-prefetch')) return 'respond_401'
  const purpose = (lowered.get('purpose') ?? lowered.get('sec-purpose') ?? '').toLowerCase()
  if (purpose.includes('prefetch')) return 'respond_401'
  const mode = lowered.get('sec-fetch-mode')
  if (mode === undefined) {
    const accept = (lowered.get('accept') ?? '').toLowerCase()
    return accept.includes('text/html') ? 'redirect_to_refresh_page' : 'respond_401'
  }
  return mode.toLowerCase() === 'navigate' ? 'redirect_to_refresh_page' : 'respond_401'
}
