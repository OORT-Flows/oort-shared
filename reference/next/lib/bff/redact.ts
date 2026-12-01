// Redaction of single-use secrets in the request target before any log line
// (B-7a, ASVS V7.1.1): the launch `code` and the login `state` on
// /auth/callback, the WS `ticket` on /ws. Mirror of
// reference/fastapi/oort_bff_reference/access_log.py. Edge-safe.
//
// Next itself does not log request URLs in production; a leaf that logs
// requests (custom logger, APM, proxy) passes the target through this first.
// Platform request logs (e.g. Vercel) record the full URL: keep them out of
// long-term drains or filter these parameters there.

export const REDACTED_PARAMS: ReadonlySet<string> = new Set(['code', 'state', 'ticket'])
export const REDACTED = '[redacted]'

/** `/auth/callback?code=X&next=/a` → `/auth/callback?code=[redacted]&next=/a`. */
export function redactTarget (target: string): string {
  const at = target.indexOf('?')
  if (at < 0) return target
  const params = new URLSearchParams(target.slice(at + 1))
  if (![...params.keys()].some((name) => REDACTED_PARAMS.has(name))) return target
  const parts = [...params.entries()].map(([name, value]) =>
    `${encodeURIComponent(name)}=${REDACTED_PARAMS.has(name) ? REDACTED : encodeURIComponent(value).replace(/%2F/gi, '/')}`)
  return `${target.slice(0, at)}?${parts.join('&')}`
}
