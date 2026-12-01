// The intermediate refresh page (D98, D102). Same page and same script as the
// FastAPI reference (reference/fastapi/oort_bff_reference/page.py). Edge-safe.

import { LOGIN_PATH, NO_STORE, REFRESH_API_PATH, SESSION_API_PATH } from './constants'

export const CONFIG_ELEMENT_ID = 'oort-resume'

/**
 * The page's only script. It reads the server-embedded config (never
 * `location.search`), tries once per navigation (sessionStorage marker),
 * POSTs the refresh API, confirms the access cookie was stored, then
 * `location.replace(next)`; any failure → login.
 */
export const RESUME_SCRIPT = `(function () {
  var cfg;
  try {
    cfg = JSON.parse(document.getElementById('oort-resume').textContent);
  } catch (e) {
    return;
  }
  var KEY = 'oort_bff_resume';
  var WINDOW_MS = 30000;
  function clearMarker() { try { sessionStorage.removeItem(KEY); } catch (e) {} }
  function toLogin() { clearMarker(); location.replace(cfg.login); }
  var now = Date.now();
  var previous = null;
  try { previous = JSON.parse(sessionStorage.getItem(KEY) || 'null'); } catch (e) {}
  if (previous && previous.next === cfg.next && now - previous.at < WINDOW_MS) {
    toLogin();
    return;
  }
  try { sessionStorage.setItem(KEY, JSON.stringify({ next: cfg.next, at: now })); } catch (e) {}
  fetch(cfg.refresh, { method: 'POST', credentials: 'same-origin', cache: 'no-store' })
    .then(function (r) {
      if (!r.ok) { throw new Error('refresh'); }
      return fetch(cfg.session, { credentials: 'same-origin', cache: 'no-store' });
    })
    .then(function (r) {
      if (!r.ok) { throw new Error('session'); }
      location.replace(cfg.next);
    })
    .catch(toLogin);
})();`

export function newNonce (): string {
  const bytes = new Uint8Array(18)
  crypto.getRandomValues(bytes)
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** JSON that cannot close the <script> element nor be read as HTML. */
export function scriptSafeJson (value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029')
}

function escapeHtml (value: string): string {
  return value.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/'/g, '&#x27;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

export function loginUrl (next: string): string {
  return `${LOGIN_PATH}?next=${encodeURIComponent(next)}`
}

/** `next` MUST already be sanitized (`sanitizeNext`). */
export function renderRefreshPage (next: string, nonce: string): string {
  const login = loginUrl(next)
  const config = scriptSafeJson({ next, login, refresh: REFRESH_API_PATH, session: SESSION_API_PATH })
  const loginAttr = escapeHtml(login)
  return `<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Retomando a sessão</title>
<noscript><meta http-equiv="refresh" content="0;url=${loginAttr}"></noscript>
</head>
<body>
<p>Retomando sua sessão…</p>
<p><a href="${loginAttr}">Entrar novamente</a></p>
<script type="application/json" id="${CONFIG_ELEMENT_ID}">${config}</script>
<script nonce="${escapeHtml(nonce)}">${RESUME_SCRIPT}</script>
</body>
</html>`
}

export function refreshPageHeaders (nonce: string): Record<string, string> {
  return {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': NO_STORE,
    Pragma: 'no-cache',
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': [
      "default-src 'none'",
      `script-src 'nonce-${nonce}'`,
      "connect-src 'self'",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
    ].join('; '),
  }
}
