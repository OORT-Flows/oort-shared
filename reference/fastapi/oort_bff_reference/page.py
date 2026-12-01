"""The intermediate refresh page (D98, D102).

A minimal same-origin page with no user data. Its one script (nonce'd):

1. reads its config from a server-embedded JSON block (never `location.search`);
2. allows **one** attempt per navigation (a sessionStorage marker per `next`;
   a second arrival within 30 s goes to login);
3. `fetch POST` the refresh API, then confirms the new access cookie was
   stored (`GET` the session API) — a browser that drops the cookie would
   otherwise loop through the middleware;
4. `location.replace(next)`; any failure → `location.replace(login)`.

Without JS: `<noscript>` meta refresh to login. The same script is shipped by
the Next reference (`reference/next/lib/bff/resumePage.ts`).
"""

from __future__ import annotations

import json
import secrets
from html import escape
from typing import Any
from urllib.parse import quote

from oort_bff_reference.settings import LOGIN_PATH, REFRESH_API_PATH, SESSION_API_PATH

CONFIG_ELEMENT_ID = "oort-resume"
MARKER_KEY = "oort_bff_resume"
LOOP_WINDOW_MS = 30_000

RESUME_SCRIPT = """(function () {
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
})();"""


def new_nonce() -> str:
    return secrets.token_urlsafe(18)


def script_safe_json(value: Any) -> str:
    """JSON that cannot close the <script> element nor be read as HTML."""
    return (
        json.dumps(value)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace(" ", "\\u2028")
        .replace(" ", "\\u2029")
    )


def login_url(next_path: str) -> str:
    return f"{LOGIN_PATH}?next={quote(next_path, safe='')}"


def render_refresh_page(next_path: str, nonce: str) -> str:
    """`next_path` MUST already be sanitized (`oort_shared.bff.sanitize_next`)."""
    login = login_url(next_path)
    config = script_safe_json(
        {
            "next": next_path,
            "login": login,
            "refresh": REFRESH_API_PATH,
            "session": SESSION_API_PATH,
        }
    )
    login_attr = escape(login, quote=True)
    return f"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Retomando a sessão</title>
<noscript><meta http-equiv="refresh" content="0;url={login_attr}"></noscript>
</head>
<body>
<p>Retomando sua sessão…</p>
<p><a href="{login_attr}">Entrar novamente</a></p>
<script type="application/json" id="{CONFIG_ELEMENT_ID}">{config}</script>
<script nonce="{escape(nonce, quote=True)}">{RESUME_SCRIPT}</script>
</body>
</html>"""


def refresh_page_headers(nonce: str) -> dict[str, str]:
    return {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store, private",
        "Pragma": "no-cache",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "; ".join(
            [
                "default-src 'none'",
                f"script-src 'nonce-{nonce}'",
                "connect-src 'self'",
                "base-uri 'none'",
                "form-action 'none'",
                "frame-ancestors 'none'",
            ]
        ),
    }
