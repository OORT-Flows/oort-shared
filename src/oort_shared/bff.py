"""Reference decisions of the leaf BFF contract (OH-88 S8; normative guide in S11).

Pure functions, framework-free, so the FastAPI reference BFF uses them as is
and the TS mirror reproduces them against the same vectors
(`oort_shared/vectors/bff_vectors.json`):

- `sanitize_next` — the `next` of the refresh page is a same-origin relative
  path or `/` (D95, D102).
- `refresh_request_verdict` — the refresh endpoint only rotates on a POST whose
  `Origin` is the BFF's own origin (D98, D102).
- `expired_access_action` — with an expired/absent access token, a document
  navigation goes to the intermediate refresh page; RSC, fetch and prefetch get
  a 401 and never a 3xx, and nothing here refreshes (D72, D82, D92).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final, Literal
from urllib.parse import urlsplit

MAX_NEXT_LENGTH: Final = 2048
_ENCODED_SLASH_PREFIXES: Final = ("/%2f", "/%5c")


def sanitize_next(raw: str | None, *, fallback: str = "/") -> str:
    """Return `raw` when it is a same-origin relative path, else `fallback`.

    Refused: empty, too long, control characters (browsers strip tab/CR/LF, so
    `/\\t/evil.com` would become `//evil.com`), any backslash (`/\\evil.com` is
    `//evil.com` to a browser), protocol-relative `//`, any scheme
    (`javascript:`, `https:`), and a leading percent-encoded slash/backslash.
    """
    if not isinstance(raw, str) or not raw or len(raw) > MAX_NEXT_LENGTH:
        return fallback
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return fallback
    if "\\" in raw:
        return fallback
    if not raw.startswith("/") or raw.startswith("//"):
        return fallback
    if raw.lower().startswith(_ENCODED_SLASH_PREFIXES):
        return fallback
    parts = urlsplit(raw)
    if parts.scheme or parts.netloc:
        return fallback
    return raw


def _origin(value: str) -> str | None:
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return None
    return f"{parts.scheme}://{parts.netloc.lower()}"


def refresh_request_verdict(method: str, origin: str | None, own_origin: str) -> int | None:
    """HTTP status to answer instead of refreshing, or None to proceed.

    GET (or any non-POST) → 405: no GET ever rotates a refresh (D98).
    POST without `Origin`, with `Origin: null`, or from another origin → 403.
    """
    if method.upper() != "POST":
        return 405
    if origin is None or origin.strip().lower() == "null":
        return 403
    expected = _origin(own_origin)
    presented = _origin(origin.strip())
    if expected is None or presented is None or presented != expected:
        return 403
    return None


ExpiredAccessAction = Literal["redirect_to_refresh_page", "respond_401"]


def expired_access_action(headers: Mapping[str, str]) -> ExpiredAccessAction:
    """What the middleware does when the access token is absent or expired.

    Only a top-level document navigation (`Sec-Fetch-Mode: navigate`, no
    `RSC`, not a prefetch; without Fetch Metadata, an `Accept: text/html`
    request) is redirected to the intermediate refresh page.
    Everything else (RSC, fetch, prefetch, unknown) gets 401 `access_expired`.
    The middleware never calls the Hub's `/auth/refresh` itself (D82).
    """
    lowered = {k.lower(): v for k, v in headers.items()}
    if "rsc" in lowered or "next-router-prefetch" in lowered:
        return "respond_401"
    purpose = (lowered.get("purpose") or lowered.get("sec-purpose") or "").lower()
    if "prefetch" in purpose:
        return "respond_401"
    mode = lowered.get("sec-fetch-mode")
    if mode is None:
        # Browser without Fetch Metadata: a document request asks for HTML.
        accept = lowered.get("accept", "").lower()
        return "redirect_to_refresh_page" if "text/html" in accept else "respond_401"
    return "redirect_to_refresh_page" if mode.lower() == "navigate" else "respond_401"
