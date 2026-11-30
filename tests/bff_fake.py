"""A minimal in-memory BFF used to prove the BFF vector harness runs (OH-88 S8).

`FakeBff()` complies with every scenario; each `defect` flag breaks exactly
the behaviour one scenario guards, so the tests can show the harness catches it.
This is NOT the reference BFF (that is S11): it only models the contract.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

from oort_shared.bff import expired_access_action, refresh_request_verdict, sanitize_next
from oort_shared.testing.bff import BffResponse, HubRefreshOutcome, NavigationTrace, SetCookie

SID_COOKIE = "__Host-oort_sid"
AT_COOKIE = "__Host-oort_at"


def _h(sid: str) -> str:
    return hashlib.sha256(sid.encode()).hexdigest()


class FakeBff:
    own_origin = "https://leaf.example.invalid"
    session_cookie_name = SID_COOKIE
    protected_path = "/app"
    refresh_page_path = "/auth/refreshing"
    refresh_api_path = "/api/auth/refresh"
    login_path = "/login"
    access_ttl_seconds = 900

    def __init__(self, *defects: str) -> None:
        self.defects = set(defects)
        self.now = 0.0
        self.store: dict[str, dict[str, Any]] = {}
        self._hub_calls = 0
        self._outcome: HubRefreshOutcome = "ok"
        self._access: dict[str, float] = {}  # access cookie value → exp

    # --- protocol ------------------------------------------------------------

    def login(self, *, presented_sid: str | None) -> BffResponse:
        if "keep_planted_sid" in self.defects and presented_sid:
            sid = presented_sid
        else:
            sid = secrets.token_urlsafe(32)
            if presented_sid:
                self.store.pop(_h(presented_sid), None)
        entry: dict[str, Any] = {"refresh": "r0"}
        if "keep_claims" in self.defects:
            entry["claims"] = {"sub": "u1", "email": "someone@example.invalid"}
        self.store[_h(sid)] = entry
        return BffResponse(302, {"location": "/app"}, (self._sid_cookie(sid), self._new_access()))

    def request(
        self, method: str, path: str, *, headers: Mapping[str, str], sid: str | None
    ) -> BffResponse:
        return self._handle(method, path, headers, sid, access=None)

    def navigate(
        self, path: str, *, headers: Mapping[str, str], sid: str | None, accept_cookies: bool
    ) -> NavigationTrace:
        jar: dict[str, str | None] = {"sid": sid, "at": None}
        hops: list[str] = []
        attempts = 0
        current, hdrs = path, dict(headers)
        for _ in range(10):
            hops.append(current)
            route = urlsplit(current).path
            if route == self.refresh_page_path:
                page = self._handle("GET", current, hdrs, jar["sid"], access=jar["at"])
                target = self.refresh_page_next(page)
                if attempts >= 1 and "no_anti_loop" not in self.defects:
                    current = self.login_path  # the page's one-attempt guard
                    continue
                attempts += 1
                resp = self._handle(
                    "POST", self.refresh_api_path, {"Origin": self.own_origin}, jar["sid"], None
                )
                if resp.status != 200:
                    current = self.login_path
                    continue
                if accept_cookies:
                    for cookie in resp.set_cookies:
                        if cookie.name == AT_COOKIE:
                            jar["at"] = cookie.value
                current = target
                hdrs = {"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "same-origin"}
                continue
            resp = self._handle("GET", current, hdrs, jar["sid"], access=jar["at"])
            if 300 <= resp.status < 400:
                current = resp.headers["location"]
                hdrs = {"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "same-origin"}
                continue
            return NavigationTrace(current, tuple(hops), route == self.login_path)
        return NavigationTrace(current, tuple(hops), False)

    def refresh_page_next(self, response: BffResponse) -> str:
        next_value: str = json.loads(response.body)["next"]
        return next_value

    def store_has(self, sid: str) -> bool:
        return _h(sid) in self.store

    def store_claims(self, sid: str) -> Mapping[str, Any] | None:
        entry = self.store.get(_h(sid))
        claims: Mapping[str, Any] | None = entry.get("claims") if entry else None
        return claims

    def advance_clock(self, seconds: int) -> None:
        self.now += seconds

    def hub_refresh_calls(self) -> int:
        return self._hub_calls

    def set_hub_refresh_outcome(self, outcome: HubRefreshOutcome) -> None:
        self._outcome = outcome

    def rotate_concurrently(self, sid: str) -> None:
        self.store[_h(sid)]["refresh"] = "r-winner"

    # --- the fake app --------------------------------------------------------

    def _sid_cookie(self, sid: str, *, clear: bool = False) -> SetCookie:
        attrs: dict[str, str | bool] = {
            "secure": True,
            "httponly": True,
            "path": "/",
            "samesite": "Lax",
        }
        if clear:
            attrs["max-age"] = "0"
        return SetCookie(SID_COOKIE, "" if clear else sid, attrs)

    def _new_access(self) -> SetCookie:
        value = secrets.token_urlsafe(16)
        self._access[value] = self.now + self.access_ttl_seconds
        return SetCookie(AT_COOKIE, value, {"secure": True, "httponly": True, "path": "/"})

    def _handle(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str],
        sid: str | None,
        access: str | None,
    ) -> BffResponse:
        parts = urlsplit(path)
        route = parts.path
        if route == self.refresh_api_path:
            return self._refresh_api(method, headers, sid)
        if route == self.refresh_page_path:
            return self._refresh_page(parts.query)
        if route == self.login_path:
            return BffResponse(200, {}, (), "login")
        access_ok = access is not None and self._access.get(access, -1.0) >= self.now
        if sid is not None and self.store_has(sid) and access_ok:
            return BffResponse(200, {}, (), "page")
        if "middleware_refreshes" in self.defects:
            self._hub_calls += 1
        action = expired_access_action(headers)
        if "rsc_redirects" in self.defects:
            action = "redirect_to_refresh_page"
        if action == "redirect_to_refresh_page":
            location = f"{self.refresh_page_path}?next={quote(route, safe='/')}"
            return BffResponse(303, {"location": location})
        return BffResponse(
            401, {"content-type": "application/json"}, (), '{"code":"access_expired"}'
        )

    def _refresh_page(self, query: str) -> BffResponse:
        raw = parse_qs(query).get("next", [None])[0]
        target = raw or "/" if "unsanitized_next" in self.defects else sanitize_next(raw)
        nonce = secrets.token_urlsafe(16)
        headers = {
            "cache-control": "no-store",
            "referrer-policy": "no-referrer",
            "content-security-policy": (
                f"default-src 'none'; script-src 'nonce-{nonce}'; connect-src 'self'; "
                "frame-ancestors 'none'"
            ),
        }
        if "missing_headers" in self.defects:
            headers.pop("cache-control")
        return BffResponse(200, headers, (), json.dumps({"next": target}))

    def _refresh_api(self, method: str, headers: Mapping[str, str], sid: str | None) -> BffResponse:
        origin = {k.lower(): v for k, v in headers.items()}.get("origin")
        verdict = refresh_request_verdict(method, origin, self.own_origin)
        if "no_origin_check" in self.defects and method.upper() == "POST":
            verdict = None
        if "get_refreshes" in self.defects and method.upper() == "GET":
            verdict = None
        if verdict is not None:
            return BffResponse(verdict)
        if sid is None or not self.store_has(sid):
            return BffResponse(401)
        entry = self.store[_h(sid)]
        seen = entry["refresh"]
        self._hub_calls += 1
        if self._outcome == "ok":
            entry["refresh"] = secrets.token_urlsafe(8)
            return BffResponse(200, {}, (self._new_access(),), "{}")
        if self._outcome == "refresh_superseded":
            if "superseded_logs_out" in self.defects:
                return BffResponse(401, {}, (self._sid_cookie(sid, clear=True),))
            # Re-read the store: the race winner already wrote the new refresh.
            if self.store[_h(sid)]["refresh"] != seen or entry["refresh"] == "r-winner":
                return BffResponse(200, {}, (self._new_access(),), '{"reread":true}')
            return BffResponse(503, {"retry-after": "1"})
        if "no_purge" not in self.defects:
            self.store.pop(_h(sid), None)
        return BffResponse(401, {}, (self._sid_cookie(sid, clear=True),))
