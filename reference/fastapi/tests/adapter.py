"""`BffUnderTest` adapter for the FastAPI reference (runs the S8 BFF vectors).

In-process: the app runs under Starlette's TestClient on the BFF's own
origin, the Hub is `FakeHub`, the clock is fake. `navigate` simulates a
browser: it follows redirects and, on the refresh page, does what the page's
script does (one POST to the refresh API, the session check, then
`location.replace(next)`; any failure → login), with a per-navigation
attempt marker standing in for sessionStorage.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

import jwt
from fastapi.testclient import TestClient
from oort_shared.testing.bff import (
    BffResponse,
    HubRefreshOutcome,
    NavigationTrace,
    parse_set_cookie,
)

from fake_hub import AUDIENCE, ISSUER, FakeClock, FakeHub
from oort_bff_reference.app import Bff, create_app
from oort_bff_reference.settings import (
    ACCESS_COOKIE,
    LOGIN_PATH,
    REFRESH_API_PATH,
    REFRESH_PAGE_PATH,
    SESSION_COOKIE,
    STATE_COOKIE,
    BffSettings,
)
from oort_bff_reference.store import MemoryStore
from oort_bff_reference.vault import SessionRecord, digest

OWN_ORIGIN = "https://leaf.example.invalid"
_CONFIG_RE = re.compile(r'<script type="application/json" id="oort-resume">(.*?)</script>', re.S)


def make_settings(**overrides: Any) -> BffSettings:
    values: dict[str, Any] = {
        "own_origin": OWN_ORIGIN,
        "hub_api_url": "https://hub.example.invalid/api/v1",
        "hub_issuer": ISSUER,
        "hub_launch_url": f"https://hub.example.invalid/launch/{AUDIENCE}",
        "product_slug": AUDIENCE,
        "client_type": "confidential",
        "sealing_key": b"k" * 32,
        "service_token": "ost_test_token_client",
        "single_instance_declared": True,
    }
    values.update(overrides)
    return BffSettings(**values)


def to_bff_response(response: Any) -> BffResponse:
    headers = {k.lower(): v for k, v in response.headers.items()}
    cookies = tuple(parse_set_cookie(v) for v in response.headers.get_list("set-cookie"))
    return BffResponse(response.status_code, headers, cookies, response.text)


class ReferenceBff:
    own_origin = OWN_ORIGIN
    session_cookie_name = SESSION_COOKIE
    protected_path = "/app"
    refresh_page_path = REFRESH_PAGE_PATH
    refresh_api_path = REFRESH_API_PATH
    login_path = LOGIN_PATH
    access_ttl_seconds = 900

    def __init__(self, **settings: Any) -> None:
        self.clock = FakeClock()
        self.hub = FakeHub(self.clock, access_ttl=self.access_ttl_seconds)
        self.store = MemoryStore(single_instance_declared=True, clock=self.clock)

        async def fake_sleep(seconds: float) -> None:
            self.clock.advance(seconds)
            await asyncio.sleep(0)

        self.app = create_app(
            make_settings(**settings),
            store=self.store,
            hub=self.hub,
            verifier=self.hub.verifier(),
            clock=self.clock,
            sleep=fake_sleep,
        )
        self.bff: Bff = self.app.state.bff
        self.client = TestClient(self.app, base_url=OWN_ORIGIN)

    # --- raw HTTP --------------------------------------------------------------

    def send(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        cookies: Mapping[str, str | None] | None = None,
    ) -> Any:
        hdrs = dict(headers or {})
        jar = {k: v for k, v in (cookies or {}).items() if v}
        if jar:
            hdrs["cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        try:
            return self.client.request(method, path, headers=hdrs, follow_redirects=False)
        finally:
            self.client.cookies.clear()

    def run(self, coro: Any) -> Any:
        return asyncio.run(coro)

    # --- BffUnderTest ----------------------------------------------------------

    def login_raw(self, *, presented_sid: str | None, next_path: str = "/app") -> Any:
        start = self.send("GET", f"{LOGIN_PATH}?next={next_path}")
        state = next(c.value for c in to_bff_response(start).set_cookies if c.name == STATE_COOKIE)
        query = dict(p.split("=", 1) for p in urlsplit(start.headers["location"]).query.split("&"))
        code = self.hub.issue_code(query["code_challenge"])
        return self.send(
            "GET",
            f"/auth/callback?code={code}",
            cookies={SESSION_COOKIE: presented_sid, STATE_COOKIE: state},
        )

    def login(self, *, presented_sid: str | None) -> BffResponse:
        return to_bff_response(self.login_raw(presented_sid=presented_sid))

    def request(
        self, method: str, path: str, *, headers: Mapping[str, str], sid: str | None
    ) -> BffResponse:
        return to_bff_response(
            self.send(method, path, headers=headers, cookies={SESSION_COOKIE: sid})
        )

    def navigate(
        self, path: str, *, headers: Mapping[str, str], sid: str | None, accept_cookies: bool
    ) -> NavigationTrace:
        jar: dict[str, str | None] = {SESSION_COOKIE: sid, ACCESS_COOKIE: None}
        hops: list[str] = []
        attempted: set[str] = set()
        current, hdrs = path, dict(headers)
        same_origin_nav = {"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "same-origin"}

        def keep(response: Any) -> None:
            if not accept_cookies:
                return
            for cookie in to_bff_response(response).set_cookies:
                jar[cookie.name] = None if cookie.clears else cookie.value

        for _ in range(10):
            hops.append(current)
            parts = urlsplit(current)
            if parts.netloc and parts.netloc != urlsplit(OWN_ORIGIN).netloc:
                return NavigationTrace(current, tuple(hops), False)
            if parts.path == LOGIN_PATH:
                return NavigationTrace(current, tuple(hops), True)
            response = self.send("GET", current, headers=hdrs, cookies=jar)
            keep(response)
            if 300 <= response.status_code < 400:
                current, hdrs = response.headers["location"], same_origin_nav
                continue
            if parts.path != REFRESH_PAGE_PATH:
                return NavigationTrace(current, tuple(hops), False)
            # The refresh page's script, step by step.
            cfg = self.page_config(response.text)
            if cfg["next"] in attempted:
                current = cfg["login"]
                continue
            attempted.add(cfg["next"])
            refreshed = self.send(
                "POST", cfg["refresh"], headers={"Origin": OWN_ORIGIN}, cookies=jar
            )
            keep(refreshed)
            if not 200 <= refreshed.status_code < 300:
                current = cfg["login"]
                continue
            check = self.send("GET", cfg["session"], cookies=jar)
            if not 200 <= check.status_code < 300:
                current = cfg["login"]
                continue
            current, hdrs = cfg["next"], same_origin_nav
        return NavigationTrace(current, tuple(hops), False)

    @staticmethod
    def page_config(html: str) -> dict[str, str]:
        match = _CONFIG_RE.search(html)
        if match is None:
            raise AssertionError("refresh page has no embedded config")
        data: dict[str, str] = json.loads(match.group(1))
        return data

    def refresh_page_next(self, response: BffResponse) -> str:
        return self.page_config(response.body)["next"]

    def store_has(self, sid: str) -> bool:
        return self.run(self.bff.vault.get_session(digest(sid))) is not None

    def store_claims(self, sid: str) -> Mapping[str, Any] | None:
        h = digest(sid)
        record = self.run(self.bff.vault.get_access(h, usable_only=False))
        if record is None:
            return None
        claims: dict[str, Any] = jwt.decode(
            record.access_token, options={"verify_signature": False}
        )
        return claims

    def advance_clock(self, seconds: int) -> None:
        self.clock.advance(seconds)

    def hub_refresh_calls(self) -> int:
        return self.hub.refresh_calls

    def set_hub_refresh_outcome(self, outcome: HubRefreshOutcome) -> None:
        self.hub.outcome = outcome

    def rotate_concurrently(self, sid: str) -> None:
        """What the race winner does: writes the rotated refresh and the new access."""
        h = digest(sid)

        async def winner() -> None:
            record = await self.bff.vault.get_session(h)
            assert record is not None
            pair = self.hub.new_pair()
            await self.bff.store_pair(h, pair, record.generation + 1)

        self.run(winner())

    # --- conveniences for the reference's own tests ------------------------------

    def session_value(self, response: Any, name: str = SESSION_COOKIE) -> str | None:
        for cookie in to_bff_response(response).set_cookies:
            if cookie.name == name:
                value: str = cookie.value
                return value
        return None

    def session_record(self, sid: str) -> SessionRecord | None:
        record: SessionRecord | None = self.run(self.bff.vault.get_session(digest(sid)))
        return record
