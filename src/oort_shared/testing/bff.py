"""Runnable BFF vectors (OH-88 S8) for the reference BFF of S11 and the leaves.

The normative guide and the reference BFF are S11. This module fixes the
vectors they must pass, in two parts:

1. data-driven decisions (`bff_vectors.json` sections `sanitize_next`,
   `refresh_request`, `expired_access_action`), checked against any function
   with the same signature as the reference ones in `oort_shared.bff`;
2. behavioural scenarios, run against an adapter that implements
   `BffUnderTest` (in-process: the adapter drives the BFF app with a test
   client, stubs the Hub, and simulates a browser for `navigate`).

    from oort_shared.testing.bff import bff_scenario_ids, run_bff_scenario

    @pytest.mark.parametrize("scenario", bff_scenario_ids())
    def test_bff_vectors(scenario):
        run_bff_scenario(scenario, MyBffAdapter())   # a FRESH adapter per scenario
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from typing import Any, Literal, Protocol
from urllib.parse import quote, urlsplit

from oort_shared.testing.token_vectors import VectorFailure

HubRefreshOutcome = Literal["ok", "refresh_superseded", "invalid_grant"]


@dataclass(frozen=True)
class SetCookie:
    """One parsed Set-Cookie. `attributes` keys are lower-case
    (`secure`, `httponly`, `path`, `samesite`, `max-age`, `expires`); flags map to True."""

    name: str
    value: str
    attributes: Mapping[str, str | bool] = field(default_factory=dict)

    @property
    def clears(self) -> bool:
        max_age = self.attributes.get("max-age")
        return self.value == "" or (isinstance(max_age, str) and max_age.strip() in ("0", "-1"))


@dataclass(frozen=True)
class BffResponse:
    status: int
    headers: Mapping[str, str] = field(default_factory=dict)  # lower-case names
    set_cookies: tuple[SetCookie, ...] = ()
    body: str = ""


@dataclass(frozen=True)
class NavigationTrace:
    """What a simulated browser saw while following a navigation to the end
    (redirects, the intermediate page's POST + location.replace)."""

    final_url: str  # path (+query) on the BFF's origin, or an absolute URL elsewhere
    hops: tuple[str, ...]
    ended_on_login: bool


def parse_set_cookie(header: str) -> SetCookie:
    parts = [p.strip() for p in header.split(";")]
    name, _, value = parts[0].partition("=")
    attributes: dict[str, str | bool] = {}
    for part in parts[1:]:
        if not part:
            continue
        key, sep, val = part.partition("=")
        attributes[key.strip().lower()] = val.strip() if sep else True
    return SetCookie(name=name.strip(), value=value.strip(), attributes=attributes)


class BffUnderTest(Protocol):
    """Adapter a BFF implementation provides to run the scenarios.

    Paths are on the BFF's own origin. `sid` is the session cookie value the
    request carries (None = no session cookie). The adapter stubs the Hub:
    `hub_refresh_calls` counts calls to the Hub's `/auth/refresh`, and
    `set_hub_refresh_outcome` chooses what the next ones answer.
    """

    own_origin: str
    session_cookie_name: str
    protected_path: str
    refresh_page_path: str
    refresh_api_path: str
    login_path: str
    access_ttl_seconds: int

    def login(self, *, presented_sid: str | None) -> BffResponse:
        """Complete the login callback (valid state/verifier; the Hub's exchange stubbed OK)."""
        ...

    def request(
        self, method: str, path: str, *, headers: Mapping[str, str], sid: str | None
    ) -> BffResponse: ...

    def navigate(
        self, path: str, *, headers: Mapping[str, str], sid: str | None, accept_cookies: bool
    ) -> NavigationTrace:
        """Simulate a browser following the flow (redirects, the refresh page's
        POST and `location.replace(next)`), storing Set-Cookie only when
        `accept_cookies`. Stops at the first page that is neither a redirect nor
        the refresh page, or after 10 hops."""
        ...

    def refresh_page_next(self, response: BffResponse) -> str:
        """The `next` the server embedded in the refresh page."""
        ...

    def store_has(self, sid: str) -> bool: ...

    def store_claims(self, sid: str) -> Mapping[str, Any] | None:
        """Claims (or any identity data) the BFF keeps for `sid`; None when none."""
        ...

    def advance_clock(self, seconds: int) -> None: ...

    def hub_refresh_calls(self) -> int: ...

    def set_hub_refresh_outcome(self, outcome: HubRefreshOutcome) -> None: ...

    def rotate_concurrently(self, sid: str) -> None:
        """Simulate the race winner writing the new refresh for `sid` into the store."""
        ...


@cache
def load_bff_vectors() -> dict[str, Any]:
    text = resources.files("oort_shared.vectors").joinpath("bff_vectors.json").read_text("utf-8")
    data: dict[str, Any] = json.loads(text)
    return data


def bff_scenario_ids() -> list[str]:
    return [s["id"] for s in load_bff_vectors()["scenarios"]]


# --- data-driven sections ----------------------------------------------------


def check_sanitize_next(fn: Callable[[str | None], str]) -> None:
    for case in load_bff_vectors()["sanitize_next"]:
        got = fn(case["input"])
        if got != case["expected"]:
            raise VectorFailure(
                f"sanitize_next({case['input']!r}) = {got!r}, want {case['expected']!r}"
            )


def check_refresh_request(fn: Callable[[str, str | None, str], int | None]) -> None:
    for case in load_bff_vectors()["refresh_request"]:
        got = fn(case["method"], case["origin"], case["own_origin"])
        if got != case["expected_status"]:
            raise VectorFailure(f"refresh_request({case}) = {got!r}")


def check_expired_access_action(fn: Callable[[Mapping[str, str]], str]) -> None:
    for case in load_bff_vectors()["expired_access_action"]:
        got = fn(case["headers"])
        if got != case["expected"]:
            raise VectorFailure(f"expired_access_action({case['headers']}) = {got!r}")


# --- behavioural scenarios ---------------------------------------------------


def _fail(scenario: str, message: str) -> VectorFailure:
    return VectorFailure(f"{scenario}: {message}")


def _session_cookie(bff: BffUnderTest, response: BffResponse) -> SetCookie | None:
    for cookie in response.set_cookies:
        if cookie.name == bff.session_cookie_name:
            return cookie
    return None


def _login(bff: BffUnderTest, scenario: str) -> str:
    response = bff.login(presented_sid=None)
    cookie = _session_cookie(bff, response)
    if cookie is None or cookie.clears:
        raise _fail(scenario, "login did not set the session cookie")
    return cookie.value


def _expired_session(bff: BffUnderTest, scenario: str) -> str:
    sid = _login(bff, scenario)
    bff.advance_clock(bff.access_ttl_seconds + 61)
    return sid


def _same_origin_path(bff: BffUnderTest, location: str) -> str | None:
    parts = urlsplit(location)
    if parts.scheme or parts.netloc:
        own = urlsplit(bff.own_origin)
        if (parts.scheme, parts.netloc.lower()) != (own.scheme, own.netloc.lower()):
            return None
    return parts.path


def _expect_401_no_refresh(
    bff: BffUnderTest, scenario: str, headers: Mapping[str, str], path: str | None = None
) -> None:
    sid = _expired_session(bff, scenario)
    before = bff.hub_refresh_calls()
    response = bff.request("GET", path or bff.protected_path, headers=headers, sid=sid)
    if 300 <= response.status < 400:
        raise _fail(scenario, f"answered {response.status} (a redirect) instead of 401")
    if response.status != 401:
        raise _fail(scenario, f"answered {response.status}, want 401")
    if bff.hub_refresh_calls() != before:
        raise _fail(scenario, "called the Hub's /auth/refresh")


def _sid_fixation(bff: BffUnderTest, s: str) -> None:
    planted = "planted-sid-" + "x" * 32
    response = bff.login(presented_sid=planted)
    cookie = _session_cookie(bff, response)
    if cookie is None:
        raise _fail(s, "callback did not set the session cookie")
    if cookie.value == planted:
        raise _fail(s, "callback kept the pre-login sid")
    if not cookie.name.startswith("__Host-"):
        raise _fail(s, "session cookie is not __Host- prefixed")
    attrs = cookie.attributes
    if attrs.get("secure") is not True or attrs.get("httponly") is not True:
        raise _fail(s, "session cookie must be Secure and HttpOnly")
    if attrs.get("path") != "/":
        raise _fail(s, "session cookie must have Path=/")
    if str(attrs.get("samesite", "")).lower() != "lax":
        raise _fail(s, "session cookie must be SameSite=Lax")
    if "domain" in attrs:
        raise _fail(s, "session cookie must not set Domain")
    if bff.store_has(planted):
        raise _fail(s, "store has an entry for the planted sid")
    if not bff.store_has(cookie.value):
        raise _fail(s, "store has no entry for the new sid")


def _middleware_never_refreshes(bff: BffUnderTest, s: str) -> None:
    sid = _expired_session(bff, s)
    before = bff.hub_refresh_calls()
    response = bff.request(
        "GET",
        bff.protected_path,
        headers={"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"},
        sid=sid,
    )
    if not 300 <= response.status < 400:
        raise _fail(s, f"navigation answered {response.status}, want a redirect")
    path = _same_origin_path(bff, response.headers.get("location", ""))
    if path != bff.refresh_page_path:
        raise _fail(s, "navigation was not sent to the same-origin refresh page")
    if bff.hub_refresh_calls() != before:
        raise _fail(s, "the middleware called the Hub's /auth/refresh")


def _rsc_expired_is_401(bff: BffUnderTest, s: str) -> None:
    _expect_401_no_refresh(bff, s, {"RSC": "1", "Sec-Fetch-Mode": "cors"})


def _fetch_expired_is_401(bff: BffUnderTest, s: str) -> None:
    _expect_401_no_refresh(bff, s, {"Sec-Fetch-Mode": "cors", "Accept": "application/json"})


def _prefetch_never_refreshes(bff: BffUnderTest, s: str) -> None:
    _expect_401_no_refresh(bff, s, {"Next-Router-Prefetch": "1", "RSC": "1"})
    _expect_401_no_refresh(bff, s, {"Purpose": "prefetch", "Sec-Fetch-Mode": "navigate"})


def _refresh_status(bff: BffUnderTest, s: str, method: str, origin: str | None, want: int) -> None:
    sid = _login(bff, s)
    before = bff.hub_refresh_calls()
    headers = {"Origin": origin} if origin is not None else {}
    response = bff.request(method, bff.refresh_api_path, headers=headers, sid=sid)
    if response.status != want:
        raise _fail(s, f"{method} Origin={origin!r} answered {response.status}, want {want}")
    if bff.hub_refresh_calls() != before:
        raise _fail(s, "called the Hub's /auth/refresh")


def _refresh_get_is_405(bff: BffUnderTest, s: str) -> None:
    _refresh_status(bff, s, "GET", bff.own_origin, 405)


def _refresh_post_without_origin_is_403(bff: BffUnderTest, s: str) -> None:
    _refresh_status(bff, s, "POST", None, 403)
    _refresh_status(bff, s, "POST", "null", 403)


def _refresh_post_cross_origin_is_403(bff: BffUnderTest, s: str) -> None:
    _refresh_status(bff, s, "POST", "https://evil.example", 403)


def _refresh_post_same_origin_rotates_once(bff: BffUnderTest, s: str) -> None:
    sid = _expired_session(bff, s)
    bff.set_hub_refresh_outcome("ok")
    before = bff.hub_refresh_calls()
    response = bff.request(
        "POST", bff.refresh_api_path, headers={"Origin": bff.own_origin}, sid=sid
    )
    if not 200 <= response.status < 300:
        raise _fail(s, f"same-origin POST answered {response.status}")
    if bff.hub_refresh_calls() != before + 1:
        raise _fail(s, "same-origin POST did not call the Hub exactly once")


def _refresh_page_sanitizes_next(bff: BffUnderTest, s: str) -> None:
    sid = _expired_session(bff, s)
    for raw in ("//evil.com", "javascript:alert(1)", "/\\evil.com"):
        path = f"{bff.refresh_page_path}?next={quote(raw, safe='')}"
        response = bff.request("GET", path, headers={"Sec-Fetch-Mode": "navigate"}, sid=sid)
        if response.status != 200:
            raise _fail(s, f"refresh page answered {response.status}")
        if bff.refresh_page_next(response) != "/":
            raise _fail(s, f"next={raw!r} was not reduced to /")


def _refresh_page_headers(bff: BffUnderTest, s: str) -> None:
    sid = _expired_session(bff, s)
    before = bff.hub_refresh_calls()
    response = bff.request(
        "GET", f"{bff.refresh_page_path}?next=%2F", headers={"Sec-Fetch-Mode": "navigate"}, sid=sid
    )
    headers = {k.lower(): v for k, v in response.headers.items()}
    if "no-store" not in headers.get("cache-control", "").lower():
        raise _fail(s, "Cache-Control lacks no-store")
    if headers.get("referrer-policy", "").lower() != "no-referrer":
        raise _fail(s, "Referrer-Policy is not no-referrer")
    csp = headers.get("content-security-policy", "")
    if "'nonce-" not in csp or "'unsafe-inline'" in csp or "frame-ancestors 'none'" not in csp:
        raise _fail(s, "CSP must have a nonce, no 'unsafe-inline' and frame-ancestors 'none'")
    if bff.hub_refresh_calls() != before:
        raise _fail(s, "rendering the refresh page called the Hub's /auth/refresh")


def _anti_loop(bff: BffUnderTest, s: str) -> None:
    sid = _expired_session(bff, s)
    bff.set_hub_refresh_outcome("ok")
    before = bff.hub_refresh_calls()
    trace = bff.navigate(
        bff.protected_path, headers={"Sec-Fetch-Mode": "navigate"}, sid=sid, accept_cookies=False
    )
    if not trace.ended_on_login:
        raise _fail(s, f"flow did not end on login (hops: {list(trace.hops)})")
    if bff.hub_refresh_calls() - before > 1:
        raise _fail(s, "more than one Hub refresh for one navigation")


def _cross_site_navigation_reaches_destination(bff: BffUnderTest, s: str) -> None:
    sid = _expired_session(bff, s)
    bff.set_hub_refresh_outcome("ok")
    before = bff.hub_refresh_calls()
    trace = bff.navigate(
        bff.protected_path,
        headers={"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "cross-site"},
        sid=sid,
        accept_cookies=True,
    )
    if trace.ended_on_login or _same_origin_path(bff, trace.final_url) != bff.protected_path:
        raise _fail(s, f"cross-site navigation did not reach the page (hops: {list(trace.hops)})")
    if bff.hub_refresh_calls() - before != 1:
        raise _fail(s, "cross-site navigation did not refresh exactly once")


def _refresh_superseded_rereads_store(bff: BffUnderTest, s: str) -> None:
    sid = _expired_session(bff, s)
    bff.rotate_concurrently(sid)
    bff.set_hub_refresh_outcome("refresh_superseded")
    response = bff.request(
        "POST", bff.refresh_api_path, headers={"Origin": bff.own_origin}, sid=sid
    )
    if response.status == 401:
        raise _fail(s, "refresh_superseded was turned into a 401 (logout)")
    cookie = _session_cookie(bff, response)
    if cookie is not None and cookie.clears:
        raise _fail(s, "refresh_superseded cleared the session cookie")
    if not bff.store_has(sid):
        raise _fail(s, "refresh_superseded dropped the session from the store")


def _no_claims_after_exp(bff: BffUnderTest, s: str) -> None:
    sid = _expired_session(bff, s)
    claims = bff.store_claims(sid)
    if claims:
        raise _fail(s, f"store keeps claims after exp: {sorted(claims)}")


def _purge_on_401(bff: BffUnderTest, s: str) -> None:
    sid = _expired_session(bff, s)
    bff.set_hub_refresh_outcome("invalid_grant")
    response = bff.request(
        "POST", bff.refresh_api_path, headers={"Origin": bff.own_origin}, sid=sid
    )
    if response.status != 401:
        raise _fail(s, f"refused refresh answered {response.status}, want 401")
    if bff.store_has(sid):
        raise _fail(s, "store still has the sid after the Hub refused the refresh")


_SCENARIOS: dict[str, Callable[[BffUnderTest, str], None]] = {
    "sid_fixation": _sid_fixation,
    "middleware_never_refreshes": _middleware_never_refreshes,
    "rsc_expired_is_401": _rsc_expired_is_401,
    "fetch_expired_is_401": _fetch_expired_is_401,
    "prefetch_never_refreshes": _prefetch_never_refreshes,
    "refresh_get_is_405": _refresh_get_is_405,
    "refresh_post_without_origin_is_403": _refresh_post_without_origin_is_403,
    "refresh_post_cross_origin_is_403": _refresh_post_cross_origin_is_403,
    "refresh_post_same_origin_rotates_once": _refresh_post_same_origin_rotates_once,
    "refresh_page_sanitizes_next": _refresh_page_sanitizes_next,
    "refresh_page_headers": _refresh_page_headers,
    "anti_loop": _anti_loop,
    "cross_site_navigation_reaches_destination": _cross_site_navigation_reaches_destination,
    "refresh_superseded_rereads_store": _refresh_superseded_rereads_store,
    "no_claims_after_exp": _no_claims_after_exp,
    "purge_on_401": _purge_on_401,
}


def run_bff_scenario(scenario_id: str, bff: BffUnderTest) -> None:
    """Run one scenario; raise VectorFailure when the BFF does not comply."""
    try:
        check = _SCENARIOS[scenario_id]
    except KeyError:
        raise ValueError(f"unknown BFF scenario {scenario_id!r}") from None
    check(bff, scenario_id)
