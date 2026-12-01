"""Refresh API and middleware (D54, D72, D82, D84, D92, D98, D102, D30)."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest

from adapter import OWN_ORIGIN, ReferenceBff, to_bff_response
from oort_bff_reference.settings import (
    ACCESS_COOKIE,
    LOCK_TTL_MS,
    LOSER_POLL_SECONDS,
    SESSION_COOKIE,
)
from oort_bff_reference.vault import AccessRecord, access_cookie_value, digest, lock_key

SAME = {"Origin": OWN_ORIGIN}


def login(ref: ReferenceBff) -> str:
    sid = ref.session_value(ref.login_raw(presented_sid=None))
    assert sid is not None
    return sid


def expired(ref: ReferenceBff) -> str:
    sid = login(ref)
    ref.clock.advance(900 + 61)
    return sid


def post_refresh(ref: ReferenceBff, sid: str, headers: dict[str, str] | None = None) -> Any:
    return ref.send(
        "POST",
        "/api/auth/refresh",
        headers=SAME if headers is None else headers,
        cookies={SESSION_COOKIE: sid},
    )


def test_refresh_happy_path_sets_new_access_cookie(ref: ReferenceBff) -> None:
    sid = expired(ref)
    response = post_refresh(ref, sid)
    assert response.status_code == 200
    assert response.json() == {"expires_in": 900}
    assert response.headers["cache-control"].startswith("no-store")
    cookies = {c.name: c for c in to_bff_response(response).set_cookies}
    assert set(cookies) == {ACCESS_COOKIE}
    assert ref.hub.refresh_calls == 1
    record = ref.session_record(sid)
    assert record is not None and record.generation == 2


def test_refresh_with_usable_access_does_not_call_the_hub(ref: ReferenceBff) -> None:
    sid = login(ref)
    assert post_refresh(ref, sid).status_code == 200
    assert ref.hub.refresh_calls == 0


@pytest.mark.parametrize("method", ["GET", "PUT", "DELETE"])
def test_sec_d98_non_post_is_405(ref: ReferenceBff, method: str) -> None:
    sid = expired(ref)
    response = ref.send(method, "/api/auth/refresh", headers=SAME, cookies={SESSION_COOKIE: sid})
    assert response.status_code == 405
    assert response.headers["allow"] == "POST"
    assert ref.hub.refresh_calls == 0


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Origin": "null"},
        {"Origin": "https://evil.example"},
        {"Origin": "http://leaf.example.invalid"},
    ],
)
def test_sec_d102_post_without_same_origin_is_403(
    ref: ReferenceBff, headers: dict[str, str]
) -> None:
    sid = expired(ref)
    assert post_refresh(ref, sid, headers).status_code == 403
    assert ref.hub.refresh_calls == 0


def test_no_session_cookie_is_401(ref: ReferenceBff) -> None:
    response = ref.send("POST", "/api/auth/refresh", headers=SAME)
    assert response.status_code == 401
    assert ref.hub.refresh_calls == 0


def test_sec_d30_hub_refusal_purges_and_clears_cookies(ref: ReferenceBff) -> None:
    sid = expired(ref)
    ref.hub.outcome = "invalid_grant"
    response = post_refresh(ref, sid)
    assert response.status_code == 401
    assert all(c.clears for c in to_bff_response(response).set_cookies)
    assert not ref.store_has(sid)
    assert ref.store.keys() == []


def test_hub_unavailable_is_503_and_keeps_the_session(ref: ReferenceBff) -> None:
    sid = expired(ref)
    ref.hub.outcome = "unavailable"
    response = post_refresh(ref, sid)
    assert response.status_code == 503
    assert response.headers["retry-after"] == "1"
    assert to_bff_response(response).set_cookies == ()
    assert ref.store_has(sid)


def test_sec_d54_superseded_rereads_store_and_serves_the_winner(ref: ReferenceBff) -> None:
    sid = expired(ref)
    h = digest(sid)
    ref.hub.outcome = "refresh_superseded"
    winner: list[AccessRecord] = []

    async def winner_writes_during_the_poll(seconds: float) -> None:
        # The loser already re-read the store once and found nothing. The
        # concurrent request that won the rotation writes now, inside the
        # loser's poll interval, so the next re-read must find it. Awaited, not
        # raced: the winner's verify may hop to a worker thread (JWKS refetch
        # after the fake clock jump), which no fixed number of yields outlasts.
        ref.clock.advance(seconds)
        if not winner:
            record = await ref.bff.vault.get_session(h)
            assert record is not None
            stored = await ref.bff.store_pair(h, ref.hub.new_pair(), record.generation + 1)
            assert stored is not None
            winner.append(stored)

    ref.bff.sleep = winner_writes_during_the_poll
    response = post_refresh(ref, sid)
    assert len(winner) == 1  # the loser polled, and the winner wrote during that poll
    assert response.status_code == 200
    cookies = to_bff_response(response).set_cookies
    assert [c.name for c in cookies] == [ACCESS_COOKIE]  # never a logout
    assert cookies[0].value == access_cookie_value(winner[0])  # the winner's access, served
    assert ref.hub.refresh_calls == 1
    record = ref.session_record(sid)
    assert record is not None and record.generation == 2  # the winner's rotation kept


def test_sec_d54_superseded_without_winner_is_retry_never_logout(ref: ReferenceBff) -> None:
    sid = expired(ref)
    ref.hub.outcome = "refresh_superseded"
    start = ref.clock()
    response = post_refresh(ref, sid)
    assert response.status_code == 503
    assert response.headers["retry-after"] == "1"
    assert to_bff_response(response).set_cookies == ()  # session cookie untouched
    assert ref.store_has(sid)
    assert LOSER_POLL_SECONDS <= ref.clock() - start <= LOSER_POLL_SECONDS + 0.5  # ≤ ~2 s


async def test_d72_two_concurrent_refreshes_make_one_hub_call() -> None:
    ref = ReferenceBff()
    sid = expired(ref)
    winner_in_hub = asyncio.Event()  # the first request holds the lock, inside the Hub call
    loser_polling = asyncio.Event()  # the second request lost the lock and is polling
    release_hub = asyncio.Event()
    winner: list[asyncio.Task[httpx.Response]] = []

    async def hub_holds_the_winner() -> None:
        winner_in_hub.set()
        await release_hub.wait()

    async def loser_sleep(seconds: float) -> None:
        # The loser's 2 s budget runs in fake time; it waits on the winner's
        # completion instead of a real-time sleep, so scheduling never decides.
        ref.clock.advance(seconds)
        loser_polling.set()
        await asyncio.wait_for(asyncio.shield(winner[0]), timeout=10)

    ref.hub.before_refresh = hub_holds_the_winner
    ref.bff.sleep = loser_sleep
    transport = httpx.ASGITransport(app=ref.app)
    async with httpx.AsyncClient(transport=transport, base_url=OWN_ORIGIN) as client:
        headers = {**SAME, "cookie": f"{SESSION_COOKIE}={sid}"}
        winner.append(asyncio.create_task(client.post("/api/auth/refresh", headers=headers)))
        await asyncio.wait_for(winner_in_hub.wait(), timeout=10)
        second = asyncio.create_task(client.post("/api/auth/refresh", headers=headers))
        await asyncio.wait_for(loser_polling.wait(), timeout=10)
        release_hub.set()
        responses = await asyncio.gather(winner[0], second)
    assert [r.status_code for r in responses] == [200, 200]
    assert ref.hub.refresh_calls == 1
    values = {r.headers["set-cookie"].split(";")[0] for r in responses}
    assert len(values) == 1  # the loser read the winner's access from the store
    assert await ref.store.get(lock_key(digest(sid))) is None  # lock released


async def test_d84_lock_has_owner_and_ttl() -> None:
    ref = ReferenceBff()
    key = lock_key("h")
    assert await ref.store.acquire_lock(key, "owner-a", ttl_ms=LOCK_TTL_MS)
    assert not await ref.store.acquire_lock(key, "owner-b", ttl_ms=LOCK_TTL_MS)
    assert not await ref.store.release_lock(key, "owner-b")  # compare-and-delete
    ref.clock.advance(LOCK_TTL_MS / 1000)
    assert await ref.store.acquire_lock(key, "owner-b", ttl_ms=LOCK_TTL_MS)  # TTL expired
    assert not await ref.store.release_lock(key, "owner-a")  # a stale owner never frees it
    assert await ref.store.release_lock(key, "owner-b")


def test_lock_held_by_another_instance_makes_this_one_a_loser(ref: ReferenceBff) -> None:
    sid = expired(ref)
    ref.run(ref.store.acquire_lock(lock_key(digest(sid)), "other-instance", ttl_ms=LOCK_TTL_MS))
    response = post_refresh(ref, sid)
    assert response.status_code == 503  # nothing appeared within 2 s: retry, never logout
    assert ref.hub.refresh_calls == 0
    assert ref.store_has(sid)


def test_unverifiable_refreshed_access_keeps_rotated_refresh(ref: ReferenceBff) -> None:
    sid = expired(ref)

    async def foreign(refresh_token: str) -> Any:
        ref.hub.refresh_calls += 1
        return ref.hub.new_pair(iss="https://other-hub.example.invalid")

    ref.hub.refresh = foreign  # type: ignore[method-assign]
    response = post_refresh(ref, sid)
    assert response.status_code == 502
    record = ref.session_record(sid)
    assert record is not None and record.generation == 2  # rotated refresh not lost


# --- middleware (D82, D92) ------------------------------------------------------


def test_middleware_navigation_goes_to_refresh_page_with_next(ref: ReferenceBff) -> None:
    sid = expired(ref)
    response = ref.send(
        "GET",
        "/app/runs?tab=1",
        headers={"Sec-Fetch-Mode": "navigate"},
        cookies={SESSION_COOKIE: sid},
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/auth/refreshing?next=%2Fapp%2Fruns%3Ftab%3D1"
    assert ref.hub.refresh_calls == 0


@pytest.mark.parametrize(
    "headers",
    [
        {"RSC": "1", "Sec-Fetch-Mode": "cors"},
        {"Next-Router-Prefetch": "1", "RSC": "1"},
        {"Purpose": "prefetch", "Sec-Fetch-Mode": "navigate"},
        {"Sec-Fetch-Mode": "cors", "Accept": "application/json"},
    ],
)
def test_middleware_rsc_fetch_prefetch_get_401(ref: ReferenceBff, headers: dict[str, str]) -> None:
    sid = expired(ref)
    response = ref.send("GET", "/app", headers=headers, cookies={SESSION_COOKIE: sid})
    assert response.status_code == 401
    assert response.json() == {"code": "access_expired"}
    assert ref.hub.refresh_calls == 0


def test_middleware_uses_the_60s_leeway(ref: ReferenceBff) -> None:
    response = ref.login_raw(presented_sid=None)
    jar = {c.name: c.value for c in to_bff_response(response).set_cookies if not c.clears}
    ref.clock.advance(900 - 61)
    assert (
        ref.send("GET", "/app", headers={"Sec-Fetch-Mode": "navigate"}, cookies=jar).status_code
        == 200
    )
    ref.clock.advance(2)  # now within 60 s of exp
    assert (
        ref.send("GET", "/app", headers={"Sec-Fetch-Mode": "navigate"}, cookies=jar).status_code
        == 303
    )


def test_middleware_without_session_sends_navigation_to_login(ref: ReferenceBff) -> None:
    nav = ref.send("GET", "/app", headers={"Sec-Fetch-Mode": "navigate"})
    assert nav.status_code == 303 and nav.headers["location"].startswith("/auth/login?next=")
    api = ref.send("GET", "/api/me", headers={"Sec-Fetch-Mode": "cors"})
    assert api.status_code == 401


def test_api_me_verifies_in_the_bff_backend(ref: ReferenceBff) -> None:
    response = ref.login_raw(presented_sid=None)
    jar = {c.name: c.value for c in to_bff_response(response).set_cookies if not c.clears}
    me = ref.send("GET", "/api/me", headers={"Sec-Fetch-Mode": "cors"}, cookies=jar)
    assert me.status_code == 200
    assert "email" not in me.json()
    forged = {**jar, ACCESS_COOKIE: jar[ACCESS_COOKIE].split(".")[0] + ".wrong-handle"}
    assert (
        ref.send("GET", "/api/me", headers={"Sec-Fetch-Mode": "cors"}, cookies=forged).status_code
        == 401
    )


def test_logout_requires_same_origin_and_purges(ref: ReferenceBff) -> None:
    sid = login(ref)
    record = ref.session_record(sid)
    assert record is not None
    assert ref.send("POST", "/api/auth/logout", cookies={SESSION_COOKIE: sid}).status_code == 403
    response = ref.send("POST", "/api/auth/logout", headers=SAME, cookies={SESSION_COOKIE: sid})
    assert response.status_code == 200
    assert all(c.clears for c in to_bff_response(response).set_cookies)
    assert not ref.store_has(sid)
    assert ref.hub.logouts == [record.refresh_token]


def test_anti_loop_with_blocked_cookies_ends_on_login_after_one_refresh(ref: ReferenceBff) -> None:
    sid = expired(ref)
    trace = ref.navigate(
        "/app", headers={"Sec-Fetch-Mode": "navigate"}, sid=sid, accept_cookies=False
    )
    assert trace.ended_on_login
    assert ref.hub.refresh_calls == 1
