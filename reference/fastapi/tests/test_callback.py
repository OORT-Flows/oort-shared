"""Login start and callback (D85, D93): happy path, fixation, state, PKCE, order."""

from __future__ import annotations

import base64
import hashlib
import secrets
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from oort_shared.testing.bff import parse_set_cookie

from adapter import ReferenceBff, to_bff_response
from oort_bff_reference.settings import ACCESS_COOKIE, SESSION_COOKIE, STATE_COOKIE
from oort_bff_reference.vault import SessionRecord, digest, session_key, state_key


def cookies_of(response: Any) -> dict[str, Any]:
    return {c.name: c for c in to_bff_response(response).set_cookies}


def test_login_start_sets_state_cookie_and_pkce(ref: ReferenceBff) -> None:
    response = ref.send("GET", "/auth/login?next=/app/x")
    assert response.status_code == 303
    target = urlsplit(response.headers["location"])
    assert f"{target.scheme}://{target.netloc}{target.path}" == ref.bff.settings.hub_launch_url
    query = parse_qs(target.query)
    assert query["code_challenge_method"] == ["S256"]
    assert len(query["code_challenge"][0]) == 43
    state = cookies_of(response)[STATE_COOKIE]
    assert state.attributes["max-age"] == "600"
    assert state.attributes["secure"] is True and state.attributes["httponly"] is True
    assert ref.store.keys() == [state_key(digest(state.value))]


def test_callback_happy_path_sets_session_and_access(ref: ReferenceBff) -> None:
    response = ref.login_raw(presented_sid=None, next_path="/app/x")
    assert response.status_code == 303
    assert response.headers["location"] == "/app/x"
    cookies = cookies_of(response)
    sid = cookies[SESSION_COOKIE]
    assert len(sid.value) >= 43  # 256 bits, base64url
    assert sid.attributes["samesite"] == "Lax" and sid.attributes["path"] == "/"
    assert "domain" not in sid.attributes
    exp, _, handle = cookies[ACCESS_COOKIE].value.partition(".")
    assert int(exp) == int(ref.clock()) + 900 and handle
    assert cookies[STATE_COOKIE].clears
    assert ref.hub.last_verifier is not None  # PKCE verifier sent to the Hub


def test_sec_d85_callback_never_keeps_planted_sid(ref: ReferenceBff) -> None:
    planted = "X" * 43
    response = ref.login_raw(presented_sid=planted)
    new_sid = ref.session_value(response)
    assert new_sid is not None and new_sid != planted
    assert not ref.store_has(planted)
    assert ref.store_has(new_sid)
    # The store keys carry only the sid's hash, never the sid.
    assert all(new_sid not in key for key in ref.store.keys())
    assert session_key(digest(new_sid)) in ref.store.keys()


def test_relogin_deletes_old_session_and_ends_it_at_the_hub(ref: ReferenceBff) -> None:
    first = ref.session_value(ref.login_raw(presented_sid=None))
    assert first is not None
    old = ref.session_record(first)
    assert old is not None
    second = ref.session_value(ref.login_raw(presented_sid=first))
    assert second is not None and second != first
    assert not ref.store_has(first)
    assert ref.hub.logouts == [old.refresh_token]


def test_d93_order_state_consumed_before_exchange_old_deleted_after(ref: ReferenceBff) -> None:
    planted = "P" * 43
    seen: dict[str, Any] = {}

    async def during_exchange() -> None:
        keys = ref.store.keys()
        seen["state_left"] = [k for k in keys if ":st:" in k]
        seen["sessions"] = [k for k in keys if ":s:" in k]

    ref.run(ref.bff.vault.save_session(digest(planted), SessionRecord("rt-planted", 1)))
    ref.hub.before_exchange = during_exchange
    response = ref.login_raw(presented_sid=planted)
    assert response.status_code == 303
    assert seen["state_left"] == []  # (1) state+verifier consumed before (2) the exchange
    assert seen["sessions"] == [session_key(digest(planted))]  # (3) new sid only after
    assert not ref.store_has(planted)  # (4) old deleted at the end


def test_state_is_single_use(ref: ReferenceBff) -> None:
    start = ref.send("GET", "/auth/login")
    state = cookies_of(start)[STATE_COOKIE].value
    challenge = parse_qs(urlsplit(start.headers["location"]).query)["code_challenge"][0]
    code = ref.hub.issue_code(challenge)
    ok = ref.send("GET", f"/auth/callback?code={code}", cookies={STATE_COOKIE: state})
    assert ok.status_code == 303
    replay = ref.send(
        "GET",
        f"/auth/callback?code={ref.hub.issue_code(None)}",
        cookies={STATE_COOKIE: state},
    )
    assert replay.status_code == 400
    assert SESSION_COOKIE not in cookies_of(replay)


def test_state_expires_after_ten_minutes(ref: ReferenceBff) -> None:
    start = ref.send("GET", "/auth/login")
    state = cookies_of(start)[STATE_COOKIE].value
    ref.clock.advance(601)
    late = ref.send(
        "GET", f"/auth/callback?code={ref.hub.issue_code(None)}", cookies={STATE_COOKIE: state}
    )
    assert late.status_code == 400


def start_login(ref: ReferenceBff, next_path: str = "/app") -> tuple[str, str]:
    """GET /auth/login → (state cookie value, PKCE challenge sent to the Hub)."""
    start = ref.send("GET", f"/auth/login?next={next_path}")
    state = cookies_of(start)[STATE_COOKIE].value
    challenge = parse_qs(urlsplit(start.headers["location"]).query)["code_challenge"][0]
    return state, challenge


def victim_session(ref: ReferenceBff) -> tuple[str, SessionRecord]:
    sid = ref.session_value(ref.login_raw(presented_sid=None))
    assert sid is not None
    record = ref.session_record(sid)
    assert record is not None
    return sid, record


@pytest.mark.parametrize("client_type", ["confidential", "public"])
def test_sec_b14_callback_without_state_restarts_login_and_never_exchanges(
    client_type: str,
) -> None:
    # Login CSRF: an attacker's own launch code planted in a top-level GET.
    ref = (
        ReferenceBff(client_type="public", service_token=None)
        if client_type == "public"
        else ReferenceBff()
    )
    victim_sid, victim = victim_session(ref)
    calls_before = ref.hub.exchange_calls
    attacker_code = ref.hub.issue_code(None)
    response = ref.send(
        "GET",
        f"/auth/callback?code={attacker_code}&next=/app/runs",
        cookies={SESSION_COOKIE: victim_sid},
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/auth/login?next=%2Fapp%2Fruns"
    assert ref.hub.exchange_calls == calls_before
    assert SESSION_COOKIE not in cookies_of(response)
    assert ACCESS_COOKIE not in cookies_of(response)
    assert ref.store_has(victim_sid)
    assert ref.session_record(victim_sid) == victim
    assert ref.hub.logouts == []
    assert attacker_code in ref.hub.codes  # discarded, never redeemed


def test_sec_b14_callback_without_state_sanitizes_next(ref: ReferenceBff) -> None:
    response = ref.send("GET", f"/auth/callback?code={ref.hub.issue_code(None)}&next=//evil.com")
    assert response.status_code == 303
    assert response.headers["location"] == "/auth/login?next=%2F"
    assert ref.hub.exchange_calls == 0


def test_sec_b14_pkce_downgrade_code_without_challenge_is_refused(ref: ReferenceBff) -> None:
    # The victim has a session and an in-flight login (state cookie). The
    # attacker's code was minted without a challenge: with the victim's
    # verifier the Hub refuses it (no downgrade) and nothing changes here.
    victim_sid, victim = victim_session(ref)
    state, _challenge = start_login(ref)
    response = ref.send(
        "GET",
        f"/auth/callback?code={ref.hub.issue_code(None)}",
        cookies={SESSION_COOKIE: victim_sid, STATE_COOKIE: state},
    )
    assert response.status_code == 401
    assert ref.hub.last_verifier is not None
    assert SESSION_COOKIE not in cookies_of(response)
    assert ref.session_record(victim_sid) == victim
    assert ref.hub.logouts == []


def test_sec_b14_attacker_code_bound_to_attacker_challenge_is_refused(
    ref: ReferenceBff,
) -> None:
    # Main login-CSRF form: the attacker ran their own PKCE login, so their code
    # is bound to THEIR challenge, and plants it against the victim's in-flight
    # state. The BFF sends the victim's verifier, which does not match: 401.
    victim_sid, victim = victim_session(ref)
    state, victim_challenge = start_login(ref)
    attacker_verifier = secrets.token_urlsafe(48)
    attacker_challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(attacker_verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    assert attacker_challenge != victim_challenge
    attacker_code = ref.hub.issue_code(attacker_challenge)
    response = ref.send(
        "GET",
        f"/auth/callback?code={attacker_code}",
        cookies={SESSION_COOKIE: victim_sid, STATE_COOKIE: state},
    )
    assert response.status_code == 401
    assert ref.hub.last_verifier not in (None, attacker_verifier)
    assert SESSION_COOKIE not in cookies_of(response)
    assert ACCESS_COOKIE not in cookies_of(response)
    assert ref.session_record(victim_sid) == victim
    assert ref.hub.logouts == []
    # The state was single use: replaying it with a fresh code is refused too.
    replay = ref.send(
        "GET",
        f"/auth/callback?code={ref.hub.issue_code(victim_challenge)}",
        cookies={STATE_COOKIE: state},
    )
    assert replay.status_code == 400


def test_exchange_refused_creates_no_session(ref: ReferenceBff) -> None:
    state, _challenge = start_login(ref)
    response = ref.send("GET", "/auth/callback?code=unknown-code", cookies={STATE_COOKIE: state})
    assert response.status_code == 401
    assert SESSION_COOKIE not in cookies_of(response)
    assert ref.store.keys() == []


def test_missing_or_oversized_code_is_400(ref: ReferenceBff) -> None:
    assert ref.send("GET", "/auth/callback").status_code == 400
    assert ref.send("GET", "/auth/callback?code=" + "c" * 257).status_code == 400
    assert ref.hub.exchange_calls == 0


def test_unverifiable_access_creates_no_session(ref: ReferenceBff) -> None:
    async def tamper(code: str, verifier: str | None) -> Any:
        pair = ref.hub.new_pair(aud="another_leaf")
        return pair

    ref.hub.exchange = tamper  # type: ignore[method-assign,assignment]
    state, _challenge = start_login(ref)
    response = ref.send("GET", "/auth/callback?code=whatever", cookies={STATE_COOKIE: state})
    assert response.status_code == 502
    assert SESSION_COOKIE not in cookies_of(response)
    assert len(ref.hub.logouts) == 1  # the refresh it got is ended at the Hub


def test_parse_set_cookie_round_trip(ref: ReferenceBff) -> None:
    raw = ref.login_raw(presented_sid=None).headers.get_list("set-cookie")
    names = {parse_set_cookie(v).name for v in raw}
    assert names == {SESSION_COOKIE, ACCESS_COOKIE, STATE_COOKIE}
