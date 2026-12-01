"""WS ticket: single use, 30 s, issued by the BFF, never the access (D36)."""

from __future__ import annotations

import pytest
from starlette.websockets import WebSocketDisconnect

from adapter import OWN_ORIGIN, ReferenceBff, to_bff_response
from oort_bff_reference.settings import ACCESS_COOKIE


def session_jar(ref: ReferenceBff) -> dict[str, str]:
    response = ref.login_raw(presented_sid=None)
    return {c.name: c.value for c in to_bff_response(response).set_cookies if not c.clears}


def issue(ref: ReferenceBff, jar: dict[str, str]) -> str:
    response = ref.send("POST", "/api/ws/ticket", headers={"Origin": OWN_ORIGIN}, cookies=jar)
    assert response.status_code == 200
    body = response.json()
    assert body["expires_in"] == 30
    ticket: str = body["ticket"]
    return ticket


def connect(ref: ReferenceBff, ticket: str, origin: str = OWN_ORIGIN) -> dict[str, bool]:
    with ref.client.websocket_connect(f"/ws?ticket={ticket}", headers={"origin": origin}) as ws:
        message: dict[str, bool] = ws.receive_json()
        return message


def test_ticket_happy_path_and_single_use(ref: ReferenceBff) -> None:
    jar = session_jar(ref)
    ticket = issue(ref, jar)
    assert ticket.count(".") == 0 and ticket not in jar[ACCESS_COOKIE]  # not a JWT, not the access
    assert connect(ref, ticket) == {"ok": True}
    with pytest.raises(WebSocketDisconnect) as refused:
        connect(ref, ticket)
    assert refused.value.code == 4401


def test_ticket_expires_after_30s(ref: ReferenceBff) -> None:
    ticket = issue(ref, session_jar(ref))
    ref.clock.advance(30)
    with pytest.raises(WebSocketDisconnect) as refused:
        connect(ref, ticket)
    assert refused.value.code == 4401


def test_handshake_from_another_origin_is_refused(ref: ReferenceBff) -> None:
    ticket = issue(ref, session_jar(ref))
    with pytest.raises(WebSocketDisconnect) as refused:
        connect(ref, ticket, origin="https://evil.example")
    assert refused.value.code == 4403


def test_sec_b48_ticket_refused_for_origin_is_burned(ref: ReferenceBff) -> None:
    """A handshake refused for its Origin (logged by uvicorn with ?ticket=) burns
    the ticket: replaying it with the right (forged) Origin gets 4401."""
    ticket = issue(ref, session_jar(ref))
    with pytest.raises(WebSocketDisconnect) as wrong_origin:
        connect(ref, ticket, origin="https://evil.example")
    assert wrong_origin.value.code == 4403
    with pytest.raises(WebSocketDisconnect) as replay:
        connect(ref, ticket)
    assert replay.value.code == 4401


def test_ticket_needs_same_origin_and_a_live_access(ref: ReferenceBff) -> None:
    jar = session_jar(ref)
    assert ref.send("POST", "/api/ws/ticket", cookies=jar).status_code == 403
    assert ref.send("POST", "/api/ws/ticket", headers={"Origin": OWN_ORIGIN}).status_code == 401
    ref.clock.advance(900)
    expired = ref.send("POST", "/api/ws/ticket", headers={"Origin": OWN_ORIGIN}, cookies=jar)
    assert expired.status_code == 401
