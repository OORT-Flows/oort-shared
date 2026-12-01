"""The Hub client: credential, timeout and error mapping (D34, D54, D84)."""

from __future__ import annotations

import json

import httpx
import pytest

from oort_bff_reference.hub import (
    HttpxHubClient,
    HubRefreshSuperseded,
    HubRejected,
    HubUnavailable,
)
from oort_bff_reference.settings import HUB_TIMEOUT_SECONDS

PAIR = {"access_token": "a", "refresh_token": "r", "expires_at": "2030-01-01T00:00:00Z"}


def client(handler: httpx.MockTransport) -> HttpxHubClient:
    return HttpxHubClient(
        "https://hub.example.invalid/api/v1", service_token="ost_tc", transport=handler
    )


async def test_exchange_sends_token_client_and_verifier() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=PAIR)

    pair = await client(httpx.MockTransport(handler)).exchange("c", "v" * 43)
    assert pair.refresh_token == "r" and pair.expires_at is not None
    assert seen[0].url.path == "/api/v1/auth/launch/exchange"
    assert seen[0].headers["authorization"] == "Bearer ost_tc"
    assert json.loads(seen[0].content) == {"code": "c", "code_verifier": "v" * 43}


@pytest.mark.parametrize(
    ("status", "body", "error"),
    [
        (401, {"detail": "refresh_superseded"}, HubRefreshSuperseded),
        (401, {"code": "refresh_superseded"}, HubRefreshSuperseded),
        (401, {"detail": "Invalid credentials"}, HubRejected),
        (400, {"detail": "nope"}, HubRejected),
        (429, {}, HubUnavailable),
        (500, {}, HubUnavailable),
        (200, {"access_token": 1}, HubUnavailable),
    ],
)
async def test_refresh_error_mapping(status: int, body: object, error: type[Exception]) -> None:
    transport = httpx.MockTransport(lambda _r: httpx.Response(status, json=body))
    with pytest.raises(error):
        await client(transport).refresh("r")


async def test_refresh_timeout_is_unavailable_and_configured_at_4s() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.extensions["timeout"]["read"] == HUB_TIMEOUT_SECONDS == 4.0
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(HubUnavailable):
        await client(httpx.MockTransport(handler)).refresh("r")


async def test_logout_is_best_effort() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/auth/logout/session"
        raise httpx.ConnectError("down", request=request)

    await client(httpx.MockTransport(handler)).logout("r")


async def test_public_client_sends_no_authorization() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=PAIR)

    public = HttpxHubClient(
        "https://hub.example.invalid/api/v1",
        service_token=None,
        transport=httpx.MockTransport(handler),
    )
    await public.exchange("c", None)
    assert "authorization" not in seen[0].headers
    await public.aclose()
