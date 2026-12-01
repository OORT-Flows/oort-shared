"""The BFF's client of the Hub (docs/BFF_GUIDE.md §5).

Calls, all server-to-server, with a 4 s timeout (D84) and — for a
confidential client — `Authorization: Bearer ost_…` of `purpose=token_client`
(D34, D57):

- `POST {hub}/auth/launch/exchange` `{code, code_verifier?}` → token pair
  (backend/docs/LEAF_LAUNCH_EXCHANGE.md);
- `POST {hub}/auth/refresh` `{refresh_token}` → rotated pair. A 401 whose
  detail/code is `refresh_superseded` is the 30 s grace of D54: **not** a
  logout;
- `POST {hub}/auth/logout/session` `{refresh_token}` → 204 (best effort).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

import httpx

from oort_bff_reference.settings import HUB_TIMEOUT_SECONDS

SUPERSEDED = "refresh_superseded"


@dataclass(frozen=True)
class TokenPair:
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    expires_at: datetime | None = None


class HubError(Exception):
    """Base class; messages never carry tokens."""


class HubRefreshSuperseded(HubError):
    """401 refresh_superseded: another request of this session already rotated (D54)."""


class HubRejected(HubError):
    """The Hub refused the code or the refresh (invalid_grant, revoked, burned)."""


class HubUnavailable(HubError):
    """Timeout, network error or 5xx: retry later, never log out."""


class HubClient(Protocol):
    async def exchange(self, code: str, code_verifier: str | None) -> TokenPair: ...

    async def refresh(self, refresh_token: str) -> TokenPair: ...

    async def logout(self, refresh_token: str) -> None: ...


def _error_code(response: httpx.Response) -> str | None:
    try:
        body: Any = response.json()
    except ValueError:
        return None
    if not isinstance(body, dict):
        return None
    for key in ("code", "detail", "error"):
        value = body.get(key)
        if isinstance(value, str):
            return value
    return None


def _pair(response: httpx.Response) -> TokenPair:
    try:
        body: Any = response.json()
        access, refresh = body["access_token"], body["refresh_token"]
    except (ValueError, KeyError, TypeError):
        raise HubUnavailable("malformed token response") from None
    if not isinstance(access, str) or not isinstance(refresh, str):
        raise HubUnavailable("malformed token response")
    expires_at: datetime | None = None
    raw = body.get("expires_at")
    if isinstance(raw, str):
        try:
            expires_at = datetime.fromisoformat(raw)
        except ValueError:
            expires_at = None
    return TokenPair(access, refresh, expires_at)


class HttpxHubClient:
    def __init__(
        self,
        api_url: str,
        *,
        service_token: str | None,
        timeout: float = HUB_TIMEOUT_SECONDS,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        headers = {"Accept": "application/json"}
        if service_token is not None:
            headers["Authorization"] = f"Bearer {service_token}"
        self._client = httpx.AsyncClient(
            base_url=api_url.rstrip("/"),
            headers=headers,
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _post(self, path: str, body: dict[str, Any]) -> httpx.Response:
        try:
            response = await self._client.post(path, json=body)
        except httpx.HTTPError:
            raise HubUnavailable("hub unreachable") from None
        if response.status_code >= 500:
            raise HubUnavailable(f"hub answered {response.status_code}")
        return response

    async def exchange(self, code: str, code_verifier: str | None) -> TokenPair:
        body: dict[str, Any] = {"code": code}
        if code_verifier is not None:
            body["code_verifier"] = code_verifier
        response = await self._post("/auth/launch/exchange", body)
        if response.status_code != 200:
            raise HubRejected(f"exchange refused ({response.status_code})")
        return _pair(response)

    async def refresh(self, refresh_token: str) -> TokenPair:
        response = await self._post("/auth/refresh", {"refresh_token": refresh_token})
        if response.status_code == 200:
            return _pair(response)
        if response.status_code == 401 and _error_code(response) == SUPERSEDED:
            raise HubRefreshSuperseded(SUPERSEDED)
        if response.status_code == 429:
            raise HubUnavailable("rate limited")
        raise HubRejected(f"refresh refused ({response.status_code})")

    async def logout(self, refresh_token: str) -> None:
        try:
            await self._post("/auth/logout/session", {"refresh_token": refresh_token})
        except HubUnavailable:
            return  # best effort: the local session is gone either way
