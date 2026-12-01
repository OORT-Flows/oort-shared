"""An in-process Hub for the reference's tests: mints ES256 access tokens,
rotates refresh tokens, and can answer `refresh_superseded`/`invalid_grant`."""

from __future__ import annotations

import base64
import hashlib
import itertools
import secrets
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from oort_shared.jwks import JwksResponse, public_jwk
from oort_shared.testing.bff import HubRefreshOutcome
from oort_shared.verifier import JwksVerifier, VerifierConfig

from oort_bff_reference.hub import HubRefreshSuperseded, HubRejected, HubUnavailable, TokenPair

ISSUER = "https://hub.example.invalid"
AUDIENCE = "oort_flows"


class FakeClock:
    def __init__(self, start: float = 1_900_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeHub:
    def __init__(self, clock: FakeClock, *, access_ttl: int = 900) -> None:
        self.clock = clock
        self.access_ttl = access_ttl
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.jwk = public_jwk(self.key.public_key())
        self.refresh_calls = 0
        self.exchange_calls = 0
        self.logouts: list[str] = []
        self.outcome: HubRefreshOutcome | str = "ok"
        self.live_refresh: set[str] = set()
        self.codes: dict[str, str | None] = {}
        self.last_verifier: str | None = None
        self.before_refresh: Callable[[], Awaitable[None]] | None = None
        self.before_exchange: Callable[[], Awaitable[None]] | None = None
        self._serial = itertools.count(1)

    def mint_access(self, **overrides: Any) -> str:
        now = int(self.clock())
        claims: dict[str, Any] = {
            "sub": str(uuid.uuid4()),
            "email": "pessoa@example.invalid",
            "role": "member",
            "roles": ["User"],
            "tenant_id": str(uuid.uuid4()),
            "group_ids": [],
            "product_access": [AUDIENCE],
            "iat": now,
            "exp": now + self.access_ttl,
            "jti": f"jti-{next(self._serial)}",
            "type": "access",
            "iss": ISSUER,
            "aud": AUDIENCE,
            "client_id": AUDIENCE,
        }
        claims.update(overrides)
        headers = {"kid": self.jwk["kid"], "typ": "at+jwt"}
        return jwt.encode(claims, self.key, algorithm="ES256", headers=headers)

    def new_pair(self, **overrides: Any) -> TokenPair:
        refresh = f"rt-{next(self._serial)}-{secrets.token_urlsafe(8)}"
        self.live_refresh.add(refresh)
        return TokenPair(
            self.mint_access(**overrides),
            refresh,
            datetime.fromtimestamp(self.clock() + self.access_ttl, UTC),
        )

    def issue_code(self, challenge: str | None) -> str:
        code = secrets.token_urlsafe(24)
        self.codes[code] = challenge
        return code

    def verifier(self) -> JwksVerifier:
        jwks = {"keys": [self.jwk]}
        return JwksVerifier(
            VerifierConfig(issuer=ISSUER, audience=AUDIENCE),
            fetcher=lambda _uri: JwksResponse(document=jwks, max_age=300),
            clock=self.clock,
            on_failure=None,
        )

    # --- HubClient -------------------------------------------------------------

    async def exchange(self, code: str, code_verifier: str | None) -> TokenPair:
        self.exchange_calls += 1
        if self.before_exchange is not None:
            await self.before_exchange()
        if code not in self.codes:
            raise HubRejected("unknown code")
        challenge = self.codes.pop(code)
        self.last_verifier = code_verifier
        if challenge is None and code_verifier is not None:
            # RFC 9700 §2.1.1: no PKCE downgrade. A code minted without a
            # challenge (Portal launch) is refused when a verifier comes along.
            raise HubRejected("pkce downgrade")
        if challenge is not None:
            if code_verifier is None:
                raise HubRejected("verifier required")
            computed = (
                base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest())
                .rstrip(b"=")
                .decode()
            )
            if computed != challenge:
                raise HubRejected("bad verifier")
        return self.new_pair()

    async def refresh(self, refresh_token: str) -> TokenPair:
        self.refresh_calls += 1
        if self.before_refresh is not None:
            await self.before_refresh()
        if self.outcome == "refresh_superseded":
            raise HubRefreshSuperseded("refresh_superseded")
        if self.outcome == "unavailable":
            raise HubUnavailable("down")
        if self.outcome == "invalid_grant" or refresh_token not in self.live_refresh:
            raise HubRejected("invalid_grant")
        self.live_refresh.discard(refresh_token)
        return self.new_pair()

    async def logout(self, refresh_token: str) -> None:
        self.logouts.append(refresh_token)
        self.live_refresh.discard(refresh_token)
