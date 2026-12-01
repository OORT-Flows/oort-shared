"""Session records on top of the store (D30, D72, D85).

Layout (the `sid` itself never reaches the store, only its SHA-256, D85):

- `oort:bff:s:<h>`  → the session: sealed refresh token + a generation
  counter. TTL = the Hub's refresh lifetime. **No claims, no PII** (D30).
- `oort:bff:a:<h>`  → the current access token, sealed, with TTL = `exp`
  (it vanishes with the token; D30). Paired with a random `handle` that the
  browser holds in the `__Host-oort_at` cookie, so a browser that drops the
  cookie set by a refresh does not get a working session (anti-loop, D102).
- `oort:bff:st:<h>` → OAuth state (PKCE verifier + next), single use, 10 min.
- `oort:bff:ws:<h>` → WS ticket → session hash, single use, 30 s (D36).
- `oort:bff:lock:<h>` → the refresh lock (owner value, 8 s, D84).

Sealing: AES-256-GCM, a fresh 96-bit nonce per write, AAD = the record's
key, so a sealed value cannot be replayed under another key.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from oort_bff_reference.settings import (
    ACCESS_LEEWAY_SECONDS,
    SESSION_TTL_SECONDS,
    STATE_TTL_SECONDS,
    WS_TICKET_TTL_SECONDS,
)
from oort_bff_reference.store import Clock, Store

PREFIX = "oort:bff"


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def session_key(h: str) -> str:
    return f"{PREFIX}:s:{h}"


def access_key(h: str) -> str:
    return f"{PREFIX}:a:{h}"


def lock_key(h: str) -> str:
    return f"{PREFIX}:lock:{h}"


def state_key(h: str) -> str:
    return f"{PREFIX}:st:{h}"


def ws_key(h: str) -> str:
    return f"{PREFIX}:ws:{h}"


def new_secret() -> str:
    """256-bit random, URL-safe (sids, handles, states, tickets)."""
    return secrets.token_urlsafe(32)


class Sealer:
    def __init__(self, key: bytes) -> None:
        self._aead = AESGCM(key)

    def seal(self, data: dict[str, Any], *, aad: str) -> str:
        nonce = os.urandom(12)
        ct = self._aead.encrypt(nonce, json.dumps(data).encode("utf-8"), aad.encode("utf-8"))
        return base64.urlsafe_b64encode(nonce + ct).decode("ascii")

    def unseal(self, blob: str, *, aad: str) -> dict[str, Any] | None:
        try:
            raw = base64.urlsafe_b64decode(blob.encode("ascii"))
            plain = self._aead.decrypt(raw[:12], raw[12:], aad.encode("utf-8"))
            data = json.loads(plain)
        except (InvalidTag, ValueError):
            return None
        return data if isinstance(data, dict) else None


@dataclass(frozen=True)
class SessionRecord:
    refresh_token: str
    generation: int


@dataclass(frozen=True)
class AccessRecord:
    access_token: str
    handle: str
    exp: int


@dataclass(frozen=True)
class StateRecord:
    code_verifier: str | None
    next: str


class Vault:
    def __init__(self, store: Store, sealer: Sealer, clock: Clock) -> None:
        self.store = store
        self._sealer = sealer
        self._clock = clock

    # --- sessions -----------------------------------------------------------

    async def get_session(self, h: str) -> SessionRecord | None:
        key = session_key(h)
        blob = await self.store.get(key)
        data = self._sealer.unseal(blob, aad=key) if blob else None
        if data is None:
            return None
        return SessionRecord(str(data["r"]), int(data["g"]))

    async def save_session(self, h: str, record: SessionRecord) -> None:
        key = session_key(h)
        sealed = self._sealer.seal({"r": record.refresh_token, "g": record.generation}, aad=key)
        await self.store.set(key, sealed, ttl_ms=SESSION_TTL_SECONDS * 1000)

    async def delete_session(self, h: str) -> None:
        await self.store.delete(session_key(h), access_key(h))

    # --- access (TTL = exp, D30) ---------------------------------------------

    async def put_access(self, h: str, access_token: str, exp: int) -> AccessRecord | None:
        ttl_ms = int((exp - self._clock()) * 1000)
        if ttl_ms <= 0:
            return None
        record = AccessRecord(access_token, new_secret(), exp)
        key = access_key(h)
        sealed = self._sealer.seal({"t": access_token, "k": record.handle, "e": exp}, aad=key)
        await self.store.set(key, sealed, ttl_ms=ttl_ms)
        return record

    async def get_access(self, h: str, *, usable_only: bool = True) -> AccessRecord | None:
        """The stored access; `usable_only` applies the 60 s leeway the middleware uses,
        so the BFF never hands back a token the middleware would call expired."""
        key = access_key(h)
        blob = await self.store.get(key)
        data = self._sealer.unseal(blob, aad=key) if blob else None
        if data is None:
            return None
        record = AccessRecord(str(data["t"]), str(data["k"]), int(data["e"]))
        if usable_only and self._clock() >= record.exp - ACCESS_LEEWAY_SECONDS:
            return None
        return record

    async def access_for_cookie(self, h: str, cookie: str | None) -> AccessRecord | None:
        """The usable access whose handle the browser holds (constant-time compare)."""
        parsed = parse_access_cookie(cookie)
        if parsed is None:
            return None
        record = await self.get_access(h)
        if record is None or not hmac.compare_digest(record.handle, parsed[1]):
            return None
        return record

    # --- single-use values ---------------------------------------------------

    async def put_state(self, state: str, record: StateRecord) -> None:
        key = state_key(digest(state))
        sealed = self._sealer.seal({"v": record.code_verifier, "n": record.next}, aad=key)
        await self.store.set(key, sealed, ttl_ms=STATE_TTL_SECONDS * 1000)

    async def take_state(self, state: str) -> StateRecord | None:
        key = state_key(digest(state))
        blob = await self.store.take(key)
        data = self._sealer.unseal(blob, aad=key) if blob else None
        if data is None:
            return None
        verifier = data.get("v")
        return StateRecord(verifier if isinstance(verifier, str) else None, str(data["n"]))

    async def issue_ws_ticket(self, h: str) -> str:
        ticket = new_secret()
        await self.store.set(ws_key(digest(ticket)), h, ttl_ms=WS_TICKET_TTL_SECONDS * 1000)
        return ticket

    async def consume_ws_ticket(self, ticket: str) -> str | None:
        """The session hash the ticket was issued for; None when unknown, used or expired."""
        if not ticket or len(ticket) > 128:
            return None
        return await self.store.take(ws_key(digest(ticket)))


def access_cookie_value(record: AccessRecord) -> str:
    """`<exp>.<handle>`: the edge middleware reads `exp` without the store or
    a signature check (D37/D38); the handle binds the cookie to the store entry."""
    return f"{record.exp}.{record.handle}"


def parse_access_cookie(value: str | None) -> tuple[int, str] | None:
    if not value or len(value) > 128:
        return None
    exp_raw, sep, handle = value.partition(".")
    if not sep or not exp_raw.isdigit() or not handle:
        return None
    return int(exp_raw), handle


def access_cookie_usable(value: str | None, now: float) -> bool:
    """The middleware's only check (no refresh, no signature): present and
    not within the 60 s leeway of `exp` (D82, D102)."""
    parsed = parse_access_cookie(value)
    return parsed is not None and now < parsed[0] - ACCESS_LEEWAY_SECONDS
