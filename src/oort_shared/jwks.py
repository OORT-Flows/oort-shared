"""JWKS of the Hub: parsing, pinned fetch and the per-process key cache.

OH-88 S8 (ADR-0012, grill D15/D37). The rules this module enforces:

- Only EC P-256 keys for ES256 are loaded. A JWK whose `kid` is not its
  RFC 7638 thumbprint, whose point is off the curve, that carries private
  members, or that claims `use`/`alg` other than `sig`/`ES256` is dropped.
- The reserved kid `hs-legacy` never comes from the JWKS.
- The fetch goes only to the pinned `jwks_uri` (same origin as the issuer),
  without following redirects, with a short timeout and a body size cap.
- Cache: fresh for the response's `max-age`, clamped to [30 s, 300 s].
  A kid missing from a fresh set triggers a refetch, at most once every
  30 s per process. When the JWKS cannot be fetched, a kid that was in the
  last good set stays usable for 15 min after that set was fetched
  (stale-if-error): with `max-age` 300 that is ~10 min of outage tolerance
  after the set goes stale. An unknown kid is never accepted, and nothing falls back
  to HS.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives.asymmetric import ec

logger = logging.getLogger("oort_shared.jwks")

HS_LEGACY_KID: Final = "hs-legacy"
ES_ALG: Final = "ES256"
EC_CURVE: Final = "P-256"

JWKS_MAX_TTL_SECONDS: Final = 300
JWKS_MIN_TTL_SECONDS: Final = 30
JWKS_REFETCH_INTERVAL_SECONDS: Final = 30
JWKS_STALE_IF_ERROR_SECONDS: Final = 15 * 60
JWKS_FETCH_TIMEOUT_SECONDS: Final = 3.0
JWKS_MAX_BYTES: Final = 64 * 1024

# A kid is a base64url thumbprint (43 chars for SHA-256) or the reserved
# `hs-legacy`. Anything else (path separators, dots, NUL, spaces) is refused
# before any lookup.
KID_RE: Final = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_PRIVATE_JWK_MEMBERS: Final = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})
_P256_COORD_BYTES: Final = 32
_MAX_AGE_RE: Final = re.compile(r"(?:^|,)\s*max-age\s*=\s*(\d+)\s*(?:,|$)", re.IGNORECASE)


class JwksError(Exception):
    """The JWKS could not be fetched or parsed (message never carries key material)."""


class KeyLookupError(Exception):
    """A kid could not be resolved. `reason` is `unknown_kid` or `jwks_unavailable`."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class JwksResponse:
    document: Mapping[str, Any]
    max_age: int | None = None


JwksFetcher = Callable[[str], JwksResponse]
Clock = Callable[[], float]


def b64url_decode(value: str) -> bytes:
    """Strict base64url (no padding, URL alphabet only)."""
    if not re.fullmatch(r"[A-Za-z0-9_-]*", value):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def rfc7638_thumbprint(crv: str, x: str, y: str) -> str:
    canonical = json.dumps(
        {"crv": crv, "kty": "EC", "x": x, "y": y}, separators=(",", ":"), sort_keys=True
    )
    return b64url_encode(hashlib.sha256(canonical.encode("ascii")).digest())


def public_jwk(public_key: ec.EllipticCurvePublicKey) -> dict[str, str]:
    """The Hub's published form of an ES256 key (used by tests and the vector generator)."""
    numbers = public_key.public_numbers()
    x = b64url_encode(numbers.x.to_bytes(_P256_COORD_BYTES, "big"))
    y = b64url_encode(numbers.y.to_bytes(_P256_COORD_BYTES, "big"))
    return {
        "kty": "EC",
        "crv": EC_CURVE,
        "x": x,
        "y": y,
        "use": "sig",
        "alg": ES_ALG,
        "kid": rfc7638_thumbprint(EC_CURVE, x, y),
    }


def parse_jwk(jwk: Mapping[str, Any]) -> tuple[str, ec.EllipticCurvePublicKey]:
    """Validate one JWK of the Hub's JWKS. Raises ValueError (no key material in it)."""
    if set(jwk) & _PRIVATE_JWK_MEMBERS:
        raise ValueError("JWK carries private members")
    if jwk.get("kty") != "EC" or jwk.get("crv") != EC_CURVE:
        raise ValueError("JWK is not EC P-256")
    if jwk.get("use", "sig") != "sig":
        raise ValueError("JWK use is not sig")
    if jwk.get("alg", ES_ALG) != ES_ALG:
        raise ValueError("JWK alg is not ES256")
    kid, x, y = jwk.get("kid"), jwk.get("x"), jwk.get("y")
    if not isinstance(kid, str) or not KID_RE.fullmatch(kid) or kid == HS_LEGACY_KID:
        raise ValueError("JWK kid is invalid")
    if not isinstance(x, str) or not isinstance(y, str):
        raise ValueError("JWK coordinates missing")
    x_bytes, y_bytes = b64url_decode(x), b64url_decode(y)
    if len(x_bytes) != _P256_COORD_BYTES or len(y_bytes) != _P256_COORD_BYTES:
        raise ValueError("JWK coordinates have the wrong length")
    if rfc7638_thumbprint(EC_CURVE, x, y) != kid:
        raise ValueError("JWK kid is not its RFC 7638 thumbprint")
    try:
        # cryptography refuses a point that is not on P-256 (invalid-curve attack).
        key = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x_bytes, "big"), int.from_bytes(y_bytes, "big"), ec.SECP256R1()
        ).public_key()
    except ValueError:
        raise ValueError("JWK point is not on P-256") from None
    return kid, key


def parse_jwks(document: Mapping[str, Any]) -> dict[str, ec.EllipticCurvePublicKey]:
    """Keep every valid ES256 key; drop (and log the count of) invalid entries."""
    keys = document.get("keys") if isinstance(document, Mapping) else None
    if not isinstance(keys, list):
        raise JwksError("JWKS has no keys array")
    parsed: dict[str, ec.EllipticCurvePublicKey] = {}
    dropped = 0
    for entry in keys:
        try:
            if not isinstance(entry, Mapping):
                raise ValueError("JWK is not an object")
            kid, key = parse_jwk(entry)
        except ValueError:
            dropped += 1
            continue
        parsed[kid] = key
    if dropped:
        logger.warning("oort_shared.jwks_entries_dropped", extra={"oort_dropped": dropped})
    if not parsed:
        raise JwksError("JWKS has no usable ES256 key")
    return parsed


def parse_max_age(cache_control: str | None) -> int | None:
    if not cache_control:
        return None
    match = _MAX_AGE_RE.search(cache_control)
    return int(match.group(1)) if match else None


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"


def httpx_fetcher(url: str) -> JwksResponse:
    """Default fetcher: GET, no redirects, short timeout, uncompressed body capped
    at 64 KiB (raw bytes; a content-encoded response is refused)."""
    try:
        with (
            httpx.Client(timeout=JWKS_FETCH_TIMEOUT_SECONDS, follow_redirects=False) as client,
            client.stream(
                "GET",
                url,
                # identity: a compressed body could expand past the cap
                # after decompression (zip bomb); we count raw bytes.
                headers={"Accept": "application/json", "Accept-Encoding": "identity"},
            ) as resp,
        ):
            if resp.status_code != 200:
                raise JwksError(f"JWKS answered {resp.status_code}")
            encoding = resp.headers.get("content-encoding", "identity").strip().lower()
            if encoding not in ("", "identity"):
                raise JwksError("JWKS response is content-encoded")
            body = b""
            for chunk in resp.iter_bytes():  # identity-only: bytes == wire bytes
                body += chunk
                if len(body) > JWKS_MAX_BYTES:
                    raise JwksError("JWKS body too large")
            cache_control = resp.headers.get("cache-control")
    except httpx.HTTPError as exc:
        raise JwksError(f"JWKS fetch failed ({type(exc).__name__})") from None
    try:
        document = json.loads(body)
    except ValueError:
        raise JwksError("JWKS is not JSON") from None
    if not isinstance(document, dict):
        raise JwksError("JWKS is not an object")
    return JwksResponse(document=document, max_age=parse_max_age(cache_control))


@dataclass(frozen=True)
class _KeySnapshot:
    """One immutable view of the cache, swapped as a whole (lock-free reads)."""

    keys: Mapping[str, ec.EllipticCurvePublicKey]
    fresh_until: float
    last_success: float | None


class FetchRequired(Exception):
    """`lookup(..., allow_fetch=False)` would have to block on the network
    (start a fetch or wait for one in flight). The caller retries off the
    event loop."""


class JwksKeySet:
    """Per-process cache of the Hub's ES256 keys (thread-safe).

    The network fetch never runs under the lock: a lookup of a cached, fresh
    kid reads an immutable snapshot without locking, so it is never blocked
    by a slow fetch. Fetches are single-flight: one thread fetches, the
    others wait on its event (or, with `allow_fetch=False`, raise
    `FetchRequired` instead of blocking).
    """

    def __init__(
        self,
        jwks_uri: str,
        *,
        fetcher: JwksFetcher | None = None,
        clock: Clock | None = None,
    ) -> None:
        self.jwks_uri = jwks_uri
        self._fetcher = fetcher or httpx_fetcher
        self._clock = clock or time.time
        self._lock = threading.Lock()
        self._snapshot = _KeySnapshot(keys={}, fresh_until=float("-inf"), last_success=None)
        self._last_attempt = float("-inf")
        self._in_flight: threading.Event | None = None

    @property
    def known_kids(self) -> frozenset[str]:
        return frozenset(self._snapshot.keys)

    def has_fresh(self, kid: str) -> bool:
        """True when `kid` resolves without touching the network."""
        snap = self._snapshot
        return self._clock() < snap.fresh_until and kid in snap.keys

    def lookup(self, kid: str, *, allow_fetch: bool = True) -> ec.EllipticCurvePublicKey:
        snap = self._snapshot  # lock-free fast path
        if self._clock() < snap.fresh_until and kid in snap.keys:
            return snap.keys[kid]
        with self._lock:  # held only for bookkeeping, never for I/O
            now = self._clock()
            snap = self._snapshot
            if now < snap.fresh_until and kid in snap.keys:
                return snap.keys[kid]
            waiting_on = self._in_flight
            start_fetch = (
                waiting_on is None and now - self._last_attempt >= JWKS_REFETCH_INTERVAL_SECONDS
            )
            if (start_fetch or waiting_on is not None) and not allow_fetch:
                raise FetchRequired
            if start_fetch:
                self._last_attempt = now
                waiting_on = threading.Event()
                self._in_flight = waiting_on
                owner = True
            else:
                owner = False
        if owner and waiting_on is not None:
            try:
                self._refresh(now)
            finally:
                with self._lock:
                    self._in_flight = None
                waiting_on.set()
        elif waiting_on is not None:
            waiting_on.wait(JWKS_FETCH_TIMEOUT_SECONDS * 2)
        return self._resolve(kid)

    def _resolve(self, kid: str) -> ec.EllipticCurvePublicKey:
        now = self._clock()
        snap = self._snapshot
        if now < snap.fresh_until:
            # A good (fresh) set is in hand: the kid is either in it or unknown.
            if kid in snap.keys:
                return snap.keys[kid]
            raise KeyLookupError("unknown_kid")
        # No fresh set (fetch failed or throttled after a failure):
        # stale-if-error only for a kid the last good set had.
        if (
            kid in snap.keys
            and snap.last_success is not None
            and now - snap.last_success < JWKS_STALE_IF_ERROR_SECONDS
        ):
            return snap.keys[kid]
        raise KeyLookupError("jwks_unavailable")

    def _refresh(self, now: float) -> bool:
        """Fetch and parse outside the lock; publish the new snapshot atomically."""
        try:
            response = self._fetcher(self.jwks_uri)
            keys = parse_jwks(response.document)
        except JwksError as exc:
            logger.warning("oort_shared.jwks_fetch_failed", extra={"oort_error": str(exc)})
            return False
        except Exception as exc:  # a custom fetcher must never turn into an accept
            logger.warning(
                "oort_shared.jwks_fetch_failed", extra={"oort_error": type(exc).__name__}
            )
            return False
        max_age = response.max_age if response.max_age is not None else JWKS_MAX_TTL_SECONDS
        ttl = min(max(max_age, JWKS_MIN_TTL_SECONDS), JWKS_MAX_TTL_SECONDS)
        with self._lock:
            self._snapshot = _KeySnapshot(keys=keys, fresh_until=now + ttl, last_success=now)
        return True
