"""JWKS verifier for Hub access tokens (OH-88 S8, ADR-0012).

One structure decides which key verifies a token: the map
`kid → (kty, alg, key)`. Its rows are the Hub's ES256 keys (from the pinned
JWKS) and, while the leaf is in F1, the HS256 shared secret under the reserved
kid `hs-legacy`. The header's `alg` must be the row's alg; there is no
algorithm list and no fallback from one row to another.

Order of the checks (normative: the vector file's `reason` follows it):

1. shape: a string of at most 8192 bytes with exactly three segments
   (`malformed`, `token_too_large`);
2. header: `jku`/`x5u`/`jwk`/`x5c`/`crit` refused (`forbidden_header`);
3. key row: `alg` ∈ {ES256, HS256} (`alg_not_allowed`); ES256 needs a kid
   of the safe alphabet (`bad_kid`) that is not `hs-legacy`
   (`alg_kid_mismatch`) and is in the JWKS (`unknown_kid`/`jwks_unavailable`);
   HS256 needs no kid or `hs-legacy` (`alg_kid_mismatch`), a configured
   secret (`hs_disabled`) and `now < hs_accept_until` (`hs_expired`);
4. signature (`bad_signature`); ES256 signatures must be raw r‖s of 64 bytes
   with 0 < r, s < n (DER and out-of-range values refused before verifying);
5. time, leeway 60 s: `exp`/`iat` required (`missing_claim`), `exp` passed
   (`expired`), `iat` more than 60 s ahead (`iat_future`), `nbf` ahead
   (`nbf_future`);
6. `iss`: exact for ES (required); for HS only checked when present (`bad_iss`);
7. `typ` header `at+jwt`/`application/at+jwt`, case-insensitive, required for
   ES (`bad_typ`); the `type` claim, when present, must be `access`
   (`bad_type_claim`);
8. `aud`: required for ES (`missing_aud`, D123); for HS checked when present;
   must contain the leaf's audience (`bad_aud`);
9. identity claims mapped to `TokenClaims` (`missing_claim`/`malformed_claim`).

Every failure raises `TokenVerificationError` (a `TokenError`) whose message
is the generic "Invalid token"; the reason is on `.reason` and goes to the
failure hook, never to the HTTP client.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Final, Literal
from urllib.parse import urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from oort_shared.errors import TokenError
from oort_shared.jwks import (
    ES_ALG,
    HS_LEGACY_KID,
    KID_RE,
    Clock,
    FetchRequired,
    JwksFetcher,
    JwksKeySet,
    KeyLookupError,
    b64url_decode,
    origin_of,
)
from oort_shared.jwt import claims_from_payload
from oort_shared.schemas import TokenClaims

logger = logging.getLogger("oort_shared.verifier")

HS_ALG: Final = "HS256"
LEEWAY_SECONDS: Final = 60
MAX_TOKEN_BYTES: Final = 8192
MIN_HS_SECRET_BYTES: Final = 32
ACCEPTED_TYP: Final = frozenset({"at+jwt", "application/at+jwt"})
FORBIDDEN_HEADERS: Final = frozenset({"jku", "x5u", "jwk", "x5c", "crit"})
# P-256 group order.
P256_N: Final = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

FailureReason = Literal[
    "malformed",
    "token_too_large",
    "forbidden_header",
    "alg_not_allowed",
    "bad_kid",
    "alg_kid_mismatch",
    "unknown_kid",
    "jwks_unavailable",
    "hs_disabled",
    "hs_expired",
    "bad_signature",
    "missing_claim",
    "expired",
    "iat_future",
    "nbf_future",
    "bad_iss",
    "bad_typ",
    "bad_type_claim",
    "missing_aud",
    "bad_aud",
    "malformed_claim",
]

_CLIENT_ID_RE: Final = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_LOCAL_HOSTS: Final = frozenset({"localhost", "127.0.0.1", "[::1]"})


class TokenVerificationError(TokenError):
    """A token was refused. `str(exc)` is always the generic "Invalid token"."""

    def __init__(self, reason: FailureReason) -> None:
        super().__init__("Invalid token")
        self.reason: FailureReason = reason


@dataclass(frozen=True)
class VerificationFailure:
    """What the failure hook receives. `client_id` is a metric label, not an
    identity: it is read from the payload only when the token's signature
    verified (the refusal came from a later check); otherwise it is
    `unverified`, so an attacker cannot inject labels. `absent` when missing,
    `invalid` when it is not a short slug. No token, no PII."""

    reason: FailureReason
    client_id: str
    alg: str | None
    kid_known: bool


FailureHook = Callable[[VerificationFailure], None]


def log_verification_failure(failure: VerificationFailure) -> None:
    """Default hook: one structured WARNING per refusal (`oort_shared.verifier`).
    Count it by `oort_client_id`/`oort_reason` in the leaf's log pipeline."""
    logger.warning(
        "oort_shared.token_verification_failed",
        extra={
            "oort_reason": failure.reason,
            "oort_client_id": failure.client_id,
            "oort_alg": failure.alg,
            "oort_kid_known": failure.kid_known,
        },
    )


def _validate_https_origin(url: str, what: str, *, allow_path: bool) -> None:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    local = host in _LOCAL_HOSTS or f"[{host}]" in _LOCAL_HOSTS
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        raise ValueError(f"{what} must be https")
    if not parts.netloc or parts.username or parts.password:
        raise ValueError(f"{what} must have a host and no credentials")
    if parts.query or parts.fragment:
        raise ValueError(f"{what} must not have a query or fragment")
    if not allow_path and parts.path not in ("",):
        raise ValueError(f"{what} must be an origin without a path")


@dataclass(frozen=True)
class VerifierConfig:
    """Configuration of one leaf's verifier.

    - `issuer`: the Hub backend origin of this environment, exactly as the
      Hub's `HUB_TOKEN_ISSUER` (no path, no trailing slash). Per environment:
      TEST and PROD have distinct issuers and rings (D27).
    - `audience`: this leaf's `aud` (its client id, e.g. `oort_flows`).
    - `jwks_uri`: defaults to `<issuer>/.well-known/jwks.json`; when given it
      must be on the issuer's origin (pinned, D15).
    - `hs_secret`: the legacy `JWT_SECRET` while the leaf is in F1. `None`
      turns HS off (F3 onwards, or a leaf that starts ES-only).
    - `hs_accept_until`: timezone-aware cut-off for HS (`t_F2 + 60 min +
      leeway`, D116). `None` = no cut-off yet (F1).
    """

    issuer: str
    audience: str
    hs_secret: str | None = field(default=None, repr=False)
    hs_accept_until: datetime | None = None
    jwks_uri: str | None = None

    def __post_init__(self) -> None:
        _validate_https_origin(self.issuer, "issuer", allow_path=False)
        if not isinstance(self.audience, str) or not self.audience.strip():
            raise ValueError("audience is required")
        if self.jwks_uri is not None:
            _validate_https_origin(self.jwks_uri, "jwks_uri", allow_path=True)
            if origin_of(self.jwks_uri) != origin_of(self.issuer):
                raise ValueError("jwks_uri must be on the issuer's origin")
        if self.hs_secret is not None and len(self.hs_secret.encode()) < MIN_HS_SECRET_BYTES:
            raise ValueError(f"hs_secret must have at least {MIN_HS_SECRET_BYTES} bytes")
        if self.hs_accept_until is not None and self.hs_accept_until.tzinfo is None:
            raise ValueError("hs_accept_until must be timezone-aware")

    @property
    def effective_jwks_uri(self) -> str:
        return self.jwks_uri or f"{self.issuer}/.well-known/jwks.json"


@dataclass(frozen=True)
class VerifiedToken:
    """A verified access token. `payload` holds every claim (incl. `client_id`,
    `scope`, `aud`) for checks the library does not make."""

    claims: TokenClaims
    payload: Mapping[str, Any]
    alg: str
    kid: str

    @property
    def client_id(self) -> str | None:
        value = self.payload.get("client_id")
        return value if isinstance(value, str) else None

    @property
    def scopes(self) -> frozenset[str]:
        value = self.payload.get("scope")
        return frozenset(value.split()) if isinstance(value, str) else frozenset()


class _Reject(Exception):
    def __init__(self, reason: FailureReason, *, kid_known: bool = False) -> None:
        super().__init__(reason)
        self.reason: FailureReason = reason
        self.kid_known = kid_known
        self.signature_verified = False


def _is_number(value: Any) -> bool:
    # NaN/Infinity (which json.loads accepts) would make every comparison
    # below False or meaningless, so they are malformed, not "never expires".
    return isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value)


def _parse_header(token: str) -> dict[str, Any] | None:
    """Strict, local header parse (PyJWT's own parser refuses `crit` before we
    can classify it, and its errors are not a stable reason)."""
    try:
        header = json.loads(b64url_decode(token.split(".", 1)[0]))
    except ValueError:
        return None
    return header if isinstance(header, dict) else None


def _unverified_client_id(token: str) -> str:
    try:
        segment = token.split(".")[1]
        payload = json.loads(b64url_decode(segment))
    except (IndexError, ValueError):
        return "absent"
    value = payload.get("client_id") if isinstance(payload, dict) else None
    if value is None:
        return "absent"
    if isinstance(value, str) and _CLIENT_ID_RE.fullmatch(value):
        return value
    return "invalid"


class JwksVerifier:
    """Verifies Hub access tokens for one leaf. Create one per process and
    reuse it: it owns the JWKS cache (the 30 s refetch limit is per instance).
    """

    def __init__(
        self,
        config: VerifierConfig,
        *,
        fetcher: JwksFetcher | None = None,
        clock: Clock | None = None,
        on_failure: FailureHook | None = log_verification_failure,
    ) -> None:
        self.config = config
        self._clock: Clock = clock or time.time
        self._keys = JwksKeySet(config.effective_jwks_uri, fetcher=fetcher, clock=self._clock)
        self._on_failure = on_failure
        self._hs_key = config.hs_secret.encode() if config.hs_secret is not None else None

    def verify(self, token: str) -> VerifiedToken:
        return self._verify_and_report(token, allow_fetch=True)

    def _verify_and_report(self, token: str, *, allow_fetch: bool) -> VerifiedToken:
        alg: str | None = None
        try:
            return self._verify(token, allow_fetch=allow_fetch)
        except FetchRequired:
            raise  # not a verdict: averify retries off the event loop
        except _Reject as caught:
            rejection = caught
        except Exception:  # fail closed: an unexpected error is a refusal, never a 5xx
            logger.warning("oort_shared.verifier_unexpected_error")
            rejection = _Reject("malformed")
        parseable = isinstance(token, str) and rejection.reason != "token_too_large"
        header = _parse_header(token) if parseable else None
        if header is not None:
            header_alg = header.get("alg")
            alg = header_alg if header_alg in (ES_ALG, HS_ALG, "none") else "other"
        self._report(
            VerificationFailure(
                reason=rejection.reason,
                client_id=(
                    _unverified_client_id(token)
                    if parseable and rejection.signature_verified
                    else "unverified"
                ),
                alg=alg,
                kid_known=rejection.kid_known,
            )
        )
        raise TokenVerificationError(rejection.reason) from None

    async def averify(self, token: str) -> VerifiedToken:
        """Async wrapper: verifies inline when no network I/O is needed (cached
        kid, HS, early refusal) and in a worker thread when the JWKS has to be
        fetched or a fetch is already in flight. The event loop never blocks on
        the JWKS fetch nor on the key-set lock during one."""
        try:
            return self._verify_and_report(token, allow_fetch=False)
        except FetchRequired:
            return await asyncio.to_thread(self.verify, token)

    def _report(self, failure: VerificationFailure) -> None:
        if self._on_failure is None:
            return
        try:
            self._on_failure(failure)
        except Exception:  # a broken metric hook never changes the verdict
            logger.warning("oort_shared.verification_hook_failed")

    # --- the checks, in the documented order --------------------------------

    def _verify(self, token: str, *, allow_fetch: bool = True) -> VerifiedToken:
        if not isinstance(token, str) or not token:
            raise _Reject("malformed")
        if len(token.encode("utf-8", "replace")) > MAX_TOKEN_BYTES:
            raise _Reject("token_too_large")
        if token.count(".") != 2:
            raise _Reject("malformed")
        header = _parse_header(token)
        if header is None:
            raise _Reject("malformed")
        if set(header) & FORBIDDEN_HEADERS:
            raise _Reject("forbidden_header")

        alg = header.get("alg")
        kid = header.get("kid")
        key: ec.EllipticCurvePublicKey | bytes
        if alg == ES_ALG:
            key = self._es_row(kid, allow_fetch=allow_fetch)
            resolved_kid = str(kid)  # validated by _es_row
            self._check_es_signature_shape(token)
        elif alg == HS_ALG:
            key = self._hs_row(kid)
            resolved_kid = HS_LEGACY_KID
        else:
            raise _Reject("alg_not_allowed")

        try:
            payload = jwt.decode(
                token,
                key,
                algorithms=[alg],
                options={
                    "verify_signature": True,
                    "verify_exp": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                    "verify_aud": False,
                    "verify_iss": False,
                    "require": [],
                },
            )
        except jwt.InvalidSignatureError:
            raise _Reject("bad_signature", kid_known=True) from None
        except jwt.PyJWTError:
            raise _Reject("malformed", kid_known=True) from None
        if not isinstance(payload, dict):
            raise _Reject("malformed", kid_known=True)

        es = alg == ES_ALG
        try:
            self._check_time(payload)
            self._check_iss(payload, required=es)
            self._check_typ(header, payload, required=es)
            self._check_aud(payload, required=es)
            try:
                claims = claims_from_payload(payload)
            except TokenError as exc:
                reason: FailureReason = (
                    "missing_claim" if str(exc).startswith("Missing") else "malformed_claim"
                )
                raise _Reject(reason, kid_known=True) from None
        except _Reject as rejection:
            rejection.signature_verified = True  # the payload is authentic from here on
            raise
        return VerifiedToken(claims=claims, payload=payload, alg=alg, kid=resolved_kid)

    def _es_row(self, kid: Any, *, allow_fetch: bool) -> ec.EllipticCurvePublicKey:
        if not isinstance(kid, str) or not KID_RE.fullmatch(kid):
            raise _Reject("bad_kid")
        if kid == HS_LEGACY_KID:
            raise _Reject("alg_kid_mismatch")
        try:
            return self._keys.lookup(kid, allow_fetch=allow_fetch)
        except KeyLookupError as exc:
            reason: FailureReason = (
                "jwks_unavailable" if exc.reason == "jwks_unavailable" else "unknown_kid"
            )
            raise _Reject(reason) from None

    def _hs_row(self, kid: Any) -> bytes:
        # HS256 tokens issued before the cut-over carry no kid; both forms map
        # to the reserved row. Any other kid with HS256 is an algorithm
        # confusion attempt (e.g. an ES kid re-signed with the public key).
        if kid is not None and kid != HS_LEGACY_KID:
            raise _Reject("alg_kid_mismatch")
        if self._hs_key is None:
            raise _Reject("hs_disabled")
        until = self.config.hs_accept_until
        if until is not None and self._clock() >= until.timestamp():
            raise _Reject("hs_expired")
        return self._hs_key

    @staticmethod
    def _check_es_signature_shape(token: str) -> None:
        try:
            signature = b64url_decode(token.rsplit(".", 1)[1])
        except ValueError:
            raise _Reject("malformed", kid_known=True) from None
        if len(signature) != 64:  # DER or truncated: JOSE uses raw r‖s
            raise _Reject("bad_signature", kid_known=True)
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        if not (0 < r < P256_N and 0 < s < P256_N):
            raise _Reject("bad_signature", kid_known=True)

    def _check_time(self, payload: Mapping[str, Any]) -> None:
        now = self._clock()
        exp, iat = payload.get("exp"), payload.get("iat")
        if exp is None or iat is None:
            raise _Reject("missing_claim", kid_known=True)
        if not _is_number(exp) or not _is_number(iat):
            raise _Reject("malformed_claim", kid_known=True)
        if now > exp + LEEWAY_SECONDS:
            raise _Reject("expired", kid_known=True)
        if iat > now + LEEWAY_SECONDS:
            raise _Reject("iat_future", kid_known=True)
        nbf = payload.get("nbf")
        if nbf is not None:
            if not _is_number(nbf):
                raise _Reject("malformed_claim", kid_known=True)
            if nbf > now + LEEWAY_SECONDS:
                raise _Reject("nbf_future", kid_known=True)

    def _check_iss(self, payload: Mapping[str, Any], *, required: bool) -> None:
        iss = payload.get("iss")
        if iss is None and not required:
            return
        if iss != self.config.issuer:
            raise _Reject("bad_iss", kid_known=True)

    @staticmethod
    def _check_typ(
        header: Mapping[str, Any], payload: Mapping[str, Any], *, required: bool
    ) -> None:
        if required:
            typ = header.get("typ")
            if not isinstance(typ, str) or typ.lower() not in ACCEPTED_TYP:
                raise _Reject("bad_typ", kid_known=True)
        token_type = payload.get("type")
        if token_type is not None and token_type != "access":  # noqa: S105 (a claim value)
            raise _Reject("bad_type_claim", kid_known=True)

    def _check_aud(self, payload: Mapping[str, Any], *, required: bool) -> None:
        if "aud" not in payload:
            if required:
                raise _Reject("missing_aud", kid_known=True)
            return  # HS in F1 (D115): accepted without aud until hs_accept_until
        aud = payload["aud"]
        audiences = [aud] if isinstance(aud, str) else aud
        if not isinstance(audiences, list) or not all(isinstance(a, str) for a in audiences):
            raise _Reject("bad_aud", kid_known=True)
        if self.config.audience not in audiences:
            raise _Reject("bad_aud", kid_known=True)
