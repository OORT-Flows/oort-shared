"""JwksVerifier (OH-88 S8): happy paths, error paths and the [SEC] mitigations
that are not already a row of the vector file (cache, hook, config, FastAPI)."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from datetime import UTC, datetime
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient

from oort_shared import (
    JwksVerifier,
    OORTContext,
    TokenError,
    TokenVerificationError,
    VerificationFailure,
    VerifierConfig,
    decode_token,
    oort_context_dependency,
)
from oort_shared.jwks import JwksResponse, public_jwk

ISSUER = "https://hub.prod.oort.invalid"
AUD = "oort_flows"
HS_SECRET = "s" * 40
NOW = 1_893_456_000.0


class Clock:
    def __init__(self, now: float = NOW) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class Fetcher:
    """Counts calls; `fail=True` makes the JWKS unreachable."""

    def __init__(self, *keys: ec.EllipticCurvePrivateKey, max_age: int | None = 300) -> None:
        self.keys = list(keys)
        self.max_age = max_age
        self.fail = False
        self.calls: list[str] = []

    def __call__(self, uri: str) -> JwksResponse:
        self.calls.append(uri)
        if self.fail:
            raise RuntimeError("down")
        return JwksResponse(
            {"keys": [public_jwk(k.public_key()) for k in self.keys]}, max_age=self.max_age
        )


def kid_of(key: ec.EllipticCurvePrivateKey) -> str:
    return public_jwk(key.public_key())["kid"]


def claims(**extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "sub": "6f1c2c3e-1b7a-4d0e-9a51-2b8f3f0c9e11",
        "email": "u@example.invalid",
        "role": "member",
        "product_access": [AUD],
        "iat": int(NOW) - 5,
        "exp": int(NOW) + 900,
        "type": "access",
    }
    base.update(extra)
    return {k: v for k, v in base.items() if v is not None}


def es(key: ec.EllipticCurvePrivateKey, typ: str = "at+jwt", **extra: Any) -> str:
    payload = claims(**{"iss": ISSUER, "aud": AUD, "client_id": AUD, **extra})
    return jwt.encode(payload, key, algorithm="ES256", headers={"kid": kid_of(key), "typ": typ})


def hs(secret: str = HS_SECRET, **extra: Any) -> str:
    return jwt.encode(claims(**extra), secret, algorithm="HS256")


@pytest.fixture
def key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def make(
    fetcher: Fetcher,
    clock: Clock | None = None,
    failures: list[VerificationFailure] | None = None,
    **config: Any,
) -> JwksVerifier:
    cfg: dict[str, Any] = {"issuer": ISSUER, "audience": AUD, "hs_secret": HS_SECRET}
    cfg.update(config)
    return JwksVerifier(
        VerifierConfig(**cfg),
        fetcher=fetcher,
        clock=clock or Clock(),
        on_failure=failures.append if failures is not None else None,
    )


def reason_of(verifier: JwksVerifier, token: str) -> str:
    with pytest.raises(TokenVerificationError) as exc:
        verifier.verify(token)
    assert str(exc.value) == "Invalid token"  # never leaks the reason
    return exc.value.reason


# --- happy paths ---------------------------------------------------------------


def test_es_token_from_published_ring_is_accepted(key):
    fetcher = Fetcher(key)
    verified = make(fetcher).verify(es(key))
    assert verified.alg == "ES256" and verified.kid == kid_of(key)
    assert str(verified.claims.sub) == claims()["sub"]
    assert verified.client_id == AUD
    assert fetcher.calls == [f"{ISSUER}/.well-known/jwks.json"]


def test_hs_token_in_f1_is_accepted_without_aud_iss_kid(key):
    verified = make(Fetcher(key)).verify(hs())
    assert verified.alg == "HS256" and verified.kid == "hs-legacy"


def test_hs_verification_never_fetches_jwks(key):
    fetcher = Fetcher(key)
    make(fetcher).verify(hs())
    assert fetcher.calls == []


def test_scopes_are_exposed(key):
    verified = make(Fetcher(key)).verify(es(key, scope="hub:quotas.read hub:tenants.read"))
    assert verified.scopes == {"hub:quotas.read", "hub:tenants.read"}


# --- D15: no HS fallback, kid table --------------------------------------------


def test_jwks_down_unknown_kid_is_refused_without_hs_fallback(key):
    fetcher = Fetcher(key)
    fetcher.fail = True
    verifier = make(fetcher)
    assert reason_of(verifier, es(key)) == "jwks_unavailable"
    # Same token re-signed HS with the shared secret under the ES kid: refused too.
    forged = jwt.encode(
        claims(iss=ISSUER, aud=AUD), HS_SECRET, algorithm="HS256", headers={"kid": kid_of(key)}
    )
    assert reason_of(verifier, forged) == "alg_kid_mismatch"


def test_hs_secret_is_never_used_for_an_es_header(key):
    token = jwt.encode(claims(iss=ISSUER, aud=AUD), HS_SECRET, algorithm="HS256")
    header, payload, sig = token.split(".")
    es_header = jwt.utils.base64url_encode(
        f'{{"alg":"ES256","typ":"at+jwt","kid":"{kid_of(key)}"}}'.encode()
    ).decode()
    assert reason_of(make(Fetcher(key)), f"{es_header}.{payload}.{sig}") == "bad_signature"


# --- D37: refetch limit and stale-if-error ------------------------------------


def test_unknown_kid_refetches_at_most_once_per_30s(key):
    other = ec.generate_private_key(ec.SECP256R1())
    fetcher, clock = Fetcher(key), Clock()
    verifier = make(fetcher, clock)
    verifier.verify(es(key))
    assert len(fetcher.calls) == 1
    # Right after the first fetch the limit already applies.
    assert reason_of(verifier, es(other)) == "unknown_kid"
    assert len(fetcher.calls) == 1
    clock.now += 30
    for _ in range(5):
        assert reason_of(verifier, es(other)) == "unknown_kid"
    assert len(fetcher.calls) == 2  # one refetch for the whole burst
    clock.now += 29
    reason_of(verifier, es(other))
    assert len(fetcher.calls) == 2
    clock.now += 2
    reason_of(verifier, es(other))
    assert len(fetcher.calls) == 3


def test_new_kid_published_is_picked_up_by_refetch(key):
    rotated = ec.generate_private_key(ec.SECP256R1())
    fetcher, clock = Fetcher(key), Clock()
    verifier = make(fetcher, clock)
    verifier.verify(es(key))
    fetcher.keys.append(rotated)
    clock.now += 31
    assert verifier.verify(es(rotated)).kid == kid_of(rotated)


def test_cache_is_fresh_for_max_age_then_refetched(key):
    fetcher, clock = Fetcher(key, max_age=300), Clock()
    verifier = make(fetcher, clock)
    verifier.verify(es(key))
    clock.now += 299
    verifier.verify(es(key, iat=int(clock.now)))
    assert len(fetcher.calls) == 1
    clock.now += 2
    verifier.verify(es(key, iat=int(clock.now), exp=int(clock.now) + 60))
    assert len(fetcher.calls) == 2


def test_max_age_is_capped_at_300s(key):
    fetcher, clock = Fetcher(key, max_age=86_400), Clock()
    verifier = make(fetcher, clock)
    verifier.verify(es(key))
    clock.now += 301
    verifier.verify(es(key, iat=int(clock.now), exp=int(clock.now) + 60))
    assert len(fetcher.calls) == 2


def test_stale_if_error_keeps_known_kid_for_15_minutes_only(key):
    fetcher, clock = Fetcher(key), Clock()
    verifier = make(fetcher, clock)
    verifier.verify(es(key))
    fetcher.fail = True
    clock.now += 14 * 60 + 59
    assert verifier.verify(es(key, iat=int(clock.now), exp=int(clock.now) + 60)).kid
    clock.now += 2  # 15 min + 1 s after the last good fetch
    token = es(key, iat=int(clock.now), exp=int(clock.now) + 60)
    assert reason_of(verifier, token) == "jwks_unavailable"


def test_stale_if_error_never_admits_an_unknown_kid(key):
    other = ec.generate_private_key(ec.SECP256R1())
    fetcher, clock = Fetcher(key), Clock()
    verifier = make(fetcher, clock)
    verifier.verify(es(key))
    fetcher.fail = True
    clock.now += 400
    assert reason_of(verifier, es(other, iat=int(clock.now))) == "jwks_unavailable"


def test_jwks_recovery_replaces_the_set_and_drops_retired_keys(key):
    replacement = ec.generate_private_key(ec.SECP256R1())
    fetcher, clock = Fetcher(key), Clock()
    verifier = make(fetcher, clock)
    verifier.verify(es(key))
    fetcher.keys = [replacement]
    clock.now += 301
    assert reason_of(verifier, es(key, iat=int(clock.now))) == "unknown_kid"


# --- D116: hs_accept_until -------------------------------------------------------


def test_hs_accept_until_boundary(key):
    until = datetime.fromtimestamp(NOW + 10, UTC)
    clock = Clock()
    verifier = make(Fetcher(key), clock, hs_accept_until=until)
    assert verifier.verify(hs()).alg == "HS256"
    clock.now = NOW + 10
    assert reason_of(verifier, hs()) == "hs_expired"
    # ES keeps working after the HS cut-off.
    assert verifier.verify(es(key)).alg == "ES256"


# --- D141: metric hook -----------------------------------------------------------


def test_failure_hook_receives_reason_and_client_id_without_pii(key):
    failures: list[VerificationFailure] = []
    verifier = make(Fetcher(key), failures=failures)
    reason_of(verifier, es(key, aud="claro_crm"))
    reason_of(verifier, hs(secret="w" * 40))
    reason_of(verifier, es(key, client_id="<script>", aud="x"))
    assert [(f.reason, f.client_id, f.alg) for f in failures] == [
        ("bad_aud", AUD, "ES256"),
        ("bad_signature", "unverified", "HS256"),
        ("bad_aud", "invalid", "ES256"),
    ]
    assert all("email" not in repr(f) for f in failures)


def test_failure_hook_exception_does_not_change_the_verdict(key, caplog):
    def broken(_: VerificationFailure) -> None:
        raise RuntimeError("metrics backend down")

    verifier = JwksVerifier(
        VerifierConfig(issuer=ISSUER, audience=AUD),
        fetcher=Fetcher(key),
        clock=Clock(),
        on_failure=broken,
    )
    with caplog.at_level(logging.WARNING):
        assert reason_of(verifier, es(key, aud="x")) == "bad_aud"
    assert "oort_shared.verification_hook_failed" in caplog.text


def test_default_hook_logs_structured_warning(key, caplog):
    verifier = JwksVerifier(
        VerifierConfig(issuer=ISSUER, audience=AUD), fetcher=Fetcher(key), clock=Clock()
    )
    with caplog.at_level(logging.WARNING, logger="oort_shared.verifier"):
        reason_of(verifier, es(key, aud="x"))
    record = next(
        r for r in caplog.records if r.getMessage() == "oort_shared.token_verification_failed"
    )
    assert record.oort_reason == "bad_aud"
    assert record.oort_client_id == AUD
    assert "u@example.invalid" not in caplog.text


# --- config ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {"issuer": "http://hub.prod.oort.invalid"},
        {"issuer": "https://hub.prod.oort.invalid/"},
        {"issuer": "https://hub.prod.oort.invalid/api"},
        {"issuer": "https://user:pw@hub.prod.oort.invalid"},
        {"audience": " "},
        {"jwks_uri": "https://evil.example/.well-known/jwks.json"},
        {"jwks_uri": "http://hub.prod.oort.invalid/.well-known/jwks.json"},
        {"hs_secret": "short"},
        {"hs_accept_until": datetime(2030, 1, 1)},
    ],
)
def test_config_rejects_unsafe_values(kwargs):
    base: dict[str, Any] = {"issuer": ISSUER, "audience": AUD}
    base.update(kwargs)
    with pytest.raises(ValueError):
        VerifierConfig(**base)


def test_jwks_uri_pinned_to_issuer_origin_is_allowed():
    cfg = VerifierConfig(issuer=ISSUER, audience=AUD, jwks_uri=f"{ISSUER}/keys/jwks.json")
    assert cfg.effective_jwks_uri == f"{ISSUER}/keys/jwks.json"


def test_localhost_http_issuer_allowed_for_dev():
    assert VerifierConfig(issuer="http://localhost:8000", audience=AUD).issuer


def test_secret_not_in_repr():
    assert HS_SECRET not in repr(VerifierConfig(issuer=ISSUER, audience=AUD, hs_secret=HS_SECRET))


def test_malformed_identity_claim_is_refused(key):
    assert reason_of(make(Fetcher(key)), es(key, sub="not-a-uuid")) == "malformed_claim"
    assert reason_of(make(Fetcher(key)), es(key, email=None)) == "missing_claim"


def test_non_numeric_exp_is_refused(key):
    assert reason_of(make(Fetcher(key)), hs(exp="tomorrow")) == "malformed_claim"


def test_nbf_in_the_future_is_refused(key):
    assert reason_of(make(Fetcher(key)), es(key, nbf=int(NOW) + 61)) == "nbf_future"


def test_non_string_token_is_malformed(key):
    assert reason_of(make(Fetcher(key)), None) == "malformed"  # type: ignore[arg-type]


# --- backward compatibility -----------------------------------------------------


def test_verification_error_is_a_token_error(key):
    with pytest.raises(TokenError):
        make(Fetcher(key)).verify("x.y.z")


def test_legacy_decode_token_unchanged_for_hs():
    import time

    now = int(time.time())
    token = jwt.encode(claims(iat=now, exp=now + 60), HS_SECRET, algorithm="HS256")
    assert decode_token(token, HS_SECRET).email == "u@example.invalid"


# --- FastAPI dependency ---------------------------------------------------------


def _app(verifier: JwksVerifier, on_verified=None) -> TestClient:
    app = FastAPI()
    dependency = oort_context_dependency(verifier, on_verified=on_verified)

    async def me(ctx: OORTContext = Depends(dependency)) -> dict[str, str]:  # noqa: B008
        return {"email": ctx.email}

    me.__annotations__ = {"ctx": OORTContext, "return": dict}
    app.add_api_route("/me", me, methods=["GET"])

    return TestClient(app)


def test_dependency_accepts_es_and_hs(key):
    client = _app(make(Fetcher(key)))
    for token in (es(key), hs()):
        resp = client.get("/me", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 200, resp.text
        assert resp.json() == {"email": "u@example.invalid"}


def test_dependency_401_is_generic(key):
    client = _app(make(Fetcher(key)))
    resp = client.get("/me", headers={"Authorization": f"Bearer {es(key, aud='claro_crm')}"})
    assert resp.status_code == 401
    assert resp.json() == {"detail": "Invalid token"}
    assert client.get("/me").status_code == 401


def test_dependency_on_verified_hook_can_refuse(key):
    def require_client(verified):
        if verified.client_id != AUD:
            raise HTTPException(status_code=403, detail="Wrong client")

    client = _app(make(Fetcher(key)), on_verified=require_client)
    assert client.get("/me", headers={"Authorization": f"Bearer {es(key)}"}).status_code == 200
    resp = client.get("/me", headers={"Authorization": f"Bearer {hs()}"})
    assert resp.status_code == 403


async def test_averify_fetches_off_loop_then_inline(key):
    fetcher = Fetcher(key)
    verifier = make(fetcher)
    assert (await verifier.averify(es(key))).alg == "ES256"
    assert (await verifier.averify(es(key))).alg == "ES256"
    assert (await verifier.averify(hs())).alg == "HS256"
    assert len(fetcher.calls) == 1


def test_unexpected_error_fails_closed(key, monkeypatch):
    verifier = make(Fetcher(key))

    def explode(*_a, **_k):
        raise TypeError("boom")

    monkeypatch.setattr("oort_shared.verifier.jwt.decode", explode)
    assert reason_of(verifier, hs()) == "malformed"


def test_oversized_token_reported_without_parsing(key):
    failures: list[VerificationFailure] = []
    verifier = make(Fetcher(key), failures=failures)
    assert reason_of(verifier, "a" * 9000 + ".b.c") == "token_too_large"
    assert failures[0].client_id == "unverified" and failures[0].alg is None


# --- review fixes (OH-389) ------------------------------------------------------


async def test_dependency_async_hook_that_raises_refuses(key):
    async def require_client(verified):
        await asyncio.sleep(0)
        if verified.client_id != AUD:
            raise HTTPException(status_code=403, detail="Wrong client")

    client = _app(make(Fetcher(key)), on_verified=require_client)
    resp = client.get("/me", headers={"Authorization": f"Bearer {hs()}"})
    assert resp.status_code == 403  # the coroutine is awaited, never dropped


def test_dependency_async_hook_that_passes_allows(key):
    seen: list[str | None] = []

    async def record(verified):
        seen.append(verified.client_id)

    client = _app(make(Fetcher(key)), on_verified=record)
    assert client.get("/me", headers={"Authorization": f"Bearer {es(key)}"}).status_code == 200
    assert seen == [AUD]


def test_dependency_sync_hook_still_works(key):
    seen: list[str] = []
    client = _app(make(Fetcher(key)), on_verified=lambda v: seen.append(v.alg))
    assert client.get("/me", headers={"Authorization": f"Bearer {es(key)}"}).status_code == 200
    assert seen == ["ES256"]


@pytest.mark.parametrize(
    "extra",
    [
        {"exp": float("nan")},
        {"exp": float("inf")},
        {"iat": float("inf")},
        {"iat": float("-inf")},
        {"nbf": float("nan")},
    ],
)
def test_non_finite_time_claims_are_refused(key, extra):
    assert reason_of(make(Fetcher(key)), es(key, **extra)) == "malformed_claim"
    assert reason_of(make(Fetcher(key)), hs(**extra)) == "malformed_claim"


def test_failure_hook_client_id_only_after_signature_verified(key):
    failures: list[VerificationFailure] = []
    other = ec.generate_private_key(ec.SECP256R1())
    verifier = make(Fetcher(key), failures=failures)
    header, payload, _ = es(key, client_id="attacker_label").split(".")
    forged = f"{header}.{payload}.{es(other).split('.')[2]}"  # well-formed, wrong key
    assert reason_of(verifier, forged) == "bad_signature"  # payload never verified
    reason_of(verifier, hs(secret="w" * 40, client_id="attacker_label"))  # bad signature
    reason_of(verifier, es(key, aud="x"))  # signature ok, later check refuses
    assert [f.client_id for f in failures] == ["unverified", "unverified", AUD]


class SlowFetcher(Fetcher):
    """First call answers at once; later calls block until released."""

    def __init__(self, *keys: ec.EllipticCurvePrivateKey) -> None:
        super().__init__(*keys)
        self.started = threading.Event()
        self.release = threading.Event()

    def __call__(self, uri: str) -> JwksResponse:
        if self.calls:
            self.started.set()
            self.release.wait(5)
        return super().__call__(uri)


async def test_cached_kid_is_not_blocked_by_a_fetch_in_flight(key):
    fetcher = SlowFetcher(key)
    clock = Clock()
    verifier = make(fetcher, clock=clock)
    assert verifier.verify(es(key)).alg == "ES256"  # warm the cache
    clock.now += 31  # past the refetch throttle, still within max-age
    unknown = ec.generate_private_key(ec.SECP256R1())
    worker = threading.Thread(
        target=lambda: pytest.raises(TokenVerificationError, verifier.verify, es(unknown))
    )
    worker.start()
    try:
        assert fetcher.started.wait(2)  # a slow fetch is now in progress
        started = time.perf_counter()
        assert (await verifier.averify(es(key))).alg == "ES256"
        assert time.perf_counter() - started < 0.5
    finally:
        fetcher.release.set()
        worker.join(5)


async def test_averify_waits_for_in_flight_fetch_off_the_loop(key):
    fetcher = SlowFetcher(key)
    clock = Clock()
    verifier = make(fetcher, clock=clock)
    verifier.verify(es(key))
    clock.now += 31
    new_key = ec.generate_private_key(ec.SECP256R1())
    fetcher.keys.append(new_key)
    worker = threading.Thread(target=lambda: verifier.verify(es(new_key)))
    worker.start()
    try:
        assert fetcher.started.wait(2)
        pending = asyncio.ensure_future(verifier.averify(es(new_key)))
        await asyncio.sleep(0.05)
        assert not pending.done()  # waiting in a thread, the loop still runs
        fetcher.release.set()
        assert (await pending).alg == "ES256"
        assert len(fetcher.calls) == 2  # single-flight: the waiter did not refetch
    finally:
        fetcher.release.set()
        worker.join(5)
