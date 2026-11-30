"""Opt-in integration test against the real Hub JWKS in TEST (OH-88 S8).

    OORT_SHARED_LIVE_JWKS=1 uv run pytest tests/test_live_jwks.py

Skipped by default (no network in the normal gate). Override the issuer with
OORT_SHARED_LIVE_ISSUER.
"""

from __future__ import annotations

import os

import pytest

from oort_shared import JwksVerifier, TokenVerificationError, VerifierConfig
from oort_shared.jwks import httpx_fetcher, parse_jwks

ISSUER = os.environ.get(
    "OORT_SHARED_LIVE_ISSUER", "https://hub-backend.southcentralus-test-01.oortlabs.ai"
)

pytestmark = pytest.mark.skipif(
    os.environ.get("OORT_SHARED_LIVE_JWKS") != "1", reason="set OORT_SHARED_LIVE_JWKS=1"
)


def test_live_jwks_parses_with_thumbprint_kids() -> None:
    config = VerifierConfig(issuer=ISSUER, audience="oort_flows")
    response = httpx_fetcher(config.effective_jwks_uri)
    keys = parse_jwks(response.document)
    assert keys, "the Hub publishes at least the active key"
    assert response.max_age is not None and response.max_age <= 300


def test_live_unknown_kid_is_refused_after_fetch() -> None:
    import jwt
    from cryptography.hazmat.primitives.asymmetric import ec

    from oort_shared.jwks import public_jwk

    attacker = ec.generate_private_key(ec.SECP256R1())
    token = jwt.encode(
        {"sub": "x", "iss": ISSUER, "aud": "oort_flows", "iat": 0, "exp": 2**31},
        attacker,
        algorithm="ES256",
        headers={"kid": public_jwk(attacker.public_key())["kid"], "typ": "at+jwt"},
    )
    verifier = JwksVerifier(VerifierConfig(issuer=ISSUER, audience="oort_flows"), on_failure=None)
    with pytest.raises(TokenVerificationError) as exc:
        verifier.verify(token)
    assert exc.value.reason == "unknown_kid"
