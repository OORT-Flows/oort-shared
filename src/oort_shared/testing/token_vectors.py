"""Runnable token vectors (OH-88 S8) for leaf CIs and the Hub.

    from oort_shared.testing import token_vector_cases, check_token_vector

    @pytest.mark.parametrize("case", token_vector_cases(), ids=lambda c: c.id)
    def test_oort_token_vectors(case):
        check_token_vector(case)

`check_token_vector` runs the case against `JwksVerifier` by default. A leaf
with its own verification entry point passes `verify=`, a callable
`(config, jwks_document, now, token) -> Mapping | None` that returns the
verified claims or raises any exception on refusal.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from importlib import resources
from typing import Any

from oort_shared.jwks import JwksResponse
from oort_shared.verifier import JwksVerifier, TokenVerificationError, VerifierConfig


class VectorFailure(AssertionError):
    """A vector did not produce the expected outcome."""


@dataclass(frozen=True)
class TokenVectorCase:
    id: str
    decisions: tuple[str, ...]
    description: str
    token: str
    expect: str
    reason: str | None
    config: VerifierConfig
    jwks: Mapping[str, Any]
    now: float
    expected_sub: str | None


VerifyFn = Callable[[VerifierConfig, Mapping[str, Any], float, str], Mapping[str, Any] | None]


@cache
def load_token_vectors() -> dict[str, Any]:
    text = resources.files("oort_shared.vectors").joinpath("token_vectors.json").read_text("utf-8")
    data: dict[str, Any] = json.loads(text)
    return data


def _build_case(doc: Mapping[str, Any], raw: Mapping[str, Any]) -> TokenVectorCase:
    cfg = {**doc["default_config"], **raw.get("config", {})}
    hs_secret = cfg["hs_secret"]
    if hs_secret is True:
        hs_secret = doc["hs_secret"]
    until = cfg["hs_accept_until"]
    config = VerifierConfig(
        issuer=doc["issuers"][cfg["issuer_ref"]],
        audience=cfg["audience"],
        hs_secret=hs_secret,
        hs_accept_until=datetime.fromtimestamp(until, UTC) if until is not None else None,
    )
    return TokenVectorCase(
        id=raw["id"],
        decisions=tuple(raw["decisions"]),
        description=raw["description"],
        token=raw["token"],
        expect=raw["expect"],
        reason=raw.get("reason"),
        config=config,
        jwks=doc["jwks"][cfg["jwks_ref"]],
        now=float(doc["now"]),
        expected_sub=(raw.get("claims") or {}).get("sub"),
    )


def token_vector_cases() -> list[TokenVectorCase]:
    doc = load_token_vectors()
    return [_build_case(doc, raw) for raw in doc["vectors"]]


def _default_verify(
    config: VerifierConfig, jwks: Mapping[str, Any], now: float, token: str
) -> tuple[Mapping[str, Any] | None, str | None]:
    """Returns (payload, None) on accept or (None, reason) on refusal."""
    verifier = JwksVerifier(
        config,
        fetcher=lambda _uri: JwksResponse(document=jwks, max_age=300),
        clock=lambda: now,
        on_failure=None,
    )
    try:
        return verifier.verify(token).payload, None
    except TokenVerificationError as exc:
        return None, exc.reason


def check_token_vector(case: TokenVectorCase, verify: VerifyFn | None = None) -> None:
    """Raise VectorFailure when `case` does not hold."""
    reason: str | None = None
    payload: Mapping[str, Any] | None
    if verify is None:
        payload, reason = _default_verify(case.config, case.jwks, case.now, case.token)
    else:
        try:
            payload = verify(case.config, case.jwks, case.now, case.token)
        except Exception:  # any refusal shape counts for a custom verifier
            payload = None
    if case.expect == "accept":
        if payload is None:
            raise VectorFailure(f"{case.id}: expected accept, got reject ({reason})")
        if case.expected_sub is not None and payload.get("sub") != case.expected_sub:
            raise VectorFailure(f"{case.id}: accepted with the wrong sub")
        return
    if payload is not None:
        raise VectorFailure(f"{case.id}: expected reject ({case.reason}), got accept")
    if verify is None and case.reason is not None and reason != case.reason:
        raise VectorFailure(f"{case.id}: expected reason {case.reason}, got {reason}")
