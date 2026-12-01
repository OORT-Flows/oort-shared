"""The reference verifies with oort-shared's JwksVerifier (D37): the S8 token
vectors run against the same entry point the reference wires (`factory.build_verifier`
→ `JwksVerifier`)."""

from __future__ import annotations

import pytest
from oort_shared.testing import TokenVectorCase, check_token_vector, token_vector_cases

from adapter import make_settings
from oort_bff_reference.factory import build_verifier


@pytest.mark.parametrize("case", token_vector_cases(), ids=lambda c: c.id)
def test_token_vector(case: TokenVectorCase) -> None:
    check_token_vector(case)


def test_factory_wires_issuer_audience_and_hs_window() -> None:
    verifier = build_verifier(make_settings(hs_secret="s" * 32))
    assert verifier.config.issuer == "https://hub.example.invalid"
    assert verifier.config.audience == "oort_flows"
    assert verifier.config.hs_secret == "s" * 32
