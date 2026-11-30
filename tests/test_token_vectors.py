"""The shared token vector file (OH-88 S8): every vector holds against
`JwksVerifier`, and the file itself stays consistent."""

from __future__ import annotations

import pytest

from oort_shared.jwks import parse_jwk
from oort_shared.testing import (
    TokenVectorCase,
    VectorFailure,
    check_token_vector,
    load_token_vectors,
    token_vector_cases,
)

CASES = token_vector_cases()


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_token_vector(case: TokenVectorCase) -> None:
    check_token_vector(case)


# Every attack vector the card names, by id (the [SEC] table and the brief).
REQUIRED_VECTORS = {
    "alg_none": "reject",
    "hs_with_es_kid_signed_with_public_pem": "reject",
    "hs_signed_with_public_pem": "reject",
    "kid_unknown": "reject",
    "kid_path_traversal": "reject",
    "header_jku": "reject",
    "header_jwk_embedded_attacker_key": "reject",
    "header_x5u": "reject",
    "header_crit": "reject",
    "ecdsa_r_zero": "reject",
    "ecdsa_s_zero": "reject",
    "ecdsa_s_equals_n": "reject",
    "ecdsa_s_greater_than_n": "reject",
    "ecdsa_der_encoded": "reject",
    "point_off_curve": "reject",
    "es_wrong_aud": "reject",
    "es_wrong_iss": "reject",
    "es_typ_jwt": "reject",
    "es_without_aud": "reject",
    "hs_f1_without_aud": "accept",
    "test_ring_token_in_prod": "reject",
    "es_valid": "accept",
    "es_typ_application_at_jwt_mixed_case": "accept",
    "iat_future_beyond_leeway": "reject",
    "es_exp_within_leeway": "accept",
    "hs_after_hs_accept_until": "reject",
}


def test_vector_file_covers_the_card() -> None:
    by_id = {c.id: c for c in CASES}
    missing = set(REQUIRED_VECTORS) - set(by_id)
    assert not missing, missing
    for vid, expect in REQUIRED_VECTORS.items():
        assert by_id[vid].expect == expect, vid


def test_vector_ids_unique_and_rejects_have_reasons() -> None:
    ids = [c.id for c in CASES]
    assert len(ids) == len(set(ids))
    assert all(c.reason for c in CASES if c.expect == "reject")


def test_vector_file_rings_are_valid_and_distinct() -> None:
    doc = load_token_vectors()
    prod = {parse_jwk(k)[0] for k in doc["jwks"]["prod"]["keys"]}
    test = {parse_jwk(k)[0] for k in doc["jwks"]["test"]["keys"]}
    assert prod and test and not prod & test
    assert doc["issuers"]["prod"] != doc["issuers"]["test"]
    for ring in doc["jwks"].values():
        assert not any("d" in k for k in ring["keys"])  # no private material shipped


def test_harness_detects_a_verifier_that_accepts_everything() -> None:
    case = next(c for c in CASES if c.id == "alg_none")
    with pytest.raises(VectorFailure):
        check_token_vector(case, verify=lambda *_: {"sub": "x"})


def test_harness_detects_a_verifier_that_refuses_everything() -> None:
    case = next(c for c in CASES if c.id == "es_valid")

    def refuse(*_):
        raise ValueError("no")

    with pytest.raises(VectorFailure):
        check_token_vector(case, verify=refuse)
