"""BFF vectors (OH-88 S8): the reference decision functions pass the data-driven
sections, and the behavioural harness passes a compliant BFF and catches each
defect it is meant to catch."""

from __future__ import annotations

import pytest

from bff_fake import FakeBff
from oort_shared.bff import expired_access_action, refresh_request_verdict, sanitize_next
from oort_shared.testing import VectorFailure
from oort_shared.testing.bff import (
    bff_scenario_ids,
    check_expired_access_action,
    check_refresh_request,
    check_sanitize_next,
    parse_set_cookie,
    run_bff_scenario,
)


def test_sanitize_next_vectors() -> None:
    check_sanitize_next(sanitize_next)


def test_refresh_request_vectors() -> None:
    check_refresh_request(refresh_request_verdict)


def test_expired_access_action_vectors() -> None:
    check_expired_access_action(expired_access_action)


def test_data_harness_catches_a_naive_sanitizer() -> None:
    with pytest.raises(VectorFailure):
        check_sanitize_next(lambda raw: raw if raw and raw.startswith("/") else "/")


def test_data_harness_catches_a_get_that_refreshes() -> None:
    with pytest.raises(VectorFailure):
        check_refresh_request(lambda method, origin, own: None if origin == own else 403)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("//evil.com", "/"),
        ("javascript:alert(1)", "/"),
        ("/\\evil.com", "/"),
        ("/x" * 1500, "/"),
        ("/ok", "/ok"),
    ],
)
def test_sanitize_next_sec_d95_d102(raw: str, expected: str) -> None:
    assert sanitize_next(raw) == expected


def test_post_without_origin_is_403_sec_d102() -> None:
    assert refresh_request_verdict("POST", None, "https://leaf.example.invalid") == 403


@pytest.mark.parametrize("scenario", bff_scenario_ids())
def test_compliant_bff_passes_every_scenario(scenario: str) -> None:
    run_bff_scenario(scenario, FakeBff())


DEFECTS = {
    "keep_planted_sid": "sid_fixation",
    "middleware_refreshes": "middleware_never_refreshes",
    "rsc_redirects": "rsc_expired_is_401",
    "get_refreshes": "refresh_get_is_405",
    "no_origin_check": "refresh_post_without_origin_is_403",
    "unsanitized_next": "refresh_page_sanitizes_next",
    "missing_headers": "refresh_page_headers",
    "no_anti_loop": "anti_loop",
    "superseded_logs_out": "refresh_superseded_rereads_store",
    "keep_claims": "no_claims_after_exp",
    "no_purge": "purge_on_401",
}


@pytest.mark.parametrize(("defect", "scenario"), sorted(DEFECTS.items()))
def test_harness_catches_each_defect(defect: str, scenario: str) -> None:
    with pytest.raises(VectorFailure):
        run_bff_scenario(scenario, FakeBff(defect))


def test_unknown_scenario_is_an_error() -> None:
    with pytest.raises(ValueError):
        run_bff_scenario("nope", FakeBff())


def test_parse_set_cookie() -> None:
    cookie = parse_set_cookie("__Host-sid=abc; Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age=0")
    assert cookie.name == "__Host-sid" and cookie.value == "abc"
    assert cookie.attributes["secure"] is True and cookie.attributes["samesite"] == "Lax"
    assert cookie.clears
