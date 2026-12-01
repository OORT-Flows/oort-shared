"""The FastAPI reference passes 100% of the S8 BFF vectors (OH-393 AC)."""

from __future__ import annotations

import pytest
from oort_shared.bff import expired_access_action, refresh_request_verdict, sanitize_next
from oort_shared.testing.bff import (
    bff_scenario_ids,
    check_expired_access_action,
    check_refresh_request,
    check_sanitize_next,
    load_bff_vectors,
    run_bff_scenario,
)

from adapter import ReferenceBff


def test_data_driven_sections() -> None:
    # The reference calls these exact functions from its routes and middleware.
    check_sanitize_next(sanitize_next)
    check_refresh_request(refresh_request_verdict)
    check_expired_access_action(expired_access_action)


def test_every_vector_scenario_is_run() -> None:
    assert len(bff_scenario_ids()) == len(load_bff_vectors()["scenarios"]) >= 16


@pytest.mark.parametrize("scenario", bff_scenario_ids())
def test_reference_passes_scenario(scenario: str) -> None:
    run_bff_scenario(scenario, ReferenceBff())  # a fresh BFF per scenario
