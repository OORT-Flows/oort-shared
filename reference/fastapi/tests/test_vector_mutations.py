"""The adapter is wired for real: breaking one rule of the reference makes
the matching S8 scenario fail (so a green run means something)."""

from __future__ import annotations

from collections.abc import Mapping

import pytest
from oort_shared.testing import VectorFailure
from oort_shared.testing.bff import run_bff_scenario

import oort_bff_reference.app as app_module
from adapter import ReferenceBff


def test_rsc_redirect_is_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    def always_redirect(_headers: Mapping[str, str]) -> str:
        return "redirect_to_refresh_page"

    monkeypatch.setattr(app_module, "expired_access_action", always_redirect)
    with pytest.raises(VectorFailure):
        run_bff_scenario("rsc_expired_is_401", ReferenceBff())


def test_unsanitized_next_is_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(app_module, "sanitize_next", lambda raw, fallback="/": raw or fallback)
    with pytest.raises(VectorFailure):
        run_bff_scenario("refresh_page_sanitizes_next", ReferenceBff())


def test_missing_origin_check_is_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        app_module, "refresh_request_verdict", lambda m, o, own: None if m == "POST" else 405
    )
    with pytest.raises(VectorFailure):
        run_bff_scenario("refresh_post_without_origin_is_403", ReferenceBff())


def test_superseded_as_logout_is_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    async def logout_instead(self: app_module.Bff, h: str) -> object:
        await self.vault.delete_session(h)
        return self.ended(401, "session_ended")

    monkeypatch.setattr(app_module.Bff, "await_winner", logout_instead)
    ref = ReferenceBff()
    ref.rotate_concurrently = lambda sid: None  # type: ignore[method-assign]
    with pytest.raises(VectorFailure):
        run_bff_scenario("refresh_superseded_rereads_store", ref)
