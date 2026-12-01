"""Hardening of the reference: baseline security headers (C4) and access-log
redaction of single-use secrets in the URL (C3, ASVS V7.1.1)."""

from __future__ import annotations

import logging

import pytest

from adapter import ReferenceBff
from oort_bff_reference.access_log import (
    RedactQueryFilter,
    install_access_log_redaction,
    redact_target,
)
from oort_bff_reference.settings import ACCESS_COOKIE, SESSION_COOKIE

BASELINE = {
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
}


def assert_baseline(response: object) -> None:
    headers = response.headers  # type: ignore[attr-defined]
    for name, value in BASELINE.items():
        assert headers[name] == value, name
    assert "frame-ancestors 'none'" in headers["content-security-policy"]


def test_protected_page_has_security_headers_and_no_store(ref: ReferenceBff) -> None:
    login = ref.login_raw(presented_sid=None)
    cookies = {c: ref.session_value(login, c) for c in (SESSION_COOKIE, ACCESS_COOKIE)}
    page = ref.send("GET", "/app", cookies=cookies)
    assert page.status_code == 200
    assert_baseline(page)
    assert "no-store" in page.headers["cache-control"]


@pytest.mark.parametrize(
    ("path", "status"),
    [
        ("/auth/callback", 400),  # callback HTML error page
        ("/auth/callback?code=c", 303),  # no state → back to login
        ("/api/me", 401),  # the gate's own answer
    ],
)
def test_other_responses_have_security_headers(ref: ReferenceBff, path: str, status: int) -> None:
    response = ref.send("GET", path)
    assert response.status_code == status
    assert_baseline(response)


def test_refresh_page_keeps_its_stricter_csp(ref: ReferenceBff) -> None:
    page = ref.send("GET", "/auth/refreshing?next=/app")
    csp = page.headers["content-security-policy"]
    assert "script-src 'nonce-" in csp and "default-src 'none'" in csp
    assert page.headers.get_list("content-security-policy") == [csp]


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("/auth/callback?code=SECRET&next=/app", "/auth/callback?code=[redacted]&next=/app"),
        ("/ws?ticket=SECRET", "/ws?ticket=[redacted]"),
        ("/auth/callback?state=SECRET", "/auth/callback?state=[redacted]"),
        ("/app/x?tab=1", "/app/x?tab=1"),
        ("/app/x", "/app/x"),
    ],
)
def test_redact_target(target: str, expected: str) -> None:
    assert redact_target(target) == expected


def test_sec_access_log_record_never_carries_the_code(caplog: pytest.LogCaptureFixture) -> None:
    logger = logging.getLogger("test.uvicorn.access")
    (flt,) = install_access_log_redaction((logger.name,))
    assert install_access_log_redaction((logger.name,)) == (flt,)  # idempotent
    try:
        with caplog.at_level(logging.INFO, logger=logger.name):
            # The exact shape of uvicorn's access record.
            logger.info(
                '%s - "%s %s HTTP/%s" %d',
                "203.0.113.9:5000",
                "GET",
                "/auth/callback?code=XYZ-launch-code",
                "1.1",
                303,
            )
            logger.info("GET /ws?ticket=TICKET-123 101")
    finally:
        logger.removeFilter(flt)
    text = caplog.text
    assert "XYZ-launch-code" not in text and "TICKET-123" not in text
    assert "/auth/callback?code=[redacted]" in text


@pytest.mark.parametrize(
    ("fmt", "args"),
    [
        # uvicorn 0.44 protocols/websockets/*_impl.py, logger "uvicorn.error"
        ('%s - "WebSocket %s" 403', ("203.0.113.9:5000", "/ws?ticket=TICKET-403")),
        ('%s - "WebSocket %s" [accepted]', ("203.0.113.9:5000", "/ws?ticket=TICKET-OK")),
        ('%s - "WebSocket %s" %d', ("203.0.113.9:5000", "/ws?ticket=TICKET-500", 500)),
    ],
)
def test_sec_b7a_ws_handshake_record_never_carries_the_ticket(
    caplog: pytest.LogCaptureFixture, fmt: str, args: tuple[object, ...]
) -> None:
    logger = logging.getLogger("test.uvicorn.error")
    (flt,) = install_access_log_redaction((logger.name,))
    try:
        with caplog.at_level(logging.INFO, logger=logger.name):
            logger.info(fmt, *args)
    finally:
        logger.removeFilter(flt)
    assert "TICKET-" not in caplog.text
    assert "/ws?ticket=[redacted]" in caplog.text


@pytest.mark.parametrize("logger_name", ["uvicorn.access", "uvicorn.error"])
def test_factory_installs_the_filter_on_uvicorn_loggers(logger_name: str) -> None:
    from oort_bff_reference.factory import app_from_env
    from test_settings import ENV

    app_from_env(ENV)
    filters = logging.getLogger(logger_name).filters
    assert sum(isinstance(f, RedactQueryFilter) for f in filters) == 1
