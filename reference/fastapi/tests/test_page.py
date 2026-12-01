"""The intermediate refresh page (D98, D102)."""

from __future__ import annotations

import re

import pytest

from adapter import ReferenceBff
from oort_bff_reference.page import RESUME_SCRIPT, render_refresh_page, script_safe_json


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("%2F%2Fevil.com", "/"),
        ("javascript%3Aalert(1)", "/"),
        ("%2F%5Cevil.com", "/"),
        ("%2Fauth%2Frefreshing", "/"),
        ("%2Fapp%2Fruns%3Ftab%3D1", "/app/runs?tab=1"),
    ],
)
def test_sec_d95_d102_next_is_sanitized_on_the_server(
    ref: ReferenceBff, raw: str, expected: str
) -> None:
    response = ref.send("GET", f"/auth/refreshing?next={raw}")
    assert response.status_code == 200
    assert ref.page_config(response.text)["next"] == expected


def test_sec_d102_headers(ref: ReferenceBff) -> None:
    response = ref.send("GET", "/auth/refreshing?next=%2Fapp")
    headers = response.headers
    assert "no-store" in headers["cache-control"]
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["x-frame-options"] == "DENY"
    csp = headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "'unsafe-inline'" not in csp
    nonce = re.search(r"'nonce-([^']+)'", csp)
    assert nonce is not None
    assert f'<script nonce="{nonce.group(1)}">' in response.text
    other = ref.send("GET", "/auth/refreshing?next=%2Fapp").headers["content-security-policy"]
    assert other != csp  # a fresh nonce per response
    assert ref.hub.refresh_calls == 0


def test_page_never_reads_location_search_and_tries_once() -> None:
    assert "location.search" not in RESUME_SCRIPT
    assert RESUME_SCRIPT.count("fetch(cfg.refresh") == 1
    assert "method: 'POST'" in RESUME_SCRIPT
    assert "location.replace(cfg.next)" in RESUME_SCRIPT


def test_next_is_embedded_as_escaped_json() -> None:
    html = render_refresh_page("/a</script><script>alert(1)</script>", "n0nce")
    config = html.split('id="oort-resume">', 1)[1].split("</script>", 1)[0]
    assert "<" not in config and ">" not in config
    assert script_safe_json(" &") == '"\\u2028\\u0026"'


def test_without_js_the_page_goes_to_login(ref: ReferenceBff) -> None:
    html = ref.send("GET", "/auth/refreshing?next=%2Fapp").text
    assert '<noscript><meta http-equiv="refresh" content="0;url=/auth/login?next=%2Fapp">' in html
