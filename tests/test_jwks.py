"""JWKS parsing and the pinned fetcher (OH-88 S8, D15/D37)."""

from __future__ import annotations

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from oort_shared import jwks as jwks_mod
from oort_shared.jwks import (
    JwksError,
    b64url_decode,
    b64url_encode,
    httpx_fetcher,
    parse_jwk,
    parse_jwks,
    parse_max_age,
    public_jwk,
    rfc7638_thumbprint,
)


@pytest.fixture
def jwk() -> dict[str, str]:
    return public_jwk(ec.generate_private_key(ec.SECP256R1()).public_key())


def test_valid_jwk_parses_and_kid_is_rfc7638_thumbprint(jwk):
    kid, key = parse_jwk(jwk)
    assert kid == rfc7638_thumbprint("P-256", jwk["x"], jwk["y"]) == jwk["kid"]
    assert isinstance(key, ec.EllipticCurvePublicKey)


def test_rfc7638_known_answer():
    # RFC 7638 does not ship an EC example; this pins the canonical JSON form.
    assert rfc7638_thumbprint("P-256", "AA", "BB") == b64url_encode(
        __import__("hashlib").sha256(b'{"crv":"P-256","kty":"EC","x":"AA","y":"BB"}').digest()
    )


def test_off_curve_point_is_refused(jwk):
    y = int.from_bytes(b64url_decode(jwk["y"]), "big")
    bad_y = b64url_encode(((y + 1) % 2**256).to_bytes(32, "big"))
    bad = {**jwk, "y": bad_y, "kid": rfc7638_thumbprint("P-256", jwk["x"], bad_y)}
    with pytest.raises(ValueError, match="not on P-256"):
        parse_jwk(bad)


@pytest.mark.parametrize(
    "mutation",
    [
        {"d": "AAAA"},
        {"kty": "RSA"},
        {"crv": "P-384"},
        {"use": "enc"},
        {"alg": "ES384"},
        {"alg": "HS256"},
        {"kid": "hs-legacy"},
        {"kid": "../../etc/passwd"},
        {"kid": "not-the-thumbprint"},
        {"x": "AAAA"},
        {"y": None},
    ],
)
def test_invalid_jwk_is_refused(jwk, mutation):
    with pytest.raises(ValueError):
        parse_jwk({**jwk, **mutation})


def test_parse_jwks_drops_bad_entries_and_keeps_good(jwk):
    keys = parse_jwks({"keys": [jwk, {"kty": "oct", "k": "c2VjcmV0"}, "junk"]})
    assert list(keys) == [jwk["kid"]]


@pytest.mark.parametrize("doc", [{}, {"keys": "x"}, {"keys": []}, {"keys": [{"kty": "oct"}]}])
def test_parse_jwks_without_usable_key_is_an_error(doc):
    with pytest.raises(JwksError):
        parse_jwks(doc)


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("public, max-age=300", 300),
        ("max-age=60", 60),
        ("no-cache", None),
        (None, None),
        ("s-maxage=10", None),
    ],
)
def test_parse_max_age(header, expected):
    assert parse_max_age(header) == expected


def _mock(monkeypatch, handler):
    real = httpx.Client

    def factory(*args, **kwargs):
        assert kwargs.get("follow_redirects") is False
        return real(*args, transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(jwks_mod.httpx, "Client", factory)


def test_fetcher_happy_path(monkeypatch, jwk):
    _mock(
        monkeypatch,
        lambda req: httpx.Response(
            200, json={"keys": [jwk]}, headers={"Cache-Control": "public, max-age=300"}
        ),
    )
    resp = httpx_fetcher("https://hub.prod.oort.invalid/.well-known/jwks.json")
    assert resp.max_age == 300 and resp.document["keys"][0]["kid"] == jwk["kid"]


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(302, headers={"Location": "https://evil.example/jwks.json"}),
        httpx.Response(500),
        httpx.Response(200, content=b"not json"),
        httpx.Response(200, json=["list"]),
        httpx.Response(200, content=b"{" + b" " * (70 * 1024) + b"}"),
    ],
)
def test_fetcher_refuses_redirects_errors_and_oversize(monkeypatch, response):
    _mock(monkeypatch, lambda req: response)
    with pytest.raises(JwksError):
        httpx_fetcher("https://hub.prod.oort.invalid/.well-known/jwks.json")


def test_fetcher_network_error_is_jwks_error(monkeypatch):
    def boom(req):
        raise httpx.ConnectError("no route")

    _mock(monkeypatch, boom)
    with pytest.raises(JwksError):
        httpx_fetcher("https://hub.prod.oort.invalid/.well-known/jwks.json")


def test_fetcher_asks_for_identity_encoding(monkeypatch, jwk):
    seen: list[str | None] = []

    def handler(req):
        seen.append(req.headers.get("accept-encoding"))
        return httpx.Response(200, json={"keys": [jwk]})

    _mock(monkeypatch, handler)
    httpx_fetcher("https://hub.prod.oort.invalid/.well-known/jwks.json")
    assert seen == ["identity"]


def test_fetcher_refuses_compressed_body_without_inflating(monkeypatch):
    import gzip

    bomb = gzip.compress(b"{" + b" " * (10 * 1024 * 1024) + b"}")
    assert len(bomb) < jwks_mod.JWKS_MAX_BYTES
    _mock(
        monkeypatch,
        lambda req: httpx.Response(200, content=bomb, headers={"Content-Encoding": "gzip"}),
    )
    with pytest.raises(JwksError, match="content-encoded"):
        httpx_fetcher("https://hub.prod.oort.invalid/.well-known/jwks.json")
