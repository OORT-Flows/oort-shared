"""Regenerate `src/oort_shared/vectors/token_vectors.json` (OH-88 S8).

    uv run python scripts/generate_token_vectors.py

Keys are fresh random P-256 keys on every run; the private halves are NOT
written (the vector file only needs the public JWKS + the tokens). The HS
secret is a fixed, test-only value. Every token is stamped around the fixed
`now` of the file, so verifiers run the vectors with an injected clock.

After regenerating, run `uv run pytest tests/test_token_vectors.py` and keep
the vector ids stable: the TS mirror and the Hub refer to them.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from oort_shared.jwks import b64url_decode, b64url_encode, public_jwk, rfc7638_thumbprint
from oort_shared.verifier import P256_N

OUT = Path(__file__).resolve().parents[1] / "src" / "oort_shared" / "vectors" / "token_vectors.json"

NOW = 1_893_456_000  # 2030-01-01T00:00:00Z
ISSUERS = {"prod": "https://hub.prod.oort.invalid", "test": "https://hub.test.oort.invalid"}
AUDIENCE = "oort_flows"
HS_SECRET = "oort-shared-vectors-hs-secret-0123456789abcdef"  # noqa: S105 (test-only)
TEST_HS_SECRET = "oort-shared-vectors-TEST-ring-hs-secret-fedcba9876"  # noqa: S105


def _seg(obj: dict[str, Any]) -> str:
    return b64url_encode(json.dumps(obj, separators=(",", ":")).encode())


def _es_sign_raw(key: ec.EllipticCurvePrivateKey, signing_input: bytes) -> bytes:
    der = key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def es_token(
    key: ec.EllipticCurvePrivateKey,
    header: dict[str, Any],
    payload: dict[str, Any],
    *,
    signature: bytes | None = None,
    der: bool = False,
) -> str:
    signing_input = f"{_seg(header)}.{_seg(payload)}".encode()
    if signature is None:
        raw = _es_sign_raw(key, signing_input)
        if der:
            raw = encode_dss_signature(
                int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
            )
        signature = raw
    return f"{signing_input.decode()}.{b64url_encode(signature)}"


def hs_token(secret: bytes, header: dict[str, Any], payload: dict[str, Any]) -> str:
    signing_input = f"{_seg(header)}.{_seg(payload)}".encode()
    mac = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return f"{signing_input.decode()}.{b64url_encode(mac)}"


def identity(**extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "sub": "6f1c2c3e-1b7a-4d0e-9a51-2b8f3f0c9e11",
        "email": "vector.user@example.invalid",
        "role": "member",
        "roles": ["User"],
        "tenant_id": "0b3c8f8a-6d2e-4c5b-8f1a-7e9d2c4b6a10",
        "tenant_slug": "vectors",
        "group_ids": [],
        "product_access": [AUDIENCE],
        "iat": NOW - 10,
        "exp": NOW + 900,
        "jti": "vector-jti",
        "type": "access",
    }
    base.update(extra)
    return {k: v for k, v in base.items() if v is not None}


def main() -> None:
    prod_key = ec.generate_private_key(ec.SECP256R1())
    prod_next = ec.generate_private_key(ec.SECP256R1())
    test_key = ec.generate_private_key(ec.SECP256R1())
    attacker = ec.generate_private_key(ec.SECP256R1())
    prod_jwk, next_jwk, test_jwk = (
        public_jwk(prod_key.public_key()),
        public_jwk(prod_next.public_key()),
        public_jwk(test_key.public_key()),
    )
    kid = prod_jwk["kid"]
    attacker_jwk = public_jwk(attacker.public_key())

    # Off-curve entry: valid-looking JWK whose point is not on P-256, kid = its thumbprint.
    y_int = int.from_bytes(b64url_decode(prod_jwk["y"]), "big")
    bad_y = b64url_encode(((y_int + 1) % (2**256)).to_bytes(32, "big"))
    off_kid = rfc7638_thumbprint("P-256", prod_jwk["x"], bad_y)
    off_curve_jwk = {**prod_jwk, "y": bad_y, "kid": off_kid}

    pem = prod_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    jwk_json_bytes = json.dumps(prod_jwk, separators=(",", ":")).encode()

    es_hdr = {"alg": "ES256", "typ": "at+jwt", "kid": kid}
    es_claims = identity(iss=ISSUERS["prod"], aud=AUDIENCE, client_id=AUDIENCE)
    hs_hdr = {"alg": "HS256", "typ": "JWT"}
    hs_claims = identity()  # what the Hub issues in F0/F1: no iss/aud/kid
    hs = HS_SECRET.encode()

    def es(
        payload: dict[str, Any] | None = None, header: dict[str, Any] | None = None, **kw: Any
    ) -> str:
        return es_token(prod_key, header or es_hdr, payload or es_claims, **kw)

    valid_raw = b64url_decode(es().rsplit(".", 1)[1])
    r_bytes, s_bytes = valid_raw[:32], valid_raw[32:]
    zero = bytes(32)
    n_bytes = P256_N.to_bytes(32, "big")
    n_plus_1 = (P256_N + 1).to_bytes(32, "big")

    tampered = es().split(".")
    tampered[1] = _seg({**es_claims, "role": "super_admin"})

    v: list[dict[str, Any]] = []

    def add(
        vid: str,
        token: str,
        expect: str,
        decisions: list[str],
        description: str,
        reason: str | None = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "id": vid,
            "decisions": decisions,
            "description": description,
            "token": token,
            "expect": expect,
        }
        if reason:
            entry["reason"] = reason
        if config:
            entry["config"] = config
        if expect == "accept":
            entry["claims"] = {"sub": identity()["sub"]}
        v.append(entry)

    # --- happy paths ---------------------------------------------------------
    add("es_valid", es(), "accept", ["D15"], "ES256 from the published ring, F2 profile.")
    add(
        "es_valid_next_key",
        es_token(prod_next, {**es_hdr, "kid": next_jwk["kid"]}, es_claims),
        "accept",
        ["D37"],
        "ES256 signed with the published next key.",
    )
    add(
        "es_aud_array",
        es(identity(iss=ISSUERS["prod"], aud=[AUDIENCE, "oort-hub"], client_id=AUDIENCE)),
        "accept",
        ["D15"],
        "aud as an array containing the leaf.",
    )
    add(
        "es_typ_application_at_jwt_mixed_case",
        es(header={**es_hdr, "typ": "Application/AT+JWT"}),
        "accept",
        ["D39"],
        "typ application/at+jwt in mixed case.",
    )
    add(
        "es_typ_at_jwt_upper",
        es(header={**es_hdr, "typ": "AT+JWT"}),
        "accept",
        ["D39"],
        "typ AT+JWT (case-insensitive).",
    )
    add(
        "es_exp_within_leeway",
        es(identity(iss=ISSUERS["prod"], aud=AUDIENCE, exp=NOW - 59)),
        "accept",
        ["D24"],
        "exp 59 s in the past: inside the 60 s leeway.",
    )
    add(
        "es_iat_future_within_leeway",
        es(identity(iss=ISSUERS["prod"], aud=AUDIENCE, iat=NOW + 59)),
        "accept",
        ["D24"],
        "iat 59 s in the future: inside the 60 s leeway.",
    )
    add(
        "hs_f1_without_aud",
        hs_token(hs, hs_hdr, hs_claims),
        "accept",
        ["D115"],
        "F1: HS256 as issued today (no kid, no aud, no iss) is accepted.",
    )
    add(
        "hs_f1_kid_hs_legacy",
        hs_token(hs, {**hs_hdr, "kid": "hs-legacy"}, hs_claims),
        "accept",
        ["D15"],
        "HS256 under the reserved kid hs-legacy.",
    )
    add(
        "hs_f1_with_matching_aud",
        hs_token(hs, hs_hdr, identity(aud=AUDIENCE, iss=ISSUERS["prod"])),
        "accept",
        ["D115"],
        "HS256 carrying the leaf's aud and the right iss.",
    )
    add(
        "hs_before_hs_accept_until",
        hs_token(hs, hs_hdr, hs_claims),
        "accept",
        ["D116"],
        "HS256 before the configured hs_accept_until.",
        config={"hs_accept_until": NOW + 1},
    )

    # --- algorithm confusion / header attacks (D15) --------------------------
    none_hdr = {"alg": "none", "typ": "at+jwt", "kid": kid}
    add(
        "alg_none",
        f"{_seg(none_hdr)}.{_seg(es_claims)}.",
        "reject",
        ["D15"],
        "alg=none, empty signature.",
        "alg_not_allowed",
    )
    add(
        "alg_none_uppercase",
        f"{_seg({**none_hdr, 'alg': 'NONE'})}.{_seg(es_claims)}.",
        "reject",
        ["D15"],
        "alg=NONE.",
        "alg_not_allowed",
    )
    add(
        "alg_none_no_kid",
        f"{_seg({'alg': 'none'})}.{_seg(hs_claims)}.",
        "reject",
        ["D15"],
        "alg=none without kid (would land on the HS row if alg were not checked).",
        "alg_not_allowed",
    )
    add(
        "hs_with_es_kid_signed_with_public_pem",
        hs_token(pem, {"alg": "HS256", "typ": "at+jwt", "kid": kid}, es_claims),
        "reject",
        ["D15"],
        "HS256 under the ES kid, HMAC keyed with the public key PEM.",
        "alg_kid_mismatch",
    )
    add(
        "hs_signed_with_public_pem",
        hs_token(pem, hs_hdr, es_claims),
        "reject",
        ["D15"],
        "HS256 without kid, HMAC keyed with the public key PEM.",
        "bad_signature",
    )
    add(
        "hs_signed_with_public_jwk_json",
        hs_token(jwk_json_bytes, hs_hdr, es_claims),
        "reject",
        ["D15"],
        "HS256 without kid, HMAC keyed with the public JWK JSON.",
        "bad_signature",
    )
    add(
        "hs_with_es_kid_signed_with_public_jwk_json",
        hs_token(jwk_json_bytes, {"alg": "HS256", "kid": kid}, es_claims),
        "reject",
        ["D15"],
        "HS256 under the ES kid, HMAC keyed with the public JWK JSON.",
        "alg_kid_mismatch",
    )
    add(
        "es_with_kid_hs_legacy",
        es(header={**es_hdr, "kid": "hs-legacy"}),
        "reject",
        ["D15"],
        "ES256 claiming the reserved HS kid.",
        "alg_kid_mismatch",
    )
    add(
        "alg_es384",
        es(header={**es_hdr, "alg": "ES384"}),
        "reject",
        ["D15"],
        "ES384 is not in the table.",
        "alg_not_allowed",
    )
    add(
        "alg_rs256",
        es(header={**es_hdr, "alg": "RS256"}),
        "reject",
        ["D15"],
        "RS256 is not in the table.",
        "alg_not_allowed",
    )
    add(
        "alg_hs512",
        hs_token(hs, {"alg": "HS512"}, hs_claims),
        "reject",
        ["D15"],
        "HS512 is not in the table.",
        "alg_not_allowed",
    )
    add(
        "header_jku",
        es(header={**es_hdr, "jku": "https://evil.example/jwks.json"}),
        "reject",
        ["D15"],
        "jku header.",
        "forbidden_header",
    )
    add(
        "header_x5u",
        es(header={**es_hdr, "x5u": "https://evil.example/cert.pem"}),
        "reject",
        ["D15"],
        "x5u header.",
        "forbidden_header",
    )
    add(
        "header_jwk_embedded_attacker_key",
        es_token(attacker, {**es_hdr, "kid": attacker_jwk["kid"], "jwk": attacker_jwk}, es_claims),
        "reject",
        ["D15"],
        "Embedded attacker jwk, signed with the attacker key.",
        "forbidden_header",
    )
    add(
        "header_x5c",
        es(header={**es_hdr, "x5c": ["MIIB"]}),
        "reject",
        ["D15"],
        "x5c header.",
        "forbidden_header",
    )
    add(
        "header_crit",
        es(header={**es_hdr, "crit": ["exp"]}),
        "reject",
        ["D15"],
        "crit header.",
        "forbidden_header",
    )

    # --- kid (D15) -----------------------------------------------------------
    add(
        "kid_unknown",
        es_token(attacker, {**es_hdr, "kid": attacker_jwk["kid"]}, es_claims),
        "reject",
        ["D15"],
        "Well-formed kid that is not in the JWKS.",
        "unknown_kid",
    )
    add(
        "kid_path_traversal",
        es(header={**es_hdr, "kid": "../../../../etc/passwd"}),
        "reject",
        ["D15"],
        "kid with path traversal.",
        "bad_kid",
    )
    add(
        "kid_path_traversal_encoded",
        es(header={**es_hdr, "kid": "..%2f..%2fjwks"}),
        "reject",
        ["D15"],
        "kid with encoded traversal.",
        "bad_kid",
    )
    add(
        "kid_nul_byte",
        es(header={**es_hdr, "kid": kid + "\u0000"}),
        "reject",
        ["D15"],
        "kid with a NUL byte.",
        "bad_kid",
    )
    add(
        "kid_too_long",
        es(header={**es_hdr, "kid": "a" * 200}),
        "reject",
        ["D15"],
        "kid over 128 chars.",
        "bad_kid",
    )
    add(
        "kid_missing_es",
        es(header={"alg": "ES256", "typ": "at+jwt"}),
        "reject",
        ["D15"],
        "ES256 without kid.",
        "bad_kid",
    )
    add(
        "hs_with_unknown_kid",
        hs_token(hs, {**hs_hdr, "kid": "legacy"}, hs_claims),
        "reject",
        ["D15"],
        "HS256 under a kid other than hs-legacy.",
        "alg_kid_mismatch",
    )

    # --- ECDSA signature encoding (D15) --------------------------------------
    add("ecdsa_r_zero", es(signature=zero + s_bytes), "reject", ["D15"], "r = 0.", "bad_signature")
    add("ecdsa_s_zero", es(signature=r_bytes + zero), "reject", ["D15"], "s = 0.", "bad_signature")
    add(
        "ecdsa_r_and_s_zero",
        es(signature=zero + zero),
        "reject",
        ["D15"],
        "r = s = 0 (psychic signature).",
        "bad_signature",
    )
    add(
        "ecdsa_s_equals_n",
        es(signature=r_bytes + n_bytes),
        "reject",
        ["D15"],
        "s = n.",
        "bad_signature",
    )
    add(
        "ecdsa_s_greater_than_n",
        es(signature=r_bytes + n_plus_1),
        "reject",
        ["D15"],
        "s = n + 1.",
        "bad_signature",
    )
    add(
        "ecdsa_r_equals_n",
        es(signature=n_bytes + s_bytes),
        "reject",
        ["D15"],
        "r = n.",
        "bad_signature",
    )
    add(
        "ecdsa_der_encoded",
        es(der=True),
        "reject",
        ["D15"],
        "Valid signature but DER-encoded.",
        "bad_signature",
    )
    add(
        "ecdsa_truncated",
        es(signature=valid_raw[:63]),
        "reject",
        ["D15"],
        "63-byte signature.",
        "bad_signature",
    )
    add(
        "ecdsa_wrong_key_same_kid",
        es_token(attacker, es_hdr, es_claims),
        "reject",
        ["D15"],
        "Signed by another key under the published kid.",
        "bad_signature",
    )
    add(
        "tampered_payload",
        ".".join(tampered),
        "reject",
        ["D15"],
        "Payload changed after signing.",
        "bad_signature",
    )
    add(
        "point_off_curve",
        es_token(attacker, {**es_hdr, "kid": off_kid}, es_claims),
        "reject",
        ["D15"],
        "The served JWKS holds an off-curve point under this kid: the entry is dropped.",
        "unknown_kid",
        config={"jwks_ref": "prod_with_off_curve"},
    )

    # --- claims --------------------------------------------------------------
    add(
        "es_without_aud",
        es(identity(iss=ISSUERS["prod"], client_id=AUDIENCE)),
        "reject",
        ["D123"],
        "ES256 without aud: always refused.",
        "missing_aud",
    )
    add(
        "es_wrong_aud",
        es(identity(iss=ISSUERS["prod"], aud="claro_crm")),
        "reject",
        ["D15"],
        "aud of another leaf.",
        "bad_aud",
    )
    add(
        "es_aud_array_without_leaf",
        es(identity(iss=ISSUERS["prod"], aud=["oort-hub", "claro_crm"])),
        "reject",
        ["D15"],
        "aud array without the leaf.",
        "bad_aud",
    )
    add(
        "es_aud_empty_array",
        es(identity(iss=ISSUERS["prod"], aud=[])),
        "reject",
        ["D123"],
        "aud = [].",
        "bad_aud",
    )
    add(
        "hs_wrong_aud",
        hs_token(hs, hs_hdr, identity(aud="claro_crm")),
        "reject",
        ["D115"],
        "HS256 carrying another leaf's aud.",
        "bad_aud",
    )
    add(
        "es_wrong_iss",
        es(identity(iss=ISSUERS["test"], aud=AUDIENCE)),
        "reject",
        ["D27"],
        "iss of another environment.",
        "bad_iss",
    )
    add(
        "es_iss_trailing_slash",
        es(identity(iss=ISSUERS["prod"] + "/", aud=AUDIENCE)),
        "reject",
        ["D27"],
        "iss must match exactly.",
        "bad_iss",
    )
    add(
        "es_without_iss",
        es(identity(aud=AUDIENCE)),
        "reject",
        ["D27"],
        "ES256 without iss.",
        "bad_iss",
    )
    add(
        "hs_wrong_iss",
        hs_token(hs, hs_hdr, identity(iss=ISSUERS["test"])),
        "reject",
        ["D27"],
        "HS256 with an iss present but wrong.",
        "bad_iss",
    )
    add(
        "es_typ_missing",
        es(header={"alg": "ES256", "kid": kid}),
        "reject",
        ["D39"],
        "ES256 without typ.",
        "bad_typ",
    )
    add(
        "es_typ_jwt",
        es(header={**es_hdr, "typ": "JWT"}),
        "reject",
        ["D39"],
        "typ JWT on ES256.",
        "bad_typ",
    )
    add(
        "type_claim_refresh",
        es(identity(iss=ISSUERS["prod"], aud=AUDIENCE, type="refresh")),
        "reject",
        ["D15"],
        "type claim other than access.",
        "bad_type_claim",
    )
    add(
        "expired_beyond_leeway",
        es(identity(iss=ISSUERS["prod"], aud=AUDIENCE, exp=NOW - 61)),
        "reject",
        ["D24"],
        "exp 61 s in the past.",
        "expired",
    )
    add(
        "iat_future_beyond_leeway",
        es(identity(iss=ISSUERS["prod"], aud=AUDIENCE, iat=NOW + 61)),
        "reject",
        ["D24"],
        "iat 61 s in the future.",
        "iat_future",
    )
    add(
        "exp_missing",
        es(identity(iss=ISSUERS["prod"], aud=AUDIENCE, exp=None)),
        "reject",
        ["D24"],
        "No exp.",
        "missing_claim",
    )
    add(
        "iat_missing",
        hs_token(hs, hs_hdr, identity(iat=None)),
        "reject",
        ["D24"],
        "No iat.",
        "missing_claim",
    )
    add(
        "hs_token_expired",
        hs_token(hs, hs_hdr, identity(exp=NOW - 120)),
        "reject",
        ["D24"],
        "HS256 expired.",
        "expired",
    )

    # --- F1 / F3 HS window (D115, D116) --------------------------------------
    add(
        "hs_after_hs_accept_until",
        hs_token(hs, hs_hdr, hs_claims),
        "reject",
        ["D116"],
        "HS256 after hs_accept_until (F3).",
        "hs_expired",
        config={"hs_accept_until": NOW},
    )
    add(
        "hs_when_hs_disabled",
        hs_token(hs, hs_hdr, hs_claims),
        "reject",
        ["D15"],
        "HS256 at a verifier with no HS secret.",
        "hs_disabled",
        config={"hs_secret": None},
    )
    add(
        "hs_wrong_secret",
        hs_token(b"x" * 48, hs_hdr, hs_claims),
        "reject",
        ["D15"],
        "HS256 under another secret.",
        "bad_signature",
    )

    # --- environment ring (D27) ----------------------------------------------
    test_claims = identity(iss=ISSUERS["test"], aud=AUDIENCE, client_id=AUDIENCE)
    add(
        "test_ring_token_in_prod",
        es_token(test_key, {**es_hdr, "kid": test_jwk["kid"]}, test_claims),
        "reject",
        ["D27"],
        "Token of the TEST ring presented to the PROD config.",
        "unknown_kid",
    )
    add(
        "test_ring_token_in_test",
        es_token(test_key, {**es_hdr, "kid": test_jwk["kid"]}, test_claims),
        "accept",
        ["D27"],
        "Same TEST token at the TEST config (control).",
        config={"issuer_ref": "test", "jwks_ref": "test", "hs_secret": TEST_HS_SECRET},
    )
    add(
        "test_hs_secret_in_prod",
        hs_token(TEST_HS_SECRET.encode(), hs_hdr, hs_claims),
        "reject",
        ["D27"],
        "HS256 of the TEST secret presented to the PROD config.",
        "bad_signature",
    )

    # --- shape ---------------------------------------------------------------
    add("malformed_two_segments", "abc.def", "reject", ["D15"], "Two segments.", "malformed")
    add(
        "malformed_jwe_five_segments",
        "a.b.c.d.e",
        "reject",
        ["D15"],
        "JWE compact (5 segments).",
        "malformed",
    )
    add(
        "malformed_header_not_json",
        f"{b64url_encode(b'not-json')}.{_seg(es_claims)}.AAAA",
        "reject",
        ["D15"],
        "Header is not JSON.",
        "malformed",
    )
    add(
        "token_too_large",
        es(identity(iss=ISSUERS["prod"], aud=AUDIENCE, pad="x" * 9000)),
        "reject",
        ["D15"],
        "Token over 8192 bytes.",
        "token_too_large",
    )

    doc = {
        "schema_version": 1,
        "contract": "oort-shared 0.7.0 — OH-88 S8 token verifier vectors",
        "how_to_run": (
            "For each vector: build the verifier from default_config merged with the vector's "
            "config (issuer = issuers[issuer_ref], JWKS served at <issuer>/.well-known/jwks.json = "
            "jwks[jwks_ref], hs_secret: true = the file's hs_secret, null = HS disabled, otherwise "
            "the literal secret; hs_accept_until: epoch seconds or null), set the clock to `now`, "
            "verify `token`. expect=accept → claims.sub matches; expect=reject → refused. "
            "`reason` is "
            "normative for oort-shared and recommended for mirrors (check order in verifier.py)."
        ),
        "now": NOW,
        "leeway_seconds": 60,
        "issuers": ISSUERS,
        "hs_secret": HS_SECRET,
        "jwks": {
            "prod": {"keys": [prod_jwk, next_jwk]},
            "test": {"keys": [test_jwk]},
            "prod_with_off_curve": {"keys": [prod_jwk, next_jwk, off_curve_jwk]},
        },
        "default_config": {
            "issuer_ref": "prod",
            "jwks_ref": "prod",
            "audience": AUDIENCE,
            "hs_secret": True,
            "hs_accept_until": None,
        },
        "vectors": v,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(doc, indent=2, ensure_ascii=True) + "\n")
    print(f"wrote {len(v)} vectors to {OUT}")


if __name__ == "__main__":
    main()
