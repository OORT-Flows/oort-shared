# oort-shared

The shared Python library every OORT product uses to validate Hub-issued JWTs and read identity context. **The only sanctioned way for a product to authenticate a Hub user.**

> **Why this exists.** OORT products (OORT Flows, OORT Assessment, OORT Analytics, …) live in **separate repos** with their **own databases**. They do not own users, groups, passwords, or token signing — the Hub does. A product receives a signed JWT from the Hub and must validate it locally on every request, with zero network calls back to the Hub. `oort-shared` is the canonical implementation of that validation. If you find yourself writing `jwt.decode(...)` by hand inside a product, stop and use this library instead.

---

## Install

`oort-shared` is distributed as a **git-pinned dependency** — no PyPI, no Azure Artifacts, no monorepo path source. Pin a tag in your product's `pyproject.toml`:

```toml
[project]
dependencies = [
    "oort-shared @ git+ssh://git@github.com/oort-labs/oort-shared.git@v0.1.0",
]
```

Then:

```bash
uv lock     # freezes the resolved commit SHA into uv.lock
uv sync
```

`uv.lock` is committed, so CI builds resolve to the exact same commit byte-for-byte.

### Auth

CI pulls via an SSH deploy key attached to the `oort-shared` repo. Developers use their own SSH keys. There is no package registry.

### Local hacking

When you need to iterate on `oort-shared` itself from inside a product, clone it as a sibling directory and override the git source temporarily:

```bash
uv add --editable ../oort-shared
```

**Revert before committing.** The committed `pyproject.toml` must always point at a git tag, never a local path — otherwise CI breaks for everyone else.

---

## What it gives you

```python
from oort_shared import (
    decode_token,           # raw decode → TokenClaims
    require_product_access, # raises AccessDeniedError if slug missing
    get_oort_context,       # FastAPI Depends() → OORTContext
    has_role,               # tenant-wide role membership
    has_role_in_product,    # per-product role membership
    is_super_admin,         # global super-admin flag
    OORTContext,            # typed context: user_id, tenant_id, role, roles, session_id, …
    TokenClaims,            # raw claims dataclass
    TokenError,             # signature / expiry / malformed failures
    AccessDeniedError,      # product_slug not in claims.product_access
)
```

### `decode_token(token, secret, algorithm="HS256") -> TokenClaims`

Validates signature, expiry, and required claims (`sub`, `email`, `role`, `iat`, `exp`). Raises `TokenError` on any failure with a generic message — never leaks why validation failed.

### `require_product_access(claims, product_slug) -> None`

Raises `AccessDeniedError` if `product_slug` is not in `claims.product_access`. No-op on success.

### `get_oort_context` — FastAPI dependency

Reads a `Bearer` token from the `Authorization` header, decodes it via `JWT_SECRET` from the environment, and returns a typed `OORTContext`. Raises `HTTPException(401)` on any failure.

```python
from typing import Annotated
from fastapi import Depends
from oort_shared import OORTContext, get_oort_context

OORTCtx = Annotated[OORTContext, Depends(get_oort_context)]

@router.get("/workflows")
async def list_workflows(ctx: OORTCtx):
    return await repo.list_by_tenant(db, ctx.tenant_id)
```

### Role checks — `has_role`, `has_role_in_product`, `is_super_admin`

`ctx.roles` carries tenant-wide roles as bare names (`"Admin"`, `"User"`, `"FinOps Manager"`) and per-product roles as `"<role>:<product_slug>"` (`"Builder:flows"`). `super_admin` is **never** in `ctx.roles` — it lives only on `ctx.role` and is exposed through `is_super_admin`.

```python
from oort_shared import has_role, has_role_in_product, is_super_admin

# Tenant-wide role
if not has_role(ctx, "Admin"):
    raise HTTPException(403)

# Per-product role
if not has_role_in_product(ctx, "Builder", "flows"):
    raise HTTPException(403)

# Global super-admin escape hatch (bypasses per-tenant checks)
if is_super_admin(ctx):
    return await repo.list_all(db)
```

> **`role` is deprecated.** The legacy `ctx.role` string is still populated for `0.4.x` but will be removed in `0.5.0`. Migrate call sites to `has_role` / `has_role_in_product` / `is_super_admin`.

---

## ES256 / JWKS verifier (0.7.0, OH-88)

The Hub is moving from a shared HS256 secret to ES256 tokens signed by a key
ring published at `<issuer>/.well-known/jwks.json` (ADR-0012). `JwksVerifier`
accepts both while a leaf is in **F1**, and only ES once `hs_accept_until`
passes (**F3**). `decode_token` / `get_oort_context` are unchanged and keep
working for HS-only leaves.

```python
from datetime import datetime, UTC
from typing import Annotated
from fastapi import Depends
from oort_shared import JwksVerifier, OORTContext, VerifierConfig, oort_context_dependency

verifier = JwksVerifier(            # one per process: it owns the JWKS cache
    VerifierConfig(
        issuer=settings.HUB_TOKEN_ISSUER,      # e.g. https://hub-backend.southcentralus-test-01.oortlabs.ai
        audience="oort_flows",                 # this leaf's client id
        hs_secret=settings.JWT_SECRET,         # F1 only; None from F3 on
        hs_accept_until=None,                  # F2: t_F2 + 60 min + leeway (tz-aware)
    )
)
OORTCtx = Annotated[OORTContext, Depends(oort_context_dependency(verifier))]
```

| Rule | Value |
|---|---|
| Key table | `kid → (kty, alg, key)`; ES256 kids from the JWKS (kid = RFC 7638 thumbprint); HS256 only as `hs-legacy` (or no kid) |
| Refused headers | `jku`, `x5u`, `jwk`, `x5c`, `crit`; `alg` ∉ {ES256, HS256} |
| JWKS | pinned to the issuer origin; no redirects; refetch ≤ 1 / 30 s on unknown kid; TTL = `max-age` clamped to [30, 300] s; stale-if-error for known kids only, until 15 min after the **last successful fetch** (with `max-age` 300 that is ~10 min of outage tolerance once the set goes stale); no `Content-Encoding` (identity only, 64 KiB raw cap); never an HS fallback |
| Time | leeway 60 s; `iat` > now + 60 s → refused |
| ES (F1/F2) | `iss` exact, `typ` `at+jwt`/`application/at+jwt` (any case), `aud` ∋ audience — ES without `aud` is always refused |
| HS (F1) | no `aud`/`iss` needed (checked if present); refused when `hs_secret` is None or `now ≥ hs_accept_until` |
| Errors | `TokenVerificationError` (a `TokenError`), message always "Invalid token", reason on `.reason` |

**Metrics.** `JwksVerifier(..., on_failure=callback)` gets a
`VerificationFailure(reason, client_id, alg, kid_known)` on every refusal
(`client_id` is a label, not an identity: it is read from the payload only
when the signature verified, and is `unverified` otherwise, so a forged token
cannot inject labels). The
default logs a WARNING `oort_shared.token_verification_failed` with
`oort_reason`/`oort_client_id`; count it per client and reason. This is the
source of the F1 cohort gate (D141).

**Async.** `await verifier.averify(token)` verifies inline when no network
I/O is needed (cached kid, HS, early refusal) and in a worker thread when the
JWKS must be fetched or a fetch is already in flight. The fetch never holds the
key-set lock, so a cached-kid verification is never blocked by a slow fetch
(e.g. one triggered by random unknown kids).

**`on_verified`.** `oort_context_dependency(verifier, on_verified=hook)` runs
`hook(verified_token)` after verification; the hook may be sync or `async def`
(an awaitable result is awaited, so an async check that raises refuses the
request — it never fails open). Raise an `HTTPException` to refuse.

### Vectors in your CI

The package ships the contract vectors (`oort_shared/vectors/*.json`) and the
harnesses to run them. Every leaf runs the token vectors:

```python
import pytest
from oort_shared.testing import check_token_vector, token_vector_cases

@pytest.mark.parametrize("case", token_vector_cases(), ids=lambda c: c.id)
def test_oort_token_vectors(case):
    check_token_vector(case)            # or check_token_vector(case, verify=my_verify)
```

A leaf with a BFF also runs `oort_shared.testing.bff`: the data-driven
decisions (`check_sanitize_next`, `check_refresh_request`,
`check_expired_access_action`) against its own functions, and the behavioural
scenarios (`run_bff_scenario(id, adapter)`) against an adapter implementing
`BffUnderTest`. `oort_shared.bff` holds the reference decisions.

The normative leaf BFF contract is [`docs/BFF_GUIDE.md`](docs/BFF_GUIDE.md)
(PT-BR, OH-88 S11) and the per-client cut-over is
[`docs/CUTOVER_RUNBOOK.md`](docs/CUTOVER_RUNBOOK.md) (F1 → F2 → F2-pending → F3,
go/no-go). Two tested reference BFFs live in this repo and pass 100% of the
BFF and token vectors in CI (`.github/workflows/ci.yml`):

- `reference/fastapi/` — FastAPI, `JwksVerifier`, Redis or (1 process only) memory store;
- `reference/next/` — Next.js 15 App Router, with a TS port of the BFF harness
  (`test/harness.ts`) and a TS verifier that passes the token vectors with the
  same reasons.

Leaves copy a reference; they do not depend on it.

Regenerate the token vectors (new random keys, same ids) with
`uv run python scripts/generate_token_vectors.py`.

The opt-in integration test against the real TEST JWKS:
`OORT_SHARED_LIVE_JWKS=1 uv run pytest tests/test_live_jwks.py`.

---

## The product-side wrapper you should write

Don't call `get_oort_context` directly from routes — wrap it once per product so the product slug check is enforced consistently:

```python
# app/core/dependencies.py
from typing import Annotated
from fastapi import Depends, HTTPException, status
from oort_shared import OORTContext, get_oort_context
from app.core.config import settings


def product_context(
    ctx: Annotated[OORTContext, Depends(get_oort_context)],
) -> OORTContext:
    if settings.PRODUCT_SLUG not in ctx.product_access:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No access to this product",
        )
    return ctx


ProductCtx = Annotated[OORTContext, Depends(product_context)]
```

Now every protected route is one annotation away from being correctly authenticated **and** authorized for this product.

---

## Environment variables consumed

| Variable | Required | Default | Notes |
|---|---|---|---|
| `JWT_SECRET` | yes | — | Must match the Hub's signing secret exactly. In production, sourced from Azure Key Vault via Managed Identity. |
| `JWT_ALGORITHM` | no | `HS256` | Legacy `get_oort_context` only. The asymmetric migration is ES256 via `JwksVerifier` (configured in code, not by this variable). |

If `JWT_SECRET` is missing, `get_oort_context` raises `HTTPException(500, "Server misconfigured")`. **Never** transport tokens in URL query params — only `Authorization: Bearer` headers or HttpOnly cookies forwarded to the header.

---

## Versioning & releases

`oort-shared` follows **semantic versioning** and every tag documents the JWT contract it expects:

- **Patch** (`v0.1.0` → `v0.1.1`) — bug fixes, no contract changes. Safe to bump anywhere.
- **Minor** (`v0.1.x` → `v0.2.0`) — new optional claim, new helper. Old products keep working; new products opt in.
- **Major** (`v0.x` → `v1.0`) — breaking change to the JWT contract or public API. Coordinated rollout across the Hub and every product.

Cutting a release:

1. Update `CHANGELOG.md` with what changed (especially any new/changed claims).
2. Bump `version` in `pyproject.toml`.
3. `git tag vX.Y.Z && git push --tags`.
4. Bump the `@vX.Y.Z` suffix in each consumer's `pyproject.toml`, run `uv lock`, open a PR.

The Hub itself consumes `oort-shared` the same way every other product does — there is no special path.

---

## Anti-patterns

| ❌ Don't | ✅ Do |
|---|---|
| `jwt.decode(...)` directly inside a product router | `get_oort_context` / `decode_token` from `oort_shared` |
| Accept `tenant_id` from a query param or request body | Read `ctx.tenant_id` from the decoded JWT only |
| Catch `TokenError` and return its message verbatim | Return a generic 401 — never leak validation reasons |
| Cache decoded claims in Redis "for performance" | There is nothing to cache — validation is a local HMAC check |
| Vendor the file into your product's source tree | Pin a git tag and let `uv lock` reproduce the build |
| Commit a local-path `[tool.uv.sources]` override | Revert the override before pushing |

---

## Development

```bash
uv sync                       # install runtime + dev deps
uv run pytest                 # run tests
uv run ruff check .           # lint
uv run ruff format .          # format
uv run mypy                    # type-check (strict, src/oort_shared)
```

Tests live under `tests/` and use `pytest` + `pytest-asyncio`. Every public function in `oort_shared/` must have at least one happy-path and one error-path test. PRs that change the JWT contract must update the corresponding tests in the same commit.

---

## Layout

```
oort_shared/
├── __init__.py     # public re-exports
├── jwt.py          # decode_token() (HS legacy), claims_from_payload()
├── verifier.py     # JwksVerifier, VerifierConfig (ES256 + F1 HS)
├── jwks.py         # JWKS parsing, pinned fetcher, key cache
├── bff.py          # reference BFF decisions (next, refresh origin, expired access)
├── auth.py         # require_product_access(), get_oort_context(), oort_context_dependency()
├── testing/        # vector harnesses for leaf CIs and the reference BFF
├── vectors/        # token_vectors.json, bff_vectors.json
├── schemas.py      # OORTContext, TokenClaims
└── errors.py       # TokenError, AccessDeniedError

docs/                # BFF_GUIDE.md (normative), CUTOVER_RUNBOOK.md
reference/fastapi/   # reference leaf BFF (FastAPI), own uv project
reference/next/      # reference leaf BFF (Next.js 15), own npm project
```

Keep the surface area small. New helpers should be justified by **at least two** consuming products — otherwise they belong in the product, not here.
