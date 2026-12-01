# Changelog

All notable changes to `oort-shared` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **JWT contract changes** must be called out explicitly in every release — adding, removing, renaming, or retyping a claim is the most load-bearing thing this library does. If a release does not change the JWT contract, say so explicitly under the version heading.

## [Unreleased]

OH-88 S11 (OH-393). Docs, reference implementations and CI only: **the library's
public API and the JWT contract do not change** (no claim added, removed,
renamed or retyped), so no release is needed for leaves.

### Added
- `docs/BFF_GUIDE.md`: normative guide of the leaf BFF (PT-BR, rules B-1..B-53 (plus B-7a, B-14a, B-28a),
  each citing its grill decision; traceability table decision → rule → test).
- `docs/CUTOVER_RUNBOOK.md`: per-client cut-over F1 → F2 → F2-pending → F3 and
  the go/no-go checklist (vectors green, cohort canary with ≥ 1 `member`,
  verification failures = 0, `hs_accept_until` confirmed, `token_client` issued,
  and G8: the Hub refuses a `code_verifier` on a code minted without a challenge, B-14a).
- `reference/fastapi/`: reference BFF on FastAPI (server-side store keyed by the
  hash of a 256-bit `__Host-` sid, sealed refresh/access, middleware without
  refresh, intermediate page, same-origin POST refresh with owner lock 8 s /
  Hub timeout 4 s / loser re-read 2 s, `refresh_superseded` re-read, WS ticket),
  passing 100% of the BFF and token vectors.
- `reference/next/`: the same BFF on Next.js 15 App Router, with a TS port of the
  BFF harness over the same `bff_vectors.json` and a TS verifier (jose 6.1.3)
  passing every token vector with the normative reason.
- Both references: a callback without `state` never exchanges the code; it
  restarts the PKCE login (B-14, login CSRF per RFC 9700 §2.1.1), and the
  existing session is only replaced after state + PKCE prove the flow. Baseline
  security headers on every response (B-28a) and redaction of `code`/`state`/
  `ticket` in access logs and in uvicorn's WS handshake log line (B-7a). A WS
  ticket is burned before the `Origin` check, so a refused handshake leaves
  nothing to replay (B-48). The FastAPI reference requires an explicit
  `WEB_CONCURRENCY=1` with `BFF_SINGLE_INSTANCE=1` (B-2).
- `.github/workflows/ci.yml`: library (pytest, ruff, mypy), FastAPI reference
  and Next reference (tsc, vitest, build) on every push and PR. Every action is
  pinned to a commit SHA (an `actions-pinned` job fails otherwise), checkout does
  not persist its token, `npm ci --ignore-scripts`; `.github/dependabot.yml`
  keeps the pins current.

## [0.7.0] — 2026-11-30

OH-88 S8 (OH-389), ADR-0012. Adds the ES256/JWKS verifier next to the legacy
HS-only API, plus the attack and BFF vectors shared with the Hub, the TS mirror
and the reference BFF (S11). **Nothing existing changes behaviour**:
`decode_token`, `get_oort_context`, `JWT_SECRET`/`JWT_ALGORITHM` work as in 0.6.0.

### Added
- `JwksVerifier` + `VerifierConfig` (`oort_shared.verifier`). One table
  `kid → (kty, alg, key)`: the Hub's ES256 keys from the JWKS, and the HS256
  shared secret only under the reserved kid `hs-legacy` (HS tokens without a
  `kid`, as the Hub issues them today, resolve to that row). The header `alg`
  must be the row's alg; no algorithm list, no fallback between rows.
  - Refuses `jku`, `x5u`, `jwk`, `x5c` and `crit` headers; `alg` other than
    ES256/HS256 (incl. `none`); a kid outside `[A-Za-z0-9_-]{1,128}`.
  - ES256 signatures must be raw r‖s (64 bytes) with 0 < r, s < n: DER, r=0,
    s=0 and s ≥ n are refused before verification.
  - `jwks_uri` defaults to `<issuer>/.well-known/jwks.json` and must be on the
    issuer's origin (https; `http://localhost` only for dev). No redirects,
    3 s timeout, 64 KiB cap.
  - JWKS cache per process: fresh for `max-age` clamped to [30 s, 300 s];
    unknown kid → refetch at most once every 30 s; JWKS unreachable → only a
    kid of the last good set is accepted, for up to 15 min after the last
    **successful** fetch (stale-if-error; with `max-age` 300 that is ~10 min
    of outage tolerance once the set goes stale); an unknown kid is refused;
    **never** an HS fallback. The fetch sends `Accept-Encoding: identity` and
    refuses a content-encoded body (no decompression bomb past the cap).
  - The fetch runs outside the key-set lock and is single-flight; a cached
    kid resolves lock-free, so `averify` never stalls the event loop on a
    fetch in flight (paths that need the network go to a worker thread).
  - `exp`/`iat`/`nbf` must be finite numbers (NaN/Infinity → `malformed_claim`).
    JWKs whose kid is not the RFC 7638 thumbprint, off-curve points, private
    members, `use≠sig` or `alg≠ES256` are dropped.
  - Leeway 60 s on `exp`/`nbf`; `iat` more than 60 s in the future is refused.
  - F1 mode: ES requires `iss` (exact), `typ` `at+jwt`/`application/at+jwt`
    (case-insensitive) and `aud` containing the leaf (**ES without `aud` is
    always refused**, D123). HS accepts tokens without `aud`/`iss`; when they
    are present they must match. HS is accepted only while
    `now < hs_accept_until` (if configured) and only if `hs_secret` is set.
  - Every refusal raises `TokenVerificationError` (a `TokenError`) with the
    generic message "Invalid token" and a stable `.reason`.
- Failure metric hook: `on_failure(VerificationFailure)` with `reason`,
  `client_id` (read from the payload only when the signature verified,
  sanitized: `absent`/`invalid`; `unverified` for any earlier refusal),
  `alg` and `kid_known`. Default: one structured WARNING on logger
  `oort_shared.verifier` (`oort_reason`, `oort_client_id`, …). No token, no PII.
  Source of the F1 cohort gate (D141).
- `oort_context_dependency(verifier, on_verified=None)`: FastAPI dependency
  built on the verifier (generic 401; `on_verified` for `client_id`/`scope`
  checks — sync or `async def`; an awaitable result is awaited, so an async
  hook that raises refuses the request). `VerifiedToken` exposes `payload`, `client_id`, `scopes`, `alg`, `kid`.
- `oort_shared.bff`: reference decisions of the leaf BFF — `sanitize_next`,
  `refresh_request_verdict`, `expired_access_action` (D72, D82, D92, D95, D98, D102).
- Vector files shipped in the package (`oort_shared/vectors/`):
  `token_vectors.json` (72 vectors: algorithm confusion, header attacks, kid
  traversal, ECDSA encodings, off-curve key, aud/iss/typ, F1 HS window,
  TEST ring in PROD config) and `bff_vectors.json` (data-driven decisions +
  16 behavioural scenarios: sid fixation, malicious `next`, RSC/fetch/prefetch
  → 401, anti-loop, middleware never refreshes, `refresh_superseded` re-reads
  the store, no claims after `exp`, purge on 401, POST without `Origin` → 403).
- `oort_shared.testing`: runnable harnesses — `token_vector_cases()` /
  `check_token_vector()` for leaf CIs, and `oort_shared.testing.bff`
  (`BffUnderTest` protocol, `run_bff_scenario()`) for the reference BFF (S11).
- Dependency: `cryptography>=43` (ECDSA, already the backend of PyJWT ES256).

### Migration (leaf, F1)
1. Bump to `v0.7.0`; build one `JwksVerifier` per process with
   `VerifierConfig(issuer=<HUB_TOKEN_ISSUER of the environment>,
   audience=<the leaf's client id>, hs_secret=<JWT_SECRET>)`.
2. Replace `Depends(get_oort_context)` with
   `Depends(oort_context_dependency(verifier))`.
3. Run the vectors in the leaf's CI (see README).
4. At F2 the leaf deploys `hs_accept_until = t_F2 + 60 min + leeway` (D116);
   at F3 it drops `hs_secret`.

### JWT contract change
- **No claim is added, removed, renamed or retyped.** The new verifier reads
  the claims the Hub issues in F0 (HS) and the F2 profile (ES256 + `kid` +
  `typ: at+jwt` + `iss` + `aud` + `client_id`/`scope`). `role` stays required.

## [0.6.0] — 2026-06-04

### Added
- `currency` field on `usage.UsageEvent` (`str | None`, default `None`, `max_length=3`). Carries the ISO-4217 code for `unit="money"` events under the Flows money contract (ADR 0001). Ignored for count units. The HUB reads it preferentially and falls back to `metadata["currency"]` during the credits→money rollover, so older emitters (which packed currency into `metadata`) keep working unchanged.

### JWT contract change
- **None.** This release only touches `usage.UsageEvent`; no token claim is added, removed, renamed, or retyped.
- The legacy `role` claim removal previously slated for `0.6.0` remains **deferred** — `role` is still required and unchanged. Coordinated removal will be its own release once leaf products finish migrating to `roles` + `is_super_admin`.

## [0.5.0] — 2026-05-22

### Added
- `department_id` claim on `TokenClaims` and `OORTContext` (`UUID | None`, default `None`). Mirrors the HUB-emitted department the user belongs to.
- `department_name` claim on `TokenClaims` and `OORTContext` (`str | None`, default `None`). Human-readable name of the department referenced by `department_id`.

### JWT contract change
- New optional claim `department_id` (string UUID). Decoded to `UUID`; absent or falsy value yields `None`.
- New optional claim `department_name` (string). Absent value yields `None`.
- Both are paired the same way as `tenant_id` / `tenant_slug`. HUB emits them together; tokens issued before this release omit them and decode cleanly to `None`.
- The legacy `role` claim removal previously slated for `0.5.0` is **deferred to `0.6.0`** — `role` remains required and unchanged in `0.5.x`.

## [0.4.0] — 2026-05-13

### Added
- `roles` claim on `TokenClaims` and `OORTContext` (`list[str]`, default `[]`). Entries are either bare tenant-wide role names (`"Admin"`, `"User"`, `"FinOps Manager"`, `"Department Manager"`, `"Service Account"`) or per-product roles in the form `"<role>:<product_slug>"` (`"Builder:flows"`, `"Reviewer:assessment-ai"`). `super_admin` is **never** in this list — it remains a global flag on the legacy `role` claim.
- `session_id` claim on `TokenClaims` and `OORTContext` (`str | None`, default `None`). Correlates the token with the HUB `sessions` table row.
- `has_role(ctx, name)` — exact tenant-wide membership check against `ctx.roles`.
- `has_role_in_product(ctx, name, product_slug)` — checks `f"{name}:{product_slug}"` membership in `ctx.roles`.
- `is_super_admin(ctx)` — returns `ctx.role == "super_admin"`. Does **not** inspect `ctx.roles`; super-admin is intentionally outside the list.
- Re-exports `has_role`, `has_role_in_product`, `is_super_admin` from the package root.

### Deprecated
- `role: str` on `TokenClaims` / `OORTContext`. HUB still emits it during the transition window and the decoder still requires it, so existing code keeps working unchanged. Removal is planned for `0.5.0` once leaf products have migrated to `roles` + `is_super_admin`.

### JWT contract change
- New optional claim `roles` (list of strings). Format:
  - Tenant-wide role: bare name, e.g. `"Admin"`, `"User"`, `"FinOps Manager"`.
  - Per-product role: `"<role>:<product_slug>"`, e.g. `"Builder:flows"`, `"Reviewer:assessment-ai"`.
  - `super_admin` is **never** included; it lives only on the legacy `role` claim.
- New optional claim `session_id` (string). Correlates with the HUB `sessions` row.
- `role` claim remains **required** for `0.4.x`. HUB dual-emits `role` and `roles` during the transition; the decoder is tolerant of either:
  - If `roles` is present in the payload, it is used verbatim.
  - If `roles` is absent and `role == "super_admin"`, `ctx.roles` is `[]`.
  - If `roles` is absent and `role` is anything else, `ctx.roles` is `[role]`.
- Tokens minted by older HUB deployments (with only `role`, no `roles`, no `session_id`) continue to decode cleanly. This is the load-bearing compatibility guarantee for the transition.

## [0.3.1] — 2026-05-08

### Fixed
- `emit_usage_event` now sends the request body wrapped in the `{"events": [...]}` envelope expected by HUB's `POST /api/v1/usage/events` (`UsageEventBatchIn`). Previous releases (`0.2.0`, `0.3.0`) sent the events as a bare JSON list, which HUB rejected with `422 model_attributes_type` (`loc=["body"]`). Because the helper swallows non-2xx responses with a `logger.warning` and never raises, the bug was silent — every usage emission from leaf products has been failing since `0.2.0`. Bump to `v0.3.1` and check leaf-product logs for the warning to confirm.
- Test `test_emit_happy_path` was asserting the bug rather than the contract; now asserts the envelope shape.

### JWT contract change
- None.

## [0.3.0] — 2026-05-06

### Added
- `features` claim support on `TokenClaims` and `OORTContext` (`list[str]`, default `[]`). Each entry is `"<product_slug>:<key>"`. Older HUB tokens without the claim continue to decode cleanly with `features == []` — no breaking change.
- `has_feature(ctx: OORTContext, key: str) -> bool` — predicate that returns `key in ctx.features`. Standardizes the call site so leaf products don't reach into the list directly.
- Re-exports `has_feature` from the package root.

### JWT contract change
- New optional claim `features` (list of strings, format `"<product_slug>:<key>"`). The Hub must include it when encoding tokens for downstream products to read `OORTContext.features`. Absence of the claim is treated as an empty list, so older Hub deployments stay compatible.

## [0.2.0] — 2026-05-06

### Added
- `oort_shared.usage` module exposing the HUB usage-ingestion contract:
  - `UsageEvent` Pydantic model — mirrors one item in the `POST /api/v1/usage/events` request body. Fields: `event_type` (≤64 chars), `quantity` (Decimal 12,2), `unit` (≤32 chars), `occurred_at` (timezone-aware datetime), `tenant_id`, optional `user_id`, optional `idempotency_key`, free-form `metadata` dict.
  - `emit_usage_event(client, *, hub_url, service_token, events, local_buffer=None)` — async helper that POSTs the batch to `{hub_url}/api/v1/usage/events` with `Authorization: Bearer {service_token}`. Retries up to 3 attempts on network errors and 5xx responses with exponential backoff (0.2s → 0.6s base, ±20% jitter). 4xx responses are not retried. Never raises; on terminal failure logs a warning and, if `local_buffer` is supplied, hands the batch to it for persistence.
- Re-exports `UsageEvent` and `emit_usage_event` from the package root.

### Dependencies
- `httpx>=0.27.0` and `pydantic>=2.7.0` are now runtime dependencies (httpx was previously dev-only; pydantic was a transitive dep of fastapi). Leaf products typically already have both.

### JWT contract change
- None. `TokenClaims` and `OORTContext` are unchanged.

## [0.1.1] — 2026-04-13

### Added
- `full_name` optional claim on `TokenClaims` and `OORTContext`. Populated from the JWT `full_name` claim when present; `None` otherwise. Old tokens without the claim remain valid.

### JWT contract change
- New optional claim `full_name` (string). The Hub must include it when encoding tokens for downstream products to read `OORTContext.full_name`.

## [0.1.0] — 2026-04-11

Initial extraction from the `oort-hub` repo into a standalone package. This is the first release every OORT product will pin against.

### Added
- `decode_token(token, secret, algorithm="HS256")` — validates signature, expiry, and required claims; returns a typed `TokenClaims` dataclass.
- `require_product_access(claims, product_slug)` — raises `AccessDeniedError` if the slug is not present in `claims.product_access`.
- `get_oort_context` — FastAPI dependency that extracts a `Bearer` token from the `Authorization` header, decodes it via `JWT_SECRET` from the environment, and returns an `OORTContext`.
- `OORTContext` — frozen dataclass with `user_id`, `email`, `tenant_id`, `tenant_slug`, `role`, `group_ids`, `product_access`.
- `TokenClaims` — frozen dataclass mirroring the raw decoded JWT payload.
- `TokenError`, `AccessDeniedError` — narrow exception types so consumers can catch precisely.

### JWT contract (current — through v0.5.0)

| Claim | Type | Required | Since | Notes |
|---|---|---|---|---|
| `sub` | UUID string | yes | 0.1.0 | Hub user id |
| `email` | string | yes | 0.1.0 | |
| `full_name` | string | no | 0.1.1 | `null` if absent |
| `tenant_id` | UUID string | no | 0.1.0 | `null` for unscoped super admins |
| `tenant_slug` | string | no | 0.1.0 | |
| `department_id` | UUID string | no | 0.5.0 | `null` if absent; paired with `department_name` |
| `department_name` | string | no | 0.5.0 | `null` if absent |
| `role` | string | yes | 0.1.0 | `super_admin` / `admin` / `member`. **Deprecated** — removal planned for 0.6.0 |
| `group_ids` | list of UUID strings | no | 0.1.0 | defaults to `[]` |
| `product_access` | list of slug strings | no | 0.1.0 | defaults to `[]` |
| `features` | list of strings | no | 0.3.0 | each `"<product_slug>:<key>"`; defaults to `[]` |
| `roles` | list of strings | no | 0.4.0 | bare tenant-wide name or `"<role>:<product_slug>"`; never includes `super_admin`; defaults to `[]` |
| `session_id` | string | no | 0.4.0 | correlates with the HUB `sessions` row; `null` if absent |
| `iat` | int (unix ts) | yes | 0.1.0 | |
| `exp` | int (unix ts) | yes | 0.1.0 | |
| `jti` | string | no | 0.1.0 | unique token id; required by the Hub for blacklisting on logout |

[Unreleased]: https://github.com/oort-labs/oort-shared/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/oort-labs/oort-shared/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/oort-labs/oort-shared/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/oort-labs/oort-shared/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/oort-labs/oort-shared/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/oort-labs/oort-shared/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/oort-labs/oort-shared/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/oort-labs/oort-shared/releases/tag/v0.1.0
