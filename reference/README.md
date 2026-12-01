# Implementações de referência do BFF da folha (OH-88 · S11)

Duas implementações do contrato do [`docs/BFF_GUIDE.md`](../docs/BFF_GUIDE.md), testadas
contra **100%** dos vetores da S8 (`src/oort_shared/vectors/`) na CI deste repositório.
As folhas **copiam** a referência da sua stack. Nenhuma das duas é publicada como pacote.

| | FastAPI (`fastapi/`) | Next.js 15 (`next/`) |
|---|---|---|
| Middleware sem refresh (D82/D92) | `access_gate` em `app.py` | `middleware.ts` → `lib/bff/gate.ts` (Edge) |
| Página intermediária (D98/D102) | `page.py` | `lib/bff/resumePage.ts` (mesmo script) |
| Refresh POST same-origin + lock (D72/D84/D54) | `Bff.refresh` | `lib/bff/handlers.ts` `refreshApi` |
| Callback e `sid` novo (D85/D93) | `callback` | `handlers.callback` |
| Callback sem `state` → login, sem exchange (B-14) | `callback` | `handlers.callback` |
| Headers de segurança (B-28a) | middleware `security_headers` | `SECURITY_HEADERS` (handlers, gate, `middleware.ts`) |
| Redação de `code`/`state`/`ticket` no log (B-7a) | `access_log.py` | `lib/bff/redact.ts` |
| Store (D83) | `store.py` (Redis / memória declarada) | `lib/bff/store.ts` (ioredis / memória declarada) |
| Sessão selada, sem PII depois do `exp` (D30) | `vault.py` | `lib/bff/vault.ts` |
| Ticket de WS (D36) | `POST /api/ws/ticket` + `WS /ws` | `POST /api/ws/ticket` + `consumeWsTicket` |
| Verificação (D37) | `JwksVerifier` da oort-shared | `lib/verifier/` (jose, mesmos `reason`) |
| Vetores | `tests/test_bff_vectors.py`, `tests/test_token_vectors.py` | `test/bffVectors.test.ts`, `test/tokenVectors.test.ts` |

```bash
cd fastapi && uv sync && uv run pytest -q && uv run ruff check . && uv run mypy
cd next && npm ci && npx tsc --noEmit && npx vitest run && npm run build
```

Configuração (ambas): `BFF_OWN_ORIGIN`, `HUB_API_URL`, `HUB_TOKEN_ISSUER`, `HUB_LAUNCH_URL`,
`OORT_PRODUCT_SLUG`, `BFF_CLIENT_TYPE` (`confidential`|`public`), `OORT_TOKEN_CLIENT`
(`ost_` token_client), `BFF_SEALING_KEY` (32 bytes base64url), `BFF_REDIS_URL` **ou**
`BFF_SINGLE_INSTANCE=1` (em Python, com `WEB_CONCURRENCY=1` explícito e sem `--workers`), `JWT_SECRET` (só na F1) e `OORT_HS_ACCEPT_UNTIL` (a partir da F2).
