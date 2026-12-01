# Guia normativo do BFF da folha (OH-88 · S11)

> **Contrato público** entre o Hub e o backend-for-frontend (BFF) de cada produto-folha
> web. Vale para Flows, Compass, os portais web e qualquer folha nova com browser.
> Épico OH-88 · card OH-393 (S11) · ADR-0012 · PRD `frontend/docs/product/OH-88-token-contract-prd.md`
> §6 "Contrato do BFF da folha" · grill `OH-88-token-contract-grill-log.md`.

## 0. Como ler

As palavras-chave seguem a RFC 2119/8174, em português:

| Termo | Sentido |
|---|---|
| **DEVE** / **NÃO DEVE** | obrigatório (MUST / MUST NOT). Descumprir reprova a folha no go/no-go. |
| **DEVERIA** / **NÃO DEVERIA** | recomendado (SHOULD). Desviar exige justificativa escrita no card da folha. |
| **PODE** | opcional (MAY). |

Cada regra tem um número (`B-n`) e cita a decisão do grill que a originou (`Dnn`). A seção §14
liga regra → decisão → teste.

**Prova de conformidade.** Uma folha só cumpre este guia quando passa **100%** dos vetores
da S8 na própria CI (§13). As duas implementações de referência deste repositório passam
todos eles em cada push:

| Referência | Onde | Como prova |
|---|---|---|
| FastAPI | `reference/fastapi/` | `oort_shared.testing.bff` (adapter em `tests/adapter.py`) + vetores de token pelo `JwksVerifier` |
| Next.js 15 (App Router) | `reference/next/` | porta TS do harness (`test/harness.ts`) sobre o mesmo `bff_vectors.json`; vetores de token pelo verificador TS |

Copiar uma referência é o caminho recomendado; reescrever é permitido, desde que os vetores passem.

## 1. Modelo

```
 browser ──cookies __Host-──▶ middleware (Edge)  ── só lê o cookie de access (exp) ──┐
    │                                                                               │ 303 / 401
    │  fetch POST /api/auth/refresh (same-origin)                                   ▼
    └──────────────────────────────▶ route handlers (Node) ──▶ store (Redis) ◀── lock 8 s
                                            │  ost_ token_client, 4 s
                                            ▼
                                   Hub /auth/launch/exchange · /auth/refresh · /auth/logout/session
```

- O **browser** nunca vê token. Ele guarda dois cookies opacos: o `sid` da sessão e o
  "handle" do access atual.
- O **middleware** só detecta access ausente ou vencido. Ele não renova nem verifica assinatura.
- Os **route handlers** (runtime Node) fazem login, refresh, logout, ticket de WS e verificam
  o token.
- O **store** guarda o refresh (selado) com chave no hash do `sid`, e o access (selado)
  com TTL igual ao `exp`.

## 2. Configuração e segredos

- **B-1 (D34).** O store dos refresh (Redis) e a credencial do cliente no Hub (`ost_` com
  `purpose=token_client`, em KV/env) **DEVEM** ser segredos separados. A credencial do store
  **NÃO DEVE** ser o `ost_`. As referências recusam subir quando a URL do Redis contém o `ost_`.
- **B-2 (D83).** O store em memória **só PODE** ser usado com **1 processo e 1 réplica
  declarados na config de deploy** (`BFF_SINGLE_INSTANCE=1` e, em Python, `WEB_CONCURRENCY=1`
  **definido explicitamente**: sem ele a referência FastAPI recusa subir, porque não existe
  default que valha como declaração). O comando de deploy **NÃO DEVE** passar `--workers N`
  (uvicorn/gunicorn) com o store em memória: cada processo teria o próprio store e o próprio
  lock, dois processos girariam o mesmo refresh e, num cliente `public`, a família seria
  queimada (logout forçado). Em qualquer outro caso o BFF **DEVE** usar Redis e **DEVE** recusar subir sem ele. Deploy
  serverless (Vercel, Lambda) nunca é "1 processo": **DEVE** usar Redis.
- **B-3 (D34, D57).** Cliente `confidential` **DEVE** autenticar no exchange, no refresh e no
  logout com `Authorization: Bearer ost_…` de `purpose=token_client`. O `ost_` de `api`
  (ingestão/quotas) **NÃO DEVE** ser usado no refresh: o Hub recusa. Cliente `public` não
  guarda segredo e usa PKCE.
- **B-4 (D116).** Enquanto a folha estiver na F1, o BFF **DEVE** aceitar HS (`JWT_SECRET`) e ES.
  Na F2 a folha **DEVE** configurar `hs_accept_until = t_F2 + 60 min + leeway`
  (`OORT_HS_ACCEPT_UNTIL`). Na F3 o `JWT_SECRET` sai (veja `docs/CUTOVER_RUNBOOK.md`).
- **B-5.** O valor selado no store **DEVE** ser cifrado com AEAD (as referências usam
  AES-256-GCM, nonce de 96 bits por escrita, AAD = a chave do registro) com chave própria
  do BFF (`BFF_SEALING_KEY`, 32 bytes), distinta do `ost_` e da senha do Redis.

## 3. Sessão, cookies e store

- **B-6 (D85).** O `sid` **DEVE** ter 256 bits aleatórios (CSPRNG) e viver no cookie
  `__Host-oort_sid` com `Secure; HttpOnly; Path=/; SameSite=Lax` e **sem** `Domain`.
- **B-7 (D85).** O store **DEVE** guardar só o hash do `sid` (SHA-256). O `sid` em claro
  **NÃO DEVE** aparecer em chave, valor ou log.
- **B-7a (ASVS V7.1.1).** Os segredos de uso único que viajam na URL (o `code` e o `state` em
  `/auth/callback`, o `ticket` em `/ws`) **NÃO DEVEM** chegar ao log. O access log do BFF
  **DEVE** trocar o valor desses parâmetros por `[redacted]`. A referência FastAPI instala um
  filtro nos loggers `uvicorn.access` (requisições HTTP) e `uvicorn.error` (é nele que o
  uvicorn grava a linha do handshake de WS, `'%s - "WebSocket %s" [accepted]'` / `403`, com o
  `?ticket=`; conferido no uvicorn 0.44) (`oort_bff_reference/access_log.py`, ligado em
  `factory.app_from_env`). A referência Next expõe `redactTarget` (`lib/bff/redact.ts`) para
  qualquer logger de requisição da folha. Logs de plataforma que gravam a URL inteira (Vercel,
  proxy, APM) **DEVEM** filtrar esses parâmetros ou ficar fora de drains de longo prazo.
- **B-8 (D30).** No servidor, o registro da sessão **DEVE** conter só o refresh (e um
  contador de geração). **NÃO DEVE** conter claims, e-mail, nome ou qualquer PII.
- **B-9 (D30).** O access **PODE** ficar no servidor só cifrado e com TTL = `exp`, para sumir
  junto com o token. Depois do `exp` não sobra claim nenhuma no store.
- **B-10 (D30).** Quando o Hub recusa o refresh (401/400 que não seja `refresh_superseded`),
  o BFF **DEVE** apagar a sessão do store (refresh e access) e limpar os cookies.
- **B-11 (D102, D30).** O browser recebe o cookie `__Host-oort_at` com valor `<exp>.<handle>`
  (`Max-Age = exp − agora`). O `exp` serve ao middleware, que não lê o store. O `handle` (256 bits)
  amarra o cookie ao access selado. Um browser que descarta esse cookie não obtém sessão
  utilizável, e é isso que torna o anti-loop testável. O token **NÃO DEVE** ir para cookie
  ou para o JS.

Layout do store nas referências (chaves com prefixo `oort:bff`):

| Chave | Valor | TTL |
|---|---|---|
| `s:<sha256(sid)>` | selado `{refresh, geração}` | vida do refresh do Hub (30 dias) |
| `a:<sha256(sid)>` | selado `{access, handle, exp}` | até o `exp` |
| `st:<sha256(state)>` | selado `{code_verifier, next}` | 10 min, uso único |
| `ws:<sha256(ticket)>` | hash da sessão | 30 s, uso único |
| `lock:<sha256(sid)>` | dono do lock (aleatório) | 8 s |

## 4. Login e callback

- **B-12 (D93).** O início do login (`GET /auth/login?next=`) **DEVE** gerar `state` (256 bits)
  e `code_verifier` PKCE, guardá-los no store (uso único, ≤ 10 min) junto do `next` já
  sanitizado, e pôr o `state` no cookie `__Host-oort_state` (`Max-Age ≤ 600`). Depois redireciona
  para `GET {hub}/launch/{slug}?code_challenge=…&code_challenge_method=S256`.
  O Hub hoje não ecoa `state`. A amarração é pelo cookie, que é a alternativa prevista na D93.
- **B-13 (D93, D85).** O callback **DEVE** seguir esta ordem:
  1. consumir `state` e `verifier` (take atômico). Sem cookie de `state` → B-14. Com cookie,
     mas `state` vencido ou já usado → 400 (e o cookie é limpo);
  2. trocar o code (`POST /auth/launch/exchange`);
  3. gerar um `sid` **novo** e gravar a sessão;
  4. apagar o `sid` antigo (se veio cookie) e encerrar no Hub o refresh dele (best effort).
     Isso só acontece depois de (1) e (2) provarem que o fluxo foi iniciado por **este**
     browser. Antes disso a sessão existente **NÃO DEVE** ser tocada.

  O `sid` apresentado antes do login **NUNCA** é promovido. Teste: callback com `sid=X` →
  `Set-Cookie` com `sid≠X` e nenhuma entrada para X no store.
- **B-14 (login CSRF, RFC 9700 §2.1.1).** Um callback sem `state` **NUNCA** troca o code,
  qualquer que seja o tipo de cliente. O BFF descarta o code e responde **303** para
  `/auth/login?next=<next sanitizado>`, que reinicia o fluxo com PKCE. Se o browser já tem
  sessão no Hub, esse segundo salto é silencioso. É assim que o launch iniciado pelo Hub
  (Portal → `/portal/launch/{slug}` → callback sem `state`) vira um login da própria folha.
  O fato de o code estar preso ao produto e só ser trocado com o `ost_` (OH-355) **não**
  protege: quem troca é o BFF da vítima, que tem o `ost_`. Sem esta regra, um atacante
  membro de outro tenant gera um code com a própria sessão, faz a vítima navegar até
  `https://folha/auth/callback?code=<dele>` e a vítima passa a trabalhar na conta do
  atacante (exfiltração cross-tenant), além de perder a sessão dela.
  Teste: callback sem `state` com `sid` da vítima → 303 para o login, nenhum exchange,
  nenhum `Set-Cookie` de sessão, a sessão da vítima intacta no store.
- **B-14a (RFC 9700 §2.1.1, lado Hub).** O exchange **DEVE** recusar um `code_verifier`
  quando o code foi emitido sem `code_challenge` (sem downgrade de PKCE). Sem isso, um code
  do Portal, sem challenge, apresentado junto com o cookie de `state` de um login em
  andamento da vítima seria aceito. Os Hubs falsos das duas referências já aplicam a regra
  (teste: code sem challenge + `state` e verifier da vítima → 401, nenhuma sessão, a antiga
  intacta). O Hub de hoje ainda não aplica (§15) e por isso a regra é o item **G8** do
  go/no-go (`CUTOVER_RUNBOOK.md` §3): nenhuma folha vai para a F2 com o BFF de referência
  antes de o Hub aplicar o B-14a.
  A forma principal do login CSRF (o code do atacante amarrado ao **challenge do atacante**,
  apresentado com o `state` da vítima) já é barrada sem o B-14a: o BFF manda o verifier da
  vítima, que não bate → 401, e o `state` foi queimado (teste nas duas referências).
- **B-15 (D37).** O BFF **DEVE** verificar o access recebido (§9) antes de criar a sessão.
  Token que não verifica → nenhuma sessão, e o refresh recebido é encerrado no Hub.
- **B-16.** O `SameSite=Lax` vale para o retorno por GET top-level. Um callback por
  `form_post` exigiria `SameSite=None` e não é suportado (D93).

## 5. Middleware

- **B-17 (D82).** O middleware **NÃO DEVE** chamar o `/auth/refresh` do Hub, nem direta nem
  indiretamente, e **NÃO DEVE** escrever no store. Ele só detecta access ausente ou vencido.
  Vetor: um middleware que chama `/auth/refresh` reprova (`middleware_never_refreshes`).
- **B-18 (D92).** Com access ausente ou vencido e sessão presente:
  - navegação de documento (`Sec-Fetch-Mode: navigate`, sem `RSC`, sem prefetch; sem Fetch
    Metadata, `Accept: text/html`) → **303** para a página intermediária same-origin com
    `?next=<path+query>`;
  - RSC (`RSC: 1`), `fetch` e prefetch (`Next-Router-Prefetch`, `Purpose`/`Sec-Purpose: prefetch`)
    → **401** `{"code":"access_expired"}`, **nunca** 3xx.

  A decisão **DEVE** ser a de `oort_shared.bff.expired_access_action` (o espelho TS está em
  `reference/next/lib/bff/decisions.ts`).
- **B-19 (D72).** Prefetch **NUNCA** dispara refresh.
- **B-20 (D102).** O middleware **DEVE** usar leeway de 60 s: o access vale enquanto
  `agora < exp − 60`. O BFF **NÃO DEVE** devolver ao browser um access que o middleware
  chamaria de vencido.
- **B-21 (D37, D38).** O middleware no Edge **NÃO DEVE** verificar assinatura. A verificação
  fica no BFF backend (route handler Node) ou num cache compartilhado em serverless.
- **B-22.** Sem cookie de sessão: navegação → login; demais → 401 `not_authenticated`.

## 6. Página intermediária (`/auth/refreshing`)

- **B-23 (D98).** A página **DEVE** ser same-origin e mínima, sem dado de usuário. Ela renova
  por `fetch('/api/auth/refresh', {method:'POST', credentials:'same-origin'})` e depois faz
  `location.replace(next)`.
- **B-24 (D95, D102).** O `next` **DEVE** ser sanitizado **no servidor**
  (`oort_shared.bff.sanitize_next`: só path relativo same-origin; recusa `//`, `\`, esquema,
  controle, `/%2f`, `/%5c`; qualquer recusa → `/`) e embutido como **JSON escapado**
  (`<`, `>`, `&`, U+2028, U+2029 em `\uXXXX`). Um `next` que aponta para a própria página vira `/`.
- **B-25 (D102).** O script **NUNCA** lê `location.search`. Se uma folha precisar ler, **DEVE**
  validar com `new URL(next, origin)`: mesma origem, só `http`/`https`.
- **B-26 (D102).** No máximo **1 tentativa por navegação**. As referências marcam o `next` em
  `sessionStorage` e, se o browser voltar ao mesmo `next` em menos de 30 s, mandam direto ao login.
- **B-27 (D102).** Depois do POST 2xx, a página **DEVE** confirmar que o cookie novo foi
  guardado (`GET /api/auth/session` → 204) antes do `location.replace(next)`. Um cookie
  bloqueado leva ao login depois de 1 tentativa, e não a um loop.
- **B-28 (D102).** Headers obrigatórios: `Cache-Control: no-store`, `Referrer-Policy: no-referrer`,
  `Content-Security-Policy` com `script-src 'nonce-<novo a cada resposta>'`, **sem**
  `'unsafe-inline'`, com `frame-ancestors 'none'`. As referências também mandam `default-src 'none'`,
  `connect-src 'self'`, `base-uri 'none'`, `form-action 'none'`, `X-Frame-Options: DENY`
  e `X-Content-Type-Options: nosniff`.
- **B-28a.** As demais respostas do BFF (páginas protegidas, páginas de erro do callback,
  APIs, redirects do middleware) **DEVEM** levar ao menos
  `Content-Security-Policy: frame-ancestors 'none'; base-uri 'none'; object-src 'none'`,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` e `Referrer-Policy: no-referrer`.
  Páginas autenticadas **DEVEM** ser `no-store`. A folha amplia a CSP para os próprios assets.
  FastAPI: middleware `security_headers` (`setdefault`, para a página intermediária manter a CSP
  dela). Next: `SECURITY_HEADERS` em `lib/bff/constants.ts`, aplicado pelos handlers, pelo gate e,
  nas páginas protegidas, pelo `middleware.ts`.
- **B-29 (D98).** Sem JS (`<noscript><meta http-equiv="refresh">`) ou com falha → login.
- **B-30.** Renderizar a página **NÃO DEVE** chamar o Hub.

## 7. Endpoint de refresh (`/api/auth/refresh`)

- **B-31 (D98).** Só **POST** renova. Qualquer outro método → **405** com `Allow: POST`.
  Nenhum GET rotaciona refresh.
- **B-32 (D98, D102).** `Origin` obrigatório e igual à origem do próprio BFF (esquema + host +
  porta, sem diferenciar maiúsculas). `Origin` ausente, `null` ou de outro site → **403**,
  antes de ler o cookie. A decisão é `oort_shared.bff.refresh_request_verdict`.
- **B-33 (D72).** O refresh **SÓ PODE** rodar em route handler (Node), nunca na renderização
  de RSC nem no middleware.
- **B-34 (D72, D84).** Single-flight distribuído por sessão:
  1. `SET lock:<h> <dono aleatório> NX PX 8000`;
  2. quem ganha relê o store. Se já houver access utilizável (outro pedido renovou),
     devolve esse access sem chamar o Hub; senão chama o Hub com **timeout de 4 s**;
  3. grava o refresh novo (geração + 1) e, se verificar, o access novo;
  4. libera com **compare-and-delete** (só o dono apaga; script Lua no Redis), num `finally`.

  Quem perde a corrida **NÃO** chama o Hub: relê o store a cada 100 ms por **até 2 s**.
  Achando access utilizável, devolve 200. Se a sessão sumir (o vencedor foi recusado), devolve
  401. Se o prazo acabar, devolve 503 com `Retry-After: 1`.
- **B-35 (D54).** `401 refresh_superseded` do Hub **NÃO** é logout: o BFF **DEVE** reler o store
  (como o perdedor do B-34) e **NUNCA** apagar a sessão nem limpar cookies por causa dele.
- **B-36.** Hub fora (timeout, rede, 429, 5xx) → 503 com `Retry-After: 1`, sessão preservada.
- **B-37 (D30).** Hub recusou (`invalid_grant`, revogado, queimado) → purga (B-10) e 401
  com cookies limpos.
- **B-38.** Refresh rotacionado mas access que não verifica → o refresh novo **DEVE** ser
  gravado mesmo assim (ele já foi rotacionado no Hub) e a resposta é 502. O motivo vai para
  a métrica (§9).
- **B-39.** Resposta de sucesso: `200 {"expires_in": n}`, `Cache-Control: no-store`, e o cookie
  `__Host-oort_at` novo. Nenhum token no corpo.

## 8. Cliente no browser

- **B-40 (D92).** Diante de `401 access_expired` em RSC ou `fetch`, o cliente **DEVE** chamar
  `POST /api/auth/refresh` com single-flight no browser (uma promessa compartilhada pela aba)
  e repetir a requisição original **uma** vez. Se o refresh falhar → login.
- **B-41 (D72).** Diante de 503 do refresh, o retry do browser é último recurso: backoff com
  jitter ≥ 500 ms e no máximo 2 tentativas. A página intermediária não faz retry (B-26).

## 9. Verificação de token

- **B-42 (D37).** O BFF **DEVE** verificar todo access que recebe do Hub (exchange e refresh)
  e todo access que usa para autorizar dados no próprio backend. Python: `JwksVerifier` da
  oort-shared. TS: espelho com as mesmas checagens, na mesma ordem e com os mesmos `reason`
  (`reference/next/lib/verifier/`), provado pelos vetores de token da S8.
- **B-43 (D15, D37).** JWKS fixado em `<HUB_TOKEN_ISSUER>/.well-known/jwks.json`, sem seguir
  redirect, timeout de 3 s, teto de 64 KiB, sem `Content-Encoding`. Cache por `max-age`
  limitado a [30 s, 300 s]. `kid` desconhecido dispara refetch no máximo a cada 30 s.
  Com o JWKS fora, só vale `kid` conhecido, por até 15 min. **Nunca** cai para HS.
- **B-44 (D115, D123).** ES exige `iss` exato, `typ: at+jwt` e `aud` contendo a folha:
  **ES sem `aud` → recusado sempre**. HS (só na F1) é aceito sem `aud`/`iss`; se vierem,
  têm de bater.
- **B-45 (D141).** Toda recusa **DEVE** gerar o evento `oort_shared.token_verification_failed`
  com `reason` (e `client_id` só quando a assinatura verificou). É a fonte do gate
  "falhas de verificação = 0" da F1. Sem token e sem PII no evento.
- **B-46 (D37).** Folha serverless sem processo longo **DEVE** verificar no BFF backend ou usar
  cache compartilhado do JWKS. Nunca no Edge.

## 10. WebSocket

- **B-47 (D36).** O handshake de WS **DEVE** usar um **ticket de uso único com TTL de 30 s**,
  emitido pelo BFF (`POST /api/ws/ticket`: same-origin + sessão utilizável) e consumido
  atomicamente no handshake. **Nunca** o access token, e nunca `?token=`.
- **B-48.** O handshake **DEVE** checar `Origin` igual à origem do BFF (CSWSH) e recusar ticket
  desconhecido, usado ou vencido. As referências fecham com 4403 (origem) e 4401 (ticket).
  O ticket **DEVE** ser consumido **antes** da checagem de `Origin` (queimar, depois recusar):
  o handshake recusado por origem é justamente o que o servidor loga com `?ticket=`, e um
  ticket ainda vivo ali poderia ser reapresentado por um cliente fora do browser com `Origin`
  forjado. Teste: handshake com origem errada e depois com a certa, mesmo ticket → 4403 e 4401.

## 11. Logout

- **B-49.** `POST /api/auth/logout` exige o mesmo `Origin` do B-32. O BFF apaga a sessão do
  store, chama `POST /auth/logout/session {refresh_token}` no Hub (best effort, 204 idempotente)
  e limpa os cookies.

## 12. Mobile e clientes nativos

- **B-50 (D38).** O app **DEVE** agendar o refresh por `expires_in` (RFC 6749 §5.1), contado
  a partir do recebimento da resposta. **Nunca** pelo `exp` comparado com o relógio local.
  Enquanto o Hub responder só `expires_at`, o app calcula
  `expires_in = expires_at − Date` (o header `Date` da mesma resposta, ambos do relógio do servidor).
- **B-51 (D36).** Mobile também usa ticket de WS, ou header de autorização no handshake
  nativo. Nunca o token na URL.

## 13. Conformidade (vetores da S8)

- **B-52.** A CI da folha **DEVE** rodar, a cada push:
  - as seções de dados de `bff_vectors.json` (`sanitize_next`, `refresh_request`,
    `expired_access_action`) contra as funções que o BFF usa de verdade;
  - **todos** os cenários de `bff_vectors.json` contra o BFF real, em processo (`run_bff_scenario`
    com um adapter `BffUnderTest`, ou a porta TS em `reference/next/test/harness.ts`). Um
    teste **DEVE** falhar se o JSON ganhar um cenário que a CI não roda;
  - **todos** os vetores de `token_vectors.json` contra a entrada de verificação do BFF.
- **B-53.** O adapter **DEVE** criar um BFF novo por cenário e usar o código de produção
  (middleware, handlers, página). Só o Hub e o relógio são falsos. A referência Next executa
  o script real da página num `node:vm`.

Como rodar nas referências:

```bash
# FastAPI
cd reference/fastapi && uv sync && uv run pytest -q
# Next
cd reference/next && npm ci && npx tsc --noEmit && npx vitest run && npm run build
```

## 14. Rastreabilidade

| Decisão | Regras | Teste que prova (FastAPI · Next) |
|---|---|---|
| D30 | B-8, B-9, B-10, B-37 | vetores `no_claims_after_exp`, `purge_on_401`; `test_store.py::test_sec_d30_*` · `store.test.ts` "[SEC D30]" |
| D34 | B-1, B-3 | `test_settings.py::test_refused_configurations` (D34) · `settings.test.ts` |
| D36 | B-47, B-48 | `test_ws.py` · `ws.test.ts` |
| D37/D38 | B-21, B-42, B-46, B-50 | `test_token_vectors.py` · `tokenVectors.test.ts`, `edge.test.ts` |
| D54 | B-35 | vetor `refresh_superseded_rereads_store`; `test_sec_d54_*` · "[SEC D54]" |
| D72 | B-19, B-33, B-34, B-41 | vetor `prefetch_never_refreshes`; `test_d72_two_concurrent_*` · "[D72] two concurrent" |
| D82 | B-17 | vetor `middleware_never_refreshes`; mutação `middleware_refreshes` (Next) |
| D83 | B-2 | `test_sec_d83_*` (inclui `WEB_CONCURRENCY` explícito), `test_memory_store_only_when_declared` · "[SEC D83]" |
| D84 | B-34 | `test_d84_lock_*`, `test_refresh_timeout_*` (4 s) · "[D84] lock", `hubClient.test.ts` |
| D85 | B-6, B-7, B-13 | vetor `sid_fixation`; `test_sec_d85_*` · "[SEC D85]" |
| D92 | B-18, B-40 | vetores `rsc_expired_is_401`, `fetch_expired_is_401` |
| D93 | B-12, B-13, B-16 | `test_d93_order_*`, `test_state_is_single_use` · "[D93] order" |
| RFC 9700 §2.1.1 | B-14, B-14a | `test_sec_b14_*` · "[SEC B-14]" |
| ASVS V7.1.1 | B-7a | `test_hardening.py::test_sec_access_log_*`, `test_sec_b7a_ws_handshake_*`, `test_factory_installs_the_filter_on_uvicorn_loggers`, `test_redact_target` · `hardening.test.ts` "log redaction" |
| D36 / ASVS V3.5 | B-48 (ticket queimado antes da origem) | `test_ws.py::test_sec_b48_*` · "[SEC B-48]" |
| ASVS V14.4 | B-28a | `test_hardening.py` (headers) · `hardening.test.ts` "security headers" |
| D95 | B-24 | vetores `sanitize_next`, `refresh_page_sanitizes_next`; `test_sec_d95_d102_*` |
| D98 | B-23, B-29, B-31, B-32 | vetores `refresh_get_is_405`, `refresh_post_cross_origin_is_403`, `cross_site_navigation_reaches_destination` |
| D102 | B-20, B-24..B-28, B-32 | vetores `refresh_page_headers`, `anti_loop`, `refresh_post_without_origin_is_403`; `test_sec_d102_*` · "[SEC D102]" |
| D115/D123 | B-44 | vetores de token `hs_f1_without_aud`, `es_without_aud` |
| D141 | B-45 | evento `oort_shared.token_verification_failed` (verifier da oort-shared; log JSON na referência Next) |

## 15. Divergências conhecidas com o Hub de hoje

Os itens abaixo estão rastreados nos cards do OH-88. O guia já descreve o alvo.

- O Hub ainda não ecoa `state` no `/launch/{slug}`. A amarração é pelo cookie `__Host-oort_state` (B-12).
- O exchange do Hub (`backend/app/launch/service.py`, `exchange_launch_code`) só confere o PKCE
  quando o code tem `code_challenge`. Um `code_verifier` enviado para um code sem challenge é
  ignorado, em vez de recusado (B-14a). Débito pré-existente do Hub, fora desta fatia, e
  **bloqueante para a F2** (item G8 do go/no-go). Rastreado no **OH-427** (launch das folhas:
  troca autenticada), que deve ganhar como critério de aceite: em `exchange_launch_code`,
  `code_challenge is None and code_verifier is not None` → `AuthError` (401 genérico), com teste
  de backend "code sem challenge + `code_verifier` → 401 e o code não é consumido".
- A resposta do refresh traz `expires_at`, ainda sem `expires_in` (B-50).
- O `401 refresh_superseded` e o `purpose=token_client` chegam com a S12. As referências já
  tratam `{"detail"|"code": "refresh_superseded"}` como reler o store.
