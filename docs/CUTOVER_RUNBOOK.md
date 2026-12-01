# Runbook de corte por cliente (F1 → F2 → F2-pending → F3) e go/no-go

> OH-88 · card OH-393 (S11) · ADR-0012 · PRD §6 "Corte por cliente" · grill D62, D115, D116,
> D124, D128, D135, D139–D142. Companheiro do `docs/BFF_GUIDE.md`.
>
> Um **cliente** é um `client_id`: o slug de um produto-folha (`oort_flows`, `claro_crm`, …).
> Cada cliente faz o corte **sozinho**, no próprio ritmo. O `oort-hub` tem um corte próprio (S13),
> que acontece antes do de qualquer folha.

## 1. Fases e quem age

| Fase | Estado do Hub para o cliente | Estado da folha | Sai quando |
|---|---|---|---|
| **F1** | modo `hs`; a coorte (staff) recebe o perfil F2 | aceita HS **e** ES; `aud`/`typ` obrigatórios só para ES (D115) | go/no-go da F1→F2 (§3) aprovado |
| **F2** | modo `es` para todos; `t_F2` gravado no audit (D124) | ainda aceita HS até `hs_accept_until` | a folha confirma `hs_accept_until` em PROD |
| **F2-pending** | entre o flip e a confirmação; ES→HS permitido **com aprovação de outra pessoa** e audit; dura **≤ 7 dias** a partir de `t_F2`, com alerta em D+2 (D135, D140) | idem F2 | confirmação → F3; ou rollback ES→HS dentro do prazo |
| **F3** | modo `es`, monotônico: ES→HS → **409 incondicional** (D128) | recusa HS a partir de `hs_accept_until` | — (a F4, que tira o `JWT_SECRET`, é global, até **2027-03-31**) |

Perfil F2 = ES256 + `kid` + `typ: at+jwt` + `aud`/`scope` do cliente + TTL do cliente.

**Aprovação (D62).** Toda mudança de modo de assinatura precisa da aprovação de **outra pessoa**:
um environment com *prevent self-review*, ou um aprovador diferente do autor. **Nenhum agente
aprova mudança de modo**: é uma exceção explícita à regra de o agente comentar `approve`.

## 2. Pré-requisitos da F1 (por folha)

1. A folha usa oort-shared ≥ 0.7.0 (ou o espelho TS), com `VerifierConfig(issuer=HUB_TOKEN_ISSUER
   do ambiente, audience=<slug>, hs_secret=JWT_SECRET, hs_accept_until=None)`.
2. Se tiver browser, o BFF cumpre o `docs/BFF_GUIDE.md`.
3. A CI roda **100%** dos vetores da S8 (BFF e token) e está verde (B-52).
4. O evento `oort_shared.token_verification_failed` chega ao pipeline de logs da folha
   (Logfire/Datadog), com contagem por `oort_client_id` e `oort_reason` (D141).
5. **Todos** os verificadores da `aud` estão na F1 antes de o cliente entrar em coorte (D142).
   Exemplo: um portal com `aud ["oort_flows","oort-hub"]` só entra depois de o Flows estar na F1.
   O Console responde 409 quando falta algum.

## 3. Go/no-go F1 → F2 (checklist por folha)

Preencha no card da folha. Todos os itens são obrigatórios; um "não" é **no-go**.

| # | Item | Evidência exigida | Decisão |
|---|---|---|---|
| G1 | **Vetores verdes**: 100% dos vetores de BFF e de token da S8 na CI da folha, no commit que vai para PROD | link do run de CI + versão da oort-shared | ☐ |
| G2 | **Canário por coorte** com **≥ 1 conta `member`** (não só admins) recebendo o perfil F2 em PROD, pela porta normal (D139, D141) | lista da coorte no Console (sem PII no card: só a contagem e os papéis) | ☐ |
| G3 | **Falhas de verificação = 0** nos tokens da coorte, na janela de observação (mínimo 24 h com uso real), lidas da métrica da oort-shared (D141) | query/link do painel de `oort_shared.token_verification_failed` filtrada por `oort_client_id=<slug>` | ☐ |
| G4 | **`hs_accept_until` pronto**: o PR que configura `OORT_HS_ACCEPT_UNTIL` existe e está aprovado, esperando só o `t_F2` | link do PR | ☐ |
| G5 | **`token_client` emitido**: um `ost_` com `purpose=token_client` do produto está ativo e configurado no BFF/backend (D34, D57). Refresh com `ost_` `api` → 401 | id do token no Console (nunca o valor) + teste de refresh | ☐ |
| G6 | Aprovador da mudança de modo definido e diferente de quem executa (D62) | nome do aprovador no card | ☐ |
| G7 | Rollback ensaiado: o operador sabe pedir ES→HS no `F2-pending` (§5) | — | ☐ |
| G8 | **Hub sem downgrade de PKCE (B-14a)**: o exchange do Hub recusa `code_verifier` num code emitido sem `code_challenge` (401 genérico, code não consumido). Sem isso o B-14 do BFF não fecha o login CSRF (`BFF_GUIDE.md` §15, OH-427) | link do teste de backend do Hub verde (`exchange_launch_code`, code sem challenge + verifier → 401) no commit em PROD | ☐ |

Regra de ouro: **sem G1–G5 e G8 verdes, não há F2.** Não existe "aceitar risco" neste checklist.

## 4. Execução da F2 (ordem obrigatória, D124)

1. **Hub vira o cliente para `es`** (Console, com a aprovação do G6). O Hub grava `t_F2` real
   no audit. A partir daqui o cliente está em **F2-pending**.
2. **Calcular** `hs_accept_until = t_F2 + 60 min + 60 s` (TTL máximo do access HS + leeway; D116).
   Escrever a data **absoluta**, em UTC (ex.: `2027-01-12T15:04:00Z`).
3. **Folha faz o deploy** com `OORT_HS_ACCEPT_UNTIL=<data>` (o PR do G4).
4. **Confirmar em PROD** que a config carregada tem a data certa (log de boot ou endpoint
   de saúde interno) e que as falhas de verificação seguem em 0.
5. **Fechar a F2** no Console (confirmação). Dentro dos 7 dias do `F2-pending`.
6. Às `hs_accept_until`, a folha passa a recusar HS sozinha. A partir daí o cliente está em **F3**.

Monitorar durante F2-pending e na primeira hora da F3:

- `oort_shared.token_verification_failed{oort_client_id=<slug>}` por `oort_reason`;
  `hs_expired` depois do `hs_accept_until` é esperado e deve cair a zero em ~1 h;
- 401 no BFF (`access_expired`/`session_ended`) e 503 `refresh_pending` fora do normal;
- auditoria do Hub: `t_F2` registrado; nenhum ES→HS fora do F2-pending.

## 5. Rollback

| Quando | O que fazer | Quem aprova |
|---|---|---|
| F1 (coorte) | Remover usuários da coorte no Console; eles voltam a HS no próximo refresh. A coorte é editável nos dois sentidos até a F2 (D141) | super_admin, com audit |
| F2-pending (≤ 7 dias de `t_F2`) | ES→HS no Console. A folha ainda aceita HS, então nada se reabre (D135) | **outra pessoa** (D62) |
| Depois da confirmação, ou vencidos os 7 dias | **Não há ES→HS** (409, D128/D140). O break-glass único é ativar a chave **next** ES já publicada (D37/D62) | outra pessoa |

## 6. Registro por folha (modelo para o card)

```
Cliente: <slug>             Ambiente: PROD
oort-shared: <versão>       BFF: <referência copiada / próprio>
G1 vetores: <link CI>       G2 coorte: <n contas, papéis>   G3 falhas=0: <link, janela>
G4 PR hs_accept_until: <link>   G5 token_client: <id>      G6 aprovador: <pessoa>
F2: t_F2 = <UTC>   hs_accept_until = <UTC>   deploy: <link>   confirmado em: <UTC>
F3: em vigor desde <UTC>   observações: <…>
```

## 7. Datas absolutas que limitam o corte

| Data | O que vence |
|---|---|
| **2027-01-31** | Compass e portais web com BFF (tokens fora do `localStorage`), pré-requisito da F1 deles |
| **2027-02-28** | O exchange deixa de aceitar `ost_` de `purpose=api` (antes disso, se o produto já tiver `token_client` ativo; D57) |
| **2027-03-31** | F4: o `JWT_SECRET` sai das folhas e do outbox (exige todas as folhas na F3 há 7 dias) |
