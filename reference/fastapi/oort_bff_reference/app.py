"""Reference leaf BFF on FastAPI (OH-88 S11, docs/BFF_GUIDE.md).

    app = create_app(settings, store=RedisStore.from_url(...), hub=HttpxHubClient(...),
                     verifier=JwksVerifier(VerifierConfig(...)))

Routes (all on the BFF's own origin):

- middleware: protected paths with an absent/expired access cookie →
  document navigation: 303 to the refresh page; RSC/fetch/prefetch: 401
  `access_expired`. It never calls the Hub (D82, D92).
- `GET  /auth/login`        start: state + PKCE in the store, state cookie, → Hub `/launch/{slug}`.
- `GET  /auth/callback`     consume state+verifier → exchange → new sid → delete old (D93, D85).
- `GET  /auth/refreshing`   the intermediate page (D98, D102).
- `POST /api/auth/refresh`  same-origin POST only; lock with owner; Hub refresh (D72, D84, D54).
- `GET  /api/auth/session`  204 when the browser holds a usable access cookie (page's check).
- `POST /api/auth/logout`   same-origin; Hub logout of the refresh; store purged.
- `POST /api/ws/ticket`     single-use 30 s WS ticket (D36); `WS /ws?ticket=` consumes it.
- `GET  /app…`, `GET /api/me` protected examples (verification in the BFF backend, D37).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import quote, urlencode

from fastapi import FastAPI, Request, Response, WebSocket
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from oort_shared.bff import expired_access_action, refresh_request_verdict, sanitize_next
from oort_shared.verifier import JwksVerifier, TokenVerificationError, VerifiedToken

from oort_bff_reference.hub import (
    HubClient,
    HubRefreshSuperseded,
    HubRejected,
    HubUnavailable,
    TokenPair,
)
from oort_bff_reference.page import new_nonce, refresh_page_headers, render_refresh_page
from oort_bff_reference.settings import (
    ACCESS_COOKIE,
    CALLBACK_PATH,
    LOCK_TTL_MS,
    LOGIN_PATH,
    LOGOUT_API_PATH,
    LOSER_POLL_SECONDS,
    POLL_INTERVAL_SECONDS,
    REFRESH_API_PATH,
    REFRESH_PAGE_PATH,
    SESSION_API_PATH,
    SESSION_COOKIE,
    SESSION_TTL_SECONDS,
    STATE_COOKIE,
    STATE_TTL_SECONDS,
    WS_PATH,
    WS_TICKET_PATH,
    WS_TICKET_TTL_SECONDS,
    BffSettings,
)
from oort_bff_reference.store import Clock, Store
from oort_bff_reference.vault import (
    AccessRecord,
    Sealer,
    SessionRecord,
    StateRecord,
    Vault,
    access_cookie_usable,
    access_cookie_value,
    digest,
    lock_key,
    new_secret,
)

logger = logging.getLogger("oort_bff_reference")

Sleep = Callable[[float], Awaitable[None]]
NO_STORE = {"Cache-Control": "no-store, private"}

# Baseline headers on every response (pages, callback errors, APIs). A route
# that sets its own value keeps it: the intermediate page ships a stricter,
# nonce'd CSP (D102). Leaves extend the CSP for their own assets.
SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": "frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def set_cookie_header(name: str, value: str, *, max_age: int) -> str:
    """`__Host-` cookie: Secure, HttpOnly, Path=/, SameSite=Lax, no Domain (D85)."""
    return f"{name}={value}; Max-Age={max_age}; Path=/; Secure; HttpOnly; SameSite=Lax"


def clear_cookie_header(name: str) -> str:
    return set_cookie_header(name, "", max_age=0)


def pkce_challenge(verifier: str) -> str:
    digest_bytes = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest_bytes).rstrip(b"=").decode("ascii")


@dataclass
class Bff:
    settings: BffSettings
    vault: Vault
    hub: HubClient
    verifier: JwksVerifier
    clock: Clock
    sleep: Sleep

    def now(self) -> float:
        return self.clock()

    # --- helpers ---------------------------------------------------------------

    def is_protected(self, path: str) -> bool:
        return any(
            path == prefix or path.startswith(prefix + "/")
            for prefix in self.settings.protected_prefixes
        )

    async def verify(self, token: str) -> VerifiedToken | None:
        try:
            return await self.verifier.averify(token)
        except TokenVerificationError:
            return None  # the reason went to the verifier's failure hook (metric)

    def access_set_cookie(self, record: AccessRecord) -> str:
        max_age = max(0, int(record.exp - self.now()))
        return set_cookie_header(ACCESS_COOKIE, access_cookie_value(record), max_age=max_age)

    def serve_access(self, record: AccessRecord) -> Response:
        response = JSONResponse(
            {"expires_in": max(0, int(record.exp - self.now()))}, headers=NO_STORE
        )
        response.headers.append("set-cookie", self.access_set_cookie(record))
        return response

    def ended(self, status: int, code: str) -> Response:
        """Session over: clear both cookies (purge already done by the caller)."""
        response = JSONResponse({"code": code}, status_code=status, headers=NO_STORE)
        response.headers.append("set-cookie", clear_cookie_header(SESSION_COOKIE))
        response.headers.append("set-cookie", clear_cookie_header(ACCESS_COOKIE))
        return response

    @staticmethod
    def retry_later() -> Response:
        # Never a logout: the browser keeps its session and may try again (D54, D72).
        return JSONResponse(
            {"code": "refresh_pending"},
            status_code=503,
            headers={**NO_STORE, "Retry-After": "1"},
        )

    async def store_pair(self, h: str, pair: TokenPair, generation: int) -> AccessRecord | None:
        """Persist a pair the Hub just issued. The refresh is always kept (it is
        already rotated at the Hub); the access only once it verifies."""
        await self.vault.save_session(h, SessionRecord(pair.refresh_token, generation))
        verified = await self.verify(pair.access_token)
        if verified is None:
            return None
        return await self.vault.put_access(h, pair.access_token, verified.claims.exp)

    # --- refresh (D72, D84, D54) -------------------------------------------------

    async def refresh(self, sid: str | None) -> Response:
        if not sid:
            return self.ended(401, "no_session")
        h = digest(sid)
        if await self.vault.get_session(h) is None:
            return self.ended(401, "no_session")
        owner = new_secret()
        key = lock_key(h)
        if not await self.vault.store.acquire_lock(key, owner, ttl_ms=LOCK_TTL_MS):
            return await self.await_winner(h)  # the loser re-reads the store (≤ 2 s)
        try:
            record = await self.vault.get_session(h)
            if record is None:
                return self.ended(401, "no_session")
            live = await self.vault.get_access(h)
            if live is not None:
                return self.serve_access(live)  # a concurrent winner already rotated
            try:
                pair = await self.hub.refresh(record.refresh_token)
            except HubRefreshSuperseded:
                return await self.await_winner(h)  # D54: re-read, never log out
            except HubRejected:
                await self.vault.delete_session(h)  # D30: purge on 401
                return self.ended(401, "session_ended")
            except HubUnavailable:
                return self.retry_later()
            access = await self.store_pair(h, pair, record.generation + 1)
            if access is None:
                logger.warning("oort_bff.access_unverified")
                return JSONResponse({"code": "access_unverified"}, 502, headers=NO_STORE)
            return self.serve_access(access)
        finally:
            await self.vault.store.release_lock(key, owner)

    async def await_winner(self, h: str) -> Response:
        deadline = self.now() + LOSER_POLL_SECONDS
        while True:
            if await self.vault.get_session(h) is None:
                return self.ended(401, "session_ended")  # the winner was refused and purged
            live = await self.vault.get_access(h)
            if live is not None:
                return self.serve_access(live)
            if self.now() >= deadline:
                return self.retry_later()
            await self.sleep(POLL_INTERVAL_SECONDS)


def create_app(
    settings: BffSettings,
    *,
    store: Store,
    hub: HubClient,
    verifier: JwksVerifier,
    clock: Clock = time.time,
    sleep: Sleep = asyncio.sleep,
) -> FastAPI:
    bff = Bff(
        settings, Vault(store, Sealer(settings.sealing_key), clock), hub, verifier, clock, sleep
    )
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.bff = bff
    own_origin = settings.own_origin

    @app.middleware("http")
    async def access_gate(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        # D82: detects an absent/expired access only. No refresh, no Hub call,
        # no signature check (D37/D38): the routes verify in the backend.
        path = request.url.path
        if not bff.is_protected(path):
            return await call_next(request)
        if access_cookie_usable(request.cookies.get(ACCESS_COOKIE), bff.now()):
            return await call_next(request)
        target = path + (f"?{request.url.query}" if request.url.query else "")
        navigation = expired_access_action(dict(request.headers)) == "redirect_to_refresh_page"
        if not request.cookies.get(SESSION_COOKIE):
            if navigation:
                return RedirectResponse(
                    f"{LOGIN_PATH}?next={quote(target, safe='')}", 303, headers=NO_STORE
                )
            return JSONResponse({"code": "not_authenticated"}, 401, headers=NO_STORE)
        if navigation:
            return RedirectResponse(
                f"{REFRESH_PAGE_PATH}?next={quote(target, safe='')}", 303, headers=NO_STORE
            )
        return JSONResponse({"code": "access_expired"}, 401, headers=NO_STORE)  # D92

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        # Registered after the gate, so it is the outer layer: covers its 303/401 too.
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    @app.get(LOGIN_PATH)
    async def login(request: Request) -> Response:
        state = new_secret()
        code_verifier = secrets.token_urlsafe(48)  # 64 chars, within 43..128
        next_path = sanitize_next(request.query_params.get("next"))
        await bff.vault.put_state(state, StateRecord(code_verifier, next_path))
        query = urlencode(
            {"code_challenge": pkce_challenge(code_verifier), "code_challenge_method": "S256"}
        )
        response = RedirectResponse(f"{settings.hub_launch_url}?{query}", 303, headers=NO_STORE)
        response.headers.append(
            "set-cookie", set_cookie_header(STATE_COOKIE, state, max_age=STATE_TTL_SECONDS)
        )
        return response

    @app.get(CALLBACK_PATH)
    async def callback(request: Request) -> Response:
        code = request.query_params.get("code", "")
        if not code or len(code) > 256:
            return HTMLResponse("Link de acesso inválido.", 400, headers=NO_STORE)
        # (1) consume state + verifier (single use). B-14 (login CSRF, RFC 9700
        # §2.1.1): a callback that this browser did not start never exchanges a
        # code. A Hub-initiated launch (Portal) or a planted link carries no state:
        # the code is discarded and the browser restarts the PKCE flow, which is
        # silent while it holds a Hub session. The existing session is untouched.
        state_cookie = request.cookies.get(STATE_COOKIE)
        state = await bff.vault.take_state(state_cookie) if state_cookie else None
        if state is None or not state.code_verifier:
            next_param = sanitize_next(request.query_params.get("next"))
            if not state_cookie:
                return RedirectResponse(
                    f"{LOGIN_PATH}?next={quote(next_param, safe='')}", 303, headers=NO_STORE
                )
            expired = HTMLResponse("Sessão de login expirada.", 400, headers=NO_STORE)
            expired.headers.append("set-cookie", clear_cookie_header(STATE_COOKIE))
            return expired
        code_verifier, next_path = state.code_verifier, state.next
        # (2) exchange the code.
        try:
            pair = await bff.hub.exchange(code, code_verifier)
        except HubRejected:
            return HTMLResponse("Não foi possível entrar.", 401, headers=NO_STORE)
        except HubUnavailable:
            return HTMLResponse("Tente novamente.", 503, headers={**NO_STORE, "Retry-After": "1"})
        verified = await bff.verify(pair.access_token)
        if verified is None:
            await bff.hub.logout(pair.refresh_token)
            return HTMLResponse("Não foi possível entrar.", 502, headers=NO_STORE)
        # (3) a brand-new 256-bit sid; the pre-login one is never promoted (D85).
        sid = new_secret()
        h = digest(sid)
        await bff.vault.save_session(h, SessionRecord(pair.refresh_token, 1))
        access = await bff.vault.put_access(h, pair.access_token, verified.claims.exp)
        # (4) only now, with the flow proven to be this browser's (state + PKCE),
        # delete the old sid's entry (and end its Hub session, best effort).
        old_sid = request.cookies.get(SESSION_COOKIE)
        if old_sid:
            old_h = digest(old_sid)
            old_record = await bff.vault.get_session(old_h)
            await bff.vault.delete_session(old_h)
            if old_record is not None:
                await bff.hub.logout(old_record.refresh_token)
        response = RedirectResponse(next_path, 303, headers=NO_STORE)
        response.headers.append(
            "set-cookie", set_cookie_header(SESSION_COOKIE, sid, max_age=SESSION_TTL_SECONDS)
        )
        if access is not None:
            response.headers.append("set-cookie", bff.access_set_cookie(access))
        response.headers.append("set-cookie", clear_cookie_header(STATE_COOKIE))
        return response

    @app.get(REFRESH_PAGE_PATH)
    async def refresh_page(request: Request) -> Response:
        nonce = new_nonce()
        next_path = sanitize_next(request.query_params.get("next"))
        if next_path == REFRESH_PAGE_PATH or next_path.startswith(REFRESH_PAGE_PATH + "?"):
            next_path = "/"
        html = render_refresh_page(next_path, nonce)
        return HTMLResponse(html, 200, headers=refresh_page_headers(nonce))

    @app.api_route(REFRESH_API_PATH, methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"])
    async def refresh_api(request: Request) -> Response:
        verdict = refresh_request_verdict(request.method, request.headers.get("origin"), own_origin)
        if verdict == 405:
            return JSONResponse(
                {"code": "method_not_allowed"}, 405, headers={**NO_STORE, "Allow": "POST"}
            )
        if verdict is not None:
            return JSONResponse({"code": "forbidden_origin"}, verdict, headers=NO_STORE)
        return await bff.refresh(request.cookies.get(SESSION_COOKIE))

    @app.get(SESSION_API_PATH)
    async def session_api(request: Request) -> Response:
        sid = request.cookies.get(SESSION_COOKIE)
        if sid and await bff.vault.access_for_cookie(
            digest(sid), request.cookies.get(ACCESS_COOKIE)
        ):
            return Response(status_code=204, headers=NO_STORE)
        return JSONResponse({"code": "access_expired"}, 401, headers=NO_STORE)

    @app.post(LOGOUT_API_PATH)
    async def logout(request: Request) -> Response:
        verdict = refresh_request_verdict("POST", request.headers.get("origin"), own_origin)
        if verdict is not None:
            return JSONResponse({"code": "forbidden_origin"}, verdict, headers=NO_STORE)
        sid = request.cookies.get(SESSION_COOKIE)
        if sid:
            h = digest(sid)
            record = await bff.vault.get_session(h)
            await bff.vault.delete_session(h)
            if record is not None:
                await bff.hub.logout(record.refresh_token)
        return bff.ended(200, "logged_out")

    @app.post(WS_TICKET_PATH)
    async def ws_ticket(request: Request) -> Response:
        verdict = refresh_request_verdict("POST", request.headers.get("origin"), own_origin)
        if verdict is not None:
            return JSONResponse({"code": "forbidden_origin"}, verdict, headers=NO_STORE)
        sid = request.cookies.get(SESSION_COOKIE)
        if not sid:
            return JSONResponse({"code": "not_authenticated"}, 401, headers=NO_STORE)
        h = digest(sid)
        if await bff.vault.access_for_cookie(h, request.cookies.get(ACCESS_COOKIE)) is None:
            return JSONResponse({"code": "access_expired"}, 401, headers=NO_STORE)
        ticket = await bff.vault.issue_ws_ticket(h)
        return JSONResponse(
            {"ticket": ticket, "expires_in": WS_TICKET_TTL_SECONDS}, headers=NO_STORE
        )

    @app.websocket(WS_PATH)
    async def websocket(ws: WebSocket) -> None:
        # D36: the handshake carries a single-use ticket, never the access token.
        # B-48: burn the ticket first, then check Origin, so a handshake refused
        # for its Origin (the one uvicorn logs as 403) leaves nothing to replay.
        h = await bff.vault.consume_ws_ticket(ws.query_params.get("ticket", ""))
        if ws.headers.get("origin", "").lower() != own_origin:
            await ws.close(code=4403)
            return
        if h is None or await bff.vault.get_session(h) is None:
            await ws.close(code=4401)
            return
        await ws.accept()
        await ws.send_json({"ok": True})
        await ws.close()

    @app.get("/app")
    @app.get("/app/{rest:path}")
    async def protected_page(request: Request) -> Response:
        sid = request.cookies.get(SESSION_COOKIE) or ""
        record = await bff.vault.access_for_cookie(digest(sid), request.cookies.get(ACCESS_COOKIE))
        if record is None:
            return RedirectResponse(LOGIN_PATH, 303, headers=NO_STORE)
        return HTMLResponse(
            "<!doctype html><title>OORT</title><p>Sessão ativa.</p>", 200, headers=NO_STORE
        )

    @app.get("/api/me")
    async def me(request: Request) -> Response:
        sid = request.cookies.get(SESSION_COOKIE) or ""
        record = await bff.vault.access_for_cookie(digest(sid), request.cookies.get(ACCESS_COOKIE))
        verified = await bff.verify(record.access_token) if record else None
        if verified is None:
            return JSONResponse({"code": "access_expired"}, 401, headers=NO_STORE)
        claims = verified.claims
        return JSONResponse(
            {
                "tenant_id": str(claims.tenant_id) if claims.tenant_id else None,
                "roles": claims.roles,
                "product_access": claims.product_access,
            },
            headers=NO_STORE,
        )

    return app
