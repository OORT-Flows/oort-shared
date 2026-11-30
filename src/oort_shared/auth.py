import inspect
import os
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from oort_shared.errors import AccessDeniedError, TokenError
from oort_shared.jwt import decode_token
from oort_shared.schemas import OORTContext, TokenClaims

if TYPE_CHECKING:
    from oort_shared.verifier import JwksVerifier, VerifiedToken

_bearer = HTTPBearer(auto_error=False)


def require_product_access(claims: TokenClaims, product_slug: str) -> None:
    if product_slug not in claims.product_access:
        raise AccessDeniedError(f"No access to product '{product_slug}'")


def has_feature(ctx: OORTContext, key: str) -> bool:
    """Return True if `key` (format ``<product_slug>:<flag>``) is enabled on the token."""
    return key in ctx.features


def has_role(ctx: OORTContext, name: str) -> bool:
    """Return True if `name` is present in ctx.roles as a tenant-wide role."""
    return name in ctx.roles


def has_role_in_product(ctx: OORTContext, name: str, product_slug: str) -> bool:
    """Return True if `<name>:<product_slug>` is present in ctx.roles."""
    return f"{name}:{product_slug}" in ctx.roles


def is_super_admin(ctx: OORTContext) -> bool:
    """Return True if the token represents a super admin (global flag, never in `roles`)."""
    return ctx.role == "super_admin"


def get_oort_context(
    creds: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> OORTContext:
    secret = os.environ.get("JWT_SECRET")
    if not secret:
        raise HTTPException(status_code=500, detail="Server misconfigured")
    if creds is None or creds.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        claims = decode_token(
            creds.credentials,
            secret,
            algorithm=os.environ.get("JWT_ALGORITHM", "HS256"),
        )
    except TokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    return OORTContext.from_claims(claims)


def oort_context_dependency(
    verifier: "JwksVerifier",
    *,
    on_verified: "Callable[[VerifiedToken], None | Awaitable[None]] | None" = None,
) -> Callable[[HTTPAuthorizationCredentials | None], Awaitable[OORTContext]]:
    """Build the FastAPI dependency backed by a `JwksVerifier` (ES256 + F1 HS).

    The successor of `get_oort_context` for leaves migrating to OH-88:

        verifier = JwksVerifier(VerifierConfig(issuer=..., audience="oort_flows",
                                               hs_secret=settings.JWT_SECRET))
        OORTCtx = Annotated[OORTContext, Depends(oort_context_dependency(verifier))]

    Any failure is a 401 with the generic detail "Invalid token" (the reason
    goes to the verifier's failure hook, never to the client). `on_verified`
    lets the leaf check `client_id`/`scope` on the verified token and raise
    its own HTTPException. It may be a plain function or an `async def`:
    an awaitable result is awaited before the request proceeds, so an async
    check that raises refuses the request (it never fails open).
    """

    async def dependency(
        creds: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    ) -> OORTContext:
        if creds is None or creds.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Not authenticated",
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            verified = await verifier.averify(creds.credentials)
        except TokenError:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token",
                headers={"WWW-Authenticate": "Bearer"},
            ) from None
        if on_verified is not None:
            outcome = on_verified(verified)
            if inspect.isawaitable(outcome):
                await outcome
        return OORTContext.from_claims(verified.claims)

    return dependency
