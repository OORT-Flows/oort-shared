"""Configuration of the reference BFF (docs/BFF_GUIDE.md §2).

Every value comes from the deploy (env / Key Vault). The refresh store
(Redis) and the Hub client credential (`ost_` with `purpose=token_client`)
are separate settings and separate secrets (D34).
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final, Literal
from urllib.parse import urlsplit

# Cookie names: the __Host- prefix forces Secure, Path=/ and no Domain (D85).
SESSION_COOKIE: Final = "__Host-oort_sid"
ACCESS_COOKIE: Final = "__Host-oort_at"
STATE_COOKIE: Final = "__Host-oort_state"

# Routes of the BFF on its own origin.
LOGIN_PATH: Final = "/auth/login"
CALLBACK_PATH: Final = "/auth/callback"
REFRESH_PAGE_PATH: Final = "/auth/refreshing"
REFRESH_API_PATH: Final = "/api/auth/refresh"
SESSION_API_PATH: Final = "/api/auth/session"
LOGOUT_API_PATH: Final = "/api/auth/logout"
WS_TICKET_PATH: Final = "/api/ws/ticket"
WS_PATH: Final = "/ws"

# Timings (D72, D84, D36, D93, D102).
LOCK_TTL_MS: Final = 8_000
HUB_TIMEOUT_SECONDS: Final = 4.0
LOSER_POLL_SECONDS: Final = 2.0
POLL_INTERVAL_SECONDS: Final = 0.1
STATE_TTL_SECONDS: Final = 600
WS_TICKET_TTL_SECONDS: Final = 30
ACCESS_LEEWAY_SECONDS: Final = 60
SESSION_TTL_SECONDS: Final = 30 * 24 * 3600  # the Hub's refresh lifetime

ClientType = Literal["confidential", "public"]

_LOCAL_HOSTS: Final = frozenset({"localhost", "127.0.0.1", "::1"})


class ConfigError(ValueError):
    """The BFF refuses to boot with this configuration."""


def _check_origin(value: str, what: str) -> str:
    parts = urlsplit(value)
    local = (parts.hostname or "") in _LOCAL_HOSTS
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        raise ConfigError(f"{what} must be https")
    if not parts.netloc or parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ConfigError(f"{what} must be a bare origin")
    return f"{parts.scheme}://{parts.netloc.lower()}"


def _check_url(value: str, what: str) -> str:
    parts = urlsplit(value)
    local = (parts.hostname or "") in _LOCAL_HOSTS
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        raise ConfigError(f"{what} must be https")
    if not parts.netloc or parts.query or parts.fragment:
        raise ConfigError(f"{what} must have a host and no query")
    return value.rstrip("/")


@dataclass(frozen=True)
class BffSettings:
    own_origin: str
    hub_api_url: str  # e.g. https://hub.example/api/v1
    hub_issuer: str  # HUB_TOKEN_ISSUER of the environment
    hub_launch_url: str  # e.g. https://hub.example/launch/oort_flows
    product_slug: str  # also the token `aud`
    client_type: ClientType
    sealing_key: bytes = field(repr=False)
    service_token: str | None = field(default=None, repr=False)
    redis_url: str | None = field(default=None, repr=False)
    single_instance_declared: bool = False
    hs_secret: str | None = field(default=None, repr=False)
    hs_accept_until: datetime | None = None
    protected_prefixes: tuple[str, ...] = ("/app", "/api/me")

    def __post_init__(self) -> None:
        object.__setattr__(self, "own_origin", _check_origin(self.own_origin, "own_origin"))
        object.__setattr__(self, "hub_api_url", _check_url(self.hub_api_url, "hub_api_url"))
        object.__setattr__(
            self, "hub_launch_url", _check_url(self.hub_launch_url, "hub_launch_url")
        )
        _check_origin(self.hub_issuer, "hub_issuer")
        if not self.product_slug:
            raise ConfigError("product_slug is required")
        if self.client_type not in ("confidential", "public"):
            raise ConfigError("client_type must be confidential or public")
        if len(self.sealing_key) != 32:
            raise ConfigError("sealing_key must be 32 bytes (AES-256-GCM)")
        if self.client_type == "confidential":
            # D34: the token_client credential, never the store's secret.
            if not self.service_token or not self.service_token.startswith("ost_"):
                raise ConfigError("a confidential BFF needs its ost_ token_client")
        elif self.service_token is not None:
            raise ConfigError("a public client holds no service token")
        if self.redis_url is None and not self.single_instance_declared:
            # D83: in-memory store only with 1 process and 1 replica, declared.
            raise ConfigError(
                "set BFF_REDIS_URL, or declare BFF_SINGLE_INSTANCE=1 (1 process, 1 replica)"
            )
        if (
            self.redis_url is not None
            and self.service_token
            and (self.service_token in self.redis_url)
        ):
            raise ConfigError("the store credential must not be the ost_ credential (D34)")

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> BffSettings:
        try:
            key = base64.urlsafe_b64decode(env["BFF_SEALING_KEY"] + "==")
        except (KeyError, binascii.Error, ValueError):
            raise ConfigError("BFF_SEALING_KEY (32 bytes, base64url) is required") from None
        until_raw = env.get("OORT_HS_ACCEPT_UNTIL")
        until = datetime.fromisoformat(until_raw) if until_raw else None
        if until is not None and until.tzinfo is None:
            until = until.replace(tzinfo=UTC)
        single = env.get("BFF_SINGLE_INSTANCE") == "1"
        # D83: the 1-process declaration is explicit; no default stands in for it
        # (`--workers N` without WEB_CONCURRENCY would split the store and the lock).
        if single and env.get("WEB_CONCURRENCY") != "1":
            raise ConfigError("BFF_SINGLE_INSTANCE=1 needs WEB_CONCURRENCY=1 set explicitly")
        client_type = env.get("BFF_CLIENT_TYPE", "confidential")
        if client_type not in ("confidential", "public"):
            raise ConfigError("BFF_CLIENT_TYPE must be confidential or public")
        return cls(
            own_origin=env.get("BFF_OWN_ORIGIN", ""),
            hub_api_url=env.get("HUB_API_URL", ""),
            hub_issuer=env.get("HUB_TOKEN_ISSUER", ""),
            hub_launch_url=env.get("HUB_LAUNCH_URL", ""),
            product_slug=env.get("OORT_PRODUCT_SLUG", ""),
            client_type="public" if client_type == "public" else "confidential",
            sealing_key=key,
            service_token=env.get("OORT_TOKEN_CLIENT"),
            redis_url=env.get("BFF_REDIS_URL"),
            single_instance_declared=single,
            hs_secret=env.get("JWT_SECRET"),
            hs_accept_until=until,
        )
