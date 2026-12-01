"""Boot-time configuration rules (D34, D83)."""

from __future__ import annotations

import base64
from typing import Any

import pytest

from adapter import make_settings
from oort_bff_reference.factory import build_store
from oort_bff_reference.settings import BffSettings, ConfigError
from oort_bff_reference.store import MemoryStore, RedisStore

KEY = base64.urlsafe_b64encode(b"k" * 32).decode().rstrip("=")

ENV = {
    "BFF_OWN_ORIGIN": "https://leaf.example.invalid",
    "HUB_API_URL": "https://hub.example.invalid/api/v1",
    "HUB_TOKEN_ISSUER": "https://hub.example.invalid",
    "HUB_LAUNCH_URL": "https://hub.example.invalid/launch/oort_flows",
    "OORT_PRODUCT_SLUG": "oort_flows",
    "BFF_SEALING_KEY": KEY,
    "OORT_TOKEN_CLIENT": "ost_abc",
    "BFF_REDIS_URL": "redis://cache.internal:6379/0",
}


def test_from_env_with_redis() -> None:
    settings = BffSettings.from_env(ENV)
    assert settings.client_type == "confidential"
    assert isinstance(build_store(settings), RedisStore)
    assert "ost_abc" not in repr(settings) and "redis://" not in repr(settings)


def test_memory_store_only_when_declared() -> None:
    env = {k: v for k, v in ENV.items() if k != "BFF_REDIS_URL"}
    with pytest.raises(ConfigError, match="BFF_SINGLE_INSTANCE"):
        BffSettings.from_env(env)
    settings = BffSettings.from_env({**env, "BFF_SINGLE_INSTANCE": "1", "WEB_CONCURRENCY": "1"})
    assert isinstance(build_store(settings), MemoryStore)
    with pytest.raises(ConfigError, match="WEB_CONCURRENCY"):
        BffSettings.from_env({**env, "BFF_SINGLE_INSTANCE": "1", "WEB_CONCURRENCY": "4"})


def test_sec_d83_single_instance_needs_web_concurrency_declared() -> None:
    # `uvicorn --workers N` without WEB_CONCURRENCY would split the store and
    # the refresh lock: the 1-process declaration has no default.
    env = {k: v for k, v in ENV.items() if k != "BFF_REDIS_URL"}
    with pytest.raises(ConfigError, match="WEB_CONCURRENCY"):
        BffSettings.from_env({**env, "BFF_SINGLE_INSTANCE": "1"})


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"service_token": None}, "token_client"),
        ({"service_token": "not-an-ost"}, "token_client"),
        ({"client_type": "public"}, "public client"),
        ({"sealing_key": b"short"}, "32 bytes"),
        ({"own_origin": "http://leaf.example.invalid"}, "https"),
        ({"own_origin": "https://leaf.example.invalid/path"}, "bare origin"),
        ({"single_instance_declared": False}, "BFF_SINGLE_INSTANCE"),
        (
            {
                "redis_url": "redis://:ost_test_token_client@r:6379",
                "single_instance_declared": False,
            },
            "D34",
        ),
    ],
)
def test_refused_configurations(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        make_settings(**overrides)


def test_missing_sealing_key() -> None:
    with pytest.raises(ConfigError, match="BFF_SEALING_KEY"):
        BffSettings.from_env({k: v for k, v in ENV.items() if k != "BFF_SEALING_KEY"})


def test_hs_accept_until_is_timezone_aware() -> None:
    settings = BffSettings.from_env({**ENV, "OORT_HS_ACCEPT_UNTIL": "2027-01-10T12:00:00"})
    assert settings.hs_accept_until is not None and settings.hs_accept_until.tzinfo is not None
