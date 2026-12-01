"""Wiring from the environment (what a deploy runs: `uvicorn oort_bff_reference.factory:app`)."""

from __future__ import annotations

import os
import time
from collections.abc import Mapping

from fastapi import FastAPI
from oort_shared.verifier import JwksVerifier, VerifierConfig

from oort_bff_reference.access_log import install_access_log_redaction
from oort_bff_reference.app import create_app
from oort_bff_reference.hub import HttpxHubClient
from oort_bff_reference.settings import BffSettings
from oort_bff_reference.store import Clock, MemoryStore, RedisStore, Store


def build_store(settings: BffSettings, clock: Clock = time.time) -> Store:
    """Redis unless the deploy declared 1 process and 1 replica (D83)."""
    if settings.redis_url is not None:
        return RedisStore.from_url(settings.redis_url)
    return MemoryStore(single_instance_declared=settings.single_instance_declared, clock=clock)


def build_verifier(settings: BffSettings) -> JwksVerifier:
    return JwksVerifier(
        VerifierConfig(
            issuer=settings.hub_issuer,
            audience=settings.product_slug,
            hs_secret=settings.hs_secret,
            hs_accept_until=settings.hs_accept_until,
        )
    )


def app_from_env(env: Mapping[str, str] | None = None) -> FastAPI:
    settings = BffSettings.from_env(os.environ if env is None else env)
    install_access_log_redaction()  # code/state/ticket never reach the access log
    return create_app(
        settings,
        store=build_store(settings),
        hub=HttpxHubClient(settings.hub_api_url, service_token=settings.service_token),
        verifier=build_verifier(settings),
    )


def __getattr__(name: str) -> FastAPI:
    # Lazy so importing the module (tests, tooling) does not need the env.
    if name == "app":
        return app_from_env()
    raise AttributeError(name)
