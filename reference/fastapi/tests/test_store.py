"""Store contract on memory and Redis (D72, D83, D84), and the vault's records (D30, D85)."""

from __future__ import annotations

import fakeredis
import pytest

from adapter import ReferenceBff
from fake_hub import FakeClock
from oort_bff_reference.store import MemoryStore, RedisStore, Store
from oort_bff_reference.vault import (
    Sealer,
    SessionRecord,
    Vault,
    access_key,
    digest,
    session_key,
)


def test_sec_d83_memory_store_needs_a_declared_single_instance() -> None:
    with pytest.raises(ValueError, match="1 process and 1 replica"):
        MemoryStore(single_instance_declared=False, clock=FakeClock())


@pytest.fixture(params=["memory", "redis"])
def store(request: pytest.FixtureRequest) -> Store:
    if request.param == "memory":
        return MemoryStore(single_instance_declared=True, clock=FakeClock())
    return RedisStore(fakeredis.FakeAsyncRedis(decode_responses=True))


async def test_set_get_delete_take(store: Store) -> None:
    await store.set("k", "v", ttl_ms=10_000)
    assert await store.get("k") == "v"
    assert await store.take("k") == "v"
    assert await store.take("k") is None  # single use
    await store.set("a", "1", ttl_ms=10_000)
    await store.delete("a", "missing")
    assert await store.get("a") is None


async def test_lock_compare_and_delete(store: Store) -> None:
    assert await store.acquire_lock("L", "me", ttl_ms=8000)
    assert not await store.acquire_lock("L", "you", ttl_ms=8000)
    assert not await store.release_lock("L", "you")
    assert await store.get("L") == "me"
    assert await store.release_lock("L", "me")
    assert await store.get("L") is None


async def test_redis_store_sets_ttls() -> None:
    client = fakeredis.FakeAsyncRedis(decode_responses=True)
    store = RedisStore(client)
    await store.set("k", "v", ttl_ms=30_000)
    assert 0 < await client.pttl("k") <= 30_000
    assert await store.acquire_lock("L", "me", ttl_ms=8000)
    assert 0 < await client.pttl("L") <= 8000
    await store.set("k", "v", ttl_ms=0)
    assert await client.get("k") is None


async def test_memory_store_expires() -> None:
    clock = FakeClock()
    store = MemoryStore(single_instance_declared=True, clock=clock)
    await store.set("k", "v", ttl_ms=1000)
    clock.advance(1)
    assert await store.get("k") is None


async def test_sec_d30_session_record_has_no_claims_and_everything_is_sealed() -> None:
    clock = FakeClock()
    store = MemoryStore(single_instance_declared=True, clock=clock)
    vault = Vault(store, Sealer(b"s" * 32), clock)
    h = digest("sid")
    await vault.save_session(h, SessionRecord("rt-secret", 1))
    raw = await store.get(session_key(h))
    assert raw is not None and "rt-secret" not in raw
    assert await vault.get_session(h) == SessionRecord("rt-secret", 1)
    # A sealed record replayed under another key does not open (AAD = key).
    await store.set(session_key(digest("other")), raw, ttl_ms=10_000)
    assert await vault.get_session(digest("other")) is None


async def test_sec_d30_access_lives_only_until_exp() -> None:
    clock = FakeClock()
    store = MemoryStore(single_instance_declared=True, clock=clock)
    vault = Vault(store, Sealer(b"s" * 32), clock)
    record = await vault.put_access("h", "a.b.c", int(clock()) + 120)
    assert record is not None
    raw = await store.get(access_key("h"))
    assert raw is not None and "a.b.c" not in raw
    clock.advance(61)
    assert await vault.get_access("h") is None  # inside the leeway: not usable
    assert await vault.get_access("h", usable_only=False) is not None
    clock.advance(60)
    assert await store.get(access_key("h")) is None  # purged at exp
    assert await vault.put_access("h", "x.y.z", int(clock()) - 1) is None


def test_no_claims_after_exp_on_the_reference(ref: ReferenceBff) -> None:
    sid = ref.session_value(ref.login_raw(presented_sid=None))
    assert sid is not None
    assert ref.store_claims(sid)  # while the access is alive, it is in the store (sealed)
    ref.clock.advance(901)
    assert ref.store_claims(sid) is None
    assert ref.store_has(sid)  # only the refresh remains
