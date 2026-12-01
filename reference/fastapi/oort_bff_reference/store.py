"""Server-side store of the BFF (D72, D83, D84).

A key-value contract small enough to be Redis or a dict:

- `get` / `set(ttl_ms)` / `delete` / `take` (atomic get-and-delete, for
  single-use values: OAuth state, WS tickets);
- `acquire_lock(key, owner, ttl_ms)` = `SET key owner NX PX ttl` and
  `release_lock(key, owner)` = compare-and-delete (only the owner releases).

`MemoryStore` refuses to exist unless the deploy declared one process and one
replica (D83); everything else uses `RedisStore`.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

from redis.asyncio import Redis

Clock = Callable[[], float]

# Compare-and-delete: the lock is released only by the owner that took it (D84).
RELEASE_LOCK_LUA = """
if redis.call('get', KEYS[1]) == ARGV[1] then
  return redis.call('del', KEYS[1])
end
return 0
"""


class Store(Protocol):
    async def get(self, key: str) -> str | None: ...

    async def set(self, key: str, value: str, *, ttl_ms: int) -> None: ...

    async def delete(self, *keys: str) -> None: ...

    async def take(self, key: str) -> str | None: ...

    async def acquire_lock(self, key: str, owner: str, *, ttl_ms: int) -> bool: ...

    async def release_lock(self, key: str, owner: str) -> bool: ...


class MemoryStore:
    """Single-process store. Correct only with 1 process and 1 replica (D83)."""

    def __init__(self, *, single_instance_declared: bool, clock: Clock) -> None:
        if not single_instance_declared:
            raise ValueError("MemoryStore needs 1 process and 1 replica declared (D83)")
        self._clock = clock
        self._data: dict[str, tuple[str, float]] = {}

    def _live(self, key: str) -> str | None:
        item = self._data.get(key)
        if item is None:
            return None
        value, expires_at = item
        if self._clock() >= expires_at:
            del self._data[key]
            return None
        return value

    def purge_expired(self) -> None:
        for key in list(self._data):
            self._live(key)

    def keys(self) -> list[str]:
        self.purge_expired()
        return list(self._data)

    async def get(self, key: str) -> str | None:
        return self._live(key)

    async def set(self, key: str, value: str, *, ttl_ms: int) -> None:
        if ttl_ms <= 0:
            self._data.pop(key, None)
            return
        self._data[key] = (value, self._clock() + ttl_ms / 1000)

    async def delete(self, *keys: str) -> None:
        for key in keys:
            self._data.pop(key, None)

    async def take(self, key: str) -> str | None:
        value = self._live(key)
        self._data.pop(key, None)
        return value

    async def acquire_lock(self, key: str, owner: str, *, ttl_ms: int) -> bool:
        if self._live(key) is not None:
            return False
        self._data[key] = (owner, self._clock() + ttl_ms / 1000)
        return True

    async def release_lock(self, key: str, owner: str) -> bool:
        if self._live(key) != owner:
            return False
        del self._data[key]
        return True


class RedisStore:
    """Redis-backed store (the default for anything but 1 process / 1 replica)."""

    def __init__(self, client: Redis) -> None:
        self._redis = client

    @classmethod
    def from_url(cls, url: str) -> RedisStore:
        return cls(Redis.from_url(url, decode_responses=True))

    async def get(self, key: str) -> str | None:
        value = await self._redis.get(key)
        return None if value is None else str(value)

    async def set(self, key: str, value: str, *, ttl_ms: int) -> None:
        if ttl_ms <= 0:
            await self._redis.delete(key)
            return
        await self._redis.set(key, value, px=ttl_ms)

    async def delete(self, *keys: str) -> None:
        if keys:
            await self._redis.delete(*keys)

    async def take(self, key: str) -> str | None:
        value = await self._redis.getdel(key)
        return None if value is None else str(value)

    async def acquire_lock(self, key: str, owner: str, *, ttl_ms: int) -> bool:
        return bool(await self._redis.set(key, owner, nx=True, px=ttl_ms))

    async def release_lock(self, key: str, owner: str) -> bool:
        released = await self._redis.eval(RELEASE_LOCK_LUA, 1, key, owner)
        return bool(released)
