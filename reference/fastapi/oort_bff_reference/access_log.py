"""Access-log redaction of single-use secrets in the query string (B-7a, ASVS V7.1.1).

The launch `code` (`/auth/callback?code=`), the login `state` and the WS
`ticket` (`/ws?ticket=`) travel in the URL. Uvicorn's access log records the
full path by default, so the reference installs a filter that replaces their
values with `[redacted]` before any handler formats the record:

    from oort_bff_reference.access_log import install_access_log_redaction
    install_access_log_redaction()  # done by factory.app_from_env

It covers `uvicorn.access` and `uvicorn.error` (where uvicorn logs the WS
handshake line with `?ticket=`).

Any other request logger of the leaf (proxy, APM) needs the same rule.
"""

from __future__ import annotations

import logging
from typing import Final
from urllib.parse import parse_qsl, urlencode

REDACTED_PARAMS: Final = frozenset({"code", "state", "ticket"})
REDACTED: Final = "[redacted]"
ACCESS_LOGGER: Final = "uvicorn.access"
# uvicorn logs WebSocket handshakes on "uvicorn.error", with the full path and
# query string: '%s - "WebSocket %s" [accepted]' / '... 403' (checked on 0.44.0,
# protocols/websockets/*_impl.py). The `ticket` travels there.
ERROR_LOGGER: Final = "uvicorn.error"
REDACTED_LOGGERS: Final = (ACCESS_LOGGER, ERROR_LOGGER)


def redact_target(target: str) -> str:
    """`/auth/callback?code=X&next=/a` → `/auth/callback?code=[redacted]&next=/a`."""
    path, sep, query = target.partition("?")
    if not sep:
        return target
    pairs = parse_qsl(query, keep_blank_values=True)
    if not any(name in REDACTED_PARAMS for name, _ in pairs):
        return target
    redacted = [(name, REDACTED if name in REDACTED_PARAMS else value) for name, value in pairs]
    return f"{path}?{urlencode(redacted, safe='/[]')}"


class RedactQueryFilter(logging.Filter):
    """Rewrites the request target of a uvicorn access record (and the message)."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and args:
            # uvicorn.access: (client_addr, method, full_path, http_version, status_code)
            # uvicorn.error WS handshake: (client_addr, full_path[, status_code])
            record.args = tuple(redact_target(a) if isinstance(a, str) else a for a in args)
        elif isinstance(record.msg, str):
            record.msg = " ".join(redact_target(part) for part in record.msg.split(" "))
        return True


def install_access_log_redaction(
    logger_names: tuple[str, ...] = REDACTED_LOGGERS,
) -> tuple[RedactQueryFilter, ...]:
    """Idempotent: attaches one filter to each logger (access + WS handshake)."""
    return tuple(_install_on(name) for name in logger_names)


def _install_on(logger_name: str) -> RedactQueryFilter:
    logger = logging.getLogger(logger_name)
    for existing in logger.filters:
        if isinstance(existing, RedactQueryFilter):
            return existing
    flt = RedactQueryFilter()
    logger.addFilter(flt)
    return flt
