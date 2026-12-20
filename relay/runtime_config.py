"""SMTP listener settings that apply to new connections without a restart.

STARTTLS (certificate + switches) and the connection caps are edited in the
UI and stored in the settings row. aiosmtpd builds one SMTP protocol object
per connection from a synchronous factory, which cannot query the database,
so a background task (`refresh_loop`) reloads the row every few seconds and
publishes an immutable `ListenerConfig` snapshot that the factory reads.

The SSLContext is rebuilt only when the certificate, key or switches change.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import ssl
from contextlib import suppress
from dataclasses import dataclass

from common.crypto import CryptoError, decrypt_str
from common.db import session_scope
from common.models import Settings
from common.smtp_tls import build_server_context

_log = logging.getLogger("relay.config")

REFRESH_INTERVAL_S = 10.0


@dataclass(frozen=True, slots=True)
class ListenerConfig:
    max_connections: int = 200
    max_connections_per_ip: int = 20
    tls_context: ssl.SSLContext | None = None
    auth_require_tls: bool = False
    require_starttls: bool = False

    def smtp_kwargs(self) -> dict:
        """Keyword arguments for aiosmtpd's SMTP() for a new connection."""
        kwargs: dict = {"auth_require_tls": self.auth_require_tls}
        if self.tls_context is not None:
            kwargs["tls_context"] = self.tls_context
            kwargs["require_starttls"] = self.require_starttls
        return kwargs


class ListenerConfigHolder:
    """Holds the current snapshot; swapped atomically by the refresh task."""

    def __init__(self) -> None:
        self.current = ListenerConfig()
        self._tls_key: str | None = None
        self._tls_ctx: ssl.SSLContext | None = None

    async def refresh(self) -> None:
        async with session_scope() as s:
            row = await s.get(Settings, 1)
            if row is None:
                return
            max_total = row.smtp_max_connections
            max_per_ip = row.smtp_max_connections_per_ip
            enabled = row.smtp_tls_enabled
            auth_require = row.smtp_tls_auth_require_tls
            require_starttls = row.smtp_tls_require_starttls
            cert_pem = row.smtp_tls_cert_pem
            key_enc = row.smtp_tls_key_enc

        tls_ctx: ssl.SSLContext | None = None
        if enabled:
            tls_ctx = self._context_for(cert_pem, key_enc)
        else:
            self._tls_key = None
            self._tls_ctx = None

        new = ListenerConfig(
            max_connections=max(0, max_total or 0),
            max_connections_per_ip=max(0, max_per_ip or 0),
            tls_context=tls_ctx,
            # With TLS switched on but unusable we still honour "AUTH needs
            # TLS": AUTH is then refused (fail closed) instead of silently
            # accepting passwords in clear.
            auth_require_tls=bool(enabled and auth_require),
            require_starttls=bool(enabled and require_starttls),
        )
        if new != self.current:
            _log.info(
                "SMTP listener settings: max connections %s (per IP %s), "
                "STARTTLS %s, AUTH requires TLS %s, STARTTLS required %s",
                new.max_connections or "unlimited",
                new.max_connections_per_ip or "unlimited",
                "on" if new.tls_context else ("BROKEN" if enabled else "off"),
                new.auth_require_tls,
                new.require_starttls,
            )
        self.current = new

    def _context_for(self, cert_pem: str | None, key_enc: str | None) -> ssl.SSLContext | None:
        if not cert_pem or not key_enc:
            if self._tls_key != "missing":  # log once, not on every refresh
                _log.error("STARTTLS is enabled but no certificate is configured.")
            self._tls_key = "missing"
            self._tls_ctx = None
            return None
        key = hashlib.sha256(f"{cert_pem}\0{key_enc}".encode()).hexdigest()
        if key == self._tls_key:
            return self._tls_ctx
        try:
            ctx = build_server_context(cert_pem, decrypt_str(key_enc))
        except (CryptoError, ssl.SSLError, ValueError, OSError) as exc:
            _log.error("STARTTLS certificate could not be loaded: %s", exc)
            ctx = None
        self._tls_key = key
        self._tls_ctx = ctx
        return ctx

    async def refresh_loop(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            with suppress(asyncio.TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=REFRESH_INTERVAL_S)
            if stop.is_set():
                break
            try:
                await self.refresh()
            except Exception as exc:  # keep the last good snapshot
                _log.warning("listener settings refresh failed: %s", exc)
