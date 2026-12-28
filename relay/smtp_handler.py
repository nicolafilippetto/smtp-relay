"""aiosmtpd handler classes.

Wiring:
  - `CaseInsensitiveAuthSMTP` is the SMTP protocol class: case-insensitive
    AUTH, non-blocking credential checks, connection caps.
  - `RelayAuthenticator` checks local credentials and returns AuthResult.
  - `RelayHandler` implements the HELO/MAIL/RCPT/DATA hooks. It
    enforces:
      * ban checks on HELO and MAIL FROM
      * IP whitelist bypass (no AUTH required when source_ip matches)
      * the authenticated account is still enabled, on every MAIL FROM
      * sender allow-list on MAIL FROM and on the From:/Sender: headers
      * size limit on DATA
      * enqueue on DATA accept

All DB work goes through the async session factory in common.db.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import logging
import os
from email.parser import BytesHeaderParser
from email.policy import compat32
from email.utils import getaddresses
from typing import Any

from aiosmtpd.smtp import (
    AuthResult,
    Envelope,
    LoginPassword,
    SMTP,
    Session,
)

from common.audit import record as audit_record
from common.db import session_scope
from common.models import AuditEventType, AuditOutcome
from common.routing import account_may_use_app, resolve_route

from .auth import (
    ip_or_user_banned,
    is_ip_whitelisted,
    is_sender_authorised,
    smtp_account_usable,
    verify_smtp_credentials,
)
from .queue_manager import enqueue

_log = logging.getLogger("relay.smtp")


def _peer_ip(session: Session) -> str | None:
    peer = getattr(session, "peer", None)
    if not peer:
        return None
    try:
        return peer[0]
    except (IndexError, TypeError):
        return None


# Failed AUTH results; see the RelayAuthenticator docstring for why
# `handled=False` is required. A fresh AuthResult per call, since it is
# a mutable object.
def _auth_invalid() -> AuthResult:
    """Wrong / unknown / malformed credentials.

    aiosmtpd sends "535 5.7.8 Authentication credentials invalid".
    """
    return AuthResult(success=False, handled=False)


def _auth_tempfail() -> AuthResult:
    """The credential check itself failed (DB error, timeout)."""
    return AuthResult(
        success=False,
        handled=False,
        message="454 4.7.0 Temporary authentication failure",
    )


class ConnectionLimiter:
    """Caps concurrent SMTP connections, in total and per source IP.

    Only ever touched from the aiosmtpd controller's event loop (a single
    thread), so plain counters need no lock. 0 disables a cap. The caps are
    updated from the UI settings before each new connection (see
    relay.main), so a change applies to new connections only.
    """

    def __init__(self, *, max_total: int, max_per_ip: int) -> None:
        self.max_total = max(0, max_total)
        self.max_per_ip = max(0, max_per_ip)
        self._total = 0
        self._by_ip: dict[str, int] = {}

    def acquire(self, ip: str) -> bool:
        if self.max_total and self._total >= self.max_total:
            return False
        if self.max_per_ip and self._by_ip.get(ip, 0) >= self.max_per_ip:
            return False
        self._total += 1
        self._by_ip[ip] = self._by_ip.get(ip, 0) + 1
        return True

    def release(self, ip: str) -> None:
        self._total = max(0, self._total - 1)
        left = self._by_ip.get(ip, 0) - 1
        if left > 0:
            self._by_ip[ip] = left
        else:
            self._by_ip.pop(ip, None)


class _PendingAuth:
    """Credentials captured by `CaseInsensitiveAuthSMTP._authenticate`."""

    __slots__ = ("mechanism", "auth_data")

    def __init__(self, mechanism: str, auth_data: Any) -> None:
        self.mechanism = mechanism
        self.auth_data = auth_data


class CaseInsensitiveAuthSMTP(SMTP):
    """aiosmtpd SMTP protocol with the relay's extra behaviour.

    1. Case-insensitive AUTH mechanism. aiosmtpd 1.4.6's `smtp_AUTH`
       compares the mechanism name with a case-sensitive lookup, so a
       client that sends `AUTH login ...` (as Send-MailMessage and
       SwithMail do on Windows) is rejected with 504 even though RFC 5321
       requires commands to be case-insensitive. We upper-case it first.

    2. Non-blocking AUTH. aiosmtpd calls the authenticator synchronously
       on its event loop, so a bcrypt check plus DB work (up to the 15 s
       timeout) froze EVERY connection while one AUTH was being checked;
       a client looping on AUTH could stall the whole relay. Here the
       built-in PLAIN/LOGIN parsers still run, but `_authenticate` only
       captures the credentials and the check is awaited off-loop.

    3. Connection caps (total and per source IP) via `ConnectionLimiter`,
       so one host cannot exhaust sockets/memory with idle connections.
    """

    def __init__(self, handler, *, limiter: ConnectionLimiter | None = None, **kwargs):
        super().__init__(handler, **kwargs)
        self._limiter = limiter
        self._limit_ip: str | None = None
        self._refused = False

    # -- 1. case-insensitive AUTH --------------------------------------

    async def smtp_AUTH(self, arg):  # type: ignore[override]
        if arg:
            parts = arg.split(None, 1)
            parts[0] = parts[0].upper()
            arg = " ".join(parts)
        return await super().smtp_AUTH(arg)

    # -- 2. non-blocking AUTH ------------------------------------------

    def _authenticate(self, mechanism: str, auth_data: Any) -> Any:  # type: ignore[override]
        if isinstance(self._authenticator, RelayAuthenticator):
            return _PendingAuth(mechanism, auth_data)
        return super()._authenticate(mechanism, auth_data)

    async def _complete_auth(self, result: Any) -> Any:
        if isinstance(result, _PendingAuth):
            return await self._authenticator.authenticate(
                self.session, result.mechanism, result.auth_data
            )
        return result

    async def auth_PLAIN(self, _, args):  # type: ignore[override]
        return await self._complete_auth(await super().auth_PLAIN(_, args))

    async def auth_LOGIN(self, _, args):  # type: ignore[override]
        return await self._complete_auth(await super().auth_LOGIN(_, args))

    # -- 3. connection caps --------------------------------------------

    def connection_made(self, transport) -> None:  # type: ignore[override]
        # connection_made runs again after STARTTLS on the same connection:
        # only the first call takes a slot.
        if self._limiter is not None and self._limit_ip is None and not self._refused:
            peer = transport.get_extra_info("peername")
            ip = peer[0] if peer else ""
            if not self._limiter.acquire(ip):
                self._refused = True
                _log.warning("refusing connection from %s: too many connections", ip)
                transport.write(b"421 4.7.0 Too many connections, try again later\r\n")
                transport.close()
                return
            self._limit_ip = ip
        super().connection_made(transport)

    def connection_lost(self, error) -> None:  # type: ignore[override]
        if self._refused:
            return
        if self._limiter is not None and self._limit_ip is not None:
            self._limiter.release(self._limit_ip)
            self._limit_ip = None
        super().connection_lost(error)


class RelayAuthenticator:
    """Callable used by aiosmtpd for SMTP AUTH.

    IMPORTANT: aiosmtpd 1.4.6 invokes the authenticator SYNCHRONOUSLY
    from inside an `async` method (see SMTP._authenticate in
    aiosmtpd/smtp.py line ~1084). `__call__` must therefore be a plain
    `def`, not `async def` — an async callable would return a coroutine
    that aiosmtpd coerces to a truthy object and accepts as success.

    Our database checks are async, so we run them in a dedicated
    event loop on a worker thread. This is safe even though aiosmtpd's
    own loop is currently running: we never touch it, we spawn our
    own.

    Failures MUST be returned with `handled=False`. In aiosmtpd 1.4.6
    `AuthResult.handled` defaults to True, which means "the authenticator
    already pushed the reply itself": `smtp_AUTH` then sends nothing and
    the client hangs until its own timeout. With `handled=False` and no
    `message`, aiosmtpd sends "535 5.7.8 Authentication credentials
    invalid"; a `message`, if given, is pushed verbatim, so it must be a
    complete SMTP reply line.
    """

    def __init__(self) -> None:
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=4, thread_name_prefix="smtp-auth"
        )

    def __call__(
        self,
        server: SMTP,
        session: Session,
        envelope: Envelope,
        mechanism: str,
        auth_data: Any,
    ) -> AuthResult:
        # aiosmtpd's synchronous entry point. It is never reached in practice:
        # CaseInsensitiveAuthSMTP overrides `_authenticate` and awaits
        # `authenticate` instead. Waiting for the password check here would
        # block the event loop (and every other connection), so a caller that
        # bypasses the async path gets a temporary failure rather than a
        # blocking check.
        _log.error(
            "synchronous AUTH path called (mechanism=%s); refusing with 454",
            mechanism,
        )
        return _auth_tempfail()

    async def authenticate(
        self, session: Session, mechanism: str, auth_data: Any
    ) -> AuthResult:
        """Async variant: awaits the check on a worker thread."""
        ip = _peer_ip(session)
        creds = _credentials(mechanism, auth_data)
        if creds is None:
            return _auth_invalid()
        username, password = creds
        future = self._executor.submit(_run_auth_check, ip, username, password)
        try:
            outcome = await asyncio.wait_for(
                asyncio.wrap_future(future), timeout=_AUTH_TIMEOUT_S
            )
        except Exception as exc:
            _log.exception("auth check crashed: %s", exc)
            return _auth_tempfail()
        return _auth_result(outcome, username, ip)


_AUTH_TIMEOUT_S = 15


def _credentials(mechanism: str, auth_data: Any) -> tuple[str, str] | None:
    if not isinstance(auth_data, LoginPassword):
        _log.info("AUTH mech=%s rejected: unsupported auth type", mechanism)
        return None
    try:
        return (
            auth_data.login.decode("utf-8", errors="replace"),
            auth_data.password.decode("utf-8", errors="replace"),
        )
    except Exception:
        return None


def _auth_result(outcome: Any, username: str, ip: str | None) -> AuthResult:
    if outcome.ok:
        _log.info("AUTH user=%s ip=%s: success", username, ip)
        return AuthResult(success=True, handled=True, auth_data=username)
    _log.info("AUTH user=%s ip=%s: failure (%s)", username, ip, outcome.reason)
    return _auth_invalid()


def _run_auth_check(ip: str | None, username: str, password: str):
    """Run the async auth checks in a brand-new event loop (worker thread)."""
    return asyncio.run(_async_auth_check(ip, username, password))


async def _async_auth_check(ip: str | None, username: str, password: str):
    """Ban checks then credential verification."""
    from collections import namedtuple
    Outcome = namedtuple("Outcome", ["ok", "username", "reason"])
    if ip and await ip_or_user_banned(ip, None):
        return Outcome(False, None, "IP banned")
    if await ip_or_user_banned(ip, username):
        return Outcome(False, None, "User banned")
    return await verify_smtp_credentials(username, password, ip)


class RelayHandler:
    """aiosmtpd handler; one instance serves the lifetime of the process."""

    def __init__(self, *, max_message_size: int, max_recipients: int = 0) -> None:
        self._max_size = max_message_size
        # 0 disables the cap.
        self._max_recipients = max_recipients

    # ------------------------------------------------------------------
    # Hooks
    # ------------------------------------------------------------------

    async def handle_EHLO(
        self,
        server: SMTP,
        session: Session,
        envelope: Envelope,
        hostname: str,
        responses: list[str],
    ) -> list[str]:
        # Gate on IP-level bans as early as possible.
        ip = _peer_ip(session)
        if ip and await ip_or_user_banned(ip, None):
            # Polite, not overly informative.
            await server.push("421 4.7.0 Connection refused.")
            raise RuntimeError("banned")
        session.host_name = hostname
        return responses

    async def handle_MAIL(
        self,
        server: SMTP,
        session: Session,
        envelope: Envelope,
        address: str,
        mail_options: list[str],
    ) -> str:
        ip = _peer_ip(session)
        username = getattr(session, "auth_data", None)

        # Enforce bans on the message path. handle_EHLO only gates the
        # greeting (a client sending HELO skips it entirely), and a
        # whitelisted IP is otherwise never re-checked after the
        # greeting — so a banned-but-whitelisted or HELO-only client
        # could still relay. MAIL FROM is the choke point every message
        # passes through.
        if await ip_or_user_banned(ip, username):
            return "550 5.7.1 Access denied"

        # Require auth OR a whitelist match.
        if not username and not await is_ip_whitelisted(ip or ""):
            return "530 5.7.0 Authentication required"

        # An SMTP AUTH lasts for the whole connection: re-check on every
        # message that the account is still usable, so disabling/deleting
        # it (or turning local auth off) takes effect on open connections.
        if username and not await smtp_account_usable(username):
            return "530 5.7.0 Authentication required"

        if not await is_sender_authorised(address):
            async with session_scope() as s:
                await audit_record(
                    s,
                    event_type=AuditEventType.SMTP_RELAY_FAIL,
                    outcome=AuditOutcome.FAILURE,
                    source_ip=ip,
                    username=username,
                    details={"reason": "sender not authorised", "sender": address},
                )
            return "550 5.7.1 Sender not authorized"

        # Pick the enterprise app now, so a sender that cannot be routed (or
        # an account sending through an app it is not allowed to use) gets a
        # clear SMTP error instead of a mail that dies in the queue.
        async with session_scope() as s:
            route = await resolve_route(s, address)
            refusal: str | None = None
            if not route.ok:
                refusal = (
                    "sender domain not mapped to an enterprise app"
                    if route.via == "unmapped"
                    else "no default enterprise app configured"
                )
            elif not await account_may_use_app(s, username, route.app.id):
                refusal = "account not allowed to use this enterprise app"
            if refusal:
                await audit_record(
                    s,
                    event_type=AuditEventType.SMTP_RELAY_FAIL,
                    outcome=AuditOutcome.FAILURE,
                    source_ip=ip,
                    username=username,
                    details={
                        "reason": refusal,
                        "sender": address,
                        "app_id": route.app.id if route.app else None,
                    },
                )
                return "550 5.7.1 Sender not authorized"
            app_id = route.app.id

        envelope.mail_from = address
        # Read back in handle_DATA. aiosmtpd builds a fresh Envelope for
        # every transaction (and on RSET), so this never leaks across mails.
        envelope.relay_app_id = app_id
        envelope.mail_options.extend(mail_options)
        return "250 OK"

    async def handle_RCPT(
        self,
        server: SMTP,
        session: Session,
        envelope: Envelope,
        address: str,
        rcpt_options: list[str],
    ) -> str:
        # Cap the per-message recipient count as an anti-bombing backstop: one
        # DATA cannot fan out to an unbounded list. Refuse with 452 (temporary)
        # once the limit is reached so previously-accepted recipients still get
        # delivered. 0 disables the cap.
        if self._max_recipients and len(envelope.rcpt_tos) >= self._max_recipients:
            return (
                f"452 4.5.3 Too many recipients "
                f"(max {self._max_recipients} per message)"
            )
        # Otherwise allow any recipient — Graph enforces tenant-level rules.
        envelope.rcpt_tos.append(address)
        envelope.rcpt_options.extend(rcpt_options)
        return "250 OK"

    async def handle_DATA(
        self,
        server: SMTP,
        session: Session,
        envelope: Envelope,
    ) -> str:
        ip = _peer_ip(session)
        username = getattr(session, "auth_data", None)

        raw = envelope.original_content or envelope.content or b""
        if not raw:
            return "554 5.6.0 Empty message"
        if self._max_size and len(raw) > self._max_size:
            return "552 5.3.4 Message too big"
        if not envelope.mail_from:
            return "554 5.5.1 No sender"
        if not envelope.rcpt_tos:
            return "554 5.5.1 No recipients"

        # Graph's MIME sendMail delivers to every address in To/Cc/Bcc (it has
        # no SMTP envelope), so the RCPT TO cap alone could be sidestepped by
        # listing extra recipients only in the headers. Count both.
        if self._max_recipients:
            header_rcpts = _header_recipients(raw)
            if header_rcpts is None:
                return "554 5.6.0 Malformed To/Cc/Bcc header"
            unique = {a.casefold() for a in envelope.rcpt_tos}
            unique.update(a.casefold() for a in header_rcpts)
            if len(unique) > self._max_recipients:
                async with session_scope() as s:
                    await audit_record(
                        s,
                        event_type=AuditEventType.SMTP_RELAY_FAIL,
                        outcome=AuditOutcome.FAILURE,
                        source_ip=ip,
                        username=username,
                        details={
                            "reason": "too many recipients (envelope + headers)",
                            "sender": envelope.mail_from,
                            "recipients": len(unique),
                            "max": self._max_recipients,
                        },
                    )
                return (
                    f"550 5.5.3 Too many recipients "
                    f"(max {self._max_recipients} per message)"
                )

        # The sender allow-list was checked on MAIL FROM (the envelope), but
        # recipients see the From:/Sender: headers. Without this check an
        # allowed envelope sender could carry any other address in From:.
        header_senders = _header_senders(raw)
        if header_senders is None:
            return "554 5.6.0 Malformed From/Sender header"
        for header_sender in header_senders:
            if not await is_sender_authorised(header_sender):
                async with session_scope() as s:
                    await audit_record(
                        s,
                        event_type=AuditEventType.SMTP_RELAY_FAIL,
                        outcome=AuditOutcome.FAILURE,
                        source_ip=ip,
                        username=username,
                        details={
                            "reason": "header sender not authorised",
                            "sender": envelope.mail_from,
                            "header_sender": header_sender,
                        },
                    )
                return "550 5.7.1 Sender not authorized"

        # Rate limit check: counts accepted DATAs in the sliding window.
        # If the cap is hit, refuse with 452 (temporary failure — well-
        # behaved clients will retry after a delay).
        from .rate_limit import check_and_record
        rate = await check_and_record(source_ip=ip, username=username)
        if not rate.allowed:
            _log.warning(
                "rate limit hit: %s (retry after %ds)",
                rate.reason, rate.retry_after_sec,
            )
            async with session_scope() as s:
                await audit_record(
                    s,
                    event_type=AuditEventType.SMTP_RELAY_FAIL,
                    outcome=AuditOutcome.FAILURE,
                    source_ip=ip,
                    username=username,
                    details={
                        "reason": "rate_limit_exceeded",
                        "detail": rate.reason,
                    },
                )
            return (
                f"452 4.7.1 Rate limit exceeded, "
                f"please retry in {rate.retry_after_sec}s"
            )

        try:
            qid = await enqueue(
                sender=envelope.mail_from,
                recipients=list(envelope.rcpt_tos),
                raw_mime=raw,
                app_id=getattr(envelope, "relay_app_id", None),
                source_ip=ip,
                source_username=username,
            )
        except Exception as exc:
            _log.exception("enqueue failed: %s", exc)
            return "451 4.3.0 Temporary failure"

        _log.info(
            "Queued mail id=%s from=%s rcpt=%d size=%d ip=%s user=%s",
            qid,
            envelope.mail_from,
            len(envelope.rcpt_tos),
            len(raw),
            ip or "-",
            username or "-",
        )
        return f"250 2.0.0 Queued as {qid}"

    # aiosmtpd will call this if an unhandled exception bubbles up.
    async def handle_exception(self, error: Exception) -> str:  # pragma: no cover
        _log.exception("SMTP handler error: %s", error)
        return "451 4.3.0 Temporary failure"


def _header_addresses(raw: bytes, names: tuple[str, ...]) -> list[str] | None:
    """Addresses in the named headers (None if the headers are unparseable)."""
    try:
        msg = BytesHeaderParser(policy=compat32).parsebytes(raw)
        values = [str(v) for name in names for v in (msg.get_all(name) or [])]
        return [addr for _, addr in getaddresses(values) if addr]
    except Exception:
        return None


def _header_senders(raw: bytes) -> list[str] | None:
    """Addresses in the From: and Sender: headers (None if unparseable)."""
    return _header_addresses(raw, ("From", "Sender"))


def _header_recipients(raw: bytes) -> list[str] | None:
    """Addresses in the To:, Cc: and Bcc: headers (None if unparseable)."""
    return _header_addresses(raw, ("To", "Cc", "Bcc"))


def build_controller_kwargs() -> dict[str, Any]:
    """Configuration used by the aiosmtpd Controller."""
    host = os.environ.get("SMTP_LISTEN_HOST", "0.0.0.0")  # nosec B104
    # aiosmtpd's readiness probe (_trigger_server) opens a CLIENT connection to
    # the bind host once the server is up. "0.0.0.0"/"::" are valid *bind*
    # addresses but NOT valid *connect* targets on Windows (WinError 10049),
    # which makes the relay crash at startup. Binding to "" still listens on all
    # interfaces, and aiosmtpd then probes localhost instead (controller.py:
    # `hostname = self.hostname or self._localhost`). Correct on Windows + POSIX.
    if host in ("0.0.0.0", "::", "*"):  # nosec B104 - intentional all-interfaces bind
        host = ""
    port = int(os.environ.get("SMTP_LISTEN_PORT", "2525"))
    max_size = int(os.environ.get("SMTP_MAX_MESSAGE_SIZE", "31457280"))
    return {
        "hostname": host,
        "port": port,
        "max_size": max_size,
    }
