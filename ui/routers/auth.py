"""Login, TOTP enrolment & verification, logout, password change.

Login is a two-step flow:

    1. POST /login with username + password.
       On success we set a session cookie marked as NOT yet TOTP-
       passed, and redirect to /login/totp (if already enrolled) or
       /login/totp/enrol (first login).

    2. POST /login/totp with a 6-digit code. On success we reissue
       the session cookie with totp_passed=True.

Once authenticated, every state-changing request must include a valid
CSRF token (see `ui.security.require_csrf`).

`must_change_password` forces a detour through /account/password
before the dashboard unlocks.
"""

from __future__ import annotations

import datetime as _dt
import hmac
import io
import logging
import time

import pyotp
import qrcode
import qrcode.image.svg
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select
from slowapi.util import get_remote_address

from common.audit import record as audit_record
from common.bans import is_banned, record_failure
from common.db import session_scope
from common.models import (
    AuditEventType,
    AuditOutcome,
    BanKind,
    BanScope,
    User,
)
from common.crypto import CryptoError, decrypt_str, encrypt_str
from common.passwords import DUMMY_PASSWORD_HASH, hash_password, verify_password

from ..config import get_settings
from ..security import (
    CSRF_COOKIE,
    PARTIAL_SESSION_MAX_AGE_SECONDS,
    SESSION_COOKIE,
    SessionPayload,
    current_session,
    encode_session,
    issue_csrf_token,
    load_session_user,
    require_csrf,
    require_user,
    session_for,
)
from ..templating import render


router = APIRouter()
_log = logging.getLogger("ui.auth")


# -----------------------------------------------------------------------------
# Cookie helpers
# -----------------------------------------------------------------------------

def _set_session_cookies(
    response: Response, payload: SessionPayload
) -> None:
    settings = get_settings()
    _set_session_cookie_only(response, payload)
    response.set_cookie(
        CSRF_COOKIE,
        issue_csrf_token(),
        max_age=settings.session_lifetime_seconds,
        # HttpOnly is fine for our threat model: the templates render
        # the token directly into a hidden form input server-side,
        # so JavaScript never needs to read the cookie. Setting
        # HttpOnly hardens against XSS-driven CSRF token theft.
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )


def _set_session_cookie_only(
    response: Response, payload: SessionPayload
) -> None:
    """Set the session cookie alone, keeping the current CSRF cookie.

    Used on its own when the credential fingerprint changes mid-flow
    (password change, TOTP secret generation) on a page whose form already
    carries the current CSRF token. A password-only session is short-lived
    (also enforced server-side in decode_session); its cookie expires with it.
    """
    settings = get_settings()
    response.set_cookie(
        SESSION_COOKIE,
        encode_session(payload),
        max_age=(
            settings.session_lifetime_seconds
            if payload.totp_passed
            else PARTIAL_SESSION_MAX_AGE_SECONDS
        ),
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )


def _clear_session_cookies(response: Response) -> None:
    for name in (SESSION_COOKIE, CSRF_COOKIE):
        response.delete_cookie(name, path="/")


def _client_ip(request: Request) -> str:
    return get_remote_address(request) or ""


async def _totp_blocked(s, ip: str, user: User) -> bool:
    """True if TOTP attempts are currently refused for this IP or user."""
    if ip and await is_banned(s, kind=BanKind.UI, scope=BanScope.IP, value=ip):
        return True
    return await is_banned(
        s, kind=BanKind.UI, scope=BanScope.USERNAME, value=user.username
    )


async def _record_totp_failure(s, ip: str, user: User) -> None:
    """Count a wrong TOTP code against both the IP and the user.

    The username-scoped ban only exists for the TOTP step: reaching it
    already requires the correct password, so unlike the password step it
    cannot be used by an anonymous attacker to lock an account out, while it
    stops a password holder from brute-forcing the 6-digit code from many
    IP addresses.
    """
    settings = get_settings()
    if ip:
        await record_failure(
            s,
            kind=BanKind.UI,
            scope=BanScope.IP,
            value=ip,
            source_ip=ip,
            threshold=settings.ui_login_ban_threshold,
            duration_min=settings.ui_login_ban_duration_min,
        )
    await record_failure(
        s,
        kind=BanKind.UI,
        scope=BanScope.USERNAME,
        value=user.username,
        source_ip=ip or None,
        threshold=settings.ui_login_ban_threshold,
        duration_min=settings.ui_login_ban_duration_min,
        reason="Too many failed TOTP attempts",
    )


# -----------------------------------------------------------------------------
# TOTP secret storage + one-time-use verification
# -----------------------------------------------------------------------------

def _encrypt_totp_secret(plain: str) -> str:
    """Fernet-encrypt a freshly generated TOTP secret for storage at rest."""
    return encrypt_str(plain)


def _load_totp_secret(stored: str | None) -> str | None:
    """Return the plaintext TOTP secret from its stored form.

    Encrypted (current) values are decrypted; a value that is not a valid
    Fernet token is assumed to be a legacy plaintext secret and returned as-is
    (it is re-encrypted on the next enrolment/reset).
    """
    if not stored:
        return None
    try:
        return decrypt_str(stored)
    except CryptoError:
        return stored


def _verify_totp_consume(user: User, code: str) -> bool:
    """Verify a TOTP code and enforce single-use within its validity window.

    Returns True on success and advances ``user.totp_last_counter`` to the
    matched step, so the same code (or one from an earlier step) cannot be
    replayed. Keeps a +/-1 step tolerance for clock skew. The caller's DB
    session must be open so the advanced counter is persisted on commit.
    """
    secret = _load_totp_secret(user.totp_secret)
    if not secret:
        return False
    code = (code or "").strip()
    if not code.isdigit():
        return False
    totp = pyotp.TOTP(secret)
    now = int(time.time())
    step = now // totp.interval
    matched: int | None = None
    for offset in (0, -1, 1):
        # counter_offset by keyword: it is keyword-only since pyotp 2.12
        # (a positional offset raises TypeError there).
        if hmac.compare_digest(str(totp.at(now, counter_offset=offset)), code):
            matched = step + offset
            break
    if matched is None:
        return False
    last = user.totp_last_counter
    if last is not None and matched <= last:
        return False  # replay of an already-consumed (or older) code
    user.totp_last_counter = matched
    return True


# -----------------------------------------------------------------------------
# Login (step 1: password)
# -----------------------------------------------------------------------------

@router.get("/login", include_in_schema=False)
async def login_form(
    request: Request,
    session: SessionPayload | None = Depends(current_session),
):
    if session is not None and session.totp_passed:
        return RedirectResponse("/dashboard", status_code=303)

    # Re-use an existing valid CSRF cookie rather than regenerating one
    # on every GET. If we overwrite the cookie at each load, a
    # concurrent second load (prefetcher, reopened tab, refresh) will
    # replace the token and the HTML form of the first load will no
    # longer match its own cookie on POST -> 403.
    from ..security import verify_csrf_token
    existing = request.cookies.get(CSRF_COOKIE, "")

    if verify_csrf_token(existing):
        # The incoming cookie is already valid: keep it as-is and do NOT
        # rewrite the cookie. The value reaching the template is the existing
        # one, but it is never passed to set_cookie.
        token = existing
        return render(
            request, "login.html", {"error": None, "csrf_token": token}
        )

    # Otherwise mint a brand-new token. Its value comes solely from
    # issue_csrf_token() (random bytes + HMAC over SECRET_KEY); it is never
    # derived from any request/user input, so constructing the cookie from it
    # is safe (no cookie-injection / session-fixation vector).
    fresh_token = issue_csrf_token()
    response = render(
        request, "login.html", {"error": None, "csrf_token": fresh_token}
    )
    response.set_cookie(
        CSRF_COOKIE,
        fresh_token,
        max_age=get_settings().session_lifetime_seconds,
        httponly=True,
        secure=get_settings().cookie_secure,
        samesite="strict",
        path="/",
    )
    return response


@router.post("/login", include_in_schema=False)
async def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
):
    # Manual CSRF check (we can't use the Depends variant because it
    # doesn't have the parsed form body yet).
    from ..security import verify_csrf_token
    cookie_token = request.cookies.get(CSRF_COOKIE, "")
    if not csrf_token or csrf_token != cookie_token or not verify_csrf_token(csrf_token):
        return render(
            request,
            "login.html",
            {"error": "Session expired, please try again."},
            status_code=403,
        )

    settings = get_settings()
    ip = _client_ip(request)

    async with session_scope() as s:
        if ip and await is_banned(
            s, kind=BanKind.UI, scope=BanScope.IP, value=ip
        ):
            await audit_record(
                s,
                event_type=AuditEventType.LOGIN_FAIL,
                outcome=AuditOutcome.FAILURE,
                source_ip=ip,
                username=username,
                details={"blocked": "ban", "scope": "ip"},
            )
            return render(
                request,
                "login.html",
                {"error": "Too many failed attempts. Try again later."},
                status_code=429,
            )
        # No username-scoped ban check: see the failure path below.

        user = await s.scalar(select(User).where(User.username == username))
        if user is not None and user.is_active:
            ok = verify_password(password, user.password_hash)
        else:
            # Equalize timing on the unknown/disabled-user path so it costs the
            # same as a wrong-password check (prevents username enumeration).
            verify_password(password, DUMMY_PASSWORD_HASH)
            ok = False

        if not ok:
            # UI login bans are IP-scoped only. A username-scoped ban would
            # let an attacker from any IP lock out a known account (e.g.
            # "admin") just by submitting wrong passwords -- a trivial DoS on
            # an internet-facing panel. Per-IP throttling plus mandatory TOTP
            # already stop password guessing.
            banned_ip = False
            if ip:
                banned_ip = await record_failure(
                    s,
                    kind=BanKind.UI,
                    scope=BanScope.IP,
                    value=ip,
                    source_ip=ip,
                    threshold=settings.ui_login_ban_threshold,
                    duration_min=settings.ui_login_ban_duration_min,
                )
            await audit_record(
                s,
                event_type=AuditEventType.LOGIN_FAIL,
                outcome=AuditOutcome.FAILURE,
                source_ip=ip,
                username=username,
                details={"banned_ip": banned_ip},
            )
            if banned_ip:
                await audit_record(
                    s,
                    event_type=AuditEventType.USER_BAN,
                    outcome=AuditOutcome.SUCCESS,
                    source_ip=ip,
                    username=username,
                    details={"kind": "ui"},
                )
            return render(
                request,
                "login.html",
                {"error": "Invalid credentials."},
                status_code=401,
            )

        # Password OK. Issue a partially-authenticated session cookie.
        if user is None:  # unreachable: ok is only True for a real user
            return RedirectResponse("/login", status_code=303)
        payload = session_for(user, totp_passed=False)
        # Only a user who never completed enrolment may (re-)enrol. Once
        # enrolled, the TOTP challenge is the only way forward.
        needs_enrolment = user.totp_enrolled_at is None

    # Decide redirect target.
    # TOTP comes first in every case: require_user() refuses any session
    # with totp_passed=False, so any page protected by that dependency
    # (including /account/password) would redirect back to /login and
    # create a loop. Only after the TOTP challenge do we honor
    # must_change_password.
    target = "/login/totp/enrol" if needs_enrolment else "/login/totp"
    response = RedirectResponse(target, status_code=303)
    _set_session_cookies(response, payload)
    return response


# -----------------------------------------------------------------------------
# TOTP — enrolment (step 1.5)
# -----------------------------------------------------------------------------

@router.get("/login/totp/enrol", include_in_schema=False)
async def totp_enrol_form(
    request: Request,
    session: SessionPayload | None = Depends(current_session),
):
    if session is None:
        return RedirectResponse("/login", status_code=303)
    if session.totp_passed:
        return RedirectResponse("/dashboard", status_code=303)

    async with session_scope() as s:
        user = await load_session_user(s, session)
        if user is None:
            return _back_to_login()
        if user.totp_enrolled_at is not None:
            # Already enrolled: the secret must never be shown again, or a
            # password alone would be enough to read it and pass the TOTP
            # step (MFA bypass). Re-enrolment needs a TOTP reset first.
            return RedirectResponse("/login/totp", status_code=303)
        if user.totp_secret is None:
            plain = pyotp.random_base32()
            user.totp_secret = _encrypt_totp_secret(plain)
            await s.flush()
        else:
            plain = _load_totp_secret(user.totp_secret)
        secret = plain
        username = user.username
        # The stored secret is part of the session fingerprint: re-issue the
        # password-only session so it stays valid for the next step.
        payload = session_for(user, totp_passed=False)

    uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=username, issuer_name=get_settings().app_name
    )
    svg = _qr_svg(uri)
    response = render(
        request,
        "totp_enrol.html",
        {"secret": secret, "qr_svg": svg, "error": None},
    )
    _set_session_cookie_only(response, payload)
    return response


@router.post("/login/totp/enrol", include_in_schema=False)
async def totp_enrol_submit(
    request: Request,
    code: str = Form(...),
    csrf_token: str = Form(""),
    session: SessionPayload | None = Depends(current_session),
):
    from ..security import verify_csrf_token
    if not verify_csrf_token(csrf_token) or csrf_token != request.cookies.get(CSRF_COOKIE, ""):
        return RedirectResponse("/login", status_code=303)
    if session is None:
        return RedirectResponse("/login", status_code=303)

    ip = _client_ip(request)

    async with session_scope() as s:
        user = await load_session_user(s, session)
        if user is None or user.totp_secret is None:
            return _back_to_login()
        if user.totp_enrolled_at is not None:
            return RedirectResponse("/login/totp", status_code=303)
        if await _totp_blocked(s, ip, user):
            return _enrol_page(
                request, user,
                error="Too many failed attempts. Try again later.",
                status_code=429,
            )
        if not _verify_totp_consume(user, code):
            await audit_record(
                s,
                event_type=AuditEventType.TOTP_FAIL,
                outcome=AuditOutcome.FAILURE,
                username=user.username,
                source_ip=ip,
                details={"stage": "enrolment"},
            )
            await _record_totp_failure(s, ip, user)
            # Reshow the form with the same QR (not enrolled yet).
            return _enrol_page(
                request, user, error="Incorrect code. Try again.",
                status_code=400,
            )

        user.totp_enrolled_at = _dt.datetime.now(_dt.timezone.utc).replace(
            tzinfo=None
        )
        payload = session_for(user, totp_passed=True)
        await audit_record(
            s,
            event_type=AuditEventType.LOGIN_OK,
            outcome=AuditOutcome.SUCCESS,
            username=user.username,
            source_ip=ip,
            details={"stage": "enrolment"},
        )
        must_change = user.must_change_password

    target = "/account/password" if must_change else "/dashboard"
    response = RedirectResponse(target, status_code=303)
    _set_session_cookies(response, payload)
    return response


# -----------------------------------------------------------------------------
# TOTP — verification (step 2)
# -----------------------------------------------------------------------------

@router.get("/login/totp", include_in_schema=False)
async def totp_form(
    request: Request,
    session: SessionPayload | None = Depends(current_session),
):
    if session is None:
        return RedirectResponse("/login", status_code=303)
    if session.totp_passed:
        return RedirectResponse("/dashboard", status_code=303)
    async with session_scope() as s:
        user = await load_session_user(s, session)
        if user is None:
            return _back_to_login()
        if user.totp_enrolled_at is None:
            return RedirectResponse("/login/totp/enrol", status_code=303)
    return render(request, "totp.html", {"error": None})


@router.post("/login/totp", include_in_schema=False)
async def totp_submit(
    request: Request,
    code: str = Form(...),
    csrf_token: str = Form(""),
    session: SessionPayload | None = Depends(current_session),
):
    from ..security import verify_csrf_token
    if not verify_csrf_token(csrf_token) or csrf_token != request.cookies.get(CSRF_COOKIE, ""):
        return RedirectResponse("/login", status_code=303)
    if session is None:
        return RedirectResponse("/login", status_code=303)

    ip = _client_ip(request)

    async with session_scope() as s:
        user = await load_session_user(s, session)
        if user is None or user.totp_secret is None:
            return _back_to_login()
        if user.totp_enrolled_at is None:
            return RedirectResponse("/login/totp/enrol", status_code=303)

        # Checked before the code, so a banned client cannot keep guessing.
        if await _totp_blocked(s, ip, user):
            await audit_record(
                s,
                event_type=AuditEventType.TOTP_FAIL,
                outcome=AuditOutcome.FAILURE,
                username=user.username,
                source_ip=ip,
                details={"blocked": "ban"},
            )
            return render(
                request,
                "totp.html",
                {"error": "Too many failed attempts. Try again later."},
                status_code=429,
            )

        valid = _verify_totp_consume(user, code)
        if not valid:
            await audit_record(
                s,
                event_type=AuditEventType.TOTP_FAIL,
                outcome=AuditOutcome.FAILURE,
                username=user.username,
                source_ip=ip,
            )
            await _record_totp_failure(s, ip, user)
            return render(
                request,
                "totp.html",
                {"error": "Incorrect code."},
                status_code=400,
            )

        payload = session_for(user, totp_passed=True)
        await audit_record(
            s,
            event_type=AuditEventType.LOGIN_OK,
            outcome=AuditOutcome.SUCCESS,
            username=user.username,
            source_ip=ip,
        )
        must_change = user.must_change_password

    target = "/account/password" if must_change else "/dashboard"
    response = RedirectResponse(target, status_code=303)
    _set_session_cookies(response, payload)
    return response


# -----------------------------------------------------------------------------
# Logout
# -----------------------------------------------------------------------------

@router.post("/logout", include_in_schema=False, dependencies=[Depends(require_csrf)])
async def logout(
    request: Request,
    session: SessionPayload = Depends(require_user),
):
    async with session_scope() as s:
        await audit_record(
            s,
            event_type=AuditEventType.LOGIN_OK,
            outcome=AuditOutcome.SUCCESS,
            username=session.username,
            source_ip=_client_ip(request),
            details={"event": "logout"},
        )
    response = RedirectResponse("/login", status_code=303)
    _clear_session_cookies(response)
    return response


# -----------------------------------------------------------------------------
# Password change (enforced when must_change_password=True)
# -----------------------------------------------------------------------------

@router.get("/account/password", include_in_schema=False)
async def password_form(
    request: Request,
    session: SessionPayload = Depends(require_user),
):
    return render(request, "account_password.html", {"error": None})


@router.post(
    "/account/password",
    include_in_schema=False,
    dependencies=[Depends(require_csrf)],
)
async def password_submit(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    session: SessionPayload = Depends(require_user),
):
    if new_password != confirm_password:
        return render(
            request,
            "account_password.html",
            {"error": "New passwords do not match."},
            status_code=400,
        )
    if len(new_password) < 12:
        return render(
            request,
            "account_password.html",
            {"error": "New password must be at least 12 characters."},
            status_code=400,
        )

    async with session_scope() as s:
        user = await s.get(User, session.user_id)
        if user is None or not verify_password(current_password, user.password_hash):
            return render(
                request,
                "account_password.html",
                {"error": "Current password is incorrect."},
                status_code=400,
            )
        # Remember whether this was the forced first-login change so we can
        # send the operator straight to the dashboard afterwards instead of
        # back to the account page.
        was_forced_change = user.must_change_password
        user.password_hash = hash_password(new_password)
        user.must_change_password = False
        # The new hash changes the credential fingerprint, which revokes
        # every other session of this user; re-issue this one.
        new_payload = session_for(user, totp_passed=True)
        # NB: kept as raw audit_record because _client_ip() respects the
        # X-Forwarded-For header (via slowapi.get_remote_address), while
        # audit_config_change() always uses request.client.host directly.
        # Swapping would lose proxy-aware source IP recording for login
        # events — which is the one place we most care about it.
        await audit_record(
            s,
            event_type=AuditEventType.CONFIG_CHANGE,
            outcome=AuditOutcome.SUCCESS,
            username=session.username,
            source_ip=_client_ip(request),
            details={"section": "account", "action": "change_password"},
        )
    # After the forced first-login change, land on the dashboard; for a
    # voluntary change from the account page, stay there with a confirmation.
    target = "/dashboard" if was_forced_change else "/account?saved=1"
    response = RedirectResponse(target, status_code=303)
    _set_session_cookie_only(response, new_payload)
    return response


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------

def _back_to_login() -> RedirectResponse:
    """Drop a session that is no longer valid and restart the login."""
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


def _enrol_page(
    request: Request, user: User, *, error: str | None, status_code: int
) -> Response:
    """Render the enrolment form for a user who has NOT finished enrolling."""
    plain = _load_totp_secret(user.totp_secret)
    uri = pyotp.totp.TOTP(plain).provisioning_uri(
        name=user.username, issuer_name=get_settings().app_name
    )
    return render(
        request,
        "totp_enrol.html",
        {"secret": plain, "qr_svg": _qr_svg(uri), "error": error},
        status_code=status_code,
    )


def _qr_svg(uri: str) -> str:
    """Return an inline SVG (str) encoding the provisioning URI.

    We use the SVG factory so the QR code renders crisply at any
    zoom level without bringing in a rasteriser dependency.
    """
    factory = qrcode.image.svg.SvgPathImage
    img = qrcode.make(uri, image_factory=factory, box_size=10, border=2)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8")
