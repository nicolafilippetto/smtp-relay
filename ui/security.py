"""Signed session cookies + CSRF tokens.

Sessions are stored as a serialised, HMAC-signed payload in a single
cookie. `itsdangerous.URLSafeTimedSerializer` handles expiry by
rejecting tokens older than `max_age`. No server-side session store is
needed. Every session carries a fingerprint of the user's current
credentials (password hash + TOTP secret), and `require_user` checks it
against the database on each request: changing or resetting a password,
resetting TOTP, disabling or deleting the user therefore revokes every
session already issued for that user. Bumping `SECRET_KEY` revokes all
sessions at once.

CSRF tokens are independent HMAC strings bound to the user id. A POST
handler must validate the submitted token via `require_csrf`.
"""

from __future__ import annotations

import datetime as _dt
import hmac
import hashlib
import os
import secrets
from dataclasses import dataclass
from typing import Optional

from fastapi import Cookie, HTTPException, Request, status
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from common.db import session_scope
from common.models import User

from .config import get_settings

SESSION_COOKIE = "smtprelay_session"
CSRF_COOKIE = "smtprelay_csrf"
CSRF_FORM_FIELD = "csrf_token"
CSRF_HEADER = "X-CSRF-Token"

# A session that has passed the password but not yet the TOTP step is only
# good for this long: enough to type a code, too short to be useful if stolen.
PARTIAL_SESSION_MAX_AGE_SECONDS = 10 * 60

# Pages a user flagged `must_change_password` may still reach. Everything
# else behind `require_user` is redirected to the password form.
_PASSWORD_CHANGE_ALLOWED_PATHS = frozenset({"/account/password", "/logout"})


def _secret_key() -> str:
    key = os.environ.get("SECRET_KEY", "").strip()
    if not key or len(key) < 32:
        raise RuntimeError(
            "SECRET_KEY is missing or too short (need at least 32 chars)."
        )
    return key


def _serializer(salt: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(_secret_key(), salt=salt)


# -----------------------------------------------------------------------------
# Session payload
# -----------------------------------------------------------------------------

@dataclass(slots=True)
class SessionPayload:
    user_id: int
    username: str
    # True once the user has passed both password and TOTP challenges.
    totp_passed: bool = False
    # Fingerprint of the user's credentials when the session was issued
    # (see `credential_fingerprint`). Empty only for a session minted by a
    # caller that never set it, which `load_session_user` refuses.
    fingerprint: str = ""


def credential_fingerprint(user: User) -> str:
    """Short HMAC over the user's current credentials.

    Stored in the session cookie and compared on every request, so any
    change to the password hash or to the TOTP secret (password change,
    admin password reset, TOTP reset, re-enrolment) invalidates every
    session issued before it. Keyed with SECRET_KEY, so the cookie reveals
    nothing about the hash it is derived from.
    """
    material = f"{user.id}|{user.password_hash}|{user.totp_secret or ''}"
    return hmac.new(
        _secret_key().encode("utf-8"),
        material.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:32]


def session_for(user: User, *, totp_passed: bool) -> SessionPayload:
    return SessionPayload(
        user_id=user.id,
        username=user.username,
        totp_passed=totp_passed,
        fingerprint=credential_fingerprint(user),
    )


def encode_session(payload: SessionPayload) -> str:
    return _serializer("session").dumps(
        {
            "uid": payload.user_id,
            "un": payload.username,
            "t": 1 if payload.totp_passed else 0,
            "fp": payload.fingerprint,
        }
    )


def decode_session(token: str) -> Optional[SessionPayload]:
    if not token:
        return None
    settings = get_settings()
    try:
        data, issued_at = _serializer("session").loads(
            token,
            max_age=settings.session_lifetime_seconds,
            return_timestamp=True,
        )
    except (SignatureExpired, BadSignature):
        return None
    try:
        payload = SessionPayload(
            user_id=int(data["uid"]),
            username=str(data["un"]),
            totp_passed=bool(data.get("t", 0)),
            fingerprint=str(data.get("fp", "")),
        )
    except (KeyError, ValueError, TypeError):
        return None
    if not payload.totp_passed:
        # Password-only session: short-lived, whatever the cookie max-age.
        age = (_dt.datetime.now(_dt.timezone.utc) - issued_at).total_seconds()
        if age > PARTIAL_SESSION_MAX_AGE_SECONDS:
            return None
    return payload


async def load_session_user(s, payload: SessionPayload) -> User | None:
    """Return the session's user if the session is still valid, else None.

    Valid means: the user still exists, is active, and its credentials have
    not changed since the session was issued.
    """
    user = await s.get(User, payload.user_id)
    if user is None or not user.is_active:
        return None
    if not payload.fingerprint or not hmac.compare_digest(
        payload.fingerprint, credential_fingerprint(user)
    ):
        return None
    return user


# -----------------------------------------------------------------------------
# CSRF tokens
# -----------------------------------------------------------------------------

def _csrf_hmac(raw: str) -> str:
    return hmac.new(_secret_key().encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()


def issue_csrf_token() -> str:
    """Create an opaque CSRF token, bound to SECRET_KEY.

    The token is `r.s` where `r` is 16 random bytes hex-encoded and `s`
    is an HMAC over `r`. Validation reconstructs the HMAC and compares
    in constant time.
    """
    r = secrets.token_hex(16)
    s = _csrf_hmac(r)
    return f"{r}.{s}"


def verify_csrf_token(token: str | None) -> bool:
    if not token or "." not in token:
        return False
    r, s = token.split(".", 1)
    expected = _csrf_hmac(r)
    return hmac.compare_digest(expected, s)


async def require_csrf(request: Request) -> None:
    """FastAPI dependency that validates CSRF on state-changing requests.

    Accepts the token via (in order): X-CSRF-Token header, form field,
    multipart field. The matching cookie must also be present —
    double-submit cookie pattern. All HEAD / GET / OPTIONS requests
    pass through without a check.
    """
    if request.method.upper() in {"GET", "HEAD", "OPTIONS"}:
        return

    # 1. Header first (cheap, used by XHR clients).
    token = request.headers.get(CSRF_HEADER)

    # 2. Form body. Reading request.form() here fully consumes the
    # body, but Starlette caches it — the route handler gets the same
    # parsed form back via its Form(...) parameters.
    if not token:
        content_type = (request.headers.get("content-type") or "").lower()
        if (
            content_type.startswith("application/x-www-form-urlencoded")
            or content_type.startswith("multipart/form-data")
        ):
            try:
                form = await request.form()
                token = form.get(CSRF_FORM_FIELD)
            except Exception:
                token = None

    cookie_token = request.cookies.get(CSRF_COOKIE)
    if not token or not cookie_token or token != cookie_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token missing or invalid.",
        )
    if not verify_csrf_token(token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token signature invalid.",
        )


# -----------------------------------------------------------------------------
# FastAPI dependencies
# -----------------------------------------------------------------------------

async def current_session(
    session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE),
) -> SessionPayload | None:
    """Decoded session cookie (possibly password-only), or None.

    Only checks the signature and age: handlers that act on it must still
    call `load_session_user` to confirm the user and credentials.
    """
    return decode_session(session_cookie or "")


async def require_user(
    request: Request,
    session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE),
) -> SessionPayload:
    """Fully authenticated (password + TOTP) session with a valid user.

    Also enforces `must_change_password`: such a user is sent to the
    password form from every other page until the password is changed.
    """
    payload = decode_session(session_cookie or "")
    if payload is None or not payload.totp_passed:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
    async with session_scope() as s:
        user = await load_session_user(s, payload)
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
        must_change = user.must_change_password
    if must_change and request.url.path not in _PASSWORD_CHANGE_ALLOWED_PATHS:
        raise HTTPException(
            status_code=status.HTTP_303_SEE_OTHER,
            headers={"Location": "/account/password"},
        )
    return payload
