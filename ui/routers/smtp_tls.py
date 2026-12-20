"""STARTTLS for the SMTP listener: certificate and switches.

    GET  /config/tls            Status, certificate details, forms
    POST /config/tls/options    Enable/disable STARTTLS and its policies
    POST /config/tls/upload     Store a pasted PEM certificate chain + key
    POST /config/tls/generate   Generate and store a self-signed certificate
    POST /config/tls/remove     Delete the certificate (turns STARTTLS off)

The private key is Fernet-encrypted before it is stored and is never shown
again. The relay re-reads these settings every few seconds and applies them
to new connections (see relay.runtime_config).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from common.crypto import encrypt_str
from common.db import session_scope
from common.models import Settings
from common.smtp_tls import (
    ALLOWED_VALIDITY_YEARS,
    DEFAULT_VALIDITY_YEARS,
    TlsMaterialError,
    cert_info,
    generate_self_signed_server,
    inspect_pem_pair,
)

from .helpers import audit_config_change
from ..security import SessionPayload, require_csrf, require_user
from ..templating import render


router = APIRouter(prefix="/config/tls")

_GUARDS = [Depends(require_csrf), Depends(require_user)]


async def _settings_row(s) -> Settings:
    row = await s.get(Settings, 1)
    if row is None:
        row = Settings(id=1)
        s.add(row)
        await s.flush()
    return row


async def _render(
    request: Request,
    session: SessionPayload,
    *,
    error: str | None = None,
    status_code: int = 200,
):
    async with session_scope() as s:
        row = await _settings_row(s)
        info = None
        info_error = None
        if row.smtp_tls_cert_pem:
            try:
                info = cert_info(row.smtp_tls_cert_pem)
            except ValueError:
                info_error = "The stored certificate cannot be read; upload it again."
    return render(
        request,
        "config_tls.html",
        {
            "session": session,
            "row": row,
            "info": info,
            "info_error": info_error,
            "error": error,
            "validity_years": ALLOWED_VALIDITY_YEARS,
            "default_validity": DEFAULT_VALIDITY_YEARS,
        },
        status_code=status_code,
    )


@router.get("", include_in_schema=False)
async def tls_view(request: Request, session: SessionPayload = Depends(require_user)):
    return await _render(request, session)


@router.post("/options", include_in_schema=False, dependencies=_GUARDS)
async def tls_options(
    request: Request,
    smtp_tls_enabled: bool = Form(False),
    smtp_tls_auth_require_tls: bool = Form(False),
    smtp_tls_require_starttls: bool = Form(False),
    session: SessionPayload = Depends(require_user),
):
    async with session_scope() as s:
        row = await _settings_row(s)
        if smtp_tls_enabled and not (row.smtp_tls_cert_pem and row.smtp_tls_key_enc):
            error = "Upload or generate a certificate before enabling STARTTLS."
        else:
            error = None
            row.smtp_tls_enabled = smtp_tls_enabled
            row.smtp_tls_auth_require_tls = smtp_tls_auth_require_tls
            row.smtp_tls_require_starttls = smtp_tls_require_starttls
            await audit_config_change(
                s, session, request,
                details={
                    "section": "smtp_tls",
                    "action": "options",
                    "enabled": smtp_tls_enabled,
                    "auth_require_tls": smtp_tls_auth_require_tls,
                    "require_starttls": smtp_tls_require_starttls,
                },
            )
    if error:
        return await _render(request, session, error=error, status_code=400)
    return RedirectResponse("/config/tls?saved=1", status_code=303)


async def _store_pair(
    request: Request, session: SessionPayload, cert_pem: str, key_pem: str, action: str
) -> None:
    cert_pem, key_pem, info = inspect_pem_pair(cert_pem, key_pem)
    async with session_scope() as s:
        row = await _settings_row(s)
        row.smtp_tls_cert_pem = cert_pem
        row.smtp_tls_key_enc = encrypt_str(key_pem)
        await audit_config_change(
            s, session, request,
            details={
                "section": "smtp_tls",
                "action": action,
                "subject": info.subject,
                "not_after": info.not_after.isoformat(),
                "sha256": info.sha256,
            },
        )


@router.post("/upload", include_in_schema=False, dependencies=_GUARDS)
async def tls_upload(
    request: Request,
    cert_pem: str = Form(""),
    key_pem: str = Form(""),
    session: SessionPayload = Depends(require_user),
):
    try:
        await _store_pair(request, session, cert_pem, key_pem, "upload")
    except TlsMaterialError as exc:
        return await _render(request, session, error=str(exc), status_code=400)
    return RedirectResponse("/config/tls?stored=1", status_code=303)


@router.post("/generate", include_in_schema=False, dependencies=_GUARDS)
async def tls_generate(
    request: Request,
    hostname: str = Form(""),
    valid_years: int = Form(DEFAULT_VALIDITY_YEARS),
    session: SessionPayload = Depends(require_user),
):
    try:
        cert_pem, key_pem = generate_self_signed_server(hostname, valid_years)
        await _store_pair(request, session, cert_pem, key_pem, "generate_self_signed")
    except TlsMaterialError as exc:
        return await _render(request, session, error=str(exc), status_code=400)
    return RedirectResponse("/config/tls?stored=1", status_code=303)


@router.post("/remove", include_in_schema=False, dependencies=_GUARDS)
async def tls_remove(request: Request, session: SessionPayload = Depends(require_user)):
    async with session_scope() as s:
        row = await _settings_row(s)
        row.smtp_tls_enabled = False
        row.smtp_tls_cert_pem = None
        row.smtp_tls_key_enc = None
        await audit_config_change(
            s, session, request,
            details={"section": "smtp_tls", "action": "remove"},
        )
    return RedirectResponse("/config/tls?removed=1", status_code=303)
