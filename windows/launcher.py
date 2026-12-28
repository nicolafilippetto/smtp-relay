"""Native-Windows entry point for the SMTP Relay.

A single executable (``smtp-relay.exe``, built by ``windows/smtp-relay.spec``)
exposes every Windows-side action through a sub-command:

    smtp-relay.exe relay      # run the SMTP relay (aiosmtpd) — a Windows service
    smtp-relay.exe ui         # run the admin web UI (uvicorn, HTTPS on the LAN) — a service
    smtp-relay.exe migrate    # apply DB migrations + bootstrap the admin user (one-shot)
    smtp-relay.exe genkey     # print fresh ENCRYPTION_KEY / SECRET_KEY (used by install.ps1)
    smtp-relay.exe panel-url  # print the panel URL, creating its certificate (install.ps1)

Why a launcher at all? Almost every module reads its configuration straight
from ``os.environ`` (``common.db`` -> DATABASE_URL, ``common.crypto`` ->
ENCRYPTION_KEY, ``common.archive`` -> ARCHIVE_PATH, ``ui.security`` ->
SECRET_KEY, ``relay.smtp_handler`` -> SMTP_LISTEN_*). On Windows there is no
docker-compose to inject those, so this launcher loads them from a
``config.env`` file into ``os.environ`` **before** any of those modules are
imported. That is why the heavy imports below are deliberately lazy (inside
the sub-command functions), never at module top level.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


# -----------------------------------------------------------------------------
# Install layout
# -----------------------------------------------------------------------------
# Everything mutable (DB, archive, logs, config.env) lives under one "home"
# directory. On Windows that defaults to C:\ProgramData\smtp-relay. The
# SMTP_RELAY_HOME env var overrides it (used by tests and for non-default
# installs); on non-Windows hosts it falls back to a local directory so the
# launcher can be smoke-tested from the Linux source tree.

APP_DIR_NAME = "smtp-relay"


def default_home() -> Path:
    override = os.environ.get("SMTP_RELAY_HOME", "").strip()
    if override:
        return Path(override)
    if os.name == "nt":
        base = os.environ.get("ProgramData", r"C:\ProgramData")
        return Path(base) / APP_DIR_NAME
    # Non-Windows fallback (development / smoke tests only).
    return Path.home() / ".local" / "share" / APP_DIR_NAME


def config_env_path(home: Path) -> Path:
    return home / "config.env"


# -----------------------------------------------------------------------------
# config.env loading
# -----------------------------------------------------------------------------

def _parse_env_file(path: Path) -> dict[str, str]:
    """Parse a minimal KEY=VALUE file (same shape as .env.example).

    Blank lines and ``#`` comments are ignored. Surrounding single/double
    quotes around a value are stripped. Lines without ``=`` are skipped.
    """
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if (len(value) >= 2) and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            values[key] = value
    return values


def load_config_env(home: Path) -> None:
    """Load config.env into os.environ.

    Keys already present in the real process environment win (so a value set
    on the Windows service definition overrides config.env). Missing file is
    not an error — ``genkey`` runs before the file exists, and defaults cover
    the rest.
    """
    path = config_env_path(home)
    if not path.is_file():
        return
    for key, value in _parse_env_file(path).items():
        os.environ.setdefault(key, value)


def apply_windows_defaults(home: Path) -> None:
    """Fill in DB/archive/SMTP defaults rooted under the home directory.

    Only sets a variable when it is not already defined (config.env or the
    service environment take precedence). The Linux default archive path
    (/data/archive) and the absence of a DATABASE_URL would otherwise break a
    native Windows run.
    """
    data_dir = home / "data"
    db_path = (data_dir / "relay.db").as_posix()  # forward slashes for the URL
    os.environ.setdefault(
        "DATABASE_URL", f"sqlite+aiosqlite:///{db_path}"
    )
    os.environ.setdefault("ARCHIVE_PATH", str(data_dir / "archive"))
    os.environ.setdefault("SMTP_LISTEN_HOST", "0.0.0.0")  # nosec B104 - LAN relay default; user-overridable
    os.environ.setdefault("SMTP_LISTEN_PORT", "2525")


def _ensure_data_dirs(home: Path) -> None:
    (home / "data" / "archive").mkdir(parents=True, exist_ok=True)


# -----------------------------------------------------------------------------
# Sub-commands
# -----------------------------------------------------------------------------

def cmd_genkey(_args: argparse.Namespace) -> int:
    """Print a fresh Fernet ENCRYPTION_KEY and a SECRET_KEY.

    Used by install.ps1 to populate config.env on first install without
    requiring a separate Python interpreter on PATH.
    """
    import secrets

    from cryptography.fernet import Fernet

    print(f"ENCRYPTION_KEY={Fernet.generate_key().decode('ascii')}")
    print(f"SECRET_KEY={secrets.token_urlsafe(64)}")
    return 0


def cmd_migrate(_args: argparse.Namespace) -> int:
    """Apply DB migrations then bootstrap the singleton rows + admin user."""
    from alembic import command
    from alembic.config import Config

    from common.resources import resource_path

    alembic_ini = resource_path("ui", "alembic.ini")
    script_location = resource_path("ui", "alembic")

    cfg = Config(str(alembic_ini))
    # The ini ships a *relative* script_location (ui/alembic) which does not
    # resolve from a frozen bundle's _MEIPASS; override with the absolute path.
    cfg.set_main_option("script_location", str(script_location))
    command.upgrade(cfg, "head")

    # Bootstrap (idempotent): create the singleton rows and, on a fresh DB,
    # the admin user with a one-time password printed to stdout.
    import ui.bootstrap

    ui.bootstrap.main()
    return 0


def cmd_relay(_args: argparse.Namespace) -> int:
    import relay.main

    relay.main.main()
    return 0


# -----------------------------------------------------------------------------
# Admin panel: bind address and HTTPS
# -----------------------------------------------------------------------------
# When the panel is reachable from the LAN it is served over HTTPS by default,
# with a self-signed certificate the launcher creates (and renews) under
# <home>\tls. Browsers warn about it until the certificate is trusted, but the
# password, the TOTP code and the session cookie no longer cross the network
# in clear. SMTP_UI_TLS_CERT_FILE / SMTP_UI_TLS_KEY_FILE select a certificate
# of your own instead; SMTP_UI_TLS=0 turns HTTPS off, SMTP_UI_TLS=1 forces it
# on even when the panel listens on loopback only.

UI_CERT_FILE = "panel-selfsigned.crt"
UI_KEY_FILE = "panel-selfsigned.key"
UI_PUBLIC_CERT_FILE = "panel-certificate.crt"
# 825 days is the longest validity Apple platforms accept for a TLS server
# certificate; we renew well before it runs out.
UI_CERT_DAYS = 825
UI_CERT_RENEW_DAYS = 30

_LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")


def _env_flag(name: str) -> bool | None:
    """True / False for an explicit on/off value, None when unset or empty."""
    value = os.environ.get(name, "").strip().lower()
    if not value:
        return None
    return value not in ("0", "false", "no", "off")


def ui_bind() -> tuple[str, int]:
    """(host, port) the admin panel listens on."""
    # LAN access is on by default: bind to all interfaces and let the
    # private-network guard reject anything that is not loopback/RFC1918, so an
    # accidental internet exposure still answers only to private clients. Set
    # SMTP_UI_ALLOW_LAN=0 to keep the panel strictly on loopback.
    allow_lan = _env_flag("SMTP_UI_ALLOW_LAN") is not False
    default_host = "0.0.0.0" if allow_lan else "127.0.0.1"  # nosec B104 - guarded by PrivateNetworkOnlyMiddleware
    host = os.environ.get("SMTP_UI_HOST", default_host)
    port = int(os.environ.get("SMTP_UI_PORT", "8000"))
    return host, port


def _local_names() -> list[str]:
    """Names and addresses this machine is reached by, for the certificate."""
    import socket

    names: list[str] = []
    try:
        hostname = socket.gethostname()
        names.append(hostname)
        fqdn = socket.getfqdn()
        if fqdn and "." in fqdn:
            names.append(fqdn)
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            addr = info[4][0]
            if not addr.startswith("127."):
                names.append(addr)
    except OSError:
        pass
    names += ["localhost", "127.0.0.1", "::1"]
    # Host names with characters a DNS SAN cannot carry are left out.
    return [n for n in names if n and all(c.isalnum() or c in ".-:" for c in n)]


def _self_signed_usable(cert_path: Path, key_path: Path) -> bool:
    """The stored certificate exists, matches its key and is not expiring."""
    import datetime as _dt

    from common.smtp_tls import TlsMaterialError, inspect_pem_pair

    try:
        _, _, info = inspect_pem_pair(
            cert_path.read_text(encoding="ascii"), key_path.read_text(encoding="ascii")
        )
        not_after = info.not_after
        if not_after.tzinfo is None:  # CertInfo carries naive UTC datetimes
            not_after = not_after.replace(tzinfo=_dt.timezone.utc)
        remaining = not_after - _dt.datetime.now(_dt.timezone.utc)
    except (OSError, ValueError, TlsMaterialError):
        return False
    except Exception as exc:  # anything unexpected: start over with a new one
        print(f"Panel certificate check failed ({exc!r}); creating a new one.")
        return False
    return remaining > _dt.timedelta(days=UI_CERT_RENEW_DAYS)


def _write_private(path: Path, data: str) -> None:
    """Write `data` atomically; owner-only on POSIX. On Windows the file
    inherits the ACL of <home>\tls, which the installer limits to SYSTEM and
    Administrators."""
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(data)
    os.replace(tmp, path)


def ensure_ui_self_signed(home: Path) -> tuple[Path, Path]:
    """Return (cert, key) paths of the panel's self-signed certificate,
    creating or renewing it when it is missing, invalid or close to expiry."""
    tls_dir = home / "tls"
    cert_path, key_path = tls_dir / UI_CERT_FILE, tls_dir / UI_KEY_FILE
    if _self_signed_usable(cert_path, key_path):
        return cert_path, key_path

    from common.smtp_tls import generate_self_signed

    tls_dir.mkdir(parents=True, exist_ok=True)
    cert_pem, key_pem = generate_self_signed(_local_names(), days=UI_CERT_DAYS)
    _write_private(key_path, key_pem)
    _write_private(cert_path, cert_pem)
    # A readable copy of the certificate (public data) outside the locked tls
    # folder, to import on the PCs that open the panel so browsers trust it.
    try:
        (home / UI_PUBLIC_CERT_FILE).write_text(cert_pem, encoding="ascii")
    except OSError:
        pass
    print(f"Created a self-signed certificate for the admin panel: {cert_path}")
    return cert_path, key_path


def ui_tls_files(home: Path, *, create: bool = True) -> tuple[str, str] | None:
    """(cert, key) file paths the panel should serve with, or None for HTTP.

    Raises ValueError when only one of the two custom-certificate variables
    is set. With create=False no certificate is written (the paths are
    returned as they will be once the panel starts).
    """
    tls_cert = os.environ.get("SMTP_UI_TLS_CERT_FILE", "").strip()
    tls_key = os.environ.get("SMTP_UI_TLS_KEY_FILE", "").strip()
    if bool(tls_cert) != bool(tls_key):
        raise ValueError(
            "Set both SMTP_UI_TLS_CERT_FILE and SMTP_UI_TLS_KEY_FILE, or neither."
        )
    if tls_cert:
        return tls_cert, tls_key

    wanted = _env_flag("SMTP_UI_TLS")
    if wanted is None:
        host, _ = ui_bind()
        wanted = host not in _LOOPBACK_HOSTS
    if not wanted:
        return None
    if not create:
        tls_dir = home / "tls"
        return str(tls_dir / UI_CERT_FILE), str(tls_dir / UI_KEY_FILE)
    cert_path, key_path = ensure_ui_self_signed(home)
    return str(cert_path), str(key_path)


def panel_url(home: Path, *, create: bool = True) -> str:
    """URL of the admin panel from this machine (shortcuts, tray, installer)."""
    _, port = ui_bind()
    scheme = "https" if ui_tls_files(home, create=create) else "http"
    return f"{scheme}://127.0.0.1:{port}"


def write_panel_url_file(path: Path, url: str) -> None:
    path.write_text(f"[InternetShortcut]\nURL={url}\n", encoding="ascii")


def cmd_panel_url(_args: argparse.Namespace) -> int:
    """Print the panel URL, creating the self-signed certificate if needed.

    Used by install.ps1 so the shortcuts and the tray get the right scheme
    and port, on a fresh install and on an upgrade alike.
    """
    try:
        print(panel_url(default_home()))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


def cmd_ui(_args: argparse.Namespace) -> int:
    home = default_home()
    host, port = ui_bind()
    listens_beyond_loopback = host not in _LOOPBACK_HOSTS

    try:
        tls = ui_tls_files(home)
    except ValueError as exc:
        print(str(exc))
        return 1
    tls_cert, tls_key = tls if tls else ("", "")
    scheme = "https" if tls else "http"

    # Keep panel.url in sync with the port and scheme we actually serve, so the
    # tray and the Start-Menu "Open admin panel" shortcut always point at the
    # right address — even when the user changed config.env by hand and
    # restarted the service. panel.url lives next to the install (the exe's
    # grandparent dir); the service runs as SYSTEM and can write there.
    # Best-effort only.
    if getattr(sys, "frozen", False):
        try:
            write_panel_url_file(
                Path(sys.executable).resolve().parent.parent / "panel.url",
                f"{scheme}://127.0.0.1:{port}",
            )
        except Exception:
            pass

    # Browsers only send Secure cookies over HTTPS (localhost excepted), so when
    # we serve the LAN over plain HTTP we must NOT mark the session/CSRF cookies
    # Secure — otherwise non-localhost clients lose their cookie and every POST
    # fails with "session expired". Set this BEFORE importing ui.main, because
    # get_settings() caches the value at import time.
    if listens_beyond_loopback and not tls:
        os.environ.setdefault("SMTP_UI_COOKIE_SECURE", "0")
        print(
            "WARNING: HTTPS is turned off (SMTP_UI_TLS=0) and the admin panel is "
            "served over plain HTTP on the LAN; credentials and session cookies "
            "travel in clear.",
            file=sys.stderr,
        )

    import uvicorn

    from common.resources import resource_path
    from ui.main import app
    from ui.middleware import PrivateNetworkOnlyMiddleware

    # Guard by client IP whenever we listen beyond loopback.
    if listens_beyond_loopback:
        app.add_middleware(PrivateNetworkOnlyMiddleware)

    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_config=str(resource_path("ui", "log_config.json")),
        server_header=False,  # do not advertise the server software
        # No proxy headers (no nginx on Windows). The real client IP is the
        # socket peer, which is exactly what the private-network guard needs —
        # so we must NOT trust X-Forwarded-* here.
        ssl_certfile=tls_cert or None,
        ssl_keyfile=tls_key or None,
        # The TLS handshake runs before any HTTP, so a browser still using an
        # old http:// address gets a connection error, not the panel.
    )
    uvicorn.Server(config).run()
    return 0


def cmd_tray(_args: argparse.Namespace) -> int:
    import windows.tray

    return windows.tray.main()


def cmd_reset_admin(_args: argparse.Namespace) -> int:
    """Reset the admin password (and clear its TOTP) interactively.

    Reuses the same mechanism as the Docker ADMIN_RESET flow, but without
    editing config.env: it prompts for a new password, sets the reset env vars
    in-process, and runs the bootstrap. The admin must change this password and
    re-enrol TOTP on the next login.
    """
    import getpass

    pw1 = getpass.getpass("New admin password (min 12 chars): ")
    pw2 = getpass.getpass("Confirm new password: ")
    if pw1 != pw2:
        print("Passwords do not match. Nothing changed.")
        return 1
    if len(pw1) < 12:
        print("Password must be at least 12 characters. Nothing changed.")
        return 1

    os.environ["ADMIN_RESET"] = "1"
    os.environ["ADMIN_NEW_PASSWORD"] = pw1

    import ui.bootstrap

    ui.bootstrap.main()
    print("")
    print(
        f"Admin password reset. Open {panel_url(default_home(), create=False)} "
        "and log in as 'admin'"
    )
    print("with the new password; you will be asked to change it and re-enrol TOTP.")
    return 0


# -----------------------------------------------------------------------------
# Dispatch
# -----------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smtp-relay",
        description="SMTP Relay — native Windows launcher.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("relay", help="run the SMTP relay service")
    sub.add_parser("ui", help="run the admin web UI (uvicorn)")
    sub.add_parser("migrate", help="apply DB migrations and bootstrap admin")
    sub.add_parser("genkey", help="print a fresh ENCRYPTION_KEY and SECRET_KEY")
    sub.add_parser("tray", help="run the system-tray status/controller")
    sub.add_parser("reset-admin", help="reset the admin password and clear its TOTP")
    sub.add_parser(
        "panel-url",
        help="print the admin panel URL (creates the panel certificate if needed)",
    )
    return parser


_COMMANDS = {
    "relay": cmd_relay,
    "ui": cmd_ui,
    "migrate": cmd_migrate,
    "genkey": cmd_genkey,
    "tray": cmd_tray,
    "reset-admin": cmd_reset_admin,
    "panel-url": cmd_panel_url,
}

# Commands that do not touch the database/config and so must not load config.env.
_NO_CONFIG_COMMANDS = {"genkey", "tray"}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    # Most commands load config.env and the Windows defaults into os.environ
    # *before* importing app modules. genkey/tray need none of that.
    if args.command not in _NO_CONFIG_COMMANDS:
        home = default_home()
        load_config_env(home)
        apply_windows_defaults(home)
        _ensure_data_dirs(home)

    return _COMMANDS[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
