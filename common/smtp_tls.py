"""STARTTLS certificate handling for the SMTP listener.

The certificate chain and private key are configured from the UI ("SMTP TLS"
page) and stored in the settings row: the chain as PEM, the key
Fernet-encrypted. This module is shared by both sides:

  - the UI validates what the operator pastes (`inspect_pem_pair`) or
    generates a self-signed certificate (`generate_self_signed_server`);
  - the relay turns the stored pair into an `ssl.SSLContext`
    (`build_server_context`).

The ssl module can only load a certificate/key from files, so
`build_server_context` writes them to a private temporary directory for the
duration of the call and removes them straight away.
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import os
import ssl
import tempfile
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# Validity choices for a generated certificate.
ALLOWED_VALIDITY_YEARS = (1, 2, 3, 5)
DEFAULT_VALIDITY_YEARS = 2

# Generous upper bound on what the operator may paste (a long chain is a few
# KiB); anything bigger is not a certificate bundle.
MAX_PEM_LENGTH = 64 * 1024


class TlsMaterialError(ValueError):
    """The certificate/key pair is unusable; the message is operator-facing."""


@dataclass(slots=True)
class CertInfo:
    subject: str
    issuer: str
    names: list[str]
    not_before: _dt.datetime
    not_after: _dt.datetime
    sha256: str
    self_signed: bool
    chain_length: int

    @property
    def expired(self) -> bool:
        return self.not_after <= _utcnow()

    @property
    def days_left(self) -> int:
        return (self.not_after - _utcnow()).days


def _utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None)


def _name(name: x509.Name) -> str:
    return name.rfc4514_string() or "—"


def _cert_names(cert: x509.Certificate) -> list[str]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    names = san.value.get_values_for_type(x509.DNSName)
    names += [str(ip) for ip in san.value.get_values_for_type(x509.IPAddress)]
    return names


def _info(chain: list[x509.Certificate]) -> CertInfo:
    leaf = chain[0]
    return CertInfo(
        subject=_name(leaf.subject),
        issuer=_name(leaf.issuer),
        names=_cert_names(leaf),
        not_before=leaf.not_valid_before_utc.replace(tzinfo=None),
        not_after=leaf.not_valid_after_utc.replace(tzinfo=None),
        sha256=leaf.fingerprint(hashes.SHA256()).hex(":").upper(),
        self_signed=leaf.issuer == leaf.subject,
        chain_length=len(chain),
    )


def cert_info(cert_pem: str) -> CertInfo:
    """Describe a stored PEM chain (leaf first)."""
    chain = x509.load_pem_x509_certificates(cert_pem.encode("ascii"))
    return _info(chain)


def _public_bytes(key) -> bytes:
    return key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def inspect_pem_pair(cert_pem: str, key_pem: str) -> tuple[str, str, CertInfo]:
    """Validate a pasted certificate chain + private key.

    Returns the normalised (cert_pem, key_pem, info). The key is re-encoded
    as unencrypted PKCS#8 so the relay never needs a passphrase. Raises
    TlsMaterialError with an operator-facing message on any problem.
    """
    cert_pem = (cert_pem or "").strip()
    key_pem = (key_pem or "").strip()
    if not cert_pem or not key_pem:
        raise TlsMaterialError("Paste both the certificate (chain) and the private key.")
    if len(cert_pem) > MAX_PEM_LENGTH or len(key_pem) > MAX_PEM_LENGTH:
        raise TlsMaterialError("The certificate or key is too large.")

    try:
        chain = x509.load_pem_x509_certificates(cert_pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise TlsMaterialError(
            "The certificate is not valid PEM (expected one or more "
            "-----BEGIN CERTIFICATE----- blocks, server certificate first)."
        ) from exc

    try:
        key = serialization.load_pem_private_key(key_pem.encode("ascii"), password=None)
    except TypeError as exc:
        raise TlsMaterialError(
            "The private key is protected by a passphrase: export it without one."
        ) from exc
    except (ValueError, UnicodeEncodeError) as exc:
        raise TlsMaterialError(
            "The private key is not valid PEM (expected a -----BEGIN PRIVATE KEY----- block)."
        ) from exc

    if _public_bytes(key.public_key()) != _public_bytes(chain[0].public_key()):
        raise TlsMaterialError(
            "The private key does not belong to the first certificate. Put the "
            "server certificate first, then any intermediates."
        )

    info = _info(chain)
    if info.expired:
        raise TlsMaterialError(
            f"The certificate expired on {info.not_after:%Y-%m-%d}."
        )

    norm_cert = "".join(
        c.public_bytes(serialization.Encoding.PEM).decode("ascii") for c in chain
    )
    norm_key = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")

    # Final check with the same code path the relay uses.
    try:
        build_server_context(norm_cert, norm_key)
    except Exception as exc:  # pragma: no cover - defensive
        raise TlsMaterialError(f"The TLS library refused this pair: {exc}") from exc
    return norm_cert, norm_key, info


def generate_self_signed_server(
    hostname: str, valid_years: int = DEFAULT_VALIDITY_YEARS
) -> tuple[str, str]:
    """Create a self-signed server certificate for `hostname`.

    Returns (cert_pem, key_pem). Good enough for clients on a LAN that do not
    verify the certificate (most devices and scripts): the connection is
    encrypted, but the client cannot tell this server from an impostor. Use
    a certificate from a trusted CA where clients verify it.
    """
    hostname = (hostname or "").strip().lower().rstrip(".")
    if not hostname or len(hostname) > 253 or any(c.isspace() for c in hostname):
        raise TlsMaterialError("Enter the host name clients use to reach the relay.")
    if valid_years not in ALLOWED_VALIDITY_YEARS:
        raise TlsMaterialError("Invalid validity.")

    return generate_self_signed([hostname], days=365 * valid_years)


def _general_name(name: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        return x509.DNSName(name)


def generate_self_signed(names: list[str], days: int) -> tuple[str, str]:
    """Self-signed TLS server certificate valid for every name in `names`.

    `names` are host names or IP addresses; the first is also the subject
    CN. Returns (cert_pem, key_pem), the key as unencrypted PKCS#8.
    """
    names = [n for n in dict.fromkeys(n.strip().lower().rstrip(".") for n in names) if n]
    if not names:
        raise TlsMaterialError("At least one host name is required.")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = _dt.datetime.now(_dt.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0][:64])])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(now + _dt.timedelta(days=days))
        .add_extension(
            x509.SubjectAlternativeName([_general_name(n) for n in names]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(private_key=key, algorithm=hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return cert_pem, key_pem


def build_server_context(cert_pem: str, key_pem: str) -> ssl.SSLContext:
    """SSLContext for the SMTP server (TLS 1.2+), from in-memory PEM."""
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # mkdtemp creates the directory 0700; the files only live for the call.
    tmpdir = tempfile.mkdtemp(prefix="smtp-tls-")
    cert_path = os.path.join(tmpdir, "cert.pem")
    key_path = os.path.join(tmpdir, "key.pem")
    try:
        for path, data in ((cert_path, cert_pem), (key_path, key_pem)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(data)
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    finally:
        for path in (key_path, cert_path):
            try:
                os.remove(path)
            except FileNotFoundError:
                pass
        os.rmdir(tmpdir)
    return ctx
