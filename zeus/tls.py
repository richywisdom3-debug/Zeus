"""Self-signed TLS material for ZEUS' own loopback listeners.

The network API speaks plaintext HTTP by default because it only listens on
loopback. Operators who want the transport encrypted - a shared workstation, a
host-based IDS, or a policy that no credential crosses a socket in the clear -
turn on ``api.tls`` and ZEUS provisions a certificate for its own addresses.

The key never leaves the data directory and is written with owner-only
permissions. Nothing here is trusted by any other party: the certificate is
self-signed on purpose, because ZEUS is not a public certificate authority and
must not pretend to be one.
"""
from __future__ import annotations

import ipaddress
import os
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path

CERT_NAME = "api-cert.pem"
KEY_NAME = "api-key.pem"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _hosts(extra: tuple[str, ...]) -> list[object]:
    """SANs for loopback plus this machine's own name, de-duplicated."""
    from cryptography import x509

    names: list[object] = [
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        x509.IPAddress(ipaddress.ip_address("::1")),
        x509.DNSName("localhost"),
    ]
    candidates = set(extra)
    try:
        candidates.add(socket.gethostname())
    except OSError:
        pass
    for name in sorted(c for c in candidates if c):
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            if name.lower() not in ("localhost",):
                names.append(x509.DNSName(name))
    seen, unique = set(), []
    for name in names:
        key = repr(name)
        if key not in seen:
            seen.add(key)
            unique.append(name)
    return unique


def ensure_self_signed(directory: str | Path, *,
                       hosts: tuple[str, ...] = (),
                       days: int = 825) -> tuple[Path, Path]:
    """Return ``(cert_path, key_path)``, generating them once if absent.

    Regenerating is deliberately not automatic: a certificate the operator has
    already pinned must keep working until it expires.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = root / CERT_NAME, root / KEY_NAME
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path

    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "ZEUS local API"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ZEUS"),
    ])
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = _utcnow()
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=max(1, int(days))))
        .add_extension(x509.SubjectAlternativeName(_hosts(hosts)), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                       critical=False)
        # AKI/SKI are not decoration: OpenSSL 3.4 refuses a certificate that
        # lacks them as its own trust anchor, so a client verifying this
        # listener against api-cert.pem would fail without this pair.
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                       critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
                       critical=False)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
    )
    cert = builder.sign(key, hashes.SHA256())
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    try:
        key_path.chmod(0o600)
    except OSError:
        pass
    return cert_path, key_path


def fingerprint(cert_path: str | Path) -> str:
    """SHA-256 fingerprint, so an operator can verify what the listener serves."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
    return cert.fingerprint(hashes.SHA256()).hex()


def client_context(cert_path: str | Path):
    """An ``ssl`` context that trusts exactly this certificate and nothing else."""
    import ssl

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(cert_path))
    return context


__all__ = ["CERT_NAME", "KEY_NAME", "client_context", "ensure_self_signed",
           "fingerprint"]
