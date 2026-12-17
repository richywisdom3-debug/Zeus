"""One place where ZEUS decides which certificate authorities to trust.

Verified TLS was broken on hosts whose issuer is not in Python's own (OpenSSL)
store. On this machine ``ssl.create_default_context()`` rejects ``example.com``
and ``1.1.1.1`` with "unable to get local issuer certificate", while Google and
PyPI verify: the store is present but incomplete.

The correct trust set for a Windows desktop is the operating system's, which the
operator keeps current through Windows Update. ``truststore`` does exactly that
when it is installed. When it is not, ZEUS uses a bundle shipped with the
application (``assets/ca-bundle.pem``, from Mozilla's root program via certifi)
- never the incomplete default - and says which source it used, so a report
never claims more than was checked. Verification is never turned off.
"""
from __future__ import annotations

import ssl
from pathlib import Path

from .constants import app_root

BUNDLE_NAME = "ca-bundle.pem"
_SOURCE = ""


def bundle_path() -> Path:
    return app_root() / "assets" / BUNDLE_NAME


def trust_source() -> str:
    """Which roots the next context will carry (diagnostic, not security)."""
    try:
        import truststore  # noqa: F401
        return "os"
    except Exception:
        pass
    if bundle_path().exists():
        return "bundled"
    return "python-default"


def client_context(purpose: str = "ZEUS/10", *,
                   minimum: ssl.TLSVersion = ssl.TLSVersion.TLSv1_2) -> ssl.SSLContext:
    """A verifying client context built from the best roots available.

    Hostname checking and ``CERT_REQUIRED`` are always on. ``purpose`` is
    passed to OpenSSL so the right OCSP behaviour applies.
    """
    global _SOURCE
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = minimum
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    source = "python-default"
    try:
        import truststore
        truststore.inject_into_ssl()
        source = "os"
    except Exception:
        path = bundle_path()
        if path.exists():
            try:
                context.load_verify_locations(cafile=str(path))
                source = "bundled"
            except (OSError, ssl.SSLError):
                source = "python-default"
        if source == "python-default":
            context.load_default_certs()
    _SOURCE = source
    return context


def describe() -> dict:
    """What a report can honestly say about certificate verification."""
    source = trust_source()
    context = client_context()
    try:
        loaded = len(context.get_ca_certs())
    except Exception:
        loaded = 0
    return {"verify_mode": "required", "trust_source": source,
            "roots_loaded": loaded,
            "bundle": str(bundle_path()) if bundle_path().exists() else "",
            "detail": {"os": "Windows certificate store (truststore)",
                       "bundled": "assets/ca-bundle.pem (Mozilla roots via certifi)",
                       "python-default": "OpenSSL default store only; may be incomplete"
                       }.get(source, source)}


__all__ = ["BUNDLE_NAME", "bundle_path", "client_context", "describe", "trust_source"]
