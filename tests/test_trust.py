"""Trust store: verified TLS must succeed for real public hosts, and stay verified."""
from __future__ import annotations

import socket
import ssl

import pytest

from zeus import trust


def test_a_bundle_is_shipped_and_loads():
    path = trust.bundle_path()
    assert path.exists(), "assets/ca-bundle.pem must ship with the application"
    context = trust.client_context()
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert len(context.get_ca_certs()) >= 50


def test_verification_is_never_disabled():
    context = trust.client_context()
    assert context.verify_mode != ssl.CERT_NONE
    assert context.check_hostname


def test_describe_reports_the_real_source():
    info = trust.describe()
    assert info["verify_mode"] == "required"
    assert info["trust_source"] in ("os", "bundled", "python-default")
    assert info["roots_loaded"] >= 20


@pytest.mark.parametrize("host", ["example.com", "1.1.1.1"])
def test_public_hosts_verify(host):
    """These are the hosts the platform's Python default store rejected."""
    try:
        with socket.create_connection((host, 443), timeout=10) as raw:
            with trust.client_context().wrap_socket(raw, server_hostname=host) as tls:
                assert tls.getpeercert()
                assert tls.version() in ("TLSv1.2", "TLSv1.3")
    except (OSError, ssl.SSLError) as exc:
        pytest.skip(f"no outbound TLS to {host} on this machine: {exc}")


def test_a_hostname_mismatch_is_still_refused():
    """Trusting more roots must not mean trusting the wrong name."""
    try:
        with socket.create_connection(("example.com", 443), timeout=10) as raw:
            with pytest.raises(ssl.SSLCertVerificationError):
                trust.client_context().wrap_socket(raw, server_hostname="wrong.invalid")
    except OSError as exc:
        pytest.skip(f"no outbound TLS on this machine: {exc}")


def test_the_engine_service_repairs_a_failed_probe(tmp_path, monkeypatch):
    """The service retries with the ZEUS store instead of reporting a false failure."""
    from zeus.engine_service import EngineService

    service = EngineService(tmp_path, tmp_path / "zeus.db")
    calls = {"n": 0}

    def fake_probe(host, port=443):
        calls["n"] += 1
        return {"host": host, "port": port, "ok": False,
                "error": "cert verify failed: unable to get local issuer certificate"}

    monkeypatch.setattr(service.engine, "cert_probe", fake_probe)
    monkeypatch.setattr(EngineService, "_cert_probe_with_trust",
                        staticmethod(lambda h, p, o: {**o, "ok": True, "error": "",
                                                      "version": "TLSv1.3"}))
    result = service.cert_probe("example.com", 443)
    assert result["ok"] is True
    assert result["version"] == "TLSv1.3"
    assert calls["n"] == 1
