"""D-27: discovered ports must reach the findings table.

``Recon._parse`` used to INSERT into ``findings(target, port, service, ...)``,
but the real table is ``findings(asset, title, severity, ...)``. SQLite rejected
every row and ``Store.exec`` only logged "table findings has no column named
target", so every port nmap discovered was silently dropped.
"""
from __future__ import annotations

import sys
import tempfile
import textwrap
from pathlib import Path

import pytest

from zeus.engine_service import EngineService
from zeus.security import ExecutionScope

SCAN_XML = textwrap.dedent("""\
    <?xml version="1.0"?>
    <nmaprun>
      <host>
        <ports>
          <port protocol="tcp" portid="445">
            <state state="open"/>
            <service name="microsoft-ds" product="Microsoft Windows" version="10"/>
          </port>
          <port protocol="tcp" portid="135">
            <state state="open"/>
            <service name="msrpc" product="Microsoft Windows RPC"/>
            <script id="rpc-info" output="endpoint mapper"/>
          </port>
          <port protocol="tcp" portid="9999">
            <state state="closed"/>
            <service name="unknown"/>
          </port>
        </ports>
      </host>
    </nmaprun>
""")


@pytest.fixture()
def service(tmp_path, workspace):
    svc = EngineService(tmp_path / "data", workspace["db"].path)
    svc.set_scope(ExecutionScope(workspace["db"], workspace["approvals"]))
    try:
        yield svc, workspace
    finally:
        svc.close()


def test_parsed_ports_are_persisted_in_the_findings_table(service):
    svc, workspace = service
    xml = Path(tempfile.mkdtemp(prefix="zeus-xml-")) / "scan.xml"
    xml.write_text(SCAN_XML, encoding="utf-8")

    recon = svc.engine.Recon(svc.executor, svc.store, svc.bus, 2)
    findings = recon._parse(xml, "10.10.4.4")

    ports = sorted(int(item["port"]) for item in findings)
    assert ports == [135, 445], ports          # the closed port is skipped

    rows = workspace["db"].query(
        "SELECT asset, title, description FROM findings WHERE asset = ?",
        ("10.10.4.4",))
    titles = " | ".join(row["title"] for row in rows)
    assert len(rows) == 2, f"expected both open ports persisted, got {titles!r}"
    assert "445" in titles and "135" in titles
    assert "microsoft-ds" in titles
    # Product detail and script output are kept, not thrown away.
    assert "Microsoft Windows" in titles
    described = " ".join(row["description"] or "" for row in rows)
    assert "endpoint mapper" in described, described


def test_fast_scan_extra_ports_are_persisted_in_the_findings_table(service, monkeypatch):
    """The fast-scan 'extra' path uses the canonical schema too (no legacy INSERT)."""
    from types import SimpleNamespace

    svc, workspace = service
    recon = svc.engine.Recon(svc.executor, svc.store, svc.bus, 2)
    fast = [{
        "port": 8080, "proto": "tcp", "service": "http-alt",
        "product": "TestServer", "version": "1.0", "scripts": [],
    }]
    monkeypatch.setattr(svc.engine, "py_scan_ports", lambda host, limit: fast)
    monkeypatch.setattr(recon.ex, "run", lambda task: SimpleNamespace(output=""))
    target = svc.engine.Target(raw="10.10.4.4", host="10.10.4.4", port=80,
                               scheme="http", path="", url="http://10.10.4.4")
    findings, _out = recon.scan(target, svc.genome)
    assert [int(item["port"]) for item in findings] == [8080]

    rows = workspace["db"].query(
        "SELECT asset, title, description FROM findings WHERE asset = ?",
        ("10.10.4.4",))
    assert len(rows) == 1
    assert "8080" in rows[0]["title"]
    assert "TestServer" in rows[0]["title"]
    assert rows[0]["description"] and "TestServer" in rows[0]["description"]
