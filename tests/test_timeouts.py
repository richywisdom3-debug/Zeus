"""Approval timeout, settings wiring and project workspace state."""
from __future__ import annotations

import threading
import time

import pytest

from zeus.security import ApprovalEngine


def test_timeout_rejects_pending_request(workspace):
    engine: ApprovalEngine = workspace["approvals"]
    engine.config.set("security.approval_timeout_seconds", 1)
    request = engine.submit(project_id=workspace["project_id"], requester="operator",
                            category="recon", action="Connect scan",
                            tier="T2", target="10.10.4.4")
    started = time.perf_counter()
    resolved = engine.wait(request.id)
    elapsed = time.perf_counter() - started
    assert resolved is not None
    assert resolved.status == "REJECTED"
    assert "timed out" in (resolved.comments or "")
    assert 0.8 <= elapsed < 5
    with pytest.raises(ValueError):
        engine.approve(request.id, "operator")
    ok, _ = workspace["db"].verify_audit()
    assert ok


def test_explicit_short_timeout_still_expires(workspace):
    engine: ApprovalEngine = workspace["approvals"]
    engine.config.set("security.approval_timeout_seconds", 30)
    request = engine.submit(project_id=workspace["project_id"], requester="operator",
                            category="recon", action="Probe", tier="T2",
                            target="10.10.4.5")
    resolved = engine.wait(request.id, timeout=0.3)
    assert resolved.status == "REJECTED"


def test_zero_timeout_waits_for_operator(workspace):
    engine: ApprovalEngine = workspace["approvals"]
    engine.config.set("security.approval_timeout_seconds", 0)
    request = engine.submit(project_id=workspace["project_id"], requester="operator",
                            category="recon", action="Probe", tier="T2",
                            target="10.10.4.6")
    result: list[str] = []

    def resolve():
        time.sleep(0.2)
        engine.approve(request.id, "operator")

    threading.Thread(target=resolve, daemon=True).start()
    resolved = engine.wait(request.id, timeout=5)
    result.append(resolved.status)
    assert result == ["APPROVED"]


def test_scan_timeout_setting_reaches_engine(tmp_path, monkeypatch, qapp):
    import json

    from zeus.app import build_context

    data = tmp_path / "data"
    data.mkdir()
    (data / "config.json").write_text(
        json.dumps({"network": {"scan_timeout": 1.25}}), encoding="utf-8")
    monkeypatch.setenv("ZEUS_DATA_DIR", str(data))
    ctx, controller = build_context(qapp)
    try:
        assert ctx.config.get("network.scan_timeout") == pytest.approx(1.25)
        assert ctx.engine.scan_timeout == pytest.approx(1.25)
    finally:
        controller.stop()
        ctx.engine.close()
