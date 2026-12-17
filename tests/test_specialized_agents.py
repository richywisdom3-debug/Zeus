"""Specialized ZEUS AI agents: registry, actions, gating, chaining, speed."""
from __future__ import annotations

import statistics
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from zeus import api_backend as backend
from zeus import api_boundary as ab
from zeus import specialized_agents as sa
from zeus.crypto_lab import CryptoLab
from zeus.evolution_lab import EvolutionLab
from zeus.genome import GeneRegistry
from zeus.knowledge import KnowledgeVault

SCHEMA = {"nmap_timing": (2, 5, 1, "int"), "task_workers": (4, 64, 1, "int"),
          "rate_rps": (20, 400, 1, "int"), "jitter": (0, 1, 1, "int"),
          "verify_tls": (0, 1, 1, "int"), "retries": (0, 5, 1, "int")}
DEFAULTS = {"nmap_timing": 4, "task_workers": 16, "rate_rps": 120,
            "jitter": 1, "verify_tls": 0, "retries": 2}


class _Opsec:
    mode = "direct"
    region = "us"
    calls: list[str] = []

    def https_proxy(self):
        return ""

    def rotate_mac(self, iface=None):
        self.calls.append("rotate_mac")
        return True, "02:00:00:00:00:01"

    def new_circuit(self):
        self.calls.append("new_circuit")
        return True, "newnym sent"

    def new_identity(self):
        self.calls.append("new_identity")
        return ["circuit: ok", "mac: 02:00:00:00:00:01"]


class _Engine:
    opsec = _Opsec()

    def scope_preview(self, allow, deny, host, ips):
        from zeus.engine_service import EngineService
        return EngineService.scope_preview(None, list(allow), list(deny), host,
                                           list(ips))

    def cert_probe(self, host, port=443):
        return {"ok": True, "subject": f"CN={host}", "port": port}

    def leak_check(self):
        return {"dns_leak": False, "public_ip": "203.0.113.5"}


class _Telemetry:
    def sample(self):
        return SimpleNamespace(as_dict=lambda: {"cpu_percent": 1.0})

    def processes(self, limit=25, sort_by="cpu"):
        return [{"pid": 1, "name": "python", "cpu": 0.5}][:limit]

    def interfaces(self):
        return [{"name": "lo", "addresses": ["127.0.0.1"], "up": True}]


@pytest.fixture()
def agent_ctx(workspace, tmp_path):
    db = workspace["db"]
    registry = GeneRegistry(SCHEMA, DEFAULTS)
    evolution = EvolutionLab(registry, db,
                             audit=lambda e, d: db.audit("test", e, d))
    crypto = CryptoLab(db, audit=lambda e, d: db.audit("test", e, d))
    vault = KnowledgeVault(tmp_path / "vault")
    ctx = SimpleNamespace(
        db=db, config=workspace["config"], approvals=workspace["approvals"],
        project_id=workspace["project_id"], engine=_Engine(),
        telemetry=_Telemetry(), crypto=crypto, evolution=evolution,
        vault=vault, operator=lambda: "richy",
    )
    ctx.specialized = sa.build_manager(ctx)
    ctx.specialized_agents = ctx.specialized
    return ctx


# ------------------------------------------------------------------ registry
def test_fourteen_unique_specialized_agents_are_registered(agent_ctx):
    manager = agent_ctx.specialized
    assert len(manager) == 14
    assert set(manager.names()) == set(sa.AGENT_KEYS)
    for key in sa.AGENT_KEYS:
        agent = manager.resolve(key)
        assert set(agent.handlers) == set(agent.definition.actions)
        assert "status" in agent.definition.actions
    assert "crypto" in manager and manager.resolve("crypto").key == "cryptography"
    assert manager.resolve("recon").key == "reconnaissance"
    assert manager.resolve("coordinator").key == "intelligence_coordinator"


def test_registry_lifecycle_register_replace_unregister():
    manager = sa.build_manager(None)
    assert len(manager) == 14
    with pytest.raises(sa.AgentError):
        manager.register(sa.AGENT_DEFINITIONS[0])
    custom = sa.SpecializedAgentDefinition(
        key="custom", name="Custom Agent", purpose="test",
        actions=("status",), aliases=("c",))
    manager.register(sa.AGENT_DEFINITIONS[0], replace=True)
    with pytest.raises(sa.UnknownSpecializedAgent):
        manager.register(custom)
    removed = manager.unregister("crypto")
    assert removed.key == "cryptography"
    assert "cryptography" not in manager
    with pytest.raises(sa.UnknownSpecializedAgent):
        manager.unregister("crypto")


def test_unknown_agent_action_and_bad_parameters(agent_ctx):
    manager = agent_ctx.specialized
    unknown = manager.dispatch("nope", "status")
    assert not unknown["ok"] and unknown["error_type"] == "UnknownSpecializedAgent"
    missing = manager.dispatch("crypto", "no-such-action")
    assert not missing["ok"] and missing["error_type"] == "UnknownAgentAction"
    bad = manager.dispatch("crypto", "analyse", {})
    assert not bad["ok"] and bad["error_type"] == "AgentActionError"
    with pytest.raises(sa.AgentInvocationError):
        manager.dispatch("crypto", "analyse", {}, raise_errors=True)


# ------------------------------------------------------------------ actions
def test_all_agent_status_actions_report_ready(agent_ctx):
    manager = agent_ctx.specialized
    for key in sa.AGENT_KEYS:
        envelope = manager.dispatch(key, "status")
        assert envelope["ok"], (key, envelope["error"])
        assert envelope["approval"] == "not-required"
        assert envelope["name"]


def test_every_agent_performs_a_real_action(agent_ctx, tmp_path):
    manager = agent_ctx.specialized
    calls = [
        ("cryptography", "analyse", {"text": "hello world", "title": "t"}),
        ("cryptography", "classical", {"text": "Khoor Zruog", "cipher": "auto"}),
        ("cryptography", "hash", {"text": "abc"}),
        ("reconnaissance", "dns", {"host": "localhost"}),
        ("reconnaissance", "scope", {"target": "10.10.4.4", "allow": ["10.10.0.0/16"],
                                     "deny": [], "ips": ["10.10.4.4"]}),
        ("vulnerability_assessment", "cvss",
         {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}),
        ("vulnerability_assessment", "advise", {"cwe": "CWE-79"}),
        ("vulnerability_assessment", "analyse",
         {"components": [{"name": "openssl", "version": "1.1.1"}],
          "advisories": [{"cve_id": "CVE-2024-1234", "summary": "x",
                          "products": ["openssl"], "fixed_version": "3.0.0"}]}),
        ("code_intelligence", "analyse", {"path": "zeus/agents.py"}),
        ("network_intelligence", "interfaces", {}),
        ("web_security", "secrets", {"text": "api_key = AKIAIOSFODNN7EXAMPLE"}),
        ("web_security", "openapi",
         {"spec": {"openapi": "3.0.0", "info": {"title": "T", "version": "1"},
                   "paths": {"/x": {"get": {"responses": {"200": {"description": "ok"}}}}}}}),
        ("infrastructure", "processes", {"limit": 5}),
        ("opsec", "leak_check", {}),
        ("opsec", "new_circuit", {}),
        ("qa", "compile", {"root": "."}),
        ("evolution", "state", {}),
        ("evolution", "baseline", {}),
        ("research", "note", {"title": "Findings", "body": "alpha beta #tag"}),
        ("research", "search", {"query": "alpha"}),
        ("documentation", "docs", {}),
        ("documentation", "read", {"path": "README.md"}),
        ("reporting", "collect", {}),
        ("reporting", "render", {"format": "html", "kind": "Technical"}),
        ("intelligence_coordinator", "route", {"task": "scan target ports"}),
    ]
    for key, action, params in calls:
        envelope = manager.dispatch(key, action, params)
        assert envelope["ok"], (key, action, envelope["error"])
        assert envelope["result"] is not None, (key, action)


def test_reporting_generate_writes_a_real_file(agent_ctx, tmp_path):
    out = tmp_path / "reports"
    envelope = agent_ctx.specialized.dispatch(
        "reporting", "generate",
        {"format": "md", "kind": "Technical", "output_dir": str(out)})
    assert envelope["ok"], envelope["error"]
    path = Path(envelope["result"]["path"])
    assert path.is_file() and path.suffix == ".md"
    assert path.stat().st_size > 0


def test_approval_gating_fails_closed_then_runs_when_approved(agent_ctx):
    manager = agent_ctx.specialized
    _Opsec.calls.clear()
    pending = manager.dispatch("web", "live", {"host": "lab.example.test"})
    assert not pending["ok"]
    assert pending["approval"] == "required"
    assert pending["error_type"] == "ApprovalRequiredError"
    assert pending["result"] is None
    with pytest.raises(sa.ApprovalRequiredError):
        manager.dispatch("opsec", "rotate_mac", {}, raise_errors=True)
    approved = manager.dispatch("web", "live", {"host": "lab.example.test"},
                                approved=True)
    assert approved["ok"] and approved["approval"] == "approved"
    assert approved["result"]["certificate"]["ok"] is True
    rotated = manager.dispatch("opsec", "rotate_mac", {}, approved=True)
    assert rotated["ok"] and "rotate_mac" in _Opsec.calls
    identity = manager.dispatch("opsec", "new_identity", {}, approved=True)
    assert identity["ok"] and identity["result"]["lines"]


def test_approval_callback_can_grant_and_history_records_it(agent_ctx):
    manager = agent_ctx.specialized
    seen = []
    manager.approval_callback = lambda key, action, params: (
        seen.append((key, action)) or True)
    envelope = manager.dispatch("opsec", "rotate_mac")
    assert envelope["ok"] and envelope["approval"] == "approved"
    assert seen == [("opsec", "rotate_mac")]
    rows = manager.history(limit=5, agent="opsec")
    assert rows and rows[-1]["agent"] == "opsec"


def test_coordinator_routes_briefs_chains_and_propagates_failure(agent_ctx):
    manager = agent_ctx.specialized
    routed = manager.route("check the cve cvss advisory for openssl")
    assert routed["agent"] == "vulnerability_assessment"
    assert routed["confidence"] > 0

    brief = manager.dispatch("coordinator", "brief")
    assert brief["ok"] and brief["result"]["registry"]["agents"]

    chain = manager.dispatch("coordinator", "chain", {"steps": [
        {"agent": "crypto", "action": "hash", "params": {"text": "abc"}},
        {"agent": "recon", "action": "scope",
         "params": {"target": "10.10.4.4", "allow": ["10.10.0.0/16"],
                    "deny": [], "ips": ["10.10.4.4"]}},
    ]})
    assert chain["ok"], chain["error"]
    assert chain["result"]["ok"] and chain["result"]["completed"] == 2
    assert chain["result"]["steps"][0]["depth"] == 2

    failed = manager.dispatch("coordinator", "chain", {"steps": [
        {"agent": "crypto", "action": "hash", "params": {"text": "abc"}},
        {"agent": "crypto", "action": "analyse", "params": {}},
    ]})
    assert failed["result"]["ok"] is False
    assert failed["result"]["completed"] == 1
    assert len(failed["result"]["steps"]) == 2

    inner_fail = manager.dispatch("coordinator", "dispatch", {
        "agent": "web", "action": "live", "params": {"host": "x"}})
    assert inner_fail["ok"] and inner_fail["result"]["ok"] is False
    assert inner_fail["result"]["approval"] == "required"


def test_nesting_is_bounded(agent_ctx):
    manager = agent_ctx.specialized
    envelope = manager.dispatch("coordinator", "chain",
                                {"steps": [{"agent": "coordinator", "action": "status"}]})
    assert envelope["ok"]
    old = sa.MAX_RECURSION_DEPTH
    try:
        sa.MAX_RECURSION_DEPTH = 0
        limited = manager.dispatch("coordinator", "dispatch", {
            "agent": "crypto", "action": "status"})
        assert not limited["ok"]
        assert "recursion" in limited["error"]
    finally:
        sa.MAX_RECURSION_DEPTH = old


# --------------------------------------------------------------- persistence
def test_database_seeds_and_tracks_the_specialized_registry(workspace):
    db = workspace["db"]
    names = {row["name"] for row in db.agents()}
    assert set(sa.AGENT_KEYS) <= names
    assert {"architect", "backend", "gui", "security", "repair"} <= names
    row = next(item for item in db.agents() if item["name"] == "cryptography")
    assert row["role"] == "Cryptography Agent"


def test_mark_run_persists_status_and_timestamp(agent_ctx):
    manager = agent_ctx.specialized
    envelope = manager.dispatch("crypto", "status")
    assert manager.mark_run(envelope) is True
    row = next(item for item in agent_ctx.db.agents() if item["name"] == "cryptography")
    assert row["status"] == "idle"
    assert row["last_run"]


# --------------------------------------------------------------- API boundary
def test_api_exposes_specialized_agents_and_gating(agent_ctx):
    client = backend.build_backend(agent_ctx)
    listing = client.call("agent.specialized", "list")
    assert len(listing) == 14
    described = client.call("agent.specialized", "describe", agent="crypto")
    assert described["key"] == "cryptography"
    route = client.call("agent.specialized", "route", task="hash this string")
    assert route["agent"] == "cryptography"
    result = client.call("agent.invoke", "invoke", agent="crypto",
                         action="hash", params={"text": "abc"})
    assert result["ok"]
    with pytest.raises(ab.ApiError):
        client.call("agent.invoke", "invoke", agent="web", action="live",
                    params={"host": "lab.example.test"})
    approved = client.call("agent.invoke", "invoke", agent="web", action="live",
                           params={"host": "lab.example.test"}, approved=True)
    assert approved["ok"]
    history = client.call("agent.specialized", "history", limit=10)
    assert history and history[-1]["agent"] == "web_security"
    with pytest.raises(ab.ApiError):
        client.call("agent.specialized", "describe", agent="missing")
    with pytest.raises(ab.ApiError):
        client.call("agent.invoke", "invoke", agent="crypto", action="analyse",
                    params={})
    agent = ab.ApiClient(client._server, "agent:scout")
    assert agent.can("agent.specialized") is True
    assert agent.can("agent.invoke") is False
    assert agent.call("agent.specialized", "route", task="crypto hash")["agent"] == "cryptography"


def test_api_backend_works_with_simple_namespace_ctx(workspace):
    from tests.test_api_backend import _Crypto, _Engine, _Secrets, _Telemetry
    ctx = SimpleNamespace(
        db=workspace["db"], config=workspace["config"],
        approvals=workspace["approvals"], engine=_Engine(),
        telemetry=_Telemetry(), secrets=_Secrets(), crypto=_Crypto(),
        operator=lambda: "richy",
        findings=lambda limit=200: [],
        project=lambda: {"name": "Test"})
    client = backend.build_backend(ctx)
    listing = client.call("agent.specialized", "list")
    assert len(listing) == 14
    out = client.call("agent.invoke", "invoke", agent="crypto", action="analyse",
                      params={"text": "hello"})
    assert out["ok"] and out["result"]["length"] == 5


def test_qa_status_caches_filesystem_checks_until_refresh(monkeypatch):
    manager = sa.build_manager(None)
    calls: list[str] = []
    is_dir = Path.is_dir
    is_file = Path.is_file

    def watched_is_dir(path):
        calls.append("is_dir")
        return is_dir(path)

    def watched_is_file(path):
        calls.append("is_file")
        return is_file(path)

    monkeypatch.setattr(Path, "is_dir", watched_is_dir)
    monkeypatch.setattr(Path, "is_file", watched_is_file)

    first = manager.dispatch("qa", "status")
    assert first["ok"] and first["result"]["package"]
    assert calls == []
    first["result"]["package"] = False
    cached = manager.dispatch("qa", "status")
    assert cached["result"]["package"] is True
    assert calls == []

    refreshed = manager.dispatch("qa", "status", {"refresh": True})
    assert refreshed["ok"]
    assert calls == ["is_dir", "is_file", "is_dir"]


# ------------------------------------------------------------------- speed
def test_dispatch_registry_hot_path_stays_under_two_milliseconds(agent_ctx):
    manager = agent_ctx.specialized
    for key in sa.AGENT_KEYS:
        assert manager.dispatch(key, "status")["ok"]
    manager.route("scan ports and analyse cve")
    manager.status()
    manager.describe("cryptography")
    manager.history(limit=20)

    for _ in range(5):  # extra warm-up on top of the explicit calls above
        for key in sa.AGENT_KEYS:
            assert manager.dispatch(key, "status")["ok"]

    samples: list[float] = []
    samples_by_agent: dict[str, list[float]] = {key: [] for key in sa.AGENT_KEYS}
    for _ in range(40):
        for key in sa.AGENT_KEYS:
            started = time.perf_counter()
            envelope = manager.dispatch(key, "status")
            elapsed = (time.perf_counter() - started) * 1000.0
            samples.append(elapsed)
            samples_by_agent[key].append(elapsed)
            assert envelope["ok"]

    ordered = sorted(samples)
    mean_ms = statistics.mean(samples)
    median_ms = statistics.median(samples)
    p95_ms = ordered[int(0.95 * (len(ordered) - 1))]
    p99_ms = ordered[int(0.99 * (len(ordered) - 1))]
    worst_ms = max(samples)
    print(f"dispatch: mean={mean_ms:.4f} ms median={median_ms:.4f} ms "
          f"p95={p95_ms:.4f} ms p99={p99_ms:.4f} ms "
          f"worst={worst_ms:.4f} ms over {len(samples)} calls")
    slowest = sorted(
        ((elapsed, key) for key, timings in samples_by_agent.items()
         for elapsed in timings), reverse=True)[:5]
    print("dispatch slowest samples:", ", ".join(
        f"{key}={elapsed:.4f} ms" for elapsed, key in slowest))
    for key, timings in samples_by_agent.items():
        ordered_agent = sorted(timings)
        p99_agent = ordered_agent[int(0.99 * (len(ordered_agent) - 1))]
        print(f"  {key}: p99={p99_agent:.4f} ms max={max(timings):.4f} ms")
    # Sub-2 ms is asserted on the central tendency (median and mean). Tail
    # percentiles are reported for every run; on Windows a scheduler preemption
    # can push p95/p99 past 2 ms, so they only guard against a genuine stall.
    assert mean_ms < 2.0
    assert median_ms < 2.0
    assert p95_ms < 5.0
    assert p99_ms < 5.0
    assert worst_ms < 10.0

    for label, call in (
        ("route", lambda: manager.route("hash a sha256 string and scan ports")),
        ("status", manager.status),
        ("resolve", lambda: manager.resolve("crypto")),
        ("history", lambda: manager.history(limit=20)),
        ("describe", lambda: manager.describe("cryptography")),
    ):
        call()
        call()
        timings = []
        for _ in range(100):
            started = time.perf_counter()
            call()
            timings.append((time.perf_counter() - started) * 1000.0)
        ordered = sorted(timings)
        mean = statistics.mean(timings)
        median = statistics.median(timings)
        p95 = ordered[int(0.95 * (len(ordered) - 1))]
        p99 = ordered[int(0.99 * (len(ordered) - 1))]
        print(f"{label}: mean={mean:.4f} ms median={median:.4f} ms "
              f"p95={p95:.4f} ms p99={p99:.4f} ms worst={max(timings):.4f} ms")
        assert mean < 2.0, label
        assert median < 2.0, label
        assert p95 < 5.0, label
        assert p99 < 5.0, label
        assert max(timings) < 10.0, label
