"""External integration adapter: discovery, policy, provider and platform tests.

These tests run against a real offscreen ZEUS context in a temporary data
directory. They never touch the live ~/.local/share/zeus data directory and
never claim OpenComputer has been tested (it is not installed).
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen

import pytest

from zeus_integration import OPENCOMPUTER_TESTED
from zeus_integration.errors import (ApprovalRequired, IntegrationError,
                                     PermissionDenied, PolicyDenied, ScopeDenied)
from zeus_integration.runtime import ZeusRuntime


@pytest.fixture(scope="module")
def runtime(tmp_path_factory):
    base = tmp_path_factory.mktemp("zeus-integration")
    rt = ZeusRuntime(data_dir=base / "data", overrides={
        "tasks": {"max_workers": 4, "reassess_rounds": 1},
        "model": {"timeout_seconds": 2, "reconnect_attempts": 1},
    })
    try:
        yield rt
    finally:
        rt.close()


# ------------------------------------------------------------------ discovery
def test_opencomputer_untested_flag_and_status(runtime):
    assert OPENCOMPUTER_TESTED is False
    status = runtime.status()
    assert status["ok"] is True
    assert status["opencomputer_tested"] is False
    assert status["zeus"]["agents"] == 14
    assert status["zeus"]["agent_actions"] == 90
    assert status["zeus"]["capabilities"] == 27
    assert status["zeus"]["boundary_methods"] == 66
    assert status["zeus"]["orchestration"]["role_count"] == 6
    assert status["integration"]["tools"] >= 213


def test_dynamic_discovery_exposes_all_existing_surfaces(runtime):
    snapshot = runtime.discover()
    assert snapshot["opencomputer_reference"]["opencomputer_tested"] is False
    assert snapshot["agents"]["agent_count"] == 14
    assert snapshot["agents"]["action_count"] == 90
    keys = {agent["key"] for agent in snapshot["agents"]["agents"]}
    for expected in ("cryptography", "reconnaissance", "vulnerability_assessment",
                     "code_intelligence", "network_intelligence", "web_security",
                     "infrastructure", "opsec", "qa", "evolution", "research",
                     "documentation", "reporting", "intelligence_coordinator"):
        assert expected in keys
    # Orchestrator roles and routing are visible.
    roles = {role["id"] for role in snapshot["agents"]["orchestration"]["roles"]}
    assert roles == {"planner", "collector", "analyst", "verifier", "reporter", "operator"}
    assert snapshot["agents"]["orchestration"]["routing"]
    # Every required domain is represented. Blockchain / smart-contract support
    # exists now (the Cantina research platform) and is discovered dynamically.
    domains = {item["category"]: item for item in snapshot["capability_domains"]}
    for domain in ("cryptography_math", "reconnaissance_analysis",
                   "security_network_web", "automation_orchestration",
                   "reporting_evidence", "desktop_control",
                   "intelligence_evolution", "platform_core"):
        assert domains[domain]["available"] is True
        assert domains[domain]["tool_count"] > 0
    assert domains["blockchain_smart_contract"]["available"] is True
    assert domains["blockchain_smart_contract"]["tool_count"] > 0
    assert snapshot["blockchain_smart_contract"]["available"] is True
    assert snapshot["modules"]["count"] > 0
    assert snapshot["modules"]["workspace_count"] >= 21
    assert snapshot["boundary"]["capabilities"] == 27
    assert snapshot["boundary"]["methods"] == 66


def test_tool_registry_covers_boundary_agents_and_natives(runtime):
    tools = runtime.registry.list_tools()
    by_kind: dict[str, list[dict]] = {}
    for tool in tools:
        by_kind.setdefault(tool["kind"], []).append(tool)
    assert len(by_kind["boundary"]) == 66
    assert len(by_kind["agent"]) == 90
    assert len(by_kind["native"]) >= 57
    categories = {cat for tool in tools for cat in tool["categories"]}
    assert {"cryptography_math", "reconnaissance_analysis", "web_security",
            "automation_orchestration", "reporting_evidence",
            "intelligence_evolution", "platform_core"} <= categories
    described = runtime.registry.describe_tool("agent.cryptography.analyse")
    assert described and described["kind"] == "agent"
    assert runtime.registry.describe_tool("no.such.tool") is None


def test_dynamic_discovery_query_ranks_relevant_tools(runtime):
    snapshot = runtime.discover(query="cryptography hash analysis")
    names = [item["name"] for item in snapshot["matches"]]
    assert any(name.startswith("agent.cryptography.") or name.startswith("crypto.")
               for name in names[:10])


def test_dynamic_custom_agent_is_discovered_without_restart(runtime):
    from zeus.specialized_agents import (SpecializedAgentDefinition,
                                         _HANDLER_BUILDERS)
    key = "integration_dynamic_agent"
    if key not in _HANDLER_BUILDERS:
        def builders(ctx, manager):
            def status(params):
                return {"ok": True, "agent": key}
            def echo(params):
                return {"echo": params.get("text", "")}
            return {"status": status, "echo": echo}
        _HANDLER_BUILDERS[key] = builders
    definition = SpecializedAgentDefinition(
        key=key, name="Integration Dynamic Agent", purpose="dynamic test",
        actions=("status", "echo"))
    manager = runtime.ctx.specialized
    try:
        manager.resolve(key)
    except Exception:
        manager.register(definition)
    try:
        tools = runtime.registry.list_tools()
        names = {tool["name"] for tool in tools}
        assert f"agent.{key}.status" in names
        assert f"agent.{key}.echo" in names
        assert runtime.call_tool(f"agent.{key}.echo", {"params": {"text": "hi"}}) == {"echo": "hi"}
        snapshot = runtime.discover()
        assert key in {agent["key"] for agent in snapshot["agents"]["agents"]}
        # Routing and describe see it through the live manager.
        described = runtime.call_tool("zeus.agents.describe", {"agent": key})
        assert described["key"] == key
        planned = runtime.registry.describe_tool(f"agent.{key}.echo")
        assert planned and planned["metadata"]["agent"] == key
    finally:
        try:
            manager.unregister(key)
        except Exception:
            pass
    # After removal it disappears from refresh-by-default listings again.
    assert f"agent.{key}.echo" not in {t["name"] for t in runtime.registry.list_tools()}


# ------------------------------------------------------------------- policy
def test_boundary_call_allows_operator_and_audits(runtime):
    result = runtime.call_boundary("system.status", "sample", {})
    assert isinstance(result, dict)
    tool_result = runtime.call_tool("system.status.sample", {})
    assert isinstance(tool_result, dict)
    verified = runtime.call_tool("zeus.audit.verify", {})
    assert verified["ok"] is True


def test_gated_boundary_capability_uses_policy_without_prompt(runtime):
    # Campaign creation is requires_human; the integration policy authorizes
    # an in-scope target and the operation runs without a second prompt.
    runtime.call_tool("zeus.projects.scope.set",
                      {"allow": ["127.0.0.1"], "deny": ["127.0.0.2"]})
    try:
        campaign = runtime.call_boundary(
            "campaign.intents", "create",
            {"goal": "integration test", "target": "127.0.0.1"})
        assert isinstance(campaign, dict)
    finally:
        runtime.call_tool("zeus.projects.scope.set",
                          {"allow": [], "deny": []})


def test_gated_boundary_self_approval_cannot_be_forged(runtime):
    runtime.config.update({"policy": {"denied_agent_actions": ["web_security.live"]}})
    try:
        with pytest.raises(ApprovalRequired):
            runtime.call_boundary(
                "agent.invoke", "invoke",
                {"agent": "web_security", "action": "live",
                 "params": {"url": "https://lab.example.test"}, "approved": True})
    finally:
        runtime.config.update({"policy": {"denied_agent_actions": []}})


def test_denied_boundary_capability_and_observer_limits(runtime):
    observer = "target"  # use observer role directly through call_tool
    with pytest.raises(PermissionDenied):
        runtime.call_tool("zeus.task.submit",
                          {"goal": "x", "steps": [{"tool": "zeus.status"}]},
                          role="observer")
    with pytest.raises(PermissionDenied):
        runtime.call_agent("cryptography", "status", {}, role="observer")
    # Observer may read read-only native tools.
    ok = runtime.call_tool("zeus.status", {}, role="observer")
    assert ok["ok"] is True
    # Observer through the boundary is limited to the observer role grants.
    with pytest.raises(PermissionDenied):
        runtime.call_boundary("crypto.analyse", "run", {"text": "6869"},
                              role="observer")
    assert observer


def test_scope_fail_closed_blocks_unlisted_and_denylisted_targets(runtime):
    runtime.call_tool("zeus.projects.scope.set",
                      {"allow": ["127.0.0.1"], "deny": ["127.0.0.2"]})
    try:
        with pytest.raises(ScopeDenied):
            runtime.call_tool("agent.reconnaissance.ports",
                              {"host": "192.0.2.1", "ports": [80], "timeout": 0.05})
        with pytest.raises(ScopeDenied):
            runtime.call_tool("engine.scan.run", {"target": "127.0.0.2",
                                                  "timeout": 0.05})
        # Preview-only scope check works for any target without touching it.
        preview = runtime.call_tool("agent.reconnaissance.scope",
                                    {"target": "127.0.0.2"})
        assert preview["permitted"] is False
        assert "denylist" in preview["reason"]
        # An in-scope agent call runs.
        ports = runtime.call_tool(
            "agent.reconnaissance.ports",
            {"host": "127.0.0.1", "ports": [1], "timeout": 0.05})
        assert ports["host"] == "127.0.0.1"
    finally:
        runtime.call_tool("zeus.projects.scope.set", {"allow": [], "deny": []})
    with pytest.raises(ScopeDenied):
        runtime.call_tool("agent.reconnaissance.ports",
                          {"host": "127.0.0.1", "ports": [80], "timeout": 0.05})


def test_scope_guard_does_not_block_outside_scope_agent_calls(runtime):
    runtime.call_tool("zeus.projects.scope.set", {"allow": [], "deny": []})
    started = time.monotonic()
    with pytest.raises(ScopeDenied):
        runtime.call_agent("reconnaissance", "ports",
                           {"host": "192.0.2.1", "ports": [80], "timeout": 0.05})
    assert time.monotonic() - started < 5.0


def test_policy_denies_gating_review_and_secrets_reveal(runtime):
    with pytest.raises(ApprovalRequired):
        runtime.call_boundary("gating.review", "decide",
                              {"approval_id": "nope", "decision": "APPROVE"})
    with pytest.raises((PolicyDenied, PermissionDenied)):
        runtime.call_boundary("gating.review", "decide",
                              {"approval_id": "nope", "decision": "APPROVE"},
                              actor="agent:untrusted")
    # secrets.reveal is not even an exposed capability; catalogue names only.
    catalogue = runtime.call_tool("zeus.capabilities.list", {})
    names = {entry["capability"] for entry in catalogue["entries"]}
    assert "gating.review" in names
    assert "secrets.reveal" not in names
    from zeus_integration.errors import NotFound
    with pytest.raises(NotFound):
        runtime.call_boundary("secrets.reveal", "reveal", {"name": "x"})


def test_policy_pattern_deny_and_native_deny(runtime):
    runtime.config.update({"policy": {
        "denied_agent_actions": ["cryptography.hash"],
        "denied_native_tools": ["zeus.payloads.render"],
    }})
    try:
        with pytest.raises(PolicyDenied):
            runtime.call_tool("agent.cryptography.hash", {"text": "hi"})
        with pytest.raises(PolicyDenied):
            runtime.call_tool("zeus.payloads.render", {"lhost": "127.0.0.1",
                                                       "lport": 4444})
        # Non-denied actions still work.
        assert runtime.call_tool("agent.cryptography.status", {})["crypto_lab"] is True
    finally:
        runtime.config.update({"policy": {
            "denied_agent_actions": [], "denied_native_tools": []}})


def test_desktop_command_honours_denylist_and_metacharacters(runtime):
    ctx = runtime.ctx
    previous = ctx.config.get("security.desktop_control", False)
    ctx.config.set("security.desktop_control", True, save=False)
    echo = "echo" if sys.platform == "win32" else "/bin/echo"
    try:
        result = runtime.call_tool("desktop.command.run",
                                   {"command": f"{echo} integration-ok"})
        assert result["exit"] == 0
        assert "integration-ok" in result["stdout"]
        for command in ("rm -rf /", "shutdown -h now", f"{echo} hi; id",
                        f"{echo} hi && id", f"{echo} $(id)"):
            with pytest.raises((PolicyDenied, ApprovalRequired)):
                runtime.call_tool("desktop.command.run", {"command": command})
    finally:
        ctx.config.set("security.desktop_control", previous, save=False)


def test_desktop_command_denied_when_desktop_control_disabled(runtime):
    ctx = runtime.ctx
    previous = ctx.config.get("security.desktop_control", False)
    ctx.config.set("security.desktop_control", False, save=False)
    try:
        with pytest.raises(IntegrationError):
            runtime.call_tool("desktop.command.run",
                              {"command": "/bin/echo should-not-run"})
    finally:
        ctx.config.set("security.desktop_control", previous, save=False)


def test_secrets_catalogue_returns_no_values(runtime):
    catalogue = runtime.call_tool("secrets.catalogue.list", {})
    text = json.dumps(catalogue)
    # Catalogue entries expose names and masks only.
    for item in catalogue if isinstance(catalogue, list) else catalogue.get("secrets", []):
        if isinstance(item, dict):
            assert "value" not in item or item.get("value") in (None, "", "***")


def test_agent_dispatch_and_error_mapping(runtime):
    hash_result = runtime.call_tool("agent.cryptography.hash",
                                    {"text": "68656c6c6f"})
    assert "hashes" in hash_result
    with pytest.raises(IntegrationError):
        runtime.call_tool("agent.cryptography.analyse", {})
    with pytest.raises(IntegrationError):
        runtime.call_tool("agent.no_such_agent.status", {})


def test_orchestration_metadata_and_routing(runtime):
    described = runtime.call_tool("zeus.orchestration.describe", {})
    assert described["available"] is True
    assert len(described["roles"]) == 6
    routed = runtime.call_tool("zeus.orchestration.route",
                               {"task_kind": "analyse"})
    assert routed["role"]
    agent_route = runtime.call_tool("zeus.agents.route",
                                    {"task": "analyse a classical cipher"})
    assert agent_route["agent"] == "cryptography"


def test_modules_and_workspaces_tools(runtime):
    listed = runtime.call_tool("zeus.modules.list", {"category": "cryptography"})
    assert listed["count"] >= 1
    described = runtime.call_tool("zeus.modules.describe",
                                  {"query": "crypto_engine"})
    assert described["path"].endswith("crypto_engine.py")
    workspaces = runtime.call_tool("zeus.workspaces.list", {})
    assert workspaces["count"] >= 21


def test_killchain_graph_and_dual_graph_tools(runtime):
    graph = runtime.call_tool("zeus.killchain.graph", {})
    assert "nodes" in graph and "edges" in graph
    node = runtime.call_tool("zeus.killchain.node.add", {
        "node_type": "GOAL", "title": "integration-host",
        "description": "test node"})
    assert node.get("id")
    graph2 = runtime.call_tool("zeus.killchain.graph", {})
    assert any(item.get("id") == node.get("id") for item in graph2.get("nodes", []))
    exported = runtime.call_tool("zeus.killchain.export", {"format": "dot"})
    assert exported["format"] == "dot"
    coverage = runtime.call_tool("zeus.graph.coverage", {})
    assert isinstance(coverage, dict)
    integrity = runtime.call_tool("zeus.graph.integrity", {})
    assert isinstance(integrity, dict)


def test_payload_manifest_renders_existing_engine(runtime):
    manifest = runtime.call_tool("zeus.payloads.manifest",
                                 {"lhost": "127.0.0.1", "lport": 4444})
    assert manifest["manifest"] is not None
    rendered = runtime.call_tool("zeus.payloads.render",
                                 {"lhost": "127.0.0.1", "lport": 4444})
    assert rendered["payloads"] is not None


# --------------------------------------------------------------- providers
class _MockLLMHandler(BaseHTTPRequestHandler):
    requests_seen: list[dict] = []
    require_auth: str = ""
    fail_first: int = 0
    mode = "openai"

    def log_message(self, fmt, *args):
        return

    def _send(self, status, payload):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0].rstrip("/")
        if path == "/api/tags":
            if self.require_auth and self.headers.get("Authorization") != self.require_auth:
                self._send(401, {"error": "unauthorized"})
                return
            type(self).requests_seen.append({"path": self.path,
                                             "headers": dict(self.headers)})
            self._send(200, {"models": [{"name": "ollama-test:latest"}]})
            return
        if path.endswith("/v1/models"):
            if self.require_auth and self.headers.get("Authorization") != self.require_auth:
                self._send(401, {"error": "unauthorized"})
                return
            type(self).requests_seen.append({"path": self.path,
                                             "headers": dict(self.headers)})
            self._send(200, {"data": [
                {"id": "test-model", "object": "model",
                 "context_length": 8192, "capabilities": {"tools": True, "vision": True}},
            ]})
            return
        self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        if type(self).fail_first > 0:
            type(self).fail_first -= 1
            self._send(503, {"error": "temporarily unavailable"})
            return
        if self.require_auth and self.headers.get("Authorization") != self.require_auth:
            self._send(401, {"error": "unauthorized"})
            return
        type(self).requests_seen.append({
            "path": self.path, "headers": dict(self.headers), "body": body})
        if self.path.rstrip("/") == "/api/chat":
            self._send(200, {"model": body.get("model", "ollama-test"),
                             "message": {"role": "assistant",
                                         "content": "ollama-ok"},
                             "done": True})
            return
        message = {"role": "assistant", "content": "mock-ok"}
        if body.get("tools"):
            message = {"role": "assistant", "content": None,
                       "tool_calls": [{
                           "id": "call_1", "type": "function",
                           "function": {"name": body["tools"][0]["function"]["name"],
                                        "arguments": "{}"}}]}
        self._send(200, {
            "id": "chatcmpl-test", "object": "chat.completion", "model": body.get("model"),
            "choices": [{"index": 0, "message": message,
                         "finish_reason": "tool_calls" if message.get("tool_calls") else "stop"}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
        })


@pytest.fixture()
def mock_llm():
    _MockLLMHandler.requests_seen = []
    _MockLLMHandler.require_auth = ""
    _MockLLMHandler.fail_first = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockLLMHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        yield base
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _add_provider(runtime, name, base_url, **extra):
    profiles = dict(runtime.config.get("providers", {}))
    profiles[name] = {"type": "openai_compatible", "base_url": base_url + "/v1",
                      "enabled": True, **extra}
    runtime.config.update({"providers": profiles})


def test_provider_discovery_switching_and_gateway(runtime, mock_llm):
    _add_provider(runtime, "mock-a", mock_llm)
    _add_provider(runtime, "mock-b", mock_llm, type="ollama")
    profiles = dict(runtime.config.get("providers", {}))
    profiles["mock-b"]["base_url"] = mock_llm  # Ollama paths live at the root
    runtime.config.update({"providers": profiles})
    try:
        discovered = runtime.call_tool("zeus.providers.discover", {})
        assert discovered["discovered"]["mock-a"]["ok"] is True
        models = discovered["discovered"]["mock-a"]["models"]
        assert models and models[0]["id"] == "test-model"
        capability = models[0]["capabilities"]
        assert capability["tools"] is True and capability["vision"] is True
        assert capability["context_length"] == 8192
        assert capability["capability_source"]
        selected = runtime.call_tool("zeus.providers.select", {
            "provider": "mock-a", "model": "test-model"})
        assert selected["selection"]["provider"] == "mock-a"
        chat = runtime.call_tool("zeus.models.chat", {
            "messages": [{"role": "user", "content": "hi"}]})
        assert chat["content"] == "mock-ok"
        # Provider independence: switch to a second provider at runtime.
        runtime.call_tool("zeus.providers.select", {"provider": "mock-b"})
        ollama_list = runtime.call_tool("zeus.models.list", {"provider": "mock-b"})
        assert ollama_list["models"][0]["id"] == "ollama-test:latest"
        ollama_chat = runtime.call_tool("zeus.models.chat", {
            "messages": [{"role": "user", "content": "hi"}]})
        assert ollama_chat["content"] == "ollama-ok"
        # OpenAI-compatible gateway for future OpenComputer.
        gateway_models = runtime.providers.openai_models(ctx=runtime.ctx)
        assert any(item["id"].endswith("test-model") for item in gateway_models["data"])
        gateway = runtime.providers.openai_gateway_chat({
            "model": "test-model",
            "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"type": "function",
                       "function": {"name": "zeus_status",
                                    "parameters": {"type": "object",
                                                   "properties": {}}}}],
        }, ctx=runtime.ctx)
        assert gateway["object"] == "chat.completion"
        message = gateway["choices"][0]["message"]
        assert message.get("tool_calls")
        assert message["tool_calls"][0]["function"]["name"] == "zeus_status"
        # No provider secret was persisted in the integration config.
        config_text = (runtime.integration_dir / "config.json").read_text()
        assert "SECRET" not in config_text
    finally:
        profiles = dict(runtime.config.get("providers", {}))
        profiles.pop("mock-a", None)
        profiles.pop("mock-b", None)
        runtime.config.update({"providers": profiles})


def test_provider_auth_session_and_reconnect(runtime, mock_llm, tmp_path):
    _MockLLMHandler.require_auth = "Bearer s3cr3t-provider-token"
    cookie = tmp_path / "cookies.txt"
    cookie.write_text("# Netscape HTTP Cookie File\n127.0.0.1\tFALSE\t/\tFALSE\t0\tsession\tabc123\n")
    _add_provider(runtime, "authed", mock_llm, api_key="s3cr3t-provider-token",
                  cookie_file=str(cookie))
    try:
        discovered = runtime.call_tool("zeus.providers.discover",
                                       {"provider": "authed"})
        assert discovered["discovered"]["authed"]["ok"] is True
        listing = runtime.call_tool("zeus.providers.list", {})
        authed = next(item for item in listing["providers"] if item["name"] == "authed")
        assert authed["auth_configured"] is True
        assert authed["session_configured"] is True
        # No secret values leak through provider listings/status.
        text = json.dumps(listing)
        assert "s3cr3t-provider-token" not in text
        assert "abc123" not in text
        runtime.call_tool("zeus.providers.select", {"provider": "authed"})
        chat = runtime.call_tool("zeus.models.chat", {
            "messages": [{"role": "user", "content": "hi"}]})
        assert chat["content"] == "mock-ok"
        seen = _MockLLMHandler.requests_seen[-1]
        assert seen["headers"].get("Authorization") == "Bearer s3cr3t-provider-token"
        assert "session=abc123" in seen["headers"].get("Cookie", "")
        # Reconnect retries after a transient failure and recovers.
        _MockLLMHandler.fail_first = 1
        reconnected = runtime.providers.reconnect("authed", ctx=runtime.ctx)
        assert reconnected["reconnected"]["authed"]["ok"] is True
        assert reconnected["reconnected"]["authed"].get("attempt", 0) >= 1
    finally:
        _MockLLMHandler.require_auth = ""
        _MockLLMHandler.fail_first = 0
        profiles = dict(runtime.config.get("providers", {}))
        profiles.pop("authed", None)
        runtime.config.update({"providers": profiles})


def test_provider_session_file_reuse_and_custom_adapter(runtime, mock_llm, tmp_path):
    session = tmp_path / "session.json"
    session.write_text(json.dumps({"headers": {"X-Session": "existing-session"},
                                   "cookies": {"sid": "cookieval"}}))
    _add_provider(runtime, "sessioned", mock_llm, session_file=str(session))
    try:
        result = runtime.call_tool("zeus.providers.discover",
                                   {"provider": "sessioned"})
        assert result["discovered"]["sessioned"]["ok"] is True
        seen = _MockLLMHandler.requests_seen[-1]
        assert seen["headers"].get("X-Session") == "existing-session"
        assert "sid=cookieval" in seen["headers"].get("Cookie", "")
    finally:
        profiles = dict(runtime.config.get("providers", {}))
        profiles.pop("sessioned", None)
        runtime.config.update({"providers": profiles})
    # A future provider protocol can be registered without touching ZEUS.
    from zeus_integration.providers import (ADAPTERS, ProviderAdapter,
                                            register_provider_adapter)

    class FutureAdapter(ProviderAdapter):
        type_name = "future-test"

        def discover(self, *, timeout=8.0, ctx=None):
            return [{"id": "future-model", "capabilities": {"chat": True}}]

        def chat(self, *, model, messages, **kwargs):
            return {"content": "future-ok", "model": model,
                    "tool_calls": [], "raw": {}}

    register_provider_adapter("future-test", FutureAdapter)
    try:
        profiles = dict(runtime.config.get("providers", {}))
        profiles["future"] = {"type": "future-test", "base_url": "http://127.0.0.1:9/v1"}
        runtime.config.update({"providers": profiles})
        discovered = runtime.call_tool("zeus.providers.discover", {"provider": "future"})
        assert discovered["discovered"]["future"]["ok"] is True
        chat = runtime.providers.chat(
            messages=[{"role": "user", "content": "hi"}], provider="future",
            ctx=runtime.ctx)
        assert chat["content"] == "future-ok"
    finally:
        profiles = dict(runtime.config.get("providers", {}))
        profiles.pop("future", None)
        runtime.config.update({"providers": profiles})
        ADAPTERS.pop("future-test", None)


def test_provider_config_updates_back_up_previous_config(runtime):
    backup_dir = runtime.integration_dir / "backups"
    before = len(list(backup_dir.glob("config_*.json")))
    runtime.config.update({"model": {"timeout_seconds": 3}})
    after = len(list(backup_dir.glob("config_*.json")))
    assert after > before
    assert runtime.config.get("model.timeout_seconds") == 3
    runtime.config.update({"model": {"timeout_seconds": 1}})
    # Integration config is owner-only (POSIX mode bits; Windows has no such bit).
    if sys.platform != "win32":
        assert (runtime.integration_dir / "config.json").stat().st_mode & 0o077 == 0


def test_providers_status_unknown_provider_is_error(runtime):
    from zeus_integration.errors import NotFound
    with pytest.raises(NotFound):
        runtime.providers.profile("definitely-missing-profile")


def test_existing_zeus_selftest_passes(runtime):
    result = runtime.call_tool("agent.qa.selftest", {})
    assert result["ok"] is True
    assert "passed" in result["summary"]
