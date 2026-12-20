"""Integration adapter: multi-tool tasks, HTTP API and MCP stdio tests."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from zeus_integration.errors import ScopeDenied
from zeus_integration.http_api import IntegrationHttpServer
from zeus_integration.mcp_server import MCPServer
from zeus_integration.runtime import ZeusRuntime

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def runtime(tmp_path_factory):
    base = tmp_path_factory.mktemp("zeus-integration-tasks")
    rt = ZeusRuntime(data_dir=base / "data", overrides={
        "tasks": {"max_workers": 4, "reassess_rounds": 1},
        "model": {"timeout_seconds": 2, "reconnect_attempts": 1},
    })
    try:
        yield rt
    finally:
        rt.close()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# ------------------------------------------------------------------- tasks
def test_planner_identifies_relevant_tools_and_dependencies(runtime):
    plan = runtime.call_tool("zeus.task.plan", {
        "goal": "analyse ciphertext, report findings and verify scope",
        "context": {"text": "68656c6c6f", "target": "127.0.0.1"},
    })
    assert plan["goal"]
    assert plan["steps"], "planner should identify relevant tools"
    names = [step["tool"] for step in plan["steps"]]
    assert any("cryptography" in name or name.startswith("crypto.") for name in names)
    # Reporting steps, if planned, depend on earlier analysis.
    ids = {step["id"] for step in plan["steps"]}
    for step in plan["steps"]:
        for dep in step["depends_on"]:
            assert dep in ids
    assert plan["recommended_tools"]
    assert "categories_covered" in plan


def test_planner_skips_agent_actions_without_required_parameters(runtime):
    """Agent actions whose required params are not supplied must be skipped, not
    scheduled to fail and abort dependent steps. A goal-driven orchestrate run
    with only host/text context must therefore complete."""
    goal = "scan ports on 127.0.0.1, analyse ciphertext 68656c6c6f, and report findings"
    context = {"target": "127.0.0.1", "host": "127.0.0.1",
               "text": "68656c6c6f", "ports": [1], "timeout": 0.05}
    plan = runtime.call_tool("zeus.task.plan", {"goal": goal, "context": context})
    planned = [step["tool"] for step in plan["steps"]]
    skipped = {item["tool"]: item["reason"] for item in plan.get("skipped_tools", [])}
    for name in ("agent.code_intelligence.analyse", "agent.network_intelligence.probe",
                 "agent.vulnerability_assessment.advise", "agent.vulnerability_assessment.cvss"):
        assert name not in planned, name
        assert name in skipped and "requires parameters not supplied" in skipped[name]
    runtime.call_tool("zeus.projects.scope.set", {"allow": ["127.0.0.1"], "deny": []})
    try:
        submitted = runtime.call_tool("zeus.orchestrate", {
            "goal": goal, "context": context, "wait": True, "wait_timeout": 90})
        assert submitted["status"] == "completed", submitted
        result = runtime.call_tool("zeus.task.result", {"task_id": submitted["id"]})
        statuses = {step["status"] for step in result["task"]["steps"]}
        assert statuses == {"completed"}
    finally:
        runtime.call_tool("zeus.projects.scope.set", {"allow": [], "deny": []})


def test_task_runs_dependencies_templates_dedup_and_structured_results(runtime):
    runtime.call_tool("zeus.projects.scope.set",
                      {"allow": ["127.0.0.1"], "deny": ["127.0.0.2"]})
    try:
        steps = [
            {"id": "scope", "tool": "agent.reconnaissance.scope",
             "args": {"target": "127.0.0.1"}},
            {"id": "crypto_a", "tool": "agent.cryptography.analyse",
             "args": {"text": "68656c6c6f", "title": "smoke"}},
            {"id": "crypto_b", "tool": "agent.cryptography.analyse",
             "args": {"text": "68656c6c6f", "title": "smoke"}},
            {"id": "ports", "tool": "agent.reconnaissance.ports",
             "args": {"host": "127.0.0.1", "ports": [1], "timeout": 0.05},
             "depends_on": ["scope"], "save_as": "port_scan"},
            {"id": "docs", "tool": "agent.documentation.status", "args": {}},
            {"id": "logs", "tool": "zeus.task.logs", "args": {"task_id": "x"},
             "when": "false"},
        ]
        submitted = runtime.call_tool("zeus.task.submit", {
            "goal": "multi tool smoke", "steps": steps,
            "wait": True, "wait_timeout": 30})
        task_id = submitted["id"]
        assert submitted["status"] == "completed"
        result = runtime.call_tool("zeus.task.result", {"task_id": task_id})
        by_id = {step["id"]: step for step in result["task"]["steps"]}
        assert by_id["scope"]["status"] == "completed"
        assert by_id["ports"]["status"] == "completed"
        assert by_id["ports"]["result"]["host"] == "127.0.0.1"
        assert by_id["crypto_b"]["status"] == "completed"
        assert by_id["crypto_b"].get("deduplicated") is True
        assert by_id["crypto_b"].get("reused_from") == "crypto_a"
        assert by_id["logs"]["status"] == "skipped"
        assert "port_scan" in result["task"]["context"]
        report = result["result"]
        assert report["summary"]["steps"] == 6
        assert report["summary"]["deduplicated"] == 1
        assert report["findings"]
        assert any(finding["category"] == "scope" for finding in report["findings"])
        # Structured result is JSON serializable.
        json.dumps(report)
        # Logs are persisted and readable incrementally.
        logs = runtime.call_tool("zeus.task.logs",
                                 {"task_id": task_id, "limit": 200})
        assert logs["count"] >= 5
        last_id = logs["logs"][-1]["id"]
        tail = runtime.call_tool("zeus.task.logs",
                                 {"task_id": task_id, "since_id": last_id})
        assert tail["count"] == 0
        # Reports in all formats, including on-disk files.
        for fmt in ("json", "markdown", "html"):
            rep = runtime.call_tool("zeus.task.report",
                                    {"task_id": task_id, "format": fmt})
            assert rep["task_id"] == task_id and rep["format"] == fmt
            assert rep["content"]
            assert Path(rep["path"]).is_file()
        tasks = runtime.call_tool("zeus.task.list", {"limit": 10})
        assert any(item["id"] == task_id for item in tasks["tasks"])
        calls = runtime.call_tool("zeus.tool_calls.recent", {"limit": 50})
        assert len(calls["calls"]) >= 3
    finally:
        runtime.call_tool("zeus.projects.scope.set", {"allow": [], "deny": []})


def test_task_dependency_order_and_failure_propagation(runtime):
    steps = [
        {"id": "a", "tool": "agent.documentation.status", "args": {}},
        {"id": "b", "tool": "agent.research.stats", "args": {},
         "depends_on": ["a"]},
        {"id": "c", "tool": "agent.network_intelligence.status", "args": {},
         "depends_on": ["b"]},
        {"id": "bad", "tool": "agent.cryptography.analyse", "args": {}},
        {"id": "after_bad", "tool": "agent.documentation.status", "args": {},
         "depends_on": ["bad"]},
    ]
    submitted = runtime.call_tool("zeus.task.submit", {
        "goal": "dependency smoke", "steps": steps,
        "options": {"continue_on_error": True},
        "wait": True, "wait_timeout": 30})
    result = runtime.call_tool("zeus.task.result", {"task_id": submitted["id"]})
    by_id = {step["id"]: step for step in result["task"]["steps"]}
    assert by_id["bad"]["status"] == "failed"
    assert by_id["after_bad"]["status"] == "skipped"
    assert by_id["c"]["status"] == "completed"
    assert submitted["status"] == "completed_with_errors"


def test_task_validation_rejects_cycles_unknown_tools_and_limits(runtime):
    from zeus_integration.errors import BadRequest
    with pytest.raises(BadRequest):
        runtime.call_tool("zeus.task.submit", {
            "goal": "cycle", "steps": [
                {"id": "a", "tool": "zeus.status", "depends_on": ["b"]},
                {"id": "b", "tool": "zeus.status", "depends_on": ["a"]},
            ]})
    with pytest.raises(BadRequest):
        runtime.call_tool("zeus.task.submit", {
            "goal": "unknown", "steps": [{"id": "a", "tool": "no.such.tool"}]})
    with pytest.raises(BadRequest):
        runtime.call_tool("zeus.task.submit", {"goal": "empty", "steps": []})


def test_task_cancel_running_task_and_monitor_progress(runtime):
    # Two slow steps: a local connect to a non-routable in-scope host and a
    # long-running wait step. Scope must allow the target before networking.
    runtime.call_tool("zeus.projects.scope.set",
                      {"allow": ["127.0.0.1"], "deny": []})
    try:
        steps = [
            {"id": "one", "tool": "agent.reconnaissance.ports",
             "args": {"host": "127.0.0.1", "ports": list(range(1, 200)),
                      "timeout": 2.0}},
            {"id": "two", "tool": "agent.reconnaissance.ports",
             "args": {"host": "127.0.0.1", "ports": list(range(200, 400)),
                      "timeout": 2.0},
             "depends_on": ["one"]},
        ]
        submitted = runtime.call_tool("zeus.task.submit", {
            "goal": "cancel smoke", "steps": steps})
        task_id = submitted["id"]
        assert submitted["status"] in ("queued", "running")
        progress = runtime.call_tool("zeus.task.status", {"task_id": task_id})
        assert "progress" in progress
        cancelled = runtime.call_tool("zeus.task.cancel",
                                      {"task_id": task_id, "reason": "test cancel"})
        assert cancelled["id"] == task_id
        # Wait for the final state to settle.
        deadline = time.monotonic() + 10
        final = cancelled
        while time.monotonic() < deadline:
            final = runtime.call_tool("zeus.task.status", {"task_id": task_id})
            if final["status"] in ("cancelled", "completed", "failed"):
                break
            time.sleep(0.05)
        assert final["status"] == "cancelled"
        logs = runtime.call_tool("zeus.task.logs", {"task_id": task_id})
        assert any("cancel" in str(item.get("message", "")).lower()
                   for item in logs["logs"])
    finally:
        runtime.call_tool("zeus.projects.scope.set", {"allow": [], "deny": []})


def test_conflicts_are_detected_verified_and_reassessed(runtime):
    steps = [
        {"id": "s1", "tool": "agent.reconnaissance.scope",
         "args": {"target": "127.0.0.1", "allow": ["127.0.0.1"]}},
        {"id": "s2", "tool": "agent.reconnaissance.scope",
         "args": {"target": "127.0.0.1", "allow": ["10.0.0.0/8"]}},
    ]
    submitted = runtime.call_tool("zeus.task.submit", {
        "goal": "conflict smoke", "steps": steps,
        "wait": True, "wait_timeout": 30,
        "options": {"verification_rules": [{
            "name": "scope-recheck", "when_category": ["scope"],
            "tool": "agent.reconnaissance.scope",
            "args": {"target": "${conflict.target}"}}]}})
    task_id = submitted["id"]
    result = runtime.call_tool("zeus.task.result", {"task_id": task_id})
    report = result["result"]
    assert report["summary"]["conflicts"] == 1
    conflict = report["conflicts"][0]
    assert conflict["resolution"] == "verification_completed"
    assert conflict["verification"]
    assert conflict["verification"][0]["ok"] is True
    assert len(conflict["claims"]) == 2
    # A second reassessment can attach follow-up steps and runs them.
    reassessed = runtime.call_tool("zeus.task.reassess", {
        "task_id": task_id,
        "extra_steps": [{"id": "followup", "tool": "agent.documentation.status",
                         "args": {}}],
    })
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        status = runtime.call_tool("zeus.task.status", {"task_id": task_id})
        if status["status"] in ("completed", "completed_with_errors", "failed"):
            break
        time.sleep(0.05)
    result2 = runtime.call_tool("zeus.task.result", {"task_id": task_id})
    by_id = {step["id"]: step for step in result2["task"]["steps"]}
    assert by_id["followup"]["status"] == "completed"
    assert reassessed["id"] == task_id


def test_auto_plan_orchestrate_error_when_no_arguments(runtime):
    # auto-plan with no target/context should not execute anything dangerous;
    # it either plans harmless metadata tools or reports missing arguments.
    plan = runtime.call_tool("zeus.task.plan", {"goal": "report"})
    assert "steps" in plan and "skipped_tools" in plan


# ------------------------------------------------------------------- HTTP
@pytest.fixture(scope="module")
def http_server(runtime):
    port = _free_port()
    server = IntegrationHttpServer(runtime, host="127.0.0.1", port=port)
    server.start_background()
    yield server
    server.shutdown()


def _http(server, method, path, token="", body=None):
    url = server.base_url + path
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(request, timeout=30) as response:
            raw = response.read().decode("utf-8")
            return response.status, json.loads(raw) if raw else None
    except HTTPError as exc:
        raw = exc.read().decode("utf-8")
        return exc.code, json.loads(raw) if raw else None


def _token(runtime, role="operator") -> str:
    return (runtime.integration_dir / f"{role}-token.txt").read_text().strip()


def test_http_health_is_unauthenticated_and_everything_else_requires_token(http_server, runtime):
    status, payload = _http(http_server, "GET", "/health")
    assert status == 200 and payload["ok"] is True
    assert payload["opencomputer_tested"] is False
    status, payload = _http(http_server, "GET", "/api/v1/status")
    assert status == 401
    assert payload["ok"] is False
    status, payload = _http(http_server, "GET", "/api/v1/status", token="wrong")
    assert status == 401
    status, payload = _http(http_server, "GET", "/api/v1/status",
                            token=_token(runtime))
    assert status == 200 and payload["ok"] is True
    assert payload["opencomputer_tested"] is False


def test_http_non_loopback_binding_refused_without_config(runtime):
    from zeus_integration.errors import BadRequest
    with pytest.raises(BadRequest):
        IntegrationHttpServer(runtime, host="0.0.0.0", port=0)


def test_http_discovery_tools_and_calls(http_server, runtime):
    token = _token(runtime)
    status, discovery = _http(http_server, "GET", "/api/v1/discover", token=token)
    assert status == 200 and discovery["ok"] is True
    assert discovery["agents"]["agent_count"] == 14
    assert discovery["modules"]["count"] > 0
    status, tools = _http(http_server, "GET", "/api/v1/tools", token=token)
    assert status == 200 and tools["count"] >= 213
    status, agents = _http(http_server, "GET", "/api/v1/agents", token=token)
    assert status == 200 and agents["agent_count"] == 14
    status, call = _http(http_server, "POST", "/api/v1/tools/call", token=token,
                         body={"tool": "agent.cryptography.hash",
                               "arguments": {"text": "68656c6c6f"}})
    assert status == 200 and call["ok"] is True
    assert "hashes" in call["result"]
    status, unknown = _http(http_server, "POST", "/api/v1/tools/call", token=token,
                            body={"tool": "no.such.tool", "arguments": {}})
    assert status == 404 and unknown["ok"] is False


def test_http_observer_role_is_read_only(http_server, runtime):
    observer = _token(runtime, "observer")
    status, payload = _http(http_server, "GET", "/api/v1/status", token=observer)
    assert status == 200
    status, payload = _http(http_server, "POST", "/api/v1/tools/call",
                            token=observer,
                            body={"tool": "zeus.task.submit",
                                  "arguments": {"goal": "x", "steps": [
                                      {"tool": "zeus.status"}]}})
    assert status == 403 and payload["ok"] is False
    status, payload = _http(http_server, "POST", "/api/v1/tools/call",
                            token=observer,
                            body={"tool": "agent.cryptography.status",
                                  "arguments": {}})
    assert status == 403
    status, payload = _http(http_server, "GET", "/api/v1/tools", token=observer)
    assert status == 200
    status, payload = _http(http_server, "GET", "/api/v1/tasks", token=observer)
    assert status == 200


def test_http_task_lifecycle_monitoring_cancel_report(http_server, runtime):
    token = _token(runtime)
    status, plan = _http(http_server, "POST", "/api/v1/tasks/plan", token=token,
                         body={"goal": "analyse ciphertext",
                               "context": {"text": "68656c6c6f"}})
    assert status == 200 and plan["steps"]
    status, submitted = _http(http_server, "POST", "/api/v1/tasks", token=token,
                              body={"goal": "http task", "steps": [
                                  {"id": "a", "tool": "agent.cryptography.analyse",
                                   "args": {"text": "68656c6c6f"}},
                                  {"id": "b", "tool": "agent.documentation.status",
                                   "args": {}, "depends_on": ["a"]}],
                                  "wait": True, "wait_timeout": 30})
    assert status == 200 and submitted["ok"] is True
    task_id = submitted["id"]
    assert submitted["status"] == "completed"
    status, task_status = _http(http_server, "GET", f"/api/v1/tasks/{task_id}",
                                token=token)
    assert status == 200 and task_status["progress"]["percent"] == 100.0
    status, result = _http(http_server, "GET",
                           f"/api/v1/tasks/{task_id}/result", token=token)
    assert status == 200 and result["result"]["summary"]["steps"] == 2
    status, report = _http(http_server, "GET",
                           f"/api/v1/tasks/{task_id}/report?format=markdown",
                           token=token)
    assert status == 200 and report["format"] == "markdown"
    assert "http task" in report["content"]
    # Flat aliases.
    status, same_result = _http(http_server, "GET",
                                f"/api/v1/results/{task_id}", token=token)
    assert status == 200 and same_result["task"]["id"] == task_id
    status, same_logs = _http(http_server, "GET", f"/api/v1/logs/{task_id}",
                              token=token)
    assert status == 200 and same_logs["count"] >= 2
    # Unknown task maps to 404 with structured error.
    status, missing = _http(http_server, "GET", "/api/v1/tasks/T-doesnotexist",
                            token=token)
    assert status == 404 and missing["ok"] is False
    assert missing["error"]["code"] in ("NOT_FOUND", "NOTFOUND")


def test_http_scope_violation_returns_structured_error(http_server, runtime):
    token = _token(runtime)
    status, payload = _http(http_server, "POST", "/api/v1/tools/call", token=token,
                            body={"tool": "agent.reconnaissance.ports",
                                  "arguments": {"host": "192.0.2.1",
                                                "ports": [80], "timeout": 0.05}})
    assert status == 403
    assert payload["ok"] is False
    assert payload["error"]["code"] == "SCOPE_DENIED"


def test_http_cancel_endpoint(http_server, runtime):
    token = _token(runtime)
    runtime.call_tool("zeus.projects.scope.set",
                      {"allow": ["127.0.0.1"], "deny": []})
    try:
        status, submitted = _http(http_server, "POST", "/api/v1/tasks", token=token,
                                  body={"goal": "cancel via http", "steps": [
                                      {"id": "scan", "tool": "agent.reconnaissance.ports",
                                       "args": {"host": "127.0.0.1",
                                                "ports": list(range(1, 300)),
                                                "timeout": 2.0}}]})
        assert status == 200 and submitted["ok"] is True
        task_id = submitted["id"]
        status, cancelled = _http(http_server, "POST",
                                  f"/api/v1/cancel/{task_id}", token=token,
                                  body={"reason": "http cancel"})
        assert status == 200 and cancelled["ok"] is True
        deadline = time.monotonic() + 10
        final = cancelled
        while time.monotonic() < deadline:
            _st, final = _http(http_server, "GET", f"/api/v1/tasks/{task_id}",
                               token=token)
            if final["status"] == "cancelled":
                break
            time.sleep(0.05)
        assert final["status"] == "cancelled"
    finally:
        runtime.call_tool("zeus.projects.scope.set", {"allow": [], "deny": []})


def test_http_provider_endpoints_require_operator(http_server, runtime):
    token = _token(runtime)
    observer = _token(runtime, "observer")
    status, payload = _http(http_server, "GET", "/api/v1/providers", token=token)
    assert status == 200 and payload["ok"] is True
    status, payload = _http(http_server, "GET", "/v1/models", token=token)
    assert status == 200 and "data" in payload
    status, payload = _http(http_server, "GET", "/v1/models", token=observer)
    assert status == 403
    status, payload = _http(http_server, "GET", "/api/v1/models", token=observer)
    assert status == 200


def test_http_project_scope_management(http_server, runtime):
    token = _token(runtime)
    status, created = _http(http_server, "POST", "/api/v1/projects", token=token,
                            body={"name": "HTTP Engagement"})
    assert status == 200 and created["ok"] is True
    project_id = created["id"]
    status, selected = _http(http_server, "POST", "/api/v1/projects/select",
                             token=token, body={"project_id": project_id})
    assert status == 200 and selected["current"] == project_id
    status, updated = _http(http_server, "POST", "/api/v1/projects/scope",
                            token=token,
                            body={"allow": ["192.0.2.0/24"], "deny": ["192.0.2.9"]})
    assert status == 200 and updated["allow"] == ["192.0.2.0/24"]
    assert updated["deny"] == ["192.0.2.9"]
    status, scope = _http(http_server, "GET", "/api/v1/projects/scope", token=token)
    assert status == 200 and scope["allow"] == ["192.0.2.0/24"]
    # Restore the original project for other HTTP tests.
    status, projects = _http(http_server, "GET", "/api/v1/projects", token=token)
    original = next(item["id"] for item in projects["projects"]
                    if item["id"] != project_id)
    _http(http_server, "POST", "/api/v1/projects/select", token=token,
          body={"project_id": original})


# -------------------------------------------------------------------- MCP
def _mcp_process(data_dir: Path, role: str = "operator"):
    env = dict(os.environ)
    env["QT_QPA_PLATFORM"] = "offscreen"
    args = [sys.executable, "-m", "zeus_integration", "mcp",
            "--data-dir", str(data_dir), "--role", role]
    return subprocess.Popen(args, cwd=str(ROOT), env=env,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)


def _mcp_send(proc, payload: dict) -> dict:
    line = (json.dumps(payload) + "\n").encode("utf-8")
    proc.stdin.write(line)
    proc.stdin.flush()
    raw = proc.stdout.readline()
    assert raw, "MCP server closed stdout unexpectedly: " + \
        proc.stderr.read().decode("utf-8", "replace")[-2000:]
    return json.loads(raw.decode("utf-8"))


def test_mcp_stdio_protocol_discovery_calls_tasks_and_resources(tmp_path):
    data_dir = tmp_path / "mcp-data"
    proc = _mcp_process(data_dir)
    try:
        init = _mcp_send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                "params": {"protocolVersion": "2025-03-26",
                                           "capabilities": {},
                                           "clientInfo": {"name": "pytest",
                                                          "version": "1"}}})
        result = init["result"]
        assert result["protocolVersion"] == "2025-03-26"
        assert "tools" in result["capabilities"]
        assert result["serverInfo"]["name"] == "zeus-integration"
        assert "not been tested" in result["instructions"]
        # Notification produces no response; ping responds normally.
        proc.stdin.write((json.dumps({"jsonrpc": "2.0",
                                      "method": "notifications/initialized"}) + "\n").encode())
        proc.stdin.flush()
        ping = _mcp_send(proc, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
        assert ping["result"] == {}

        tools = _mcp_send(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        names = {tool["name"] for tool in tools["result"]["tools"]}
        assert len(names) >= 213
        assert "agent.cryptography.analyse" in names
        assert "zeus.task.submit" in names
        assert "zeus.discover" in names

        call = _mcp_send(proc, {
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "zeus.discover", "arguments": {}}})
        assert call["result"]["isError"] is False
        structured = call["result"]["structuredContent"]
        assert structured["agents"]["agent_count"] == 14

        denied = _mcp_send(proc, {
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "agent.reconnaissance.ports",
                       "arguments": {"host": "192.0.2.1", "ports": [80],
                                     "timeout": 0.05}}})
        assert denied["result"]["isError"] is True
        assert denied["result"]["structuredContent"]["error"]["code"] == "SCOPE_DENIED"

        unknown = _mcp_send(proc, {
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {"name": "no.such.tool", "arguments": {}}})
        assert "error" in unknown and unknown["error"]["code"] == -32602

        submitted = _mcp_send(proc, {
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "zeus.task.submit",
                       "arguments": {"goal": "mcp task",
                                     "wait": True, "wait_timeout": 30,
                                     "steps": [
                                         {"id": "hash", "tool": "agent.cryptography.hash",
                                          "args": {"text": "68656c6c6f"}},
                                         {"id": "docs", "tool": "agent.documentation.status",
                                          "args": {}}]}}})
        assert submitted["result"]["isError"] is False
        task = submitted["result"]["structuredContent"]
        task_id = task["id"]
        assert task["status"] == "completed"

        resources = _mcp_send(proc, {"jsonrpc": "2.0", "id": 8,
                                     "method": "resources/list"})
        uris = {item["uri"] for item in resources["result"]["resources"]}
        assert {"zeus://status", "zeus://discovery", "zeus://tools",
                "zeus://tasks", "zeus://providers"} <= uris
        read = _mcp_send(proc, {
            "jsonrpc": "2.0", "id": 9, "method": "resources/read",
            "params": {"uri": f"zeus://tasks/{task_id}/result"}})
        content = json.loads(read["result"]["contents"][0]["text"])
        assert content["task"]["id"] == task_id
        report = _mcp_send(proc, {
            "jsonrpc": "2.0", "id": 10, "method": "resources/read",
            "params": {"uri": f"zeus://tasks/{task_id}/report?format=markdown"}})
        assert report["result"]["contents"][0]["mimeType"] == "text/markdown"
        assert "mcp task" in report["result"]["contents"][0]["text"]
        logging_reply = _mcp_send(proc, {"jsonrpc": "2.0", "id": 11,
                                         "method": "logging/setLevel",
                                         "params": {"level": "info"}})
        assert logging_reply["result"] == {}
        missing_res = _mcp_send(proc, {
            "jsonrpc": "2.0", "id": 12, "method": "resources/read",
            "params": {"uri": "zeus://tasks/T-missing/result"}})
        assert missing_res["error"]["code"] == -32002
    finally:
        proc.stdin.close()
        proc.wait(timeout=15)
        assert proc.returncode == 0


def test_mcp_observer_role_blocks_mutations(tmp_path):
    data_dir = tmp_path / "mcp-observer"
    proc = _mcp_process(data_dir, role="observer")
    try:
        _mcp_send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                         "params": {"protocolVersion": "2024-11-05"}})
        listed = _mcp_send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert listed["result"]["tools"]
        read = _mcp_send(proc, {
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "zeus.status", "arguments": {}}})
        assert read["result"]["isError"] is False
        denied = _mcp_send(proc, {
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "zeus.task.submit",
                       "arguments": {"goal": "x", "steps": [
                           {"tool": "zeus.status"}]}}})
        assert denied["result"]["isError"] is True
    finally:
        proc.stdin.close()
        proc.wait(timeout=15)
        assert proc.returncode == 0


# ---------------------------------------------------------------- CLI
def test_cli_prepare_is_non_destructive_and_idempotent(tmp_path):
    data_dir = tmp_path / "cli-data"
    result = subprocess.run(
        [sys.executable, "-m", "zeus_integration", "prepare",
         "--data-dir", str(data_dir)],
        cwd=str(ROOT), capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["ok"] is True and payload["opencomputer_tested"] is False
    integration_dir = data_dir / "integration"
    assert (integration_dir / "config.json").is_file()
    assert (integration_dir / "operator-token.txt").is_file()
    assert (integration_dir / "observer-token.txt").is_file()
    if sys.platform != "win32":
        assert (integration_dir / "config.json").stat().st_mode & 0o077 == 0
        assert (integration_dir / "operator-token.txt").stat().st_mode & 0o077 == 0
    # No core ZEUS config is created or altered by prepare.
    assert not (data_dir / "config.json").exists()
    # Re-running preserves the existing tokens and config, creating a backup
    # only if the config changes.
    token_before = (integration_dir / "operator-token.txt").read_text()
    result2 = subprocess.run(
        [sys.executable, "-m", "zeus_integration", "prepare",
         "--data-dir", str(data_dir)],
        cwd=str(ROOT), capture_output=True, text=True, timeout=60)
    assert result2.returncode == 0, result2.stderr
    assert (integration_dir / "operator-token.txt").read_text() == token_before


def test_cli_help_lists_commands():
    result = subprocess.run(
        [sys.executable, "-m", "zeus_integration", "--help"],
        cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    assert result.returncode == 0
    for command in ("prepare", "tokens", "discover", "status", "serve", "mcp"):
        assert command in result.stdout
