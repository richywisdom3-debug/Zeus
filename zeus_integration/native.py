"""Native integration tools: orchestration, discovery, projects, graph, providers.

These are explicit, audited wrappers over live ZEUS services and the new task /
provider layers. They do not bypass the boundary or scope checks: network and
agent tools still run through the same policy and approval path.
"""
from __future__ import annotations

from typing import Any

from .discovery import describe_agents, describe_boundary, scan_modules
from .errors import BadRequest, NotFound, ProviderError
from .tools import ToolSpec


def _req(args: dict, name: str) -> Any:
    value = args.get(name)
    if value is None or (isinstance(value, str) and not value.strip()):
        raise BadRequest(f"missing required argument: {name}")
    return value


def _int(args: dict, name: str, default: int, minimum: int = 0,
         maximum: int = 100000) -> int:
    value = args.get(name, default)
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise BadRequest(f"argument {name} must be an integer") from None
    return max(minimum, min(maximum, number))


def _bool(args: dict, name: str, default: bool) -> bool:
    value = args.get(name, default)
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _ctx(runtime):
    ctx = getattr(runtime, "ctx", None)
    if ctx is None:
        raise ProviderError("ZEUS context is unavailable", status=503)
    return ctx


def _project_id(runtime, args: dict) -> str:
    ctx = _ctx(runtime)
    pid = str(args.get("project_id") or getattr(ctx, "project_id", "") or "")
    try:
        ctx.db.project(pid)
    except Exception:
        raise BadRequest(f"unknown project: {pid}") from None
    return pid


def _module_public(item: dict) -> dict:
    return {
        "name": item.get("name"),
        "path": item.get("path"),
        "kind": item.get("kind"),
        "categories": item.get("categories"),
        "doc": item.get("doc"),
        "classes": item.get("classes"),
        "functions": item.get("functions"),
        "line_count": item.get("line_count"),
        "sha256": item.get("sha256"),
        "modified": item.get("modified"),
        "syntax_ok": item.get("syntax_ok"),
    }


def build_native_tools(runtime) -> list[ToolSpec]:
    tools: list[ToolSpec] = []

    def add(name: str, description: str, properties: dict, required: list[str],
            handler, *, categories: list[str], mutating: bool = False,
            read_only: bool = False, dangerous: bool = False,
            observer_allowed: bool = False, concurrency_safe: bool = True,
            aliases: list[str] | None = None) -> None:
        tools.append(ToolSpec(
            name=name, description=description,
            input_schema={"type": "object", "properties": properties,
                          "required": required, "additionalProperties": False},
            categories=categories, kind="native", source_module="zeus_integration",
            requires_human=False, dangerous=dangerous, read_only=read_only,
            mutating=mutating, concurrency_safe=concurrency_safe,
            aliases=list(aliases or []),
            metadata={"observer_allowed": observer_allowed},
            invoke=lambda args, actor, role: handler(args)))

    # ---- discovery / status ------------------------------------------
    add("zeus.status", "Integration and ZEUS platform status summary.",
        {}, [], lambda args: runtime.status(),
        categories=["platform_core", "automation_orchestration"],
        read_only=True, observer_allowed=True, aliases=["status"])

    add("zeus.discover",
        "Dynamic discovery of all live capabilities, agents, modules, tools and "
        "categories (optionally ranked for a goal/query).",
        {"query": {"type": "string"}, "refresh": {"type": "boolean", "default": True}},
        [], lambda args: runtime.discover(
            query=str(args.get("query") or ""),
            refresh=_bool(args, "refresh", True)),
        categories=["automation_orchestration", "platform_core"],
        read_only=True, observer_allowed=True, aliases=["discover"])

    add("zeus.tools.list",
        "List dynamically discovered tools with optional category/kind/query filters.",
        {"category": {"type": "string"}, "kind": {"type": "string"},
         "query": {"type": "string"}},
        [], lambda args: {"tools": runtime.registry.list_tools(
            category=str(args.get("category") or ""),
            kind=str(args.get("kind") or ""),
            query=str(args.get("query") or "")),
            "count": len(runtime.registry.list_tools(
                category=str(args.get("category") or ""),
                kind=str(args.get("kind") or ""),
                query=str(args.get("query") or "")))},
        categories=["automation_orchestration", "platform_core"],
        read_only=True, observer_allowed=True)

    add("zeus.tools.describe", "Describe one tool's schema and metadata.",
        {"tool": {"type": "string"}}, ["tool"],
        lambda args: _describe_tool(runtime, str(_req(args, "tool"))),
        categories=["automation_orchestration", "platform_core"],
        read_only=True, observer_allowed=True)

    add("zeus.capabilities.list",
        "Live ZEUS boundary capabilities and methods (from ApiServer.catalogue).",
        {"refresh": {"type": "boolean", "default": False}}, [],
        lambda args: discover_capabilities(runtime),
        categories=["platform_core", "automation_orchestration"],
        read_only=True, observer_allowed=True)

    add("zeus.agents.list",
        "List live specialist agents, their actions and role orchestration.",
        {}, [], lambda args: _agents_list(runtime),
        categories=["automation_orchestration"],
        read_only=True, observer_allowed=True)

    add("zeus.agents.describe", "Describe one specialist agent and its actions.",
        {"agent": {"type": "string"}}, ["agent"],
        lambda args: _agent_describe(runtime, str(_req(args, "agent"))),
        categories=["automation_orchestration"],
        read_only=True, observer_allowed=True)

    add("zeus.agents.route",
        "Route a task description to the most relevant specialist agent.",
        {"task": {"type": "string"}}, ["task"],
        lambda args: _agents_route(runtime, str(_req(args, "task"))),
        categories=["automation_orchestration"],
        read_only=True, observer_allowed=True)

    add("zeus.agents.history",
        "Recent specialist agent dispatch history.",
        {"limit": {"type": "integer", "default": 50},
         "agent": {"type": "string"}},
        [], lambda args: _agents_history(runtime, args),
        categories=["automation_orchestration"],
        read_only=True, observer_allowed=True)

    add("zeus.modules.list",
        "AST-scanned inventory of existing ZEUS modules/workspaces/services.",
        {"category": {"type": "string"}, "kind": {"type": "string"},
         "query": {"type": "string"}, "refresh": {"type": "boolean"}},
        [], lambda args: _modules_list(args),
        categories=["platform_core"],
        read_only=True, observer_allowed=True)

    add("zeus.modules.describe",
        "Details of one scanned ZEUS module (path, name or query substring).",
        {"path": {"type": "string"}, "name": {"type": "string"},
         "query": {"type": "string"}}, [],
        lambda args: _modules_describe(args),
        categories=["platform_core"],
        read_only=True, observer_allowed=True)

    add("zeus.workspaces.list", "Listing of ZEUS workspaces discovered from zeus/workspaces.",
        {}, [], lambda args: _workspaces_list(),
        categories=["platform_core", "desktop_control"],
        read_only=True, observer_allowed=True)

    # ---- policy / audit ----------------------------------------------
    add("zeus.policy.status",
        "Integration policy configuration and recent authorization decisions.",
        {"recent": {"type": "integer", "default": 50}},
        [], lambda args: {
            "policy": runtime.config.get("policy", {}),
            "operator_identity": runtime.policy.operator_identity,
            "observer_identity": runtime.policy.observer_identity,
            "recent_decisions": runtime.policy.recent_decisions(
                _int(args, "recent", 50, 1, 500)),
        },
        categories=["platform_core"], read_only=True, observer_allowed=True)

    add("zeus.audit.verify", "Verify ZEUS's hash-chained audit log.",
        {}, [], lambda args: _audit_verify(runtime),
        categories=["platform_core", "reporting_evidence"],
        read_only=True, observer_allowed=True)

    add("zeus.audit.recent", "Recent ZEUS audit records.",
        {"limit": {"type": "integer", "default": 100}}, [],
        lambda args: {"records": _ctx(runtime).db.audit_records(
            _int(args, "limit", 100, 1, 1000))},
        categories=["platform_core", "reporting_evidence"],
        read_only=True, observer_allowed=True)

    add("zeus.tool_calls.recent", "Recent integration tool execution history.",
        {"limit": {"type": "integer", "default": 100}}, [],
        lambda args: {"calls": runtime.db.tool_calls(
            _int(args, "limit", 100, 1, 1000))},
        categories=["platform_core", "reporting_evidence"],
        read_only=True, observer_allowed=True)

    # ---- projects / scope / findings ---------------------------------
    add("zeus.projects.list", "List ZEUS projects and their scopes.",
        {}, [], lambda args: {"projects": _ctx(runtime).db.projects(),
                              "current": str(getattr(_ctx(runtime), "project_id", ""))},
        categories=["platform_core"], read_only=True, observer_allowed=True)

    add("zeus.projects.current", "Current active project with allowlist/denylist.",
        {}, [], lambda args: _ctx(runtime).project(),
        categories=["platform_core"], read_only=True, observer_allowed=True)

    add("zeus.projects.create", "Create a new ZEUS project.",
        {"name": {"type": "string"}, "description": {"type": "string"},
         "scope_mode": {"type": "string", "default": "allowlist"}},
        ["name"], lambda args: _project_create(runtime, args),
        categories=["platform_core"], mutating=True, concurrency_safe=False)

    add("zeus.projects.select",
        "Select the active ZEUS project for subsequent project-scoped tools.",
        {"project_id": {"type": "string"}}, ["project_id"],
        lambda args: _project_select(runtime, args),
        categories=["platform_core"], mutating=True, concurrency_safe=False)

    add("zeus.projects.scope.get", "Read a project's allowlist and denylist.",
        {"project_id": {"type": "string"}}, [],
        lambda args: _ctx(runtime).db.project(_project_id(runtime, args)),
        categories=["platform_core"], read_only=True, observer_allowed=True)

    add("zeus.projects.scope.set",
        "Set a project's authorized allowlist/denylist. Operator policy is required; "
        "out-of-scope targets remain refused by the integration policy.",
        {"project_id": {"type": "string"},
         "allow": {"type": "array", "items": {"type": "string"}},
         "deny": {"type": "array", "items": {"type": "string"}, "default": []},
         "scope_mode": {"type": "string", "default": "allowlist"}},
        ["allow"], lambda args: _scope_set(runtime, args),
        categories=["platform_core"], mutating=True, dangerous=True,
        concurrency_safe=False)

    add("zeus.findings.list", "List findings recorded in the ZEUS database.",
        {"project_id": {"type": "string"}, "limit": {"type": "integer", "default": 100}},
        [], lambda args: _findings_list(runtime, args),
        categories=["reporting_evidence"],
        read_only=True, observer_allowed=True)

    add("zeus.evidence.list", "List evidence records for a project.",
        {"project_id": {"type": "string"}, "limit": {"type": "integer", "default": 100}},
        [], lambda args: _evidence_list(runtime, args),
        categories=["reporting_evidence"],
        read_only=True, observer_allowed=True)

    add("zeus.reports.list", "List stored ZEUS reports.",
        {"project_id": {"type": "string"}, "limit": {"type": "integer", "default": 50}},
        [], lambda args: _reports_list(runtime, args),
        categories=["reporting_evidence"],
        read_only=True, observer_allowed=True)

    # ---- dual graph / lineage ----------------------------------------
    add("zeus.graph.coverage",
        "Dual-graph coverage report for a project/campaign.",
        {"project_id": {"type": "string"}, "campaign_id": {"type": "string"}},
        [], lambda args: _graph_call(runtime, "coverage", args),
        categories=["reporting_evidence", "intelligence_analysis"],
        read_only=True, observer_allowed=True)

    add("zeus.graph.untested_assets",
        "Assets with no recorded exploration/test coverage.",
        {"project_id": {"type": "string"},
         "limit": {"type": "integer", "default": 200}},
        [], lambda args: _graph_call(runtime, "untested_assets", args),
        categories=["reporting_evidence", "intelligence_analysis"],
        read_only=True, observer_allowed=True)

    add("zeus.graph.lineage", "Campaign execution lineage from the dual graph.",
        {"project_id": {"type": "string"}, "campaign_id": {"type": "string"}},
        ["campaign_id"], lambda args: _graph_call(runtime, "lineage", args),
        categories=["reporting_evidence", "intelligence_analysis"],
        read_only=True, observer_allowed=True)

    add("zeus.graph.integrity", "Dual-graph integrity check.",
        {"project_id": {"type": "string"}},
        [], lambda args: _graph_call(runtime, "integrity", args),
        categories=["reporting_evidence", "intelligence_analysis"],
        read_only=True, observer_allowed=True)

    add("zeus.graph.export", "Export dual-graph data as JSON.",
        {"project_id": {"type": "string"}, "campaign_id": {"type": "string"}},
        [], lambda args: _graph_call(runtime, "export", args),
        categories=["reporting_evidence", "intelligence_analysis"],
        read_only=True, observer_allowed=True)

    # ---- kill-chain graph (existing workspace model) -----------------
    add("zeus.killchain.graph",
        "Read the persisted attack-path graph (nodes and edges) for a project.",
        {"project_id": {"type": "string"}}, [],
        lambda args: _killchain(runtime, "graph", args),
        categories=["reporting_evidence", "intelligence_analysis"],
        read_only=True, observer_allowed=True)

    add("zeus.killchain.validate",
        "Validate graph integrity and report orphaned or malformed elements.",
        {"project_id": {"type": "string"}}, [],
        lambda args: _killchain(runtime, "validate", args),
        categories=["reporting_evidence", "intelligence_analysis"],
        read_only=True, observer_allowed=True)

    add("zeus.killchain.paths",
        "List paths through the attack-path graph toward goal nodes.",
        {"project_id": {"type": "string"},
         "limit": {"type": "integer", "default": 20}}, [],
        lambda args: _killchain(runtime, "paths", args),
        categories=["reporting_evidence", "intelligence_analysis"],
        read_only=True, observer_allowed=True)

    add("zeus.killchain.export",
        "Export the attack-path graph as json, dot or mermaid.",
        {"project_id": {"type": "string"},
         "format": {"type": "string", "default": "json"}}, [],
        lambda args: _killchain(runtime, "export", args),
        categories=["reporting_evidence", "intelligence_analysis"],
        read_only=True, observer_allowed=True)

    add("zeus.killchain.node.add",
        "Add a node to the attack-path graph for a project.",
        {"project_id": {"type": "string"},
         "node_type": {"type": "string"},
         "title": {"type": "string"},
         "description": {"type": "string"},
         "status": {"type": "string", "default": "open"},
         "source": {"type": "string"},
         "evidence": {"type": "string"},
         "confidence": {"type": "string", "default": "hypothesis"},
         "action": {"type": "string"}},
        ["node_type", "title"], lambda args: _killchain(runtime, "node_add", args),
        categories=["reporting_evidence", "intelligence_analysis"],
        mutating=True, concurrency_safe=False)

    add("zeus.killchain.edge.add",
        "Add an edge between two existing attack-path graph nodes.",
        {"project_id": {"type": "string"},
         "source": {"type": "string"},
         "target": {"type": "string"},
         "kind": {"type": "string"},
         "label": {"type": "string"}},
        ["source", "target", "kind"],
        lambda args: _killchain(runtime, "edge_add", args),
        categories=["reporting_evidence", "intelligence_analysis"],
        mutating=True, concurrency_safe=False)

    # ---- role-separated orchestration metadata ------------------------
    add("zeus.orchestration.describe",
        "Describe the existing role-separated Orchestrator roles and routing.",
        {}, [], lambda args: _orchestration(runtime, args),
        categories=["automation_orchestration"],
        read_only=True, observer_allowed=True)

    add("zeus.orchestration.route",
        "Route an orchestration action kind to its ZEUS role.",
        {"task_kind": {"type": "string"}}, ["task_kind"],
        lambda args: _orchestration_route(runtime, str(_req(args, "task_kind"))),
        categories=["automation_orchestration"],
        read_only=True, observer_allowed=True)

    # ---- payload lab (existing engine capability) --------------------
    add("zeus.payloads.manifest",
        "Render the existing ZEUS payload manifest for a listener (lhost/lport); "
        "does not write files or execute anything.",
        {"lhost": {"type": "string"}, "lport": {"type": "integer"}},
        ["lhost", "lport"], lambda args: _payloads(runtime, args, render=False),
        categories=["platform_core", "automation_orchestration"],
        read_only=True, observer_allowed=False)

    add("zeus.payloads.render",
        "Render payload text from the existing ZEUS engine for a listener; "
        "does not write files or execute anything.",
        {"lhost": {"type": "string"}, "lport": {"type": "integer"}},
        ["lhost", "lport"], lambda args: _payloads(runtime, args, render=True),
        categories=["platform_core", "automation_orchestration"],
        read_only=True, observer_allowed=False)

    # ---- tasks / orchestration ---------------------------------------
    add("zeus.task.plan",
        "Identify relevant tools and build a multi-tool DAG plan for a goal.",
        {"goal": {"type": "string"}, "context": {"type": "object"},
         "project_id": {"type": "string"}, "options": {"type": "object"}},
        ["goal"], lambda args: _task_plan(runtime, args),
        categories=["automation_orchestration"],
        read_only=True, observer_allowed=True, aliases=["plan"])

    add("zeus.task.submit",
        "Submit a multi-tool orchestration task. Steps accept id, tool, args, "
        "depends_on, when, retry, continue_on_error, save_as and templates "
        "${steps.<id>.result...} / ${context.<key>}. Returns immediately unless "
        "wait=true.",
        _submit_properties(), ["goal"],
        lambda args: _task_submit(runtime, args, auto_plan_default=False),
        categories=["automation_orchestration"],
        mutating=True, observer_allowed=False,
        aliases=["orchestrate"])

    add("zeus.orchestrate",
        "High-level multi-tool orchestration: plan relevant tools if steps are "
        "omitted, run dependencies/concurrency/safe deduplication, verify "
        "conflicts, and return a coherent task result/report.",
        _submit_properties(), ["goal"],
        lambda args: _task_submit(runtime, args, auto_plan_default=True),
        categories=["automation_orchestration"],
        mutating=True, observer_allowed=False)

    add("zeus.task.status", "Execution status and progress of a task.",
        {"task_id": {"type": "string"}}, ["task_id"],
        lambda args: _task_call(runtime, "status", args),
        categories=["automation_orchestration"],
        read_only=True, observer_allowed=True, aliases=["task_status"])

    add("zeus.task.list", "List integration tasks.",
        {"limit": {"type": "integer", "default": 50},
         "status": {"type": "string"}}, [],
        lambda args: {"tasks": _task_call(runtime, "list", args)},
        categories=["automation_orchestration"],
        read_only=True, observer_allowed=True, aliases=["tasks_list"])

    add("zeus.task.result", "Full structured result, steps and findings of a task.",
        {"task_id": {"type": "string"}}, ["task_id"],
        lambda args: _task_call(runtime, "result", args),
        categories=["automation_orchestration", "reporting_evidence"],
        read_only=True, observer_allowed=True, aliases=["task_result"])

    add("zeus.task.report", "Retrieve a coherent task report (json, markdown or html).",
        {"task_id": {"type": "string"},
         "format": {"type": "string", "default": "json"}}, ["task_id"],
        lambda args: _task_call(runtime, "report", args),
        categories=["automation_orchestration", "reporting_evidence"],
        read_only=True, observer_allowed=True, aliases=["task_report"])

    add("zeus.task.logs", "Execution logs for a task (supports since_id polling).",
        {"task_id": {"type": "string"}, "limit": {"type": "integer", "default": 500},
         "since_id": {"type": "integer", "default": 0}}, ["task_id"],
        lambda args: _task_call(runtime, "logs", args),
        categories=["automation_orchestration", "reporting_evidence"],
        read_only=True, observer_allowed=True, aliases=["task_logs"])

    add("zeus.task.cancel", "Cancel a queued or running task.",
        {"task_id": {"type": "string"}, "reason": {"type": "string"}},
        ["task_id"], lambda args: _task_call(runtime, "cancel", args),
        categories=["automation_orchestration"],
        mutating=True, observer_allowed=False, aliases=["task_cancel"])

    add("zeus.task.reassess",
        "Reassess a completed task: optionally add follow-up steps and/or derive "
        "verification steps for detected conflicting findings, then execute.",
        {"task_id": {"type": "string"},
         "extra_steps": {"type": "array", "items": {"type": "object"}},
         "rules": {"type": "object"},
         "context": {"type": "object"}}, ["task_id"],
        lambda args: _task_call(runtime, "reassess", args),
        categories=["automation_orchestration"],
        mutating=True, observer_allowed=False, aliases=["task_reassess"])

    # ---- providers / universal models ---------------------------------
    add("zeus.providers.list", "List configured model provider profiles (no secrets).",
        {}, [], lambda args: {"providers": runtime.providers.list_providers(),
                              "selection": runtime.config.get("model", {})},
        categories=["platform_core", "automation_orchestration"],
        read_only=True, observer_allowed=True)

    add("zeus.providers.status", "Provider selection, health and discovery status.",
        {"provider": {"type": "string"}}, [],
        lambda args: runtime.providers.status(str(args.get("provider") or "") or None),
        categories=["platform_core"],
        read_only=True, observer_allowed=True)

    add("zeus.providers.discover",
        "Discover models from one or all configured providers and detect capabilities.",
        {"provider": {"type": "string"}, "timeout": {"type": "number"}}, [],
        lambda args: runtime.providers.discover(
            str(args.get("provider") or "") or None,
            timeout=args.get("timeout"),
            ctx=getattr(runtime, "ctx", None)),
        categories=["platform_core", "automation_orchestration"],
        mutating=False, read_only=False, observer_allowed=False)

    add("zeus.providers.select", "Select the default provider and optional model.",
        {"provider": {"type": "string"}, "model": {"type": "string"}},
        ["provider"], lambda args: runtime.providers.select(
            str(_req(args, "provider")), str(args.get("model") or "")),
        categories=["platform_core"], mutating=True, concurrency_safe=False)

    add("zeus.providers.reconnect",
        "Retry/reconnect one or all providers with retry attempts and health update.",
        {"provider": {"type": "string"}}, [],
        lambda args: runtime.providers.reconnect(
            str(args.get("provider") or "") or None,
            ctx=getattr(runtime, "ctx", None)),
        categories=["platform_core"], mutating=True, concurrency_safe=False)

    # ---- cantina security research platform -----------------------------
    def _cantina_analyze(args: dict) -> Any:
        from zeus.cantina_cli import main as cli_main
        import io, contextlib
        project = str(args.get("project") or "")
        if not project:
            raise BadRequest("missing required argument: project")
        argv = ["analyze", project, "--json"]
        if args.get("engines"):
            argv += ["--engines", str(args.get("engines"))]
        if args.get("program"):
            argv += ["--program", str(args.get("program"))]
        if args.get("state_dir"):
            argv += ["--state-dir", str(args.get("state_dir"))]
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = cli_main(argv)
        return {"exit_code": code, "analysis": buffer.getvalue()}

    def _cantina_exploit(args: dict) -> Any:
        from zeus.cantina_cli import main as cli_main
        import io, contextlib
        action = str(args.get("action") or "ledger")
        argv = ["exploit", action]
        for key, flag in (("finding", "--finding"), ("plan", "--plan"),
                          ("target", "--class"), ("level", "--level"),
                          ("state_dir", "--state-dir"), ("policy", "--policy"),
                          ("asset", "--asset"), ("out", "--out")):
            value = args.get(key)
            if value:
                argv += [flag, str(value)]
        if args.get("json", True):
            argv.append("--json")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = cli_main(argv)
        return {"exit_code": code, "result": buffer.getvalue()}

    add("zeus.cantina.analyze",
        "Analyse a smart-contract project with the eight security engines (Cantina "
        "research platform) and return the findings JSON.",
        {"project": {"type": "string"}, "program": {"type": "string"},
         "engines": {"type": "string"}, "state_dir": {"type": "string"}},
        ["project"], lambda args: _cantina_analyze(args),
        categories=["blockchain_smart_contract", "cryptography"],
        read_only=True, observer_allowed=True, aliases=["cantina_analyze"])

    add("zeus.cantina.exploit",
        "Exploit-mode operations: plan, build, simulate, run, verify, replay, ledger, "
        "pause, resume, halt. live execution only with an enabled policy and E3+ grant.",
        {"action": {"type": "string", "default": "ledger"},
         "finding": {"type": "string"}, "plan": {"type": "string"},
         "target": {"type": "string"}, "level": {"type": "string", "default": "E1"},
         "state_dir": {"type": "string"}, "policy": {"type": "string"},
         "asset": {"type": "string"}, "out": {"type": "string"},
         "json": {"type": "boolean", "default": True}},
        [], lambda args: _cantina_exploit(args),
        categories=["blockchain_smart_contract", "automation_orchestration"],
        mutating=True, observer_allowed=False, aliases=["cantina_exploit"])

    add("zeus.models.list",
        "List discovered models across providers, including capability metadata.",
        {"provider": {"type": "string"}, "refresh": {"type": "boolean", "default": False}},
        [], lambda args: runtime.providers.list_models(
            str(args.get("provider") or "") or None,
            refresh=_bool(args, "refresh", False),
            ctx=getattr(runtime, "ctx", None)),
        categories=["platform_core", "automation_orchestration"],
        read_only=True, observer_allowed=True)

    add("zeus.models.chat",
        "Send a chat completion through any configured provider profile (provider "
        "and model independent; optional auth/session support).",
        {"messages": {"type": "array", "items": {"type": "object"}},
         "provider": {"type": "string"}, "model": {"type": "string"},
         "temperature": {"type": "number", "default": 0.2},
         "max_tokens": {"type": "integer"}, "timeout": {"type": "number"}},
        ["messages"], lambda args: _models_chat(runtime, args),
        categories=["platform_core", "automation_orchestration"],
        mutating=True, concurrency_safe=True)

    return tools


def _submit_properties() -> dict:
    return {
        "goal": {"type": "string"},
        "steps": {"type": "array", "items": {"type": "object"}},
        "plan": {"type": "object"},
        "context": {"type": "object"},
        "options": {"type": "object"},
        "project_id": {"type": "string"},
        "auto_plan": {"type": "boolean"},
        "wait": {"type": "boolean", "default": False},
        "wait_timeout": {"type": "number", "default": 60},
    }


# ---- handlers ---------------------------------------------------------

def _describe_tool(runtime, name: str) -> dict:
    described = runtime.registry.describe_tool(name)
    if described is None:
        raise NotFound(f"unknown tool: {name}")
    return described


def discover_capabilities(runtime) -> dict:
    boundary = describe_boundary(_ctx(runtime))
    return {
        "capabilities": boundary.get("capabilities", 0),
        "methods": boundary.get("methods", 0),
        "entries": boundary.get("entries", []),
    }


def _agents_list(runtime) -> dict:
    info = describe_agents(_ctx(runtime))
    manager = getattr(_ctx(runtime), "specialized", None)
    if manager is not None and hasattr(manager, "status"):
        try:
            info["status"] = manager.status()
        except Exception:
            pass
    return info


def _agent_describe(runtime, name: str) -> dict:
    manager = getattr(_ctx(runtime), "specialized", None)
    if manager is None:
        raise NotFound("specialist agent manager unavailable")
    try:
        described = manager.describe(name)
    except Exception as exc:
        raise NotFound(f"unknown agent: {name} ({exc})") from None
    # Include keywords for planning/routing transparency.
    try:
        from zeus.specialized_agents import AGENT_DEFINITIONS
        for definition in AGENT_DEFINITIONS:
            if definition.key == described.get("key"):
                described["keywords"] = list(definition.keywords)
                break
    except Exception:
        pass
    return described


def _agents_route(runtime, task: str) -> dict:
    manager = getattr(_ctx(runtime), "specialized", None)
    if manager is None:
        raise NotFound("specialist agent manager unavailable")
    return manager.route(task)


def _agents_history(runtime, args: dict) -> dict:
    manager = getattr(_ctx(runtime), "specialized", None)
    if manager is None:
        raise NotFound("specialist agent manager unavailable")
    return {"history": manager.history(
        _int(args, "limit", 50, 1, 500),
        agent=str(args.get("agent") or "") or None)}


def _modules_list(args: dict) -> dict:
    modules = scan_modules(refresh=_bool(args, "refresh", False))
    category = str(args.get("category") or "")
    kind = str(args.get("kind") or "")
    query = str(args.get("query") or "").lower()
    out = []
    for item in modules:
        if category and category not in item.get("categories", []):
            continue
        if kind and item.get("kind") != kind:
            continue
        if query and query not in item.get("path", "").lower() \
                and query not in item.get("name", "").lower() \
                and query not in str(item.get("doc", "")).lower():
            continue
        out.append(_module_public(item))
    return {"modules": out, "count": len(out),
            "categories": sorted({cat for item in out for cat in item.get("categories", [])})}


def _modules_describe(args: dict) -> dict:
    needle = str(args.get("path") or args.get("name") or args.get("query") or "").strip()
    if not needle:
        raise BadRequest("path, name or query is required")
    modules = scan_modules()
    for item in modules:
        if item.get("path") == needle or item.get("name") == needle:
            return _module_public(item)
    lowered = needle.lower()
    matches = [item for item in modules
               if lowered in str(item.get("path", "")).lower()
               or lowered in str(item.get("name", "")).lower()]
    if matches:
        return {"query": needle, "count": len(matches),
                "modules": [_module_public(item) for item in matches]}
    raise NotFound(f"unknown module: {needle}")


def _workspaces_list() -> dict:
    modules = [item for item in scan_modules() if item.get("kind") == "workspace"]
    return {
        "count": len(modules),
        "workspaces": [{"name": item["name"], "path": item["path"],
                        "doc": item.get("doc", ""),
                        "line_count": item.get("line_count")}
                       for item in modules],
    }


def _audit_verify(runtime) -> dict:
    ok, value = _ctx(runtime).db.verify_audit()
    return {"ok": bool(ok), "records": value if ok else None,
            "first_bad_id": value if not ok else None}


def _project_create(runtime, args: dict) -> dict:
    ctx = _ctx(runtime)
    name = str(_req(args, "name")).strip()
    description = str(args.get("description") or "")
    scope_mode = str(args.get("scope_mode") or "allowlist")
    if scope_mode != "allowlist":
        raise BadRequest("ZEUS supports allowlist scope mode only")
    project = ctx.db.create_project(name, description, scope_mode)
    runtime.audit("integration.project.created",
                  {"id": project.get("id"), "name": name})
    return project


def _project_select(runtime, args: dict) -> dict:
    ctx = _ctx(runtime)
    pid = str(_req(args, "project_id"))
    try:
        project = ctx.db.project(pid)
    except Exception:
        raise BadRequest(f"unknown project: {pid}") from None
    ctx.project_id = pid
    validation = getattr(ctx, "validation", None)
    if validation is not None and hasattr(validation, "project_id"):
        validation.project_id = pid
    runtime.audit("integration.project.selected", {"project_id": pid})
    return {"current": pid, "project": project}


def _scope_set(runtime, args: dict) -> dict:
    ctx = _ctx(runtime)
    pid = _project_id(runtime, args)
    allow = args.get("allow")
    if not isinstance(allow, list):
        raise BadRequest("allow must be an array of patterns")
    deny = args.get("deny") if isinstance(args.get("deny"), list) else []
    allow = [str(item).strip() for item in allow if str(item).strip()]
    deny = [str(item).strip() for item in deny if str(item).strip()]
    scope_mode = str(args.get("scope_mode") or "allowlist")
    ctx.db.update_scope(pid, allow, deny, scope_mode)
    runtime.audit("integration.scope.updated", {
        "project_id": pid, "allow": allow, "deny": deny,
        "scope_mode": scope_mode})
    return ctx.db.project(pid)


def _findings_list(runtime, args: dict) -> dict:
    ctx = _ctx(runtime)
    pid = _project_id(runtime, args)
    limit = _int(args, "limit", 100, 1, 1000)
    rows = ctx.db.query(
        "SELECT * FROM findings WHERE project_id=? ORDER BY ts DESC LIMIT ?",
        (pid, limit))
    if rows and "created" not in rows[0]:
        for row in rows:
            row["created"] = row.get("ts", "")
    return {"project_id": pid, "findings": rows, "count": len(rows)}


def _evidence_list(runtime, args: dict) -> dict:
    ctx = _ctx(runtime)
    pid = _project_id(runtime, args)
    limit = _int(args, "limit", 100, 1, 1000)
    rows = ctx.db.query(
        "SELECT e.* FROM evidence e LEFT JOIN findings f ON e.finding_id=f.id "
        "WHERE f.project_id=? OR (f.project_id IS NULL AND ?='') "
        "ORDER BY e.id DESC LIMIT ?",
        (pid, pid, limit))
    return {"project_id": pid, "evidence": rows, "count": len(rows)}


def _reports_list(runtime, args: dict) -> dict:
    ctx = _ctx(runtime)
    pid = _project_id(runtime, args)
    limit = _int(args, "limit", 50, 1, 500)
    rows = ctx.db.query(
        "SELECT * FROM reports WHERE project_id=? ORDER BY created DESC LIMIT ?",
        (pid, limit))
    return {"project_id": pid, "reports": rows, "count": len(rows)}


def _graph_call(runtime, method: str, args: dict) -> Any:
    ctx = _ctx(runtime)
    pid = _project_id(runtime, args)
    campaign_id = str(args.get("campaign_id") or "")
    try:
        from zeus.dual_graph import DualGraph
        graph = DualGraph(ctx.db, pid, campaign_id)
        if method == "coverage":
            return graph.coverage(project_id=pid,
                                  campaign_id=campaign_id or None)
        if method == "untested_assets":
            return graph.untested_assets(
                project_id=pid, limit=_int(args, "limit", 200, 1, 2000))
        if method == "lineage":
            if not campaign_id:
                raise BadRequest("campaign_id is required")
            return graph.lineage(campaign_id)
        if method == "integrity":
            return graph.integrity()
        if method == "export":
            return graph.export(campaign_id or None)
    except BadRequest:
        raise
    except Exception as exc:
        raise BadRequest(f"dual graph {method} failed: {exc}") from exc
    raise BadRequest(f"unknown graph method: {method}")


def _payloads(runtime, args: dict, *, render: bool) -> Any:
    ctx = _ctx(runtime)
    engine = getattr(ctx, "engine", None)
    if engine is None:
        raise NotFound("engine service unavailable")
    lhost = str(_req(args, "lhost")).strip()
    try:
        lport = int(_req(args, "lport"))
    except (TypeError, ValueError):
        raise BadRequest("lport must be an integer") from None
    if not (0 < lport < 65536):
        raise BadRequest("lport must be between 1 and 65535")
    try:
        if render:
            return {"lhost": lhost, "lport": lport,
                    "payloads": engine.payloads(lhost, lport)}
        return {"lhost": lhost, "lport": lport,
                "manifest": engine.payload_manifest(lhost, lport)}
    except Exception as exc:
        raise BadRequest(f"payload rendering failed: {exc}") from exc


def _task_engine(runtime):
    if getattr(runtime, "tasks", None) is None:
        raise BadRequest("task engine is not enabled")
    return runtime.tasks


def _task_plan(runtime, args: dict) -> dict:
    engine = _task_engine(runtime)
    return engine.plan(
        goal=str(_req(args, "goal")),
        context=args.get("context") if isinstance(args.get("context"), dict) else {},
        project_id=_project_id(runtime, args),
        options=args.get("options") if isinstance(args.get("options"), dict) else {})


def _task_submit(runtime, args: dict, *, auto_plan_default: bool) -> dict:
    engine = _task_engine(runtime)
    auto_plan = args.get("auto_plan")
    if auto_plan is None:
        auto_plan = auto_plan_default
    snapshot = engine.submit(
        goal=str(_req(args, "goal")),
        steps=args.get("steps") if isinstance(args.get("steps"), list) else None,
        plan=args.get("plan") if isinstance(args.get("plan"), dict) else None,
        context=args.get("context") if isinstance(args.get("context"), dict) else {},
        options=args.get("options") if isinstance(args.get("options"), dict) else {},
        project_id=_project_id(runtime, args),
        actor=runtime.policy.operator_identity,
        role="operator",
        auto_plan=bool(auto_plan),
    )
    if _bool(args, "wait", False):
        timeout = float(args.get("wait_timeout") or 60)
        engine.wait(snapshot["id"], timeout=min(600.0, max(0.1, timeout)))
        snapshot = engine.status(snapshot["id"])
    return snapshot


def _task_call(runtime, method: str, args: dict) -> Any:
    engine = _task_engine(runtime)
    task_id = str(args.get("task_id") or "")
    if method == "list":
        return engine.list(limit=_int(args, "limit", 50, 1, 500),
                           status=str(args.get("status") or ""))
    if not task_id:
        raise BadRequest("task_id is required")
    if method == "status":
        return engine.status(task_id)
    if method == "result":
        return engine.result(task_id)
    if method == "report":
        return engine.report(task_id, fmt=str(args.get("format") or "json"))
    if method == "logs":
        return engine.logs(task_id, limit=_int(args, "limit", 500, 1, 5000),
                           since_id=_int(args, "since_id", 0, 0, 10**12))
    if method == "cancel":
        return engine.cancel(task_id, reason=str(args.get("reason") or "cancelled"))
    if method == "reassess":
        return engine.reassess(
            task_id,
            extra_steps=args.get("extra_steps") if isinstance(args.get("extra_steps"), list) else None,
            rules=args.get("rules") if isinstance(args.get("rules"), dict) else None,
            context=args.get("context") if isinstance(args.get("context"), dict) else None)
    raise BadRequest(f"unknown task operation: {method}")


def _models_chat(runtime, args: dict) -> dict:
    messages = args.get("messages")
    if not isinstance(messages, list):
        raise BadRequest("messages must be a non-empty array")
    max_tokens = args.get("max_tokens")
    if max_tokens is not None:
        max_tokens = int(max_tokens)
    return runtime.providers.chat(
        messages=messages,
        provider=str(args.get("provider") or "") or None,
        model=str(args.get("model") or "") or None,
        temperature=float(args.get("temperature", 0.2)),
        max_tokens=max_tokens,
        timeout=float(args["timeout"]) if args.get("timeout") is not None else None,
        ctx=getattr(runtime, "ctx", None))

def _killchain(runtime, action: str, args: dict) -> Any:
    ctx = _ctx(runtime)
    pid = _project_id(runtime, args)
    try:
        from zeus.graph_model import GraphModel
        model = GraphModel(ctx.db, pid)
        if action == "graph":
            return model.as_dict()
        if action == "validate":
            problems = model.validate()
            return {"valid": not problems, "problems": problems,
                    "nodes": len(model.nodes()), "edges": len(model.edges())}
        if action == "paths":
            limit = _int(args, "limit", 20, 1, 500)
            return {"paths": model.paths_to_goal(limit=limit)}
        if action == "export":
            fmt = str(args.get("format") or "json").lower()
            if fmt == "dot":
                return {"format": "dot", "content": model.export_dot()}
            if fmt in ("mermaid", "mmd"):
                return {"format": "mermaid", "content": model.export_mermaid()}
            if fmt == "json":
                return {"format": "json", "graph": model.as_dict()}
            raise BadRequest("format must be json, dot or mermaid")
        if action == "node_add":
            node = model.add_node(
                _req(args, "node_type"), _req(args, "title"),
                description=str(args.get("description") or ""),
                status=str(args.get("status") or "open"),
                source=str(args.get("source") or ""),
                evidence=str(args.get("evidence") or ""),
                confidence=str(args.get("confidence") or "hypothesis"),
                action=str(args.get("action") or ""))
            runtime.audit("integration.killchain.node.add",
                          {"project_id": pid, "node_id": node.get("id")})
            return node
        if action == "edge_add":
            edge = model.add_edge(
                str(_req(args, "source")), str(_req(args, "target")),
                str(_req(args, "kind")), label=str(args.get("label") or ""))
            runtime.audit("integration.killchain.edge.add",
                          {"project_id": pid, "edge_id": edge.get("id")})
            return edge
    except BadRequest:
        raise
    except Exception as exc:
        raise BadRequest(f"kill-chain graph {action} failed: {exc}") from exc
    raise BadRequest(f"unknown killchain action: {action}")


def _orchestration(runtime, args: dict) -> dict:
    from zeus import agents as za
    roles = []
    for key, role in (getattr(za, "ROLES", {}) or {}).items():
        roles.append({
            "id": key,
            "name": getattr(role, "name", key),
            "purpose": getattr(role, "purpose", ""),
            "capabilities": sorted(getattr(role, "capabilities", [])),
            "system_prompt": getattr(role, "system_prompt", ""),
        })
    routing = getattr(za, "ROUTING", {}) or {}
    return {
        "available": hasattr(za, "Orchestrator"),
        "module": "zeus.agents",
        "roles": roles,
        "routing": [{"action": key, "role": value}
                    for key, value in routing.items()] if isinstance(routing, dict) else list(routing),
        "note": ("Role orchestration is exposed as metadata/routing; concrete "
                 "multi-tool execution is provided by zeus.task.* / zeus.orchestrate."),
    }


def _orchestration_route(runtime, task_kind: str) -> dict:
    from zeus import agents as za
    try:
        role = za.route(task_kind)
    except Exception as exc:
        raise BadRequest(str(exc)) from None
    return {
        "task_kind": task_kind,
        "role": role.name,
        "purpose": role.purpose,
        "capabilities": sorted(role.capabilities),
        "system_prompt": role.system_prompt,
    }

