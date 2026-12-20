"""Dynamic inspection of the existing ZEUS codebase and live services.

Nothing here keeps a fixed catalogue of the platform's capabilities: boundary
methods come from the live ApiServer, specialist actions from the live agent
manager, and modules from an AST scan of the repository. If a future ZEUS adds
a module, agent or boundary method, it appears automatically.
"""
from __future__ import annotations

import ast
import hashlib
import re
import threading
from pathlib import Path
from typing import Any

from .util import utcnow

_CACHE_LOCK = threading.RLock()
_MODULE_CACHE: dict[str, tuple[float, list[dict]]] = {}

_CATEGORY_PATTERNS: list[tuple[str, tuple[str, ...]]] = [
    ("cryptography", ("crypto", "pqc", "key_intel", "hash", "zdeg")),
    ("reconnaissance", ("recon", "scan", "network", "nmap", "port", "discovery")),
    ("web_security", ("web", "http", "browser", "api", "xss", "injection")),
    ("blockchain_smart_contract", ("blockchain", "smart_contract", "solidity",
                                   "evm", "web3", "vyper")),
    ("automation_orchestration", ("agent", "orchestrat", "planner", "mission",
                                  "task", "workflow", "operation", "automation")),
    ("desktop_control", ("desktop", "x11", "input")),
    ("reporting_evidence", ("report", "evidence", "knowledge", "vault", "document")),
    ("intelligence_analysis", ("graph", "intel", "analysis", "research", "health",
                               "regression", "optimizer", "genome", "capabilit")),
    ("platform_core", ("app", "config", "database", "security", "context",
                       "api_", "boundary", "validation", "telemetry", "updater")),
]


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _category_for(relative: str) -> list[str]:
    lowered = relative.lower()
    categories = []
    for category, needles in _CATEGORY_PATTERNS:
        if any(needle in lowered for needle in needles):
            categories.append(category)
    if not categories:
        categories.append("platform_core")
    return categories


def _scan_module_file(path: Path, root: Path) -> dict | None:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    doc = ""
    classes: list[str] = []
    functions: list[str] = []
    syntax_ok = True
    try:
        tree = ast.parse(text)
        doc = ast.get_docstring(tree) or ""
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                classes.append(node.name)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                    and not node.name.startswith("_"):
                functions.append(node.name)
    except SyntaxError:
        syntax_ok = False
        doc = "unparseable module"
    relative = path.relative_to(root).as_posix()
    kind = "engine"
    if relative.startswith("zeus/workspaces/"):
        kind = "workspace"
    elif relative.startswith("zeus_integration/"):
        kind = "integration_adapter"
    elif relative.startswith("zeus/"):
        kind = "service"
    elif relative.startswith("tools/"):
        kind = "tooling"
    elif relative == "ZEUS_v9.3.py":
        kind = "governing_engine"
    return {
        "name": path.stem,
        "path": relative,
        "kind": kind,
        "categories": _category_for(relative),
        "doc": " ".join(doc.strip().splitlines()[:2])[:500],
        "classes": classes[:100],
        "functions": functions[:200],
        "line_count": text.count("\n") + 1,
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "modified": _mtime_iso(path),
        "syntax_ok": syntax_ok,
    }


def _mtime_iso(path: Path) -> str:
    try:
        from datetime import datetime, timezone
        return datetime.fromtimestamp(path.stat().st_mtime,
                                      timezone.utc).isoformat(timespec="seconds")
    except OSError:
        return ""


def scan_modules(root: Path | None = None, *, refresh: bool = False) -> list[dict]:
    """AST-scan ZEUS modules, the governing engine and tool scripts."""
    root = Path(root or repo_root()).resolve()
    key = str(root)
    with _CACHE_LOCK:
        cached = _MODULE_CACHE.get(key)
        if cached and not refresh:
            return [dict(item) for item in cached[1]]
    paths: list[Path] = []
    for pattern, max_files in (("zeus/**/*.py", 400), ("zeus_integration/**/*.py", 100),
                               ("tools/**/*.py", 200)):
        for path in sorted(root.glob(pattern)):
            if path.name.startswith("_") and path.name != "__init__.py":
                continue
            if path.name == "__init__.py":
                continue
            paths.append(path)
            if len(paths) >= max_files:
                break
    for name in ("ZEUS_v9.3.py",):
        path = root / name
        if path.is_file():
            paths.append(path)
    seen: set[Path] = set()
    modules = []
    for path in paths:
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        item = _scan_module_file(path, root)
        if item is not None:
            modules.append(item)
    modules.sort(key=lambda item: item["path"])
    with _CACHE_LOCK:
        _MODULE_CACHE[key] = (0.0, modules)
    return [dict(item) for item in modules]


def describe_boundary(ctx) -> dict:
    """Reflect the live ApiServer boundary catalogue and permissions."""
    api = getattr(ctx, "api", None)
    server = getattr(api, "server", None) if api is not None else None
    if server is None:
        return {"available": False, "error": "api server unavailable",
                "capabilities": 0, "methods": 0, "entries": []}
    try:
        catalogue = server.catalogue("operator")
    except Exception as exc:
        catalogue = []
        error = str(exc)
    else:
        error = ""
    entries = []
    for capability in catalogue:
        if not isinstance(capability, dict):
            continue
        methods = []
        for method in capability.get("methods", []) or []:
            if isinstance(method, str):
                methods.append({"name": method})
            elif isinstance(method, dict):
                methods.append(dict(method))
        entries.append({
            "capability": capability.get("capability") or capability.get("name") or "",
            "description": capability.get("description") or "",
            "requires_human": bool(capability.get("requires_human")),
            "dangerous": bool(capability.get("dangerous")),
            "granted": capability.get("granted"),
            "methods": methods,
        })
    return {
        "available": True,
        "error": error,
        "capabilities": len(entries),
        "methods": sum(len(item["methods"]) for item in entries),
        "entries": entries,
    }


def describe_agents(ctx) -> dict:
    """Reflect live specialist agents and role orchestrator metadata."""
    specialized = getattr(ctx, "specialized", None)
    agents = []
    if specialized is not None:
        try:
            descriptions = specialized.descriptions()
        except Exception:
            descriptions = []
        for item in descriptions or []:
            if not isinstance(item, dict):
                continue
            agents.append({
                "key": item.get("key") or item.get("name"),
                "name": item.get("name") or item.get("key"),
                "purpose": item.get("purpose") or item.get("description") or "",
                "actions": list(item.get("actions") or []),
                "gated_actions": list(item.get("approval_actions")
                                     or item.get("gated_actions") or []),
                "aliases": list(item.get("aliases") or []),
                "keywords": list(item.get("keywords") or []),
            })
    try:
        from zeus.specialized_agents import AGENT_DEFINITIONS
        keywords = {definition.key: list(definition.keywords)
                    for definition in AGENT_DEFINITIONS}
        for agent in agents:
            agent["keywords"] = keywords.get(agent.get("key"), [])
    except Exception:
        pass
    roles = []
    routing: list[dict] = []
    orchestration = {"available": False}
    try:
        from zeus import agents as zeus_agents
        raw_roles = getattr(zeus_agents, "ROLES", {}) or {}
        if isinstance(raw_roles, dict):
            for key, value in raw_roles.items():
                if isinstance(value, dict):
                    roles.append({"id": key, "name": value.get("name", key),
                                  "purpose": value.get("purpose", "")})
                else:
                    roles.append({
                        "id": key,
                        "name": getattr(value, "name", key),
                        "purpose": getattr(value, "purpose", ""),
                        "capabilities": sorted(getattr(value, "capabilities", []))
                        if hasattr(value, "capabilities") else [],
                    })
        raw_routing = getattr(zeus_agents, "ROUTING", {}) or {}
        if isinstance(raw_routing, dict):
            routing = [{"action": key, "role": value}
                       for key, value in raw_routing.items()]
        elif isinstance(raw_routing, (list, tuple)):
            routing = [str(item) for item in raw_routing[:50]]
        orchestration = {
            "available": hasattr(zeus_agents, "Orchestrator"),
            "module": "zeus.agents",
            "role_count": len(roles),
            "roles": roles,
            "routing": routing,
        }
    except Exception as exc:
        orchestration = {"available": False, "error": str(exc)}
    return {
        "agents": agents,
        "agent_count": len(agents),
        "action_count": sum(len(item.get("actions") or []) for item in agents),
        "orchestration": orchestration,
    }


def discover_platform(ctx, registry=None, *, refresh_modules: bool = False) -> dict:
    """Full dynamic snapshot of what the existing ZEUS installation contains."""
    root = repo_root()
    modules = scan_modules(root, refresh=refresh_modules)
    boundary = describe_boundary(ctx)
    agents_info = describe_agents(ctx)
    capabilities = {}
    try:
        mapper = getattr(ctx, "capabilities", None)
        if mapper is not None and hasattr(mapper, "capabilities"):
            raw = mapper.capabilities()
            capabilities = raw if isinstance(raw, dict) else {"items": raw}
    except Exception as exc:
        capabilities = {"error": str(exc)}
    tools = registry.list_tools() if registry is not None else []
    tool_categories: dict[str, list[str]] = {}
    for tool in tools:
        for category in tool.get("categories") or ["platform_core"]:
            tool_categories.setdefault(category, []).append(tool["name"])
    category_summary = []
    required_domains = [
        ("cryptography_math", "cryptography"),
        ("reconnaissance_analysis", "reconnaissance"),
        ("security_network_web", "web_security"),
        ("blockchain_smart_contract", "blockchain_smart_contract"),
        ("automation_orchestration", "automation_orchestration"),
        ("reporting_evidence", "reporting_evidence"),
        ("desktop_control", "desktop_control"),
        ("intelligence_evolution", "intelligence_analysis"),
        ("platform_core", "platform_core"),
    ]
    by_category: dict[str, dict] = {}
    for key, internal in required_domains:
        names = sorted(tool_categories.get(internal, []))
        by_category[key] = {
            "category": key,
            "available": bool(names),
            "tool_count": len(names),
            "tools": names,
            "note": "" if names else "No matching module/tool found by dynamic discovery.",
        }
    # Tool categories that were not in the required-domain list still appear.
    known_internal = {internal for _key, internal in required_domains}
    other = {}
    for internal, names in sorted(tool_categories.items()):
        if internal not in known_internal:
            other[internal] = sorted(names)
    if other:
        by_category["other"] = {"category": "other", "available": True,
                                "counts": {k: len(v) for k, v in other.items()},
                                "tools": other}
    # Explicitly verify whether a blockchain / smart-contract module exists.
    blockchain_modules = [
        item["path"] for item in modules
        if "blockchain_smart_contract" in item.get("categories", [])
    ]
    workspaces = sorted({item["name"] for item in modules
                         if item.get("kind") == "workspace"})
    return {
        "ts": utcnow(),
        "repo_root": str(root),
        "opencomputer_reference": {
            "repository": "https://github.com/andykr1k/OpenComputer",
            "opencomputer_tested": False,
            "note": ("Prepared external interface; OpenComputer is not installed. "
                     "Upstream is a desktop computer-use agent with an "
                     "OpenAI-compatible model boundary and no MCP client; "
                     "connecting it requires a future OpenComputer-side adapter "
                     "or typed service."),
        },
        "boundary": boundary,
        "agents": agents_info,
        "capability_map": capabilities,
        "modules": {
            "count": len(modules),
            "workspaces": workspaces,
            "workspace_count": len(workspaces),
            "items": modules,
        },
        "tools": {
            "count": len(tools),
            "by_category": {key: len(value) for key, value in sorted(tool_categories.items())},
        },
        "capability_domains": list(by_category.values()),
        "blockchain_smart_contract": {
            "available": bool(blockchain_modules),
            "modules": blockchain_modules,
            "note": (
                "No dedicated blockchain/smart-contract module exists in this "
                "ZEUS tree; dynamic discovery will expose one automatically if "
                "a module is added." if not blockchain_modules else
                "Discovered from live repository scan."
            ),
        },
    }
