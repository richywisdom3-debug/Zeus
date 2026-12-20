"""Dynamic tool catalogue built from the live ZEUS boundary and agents."""
from __future__ import annotations

import inspect
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Callable

from .util import json_safe

_AGENT_CATEGORIES = {
    "cryptography": ["cryptography"],
    "reconnaissance": ["reconnaissance"],
    "vulnerability_assessment": ["reconnaissance", "web_security"],
    "code_intelligence": ["intelligence_analysis"],
    "network_intelligence": ["reconnaissance"],
    "web_security": ["web_security"],
    "infrastructure": ["platform_core"],
    "opsec": ["platform_core", "automation_orchestration"],
    "qa": ["intelligence_analysis"],
    "evolution": ["intelligence_analysis", "automation_orchestration"],
    "research": ["intelligence_analysis", "reporting_evidence"],
    "documentation": ["reporting_evidence"],
    "reporting": ["reporting_evidence"],
    "intelligence_coordinator": ["automation_orchestration"],
}

_CAPABILITY_CATEGORIES = {
    "crypto": ["cryptography"],
    "crypto.lab": ["cryptography"],
    "crypto.integrity": ["cryptography"],
    "crypto.research": ["cryptography", "intelligence_analysis"],
    "crypto.report": ["cryptography", "reporting_evidence"],
    "engine": ["reconnaissance"],
    "campaign": ["automation_orchestration"],
    "validation": ["automation_orchestration"],
    "traffic": ["automation_orchestration", "reporting_evidence"],
    "mission": ["automation_orchestration"],
    "coverage": ["reporting_evidence", "intelligence_analysis"],
    "agent": ["automation_orchestration"],
    "desktop": ["desktop_control"],
    "vpn": ["platform_core"],
    "report": ["reporting_evidence"],
    "gating": ["platform_core"],
    "self_protection": ["platform_core"],
    "secrets": ["platform_core"],
    "system": ["platform_core"],
}


def _schema_type(annotation: Any) -> dict:
    text = str(annotation or "").strip()
    if not text or text in ("<class 'inspect._empty'>", "inspect._empty"):
        return {}
    lowered = text.lower()
    if "bool" in lowered:
        schema: dict = {"type": "boolean"}
    elif "int" in lowered:
        schema = {"type": "integer"}
    elif "float" in lowered:
        schema = {"type": "number"}
    elif "list" in lowered or "tuple" in lowered or "sequence" in lowered:
        schema = {"type": "array"}
        inner = re.search(r"\[\s*(.*?)\s*\]", text)
        if inner:
            item_schema = _schema_type(inner.group(1))
            if item_schema:
                schema["items"] = item_schema
    elif "dict" in lowered or "mapping" in lowered:
        schema = {"type": "object"}
    elif "str" in lowered:
        schema = {"type": "string"}
    else:
        schema = {}
    if "none" in lowered and "|" in lowered:
        schema["nullable"] = True
    return schema


def schema_from_callable(fn: Callable, *, omit: tuple[str, ...] = (),
                         extra_note: str = "") -> dict:
    properties: dict[str, dict] = {}
    required: list[str] = []
    try:
        signature = inspect.signature(fn)
    except (TypeError, ValueError):
        return {"type": "object", "properties": {}, "additionalProperties": True}
    try:
        hints = inspect.get_annotations(fn, eval_str=False)
    except Exception:
        hints = {}
    additional = False
    for name, parameter in signature.parameters.items():
        if name in ("self", "cls") or name in omit:
            continue
        if parameter.kind in (inspect.Parameter.VAR_POSITIONAL,
                              inspect.Parameter.VAR_KEYWORD):
            additional = True
            continue
        annotation = hints.get(name, parameter.annotation)
        schema = _schema_type(annotation)
        if not schema:
            schema = {}
        if parameter.default is not inspect.Parameter.empty and \
                parameter.default is not None and \
                isinstance(parameter.default, (bool, int, float, str)):
            schema["default"] = parameter.default
        if not schema:
            schema["description"] = f"argument {name}"
        properties[name] = schema
        if parameter.default is inspect.Parameter.empty:
            required.append(name)
    schema: dict = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    schema["additionalProperties"] = bool(additional)
    if extra_note:
        schema["description"] = extra_note
    return schema


@dataclass
class ToolSpec:
    name: str
    description: str
    input_schema: dict
    category: str = "platform_core"
    categories: list[str] = field(default_factory=list)
    kind: str = "native"  # boundary | agent | native | provider
    source_module: str = "zeus_integration"
    requires_human: bool = False
    dangerous: bool = False
    read_only: bool = False
    mutating: bool = False
    concurrency_safe: bool = True
    aliases: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    invoke: Callable[[dict, str, str], Any] | None = None

    def public(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
            "category": self.category,
            "categories": list(self.categories),
            "kind": self.kind,
            "source_module": self.source_module,
            "requires_human": self.requires_human,
            "dangerous": self.dangerous,
            "read_only": self.read_only,
            "mutating": self.mutating,
            "concurrency_safe": self.concurrency_safe,
            "aliases": list(self.aliases),
            "metadata": dict(self.metadata or {}),
        }


_DOMAIN_BY_INTERNAL = {
    "cryptography": "cryptography_math",
    "reconnaissance": "reconnaissance_analysis",
    "intelligence_analysis": "intelligence_evolution",
    "web_security": "security_network_web",
    "automation_orchestration": "automation_orchestration",
    "reporting_evidence": "reporting_evidence",
    "desktop_control": "desktop_control",
    "blockchain_smart_contract": "blockchain_smart_contract",
    "platform_core": "platform_core",
    "agents": "agents",
}


def _domain_categories(spec: ToolSpec) -> list[str]:
    domains = []
    for category in spec.categories or [spec.category]:
        domain = _DOMAIN_BY_INTERNAL.get(category)
        if domain and domain not in domains:
            domains.append(domain)
    return domains


def _cap_categories(capability: str, method: str) -> list[str]:
    categories: list[str] = []
    for prefix in sorted(_CAPABILITY_CATEGORIES, key=len, reverse=True):
        if capability == prefix or capability.startswith(prefix + "."):
            categories = list(_CAPABILITY_CATEGORIES[prefix])
            break
    if not categories:
        categories = ["platform_core"]
    if "agent.invoke" in capability:
        categories.append("agents")
    return sorted(set(categories))


def _placeholder_invoke(args: dict, actor: str, role: str) -> Any:
    # Boundary and specialist-agent specs are executed by ZeusRuntime based on
    # their kind; this only satisfies the non-null invoke invariant.
    raise RuntimeError("tool dispatch is handled by ZeusRuntime")


class ToolRegistry:
    def __init__(self, runtime):
        self.runtime = runtime
        self._lock = threading.RLock()
        self._specs: dict[str, ToolSpec] = {}
        self._aliases: dict[str, str] = {}
        self.refresh()

    # ---- build / refresh ---------------------------------------------
    def refresh(self) -> list[dict]:
        specs: list[ToolSpec] = []
        specs.extend(self._boundary_tools())
        specs.extend(self._agent_tools())
        try:
            from .native import build_native_tools
            specs.extend(build_native_tools(self.runtime))
        except Exception as exc:
            # A broken native tool must not hide the entire ZEUS surface.
            specs.append(ToolSpec(
                name="zeus.integration.error",
                description=f"Native integration tools failed to load: {exc}",
                input_schema={"type": "object", "properties": {}},
                category="platform_core", kind="native", read_only=True,
                invoke=lambda args, actor, role: {"error": str(exc)}))
        clean = []
        seen: set[str] = set()
        for spec in specs:
            if not spec.name or spec.name in seen or spec.invoke is None:
                continue
            seen.add(spec.name)
            if not spec.categories:
                spec.categories = [spec.category]
            spec.category = spec.categories[0]
            # Always include the category-derived integration domains so every
            # tool can be filtered by the discovery vocabulary.
            derived = _domain_categories(spec)
            spec.categories = sorted(set(spec.categories) | set(derived))
            spec.category = spec.categories[0]
            clean.append(spec)
        aliases: dict[str, str] = {}
        for spec in clean:
            for alias in [spec.name, *spec.aliases]:
                aliases.setdefault(alias, spec.name)
        with self._lock:
            self._specs = {spec.name: spec for spec in clean}
            self._aliases = aliases
        return [spec.public() for spec in clean]

    def _boundary_tools(self) -> list[ToolSpec]:
        ctx = getattr(self.runtime, "ctx", None)
        if ctx is None:
            return []
        api = getattr(ctx, "api", None)
        server = getattr(api, "server", None) if api is not None else None
        if server is None:
            return []
        try:
            catalogue = server.catalogue("operator")
        except Exception:
            return []
        out: list[ToolSpec] = []
        for entry in catalogue:
            if not isinstance(entry, dict):
                continue
            capability = str(entry.get("capability") or "")
            if not capability:
                continue
            cap_requires = bool(entry.get("requires_human"))
            cap_dangerous = bool(entry.get("dangerous"))
            description = str(entry.get("description") or "")
            for method_item in entry.get("methods", []) or []:
                method = method_item if isinstance(method_item, str) else \
                    str((method_item or {}).get("name") or "")
                if not method:
                    continue
                handler = None
                try:
                    handler = server._handlers.get(capability, {}).get(method)
                except Exception:
                    handler = None
                schema = schema_from_callable(handler) if handler is not None else \
                    {"type": "object", "properties": {}, "additionalProperties": True}
                if capability == "agent.invoke" and method == "invoke":
                    schema.get("properties", {}).pop("approved", None)
                    if "required" in schema:
                        schema["required"] = [item for item in schema["required"]
                                              if item != "approved"]
                    schema["additionalProperties"] = False
                    description = (description or "Invoke a specialized agent") + (
                        " Gated actions are authorized by the integration policy; "
                        "caller-supplied self-approval is ignored.")
                handler_doc = ""
                if handler is not None:
                    handler_doc = " ".join((inspect.getdoc(handler) or "").split())
                name = f"{capability}.{method}"
                out.append(ToolSpec(
                    name=name,
                    description=(f"{description or capability} :: {method}"
                                 + (f" — {handler_doc}" if handler_doc else "")),
                    input_schema=schema,
                    categories=_cap_categories(capability, method),
                    kind="boundary",
                    source_module="zeus.api_backend",
                    requires_human=cap_requires,
                    dangerous=cap_dangerous,
                    read_only=False,
                    mutating=bool(cap_requires or cap_dangerous),
                    concurrency_safe=not (cap_requires or cap_dangerous),
                    metadata={"capability": capability, "method": method},
                    invoke=_placeholder_invoke,
                ))
        return out

    def _agent_tools(self) -> list[ToolSpec]:
        ctx = getattr(self.runtime, "ctx", None)
        if ctx is None:
            return []
        manager = getattr(ctx, "specialized", None)
        if manager is None:
            return []
        try:
            descriptions = manager.descriptions()
        except Exception:
            return []
        out: list[ToolSpec] = []
        for item in descriptions:
            key = str(item.get("key") or "")
            if not key:
                continue
            actions = list(item.get("actions") or [])
            gated = set(item.get("approval_actions") or [])
            purpose = str(item.get("purpose") or "")
            agent_name = str(item.get("name") or key)
            categories = list(_AGENT_CATEGORIES.get(key, ["agents"]))
            if "agents" not in categories:
                categories.append("agents")
            for action in actions:
                action = str(action)
                name = f"agent.{key}.{action}"
                requires_human = action in gated
                out.append(ToolSpec(
                    name=name,
                    description=(f"{agent_name} agent [{key}] :: {action} — {purpose}"
                                 + (" [gated; authorized by integration policy]"
                                    if requires_human else "")
                                 + " Parameters may be supplied as {'params': {...}} "
                                   "or as flat arguments."),
                    input_schema={
                        "type": "object",
                        "properties": {
                            "params": {
                                "type": "object",
                                "description": "Parameters for the agent action",
                                "additionalProperties": True,
                            }
                        },
                        "additionalProperties": True,
                    },
                    categories=sorted(set(categories)),
                    kind="agent",
                    source_module="zeus.specialized_agents",
                    requires_human=requires_human,
                    dangerous=requires_human,
                    read_only=False,
                    mutating=requires_human,
                    concurrency_safe=not requires_human,
                    metadata={"agent": key, "action": action},
                    invoke=_placeholder_invoke,
                ))
        return out

    # ---- query --------------------------------------------------------
    def list_tools(self, *, category: str = "", kind: str = "",
                   query: str = "", refresh: bool = True) -> list[dict]:
        if refresh:
            self.refresh()
        with self._lock:
            specs = list(self._specs.values())
        if category:
            specs = [spec for spec in specs
                     if category in spec.categories or spec.category == category]
        if kind:
            specs = [spec for spec in specs if spec.kind == kind]
        if query:
            needle = str(query).lower()
            specs = [spec for spec in specs
                     if needle in spec.name.lower()
                     or needle in spec.description.lower()
                     or any(needle in item for item in spec.categories)]
        return [spec.public() for spec in specs]

    def resolve(self, name: str) -> ToolSpec | None:
        with self._lock:
            canonical = self._aliases.get(str(name or "").strip())
            if canonical is None:
                # Refresh once to pick up dynamically added agents/methods.
                pass
            else:
                return self._specs.get(canonical)
        self.refresh()
        with self._lock:
            canonical = self._aliases.get(str(name or "").strip())
            return self._specs.get(canonical) if canonical else None

    def get(self, name: str) -> ToolSpec:
        spec = self.resolve(name)
        if spec is None:
            raise KeyError(name)
        return spec

    def describe_tool(self, name: str) -> dict | None:
        spec = self.resolve(name)
        if spec is None:
            return None
        item = spec.public()
        item["aliases"] = sorted({alias for alias, target in self._aliases.items()
                                  if target == spec.name})
        return item
