"""Multi-tool task orchestration with DAG steps, concurrency, findings and reports.

Execution model:
* steps are validated into an acyclic dependency graph;
* independent steps run concurrently when their tools are marked concurrency-safe;
* structured results are available to later steps through ``${steps.<id>.result...}``;
* duplicate operations with identical resolved tool+arguments are deduplicated;
* findings are aggregated, exact duplicates merged, conflicting claims grouped;
* verification steps are derived from configurable rules and run automatically;
* status/logs/results/reports persist in SQLite and every step is cancellable.
"""
from __future__ import annotations

import concurrent.futures
import copy
import hashlib
import json
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Any

from .errors import BadRequest, Conflict, NotFound, ToolError
from .util import canonical_json, digest, json_safe, redact, truncate_text, utcnow

_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_TEMPLATE_RE = re.compile(r"\$\{([^}]+)\}")
_TERMINAL = {"completed", "failed", "skipped", "cancelled"}


# ---- tool planning -------------------------------------------------------

_STOPWORDS = {
    "the", "and", "for", "with", "from", "into", "that", "this", "all", "use",
    "using", "run", "perform", "check", "task", "goal", "please", "then",
    "agent", "agents", "tool", "tools", "module", "modules", "capability",
}


def _tokens(text: str) -> set[str]:
    words = re.findall(r"[a-zA-Z0-9]+", str(text or "").lower())
    out = set()
    for word in words:
        if len(word) < 2 or word in _STOPWORDS:
            continue
        out.add(word)
        for part in re.split(r"[_\-/]", word):
            if len(part) >= 2 and part not in _STOPWORDS:
                out.add(part)
    return out


#: Required agent-action parameters, mirrored from ``zeus/specialized_agents.py``
#: where each handler raises ``parameter '<name>' is required`` (verified by
#: static scan of the handler bodies; keep in sync with that module). Agent specs
#: carry a free-form ``params`` object (any agent accepts flat args), so the
#: planner cannot see these from the tool schema; without this map it would
#: schedule steps that can only fail at runtime and abort dependent work.
_AGENT_REQUIRED_PARAMS: dict[tuple[str, str], tuple[str, ...]] = {
    ("cryptography", "analyse"): ("text",),
    ("cryptography", "classical"): ("text",),
    ("cryptography", "keys"): ("name",),
    ("cryptography", "known_plaintext"): ("ciphertext_hex", "plaintext"),
    ("cryptography", "research"): ("text",),
    ("reconnaissance", "dns"): ("host",),
    ("reconnaissance", "ports"): ("target",),
    ("reconnaissance", "scan"): ("target",),
    ("reconnaissance", "scope"): ("target",),
    ("vulnerability_assessment", "advise"): ("cwe",),
    ("vulnerability_assessment", "cvss"): ("vector",),
    ("code_intelligence", "analyse"): ("path",),
    ("code_intelligence", "call_graph"): ("path",),
    ("code_intelligence", "export"): ("path",),
    ("code_intelligence", "references"): ("symbol",),
    ("network_intelligence", "probe"): ("host", "port"),
    ("evolution", "capabilities"): ("module", "name"),
    ("evolution", "compare"): ("uid",),
    ("evolution", "evaluate"): ("uid",),
    ("evolution", "genomes"): ("module",),
    ("evolution", "optimize"): ("parameter", "run_id"),
    ("evolution", "promote"): ("uid",),
    ("evolution", "versions"): ("from", "version"),
    ("qa", "health"): ("error", "module"),
    ("research", "fetch"): ("url",),
    ("research", "note"): ("title",),
    ("research", "read"): ("path",),
    ("research", "search"): ("q",),
    ("documentation", "outline"): ("path",),
    ("documentation", "read"): ("path",),
    ("documentation", "search"): ("q",),
    ("intelligence_coordinator", "dispatch"): ("agent", "action"),
    ("intelligence_coordinator", "route"): ("query",),
}


def _agent_required(tool: dict) -> tuple[str, ...]:
    """Required params for an agent-action tool, or () when unknown/native."""
    if tool.get("kind") != "agent":
        return ()
    meta = tool.get("metadata") or {}
    agent = str(meta.get("agent") or "")
    action = str(meta.get("action") or "")
    return _AGENT_REQUIRED_PARAMS.get((agent, action), ())


def _missing_agent_params(tool: dict, args: dict) -> list[str]:
    required = _agent_required(tool)
    if not required:
        return []
    flat = dict(args or {})
    params = flat.get("params")
    if isinstance(params, dict):
        merged = {**params, **flat}
    else:
        merged = flat
    missing = []
    for name in required:
        value = merged.get(name)
        if value is None or (isinstance(value, str) and not value.strip()):
            missing.append(name)
    return missing


class ToolPlanner:
    """Deterministic relevance ranking over the dynamically discovered tools."""

    _EXCLUDED_PREFIXES = (
        "zeus.task.", "zeus.orchestrate", "zeus.providers.select",
        "zeus.providers.reconnect", "zeus.projects.create", "zeus.projects.select",
        "zeus.projects.scope.set", "zeus.models.chat", "zeus.discover",
        "zeus.tools.list", "zeus.tools.describe", "zeus.policy.status",
    )

    def __init__(self, registry):
        self.registry = registry

    def _catalogue(self) -> list[dict]:
        self.registry.refresh()
        return self.registry.list_tools()

    def _score(self, tool: dict, goal_tokens: set[str], query_lower: str) -> tuple[float, list[str]]:
        name = tool["name"]
        if name.startswith(self._EXCLUDED_PREFIXES):
            return 0.0, []
        if tool.get("kind") == "native" and name in ("zeus.payloads.render",
                                                    "zeus.payloads.manifest"):
            # Only select payload rendering when the goal asks for it explicitly.
            if "payload" not in goal_tokens:
                return 0.0, []
        name_tokens = _tokens(name)
        desc_tokens = _tokens(tool.get("description", ""))
        category_tokens = _tokens(" ".join(tool.get("categories") or []))
        matched: list[str] = []
        score = 0.0
        for token in goal_tokens:
            if token in name_tokens:
                score += 4.0
                matched.append(token)
            elif token in category_tokens:
                score += 2.0
                matched.append(token)
            elif token in desc_tokens:
                score += 1.0
                matched.append(token)
        if query_lower and len(query_lower) > 3 and query_lower in name.lower():
            score += 3.0
        # Prefer specialist actions over generic boundary calls for the same match.
        if tool.get("kind") == "agent" and score > 0:
            score += 0.5
        if tool.get("dangerous") and score > 0:
            score -= 0.25
        return score, sorted(set(matched))

    def rank(self, query: str, *, limit: int | None = None) -> list[dict]:
        tools = self._catalogue()
        goal_tokens = _tokens(query)
        query_lower = str(query or "").strip().lower()
        scored = []
        for tool in tools:
            score, matched = self._score(tool, goal_tokens, query_lower)
            if score <= 0:
                continue
            scored.append({
                "name": tool["name"],
                "score": round(score, 2),
                "kind": tool["kind"],
                "categories": tool["categories"],
                "description": truncate_text(tool["description"], 260),
                "matched_terms": matched,
                "requires_human": tool["requires_human"],
                "dangerous": tool["dangerous"],
            })
        scored.sort(key=lambda item: (-item["score"], item["name"]))
        if limit is not None:
            scored = scored[:max(1, int(limit))]
        return scored

    def _build_args(self, tool: dict, context: dict, explicit: dict | None,
                    project_id: str) -> tuple[dict | None, list[str]]:
        schema = tool.get("input_schema") or {}
        props = schema.get("properties") or {}
        required = list(schema.get("required") or [])
        args: dict[str, Any] = dict(explicit or {})
        missing: list[str] = []
        reserved = {"goal", "task_id", "project_id", "context", "steps", "conflict"}
        for prop in props:
            if prop not in args:
                if prop in context:
                    args[prop] = context[prop]
                elif prop == "project_id" and project_id:
                    args[prop] = project_id
        if "params" in props:
            if "params" not in args:
                explicit_params = context.get("params") if isinstance(context.get("params"), dict) else None
                if explicit_params is not None:
                    args["params"] = dict(explicit_params)
                else:
                    params = {k: v for k, v in context.items()
                              if k not in reserved and k not in props}
                    if params:
                        args["params"] = params
            elif not isinstance(args.get("params"), dict):
                missing.append("params (object)")
        for name in required:
            value = args.get(name)
            if value is None or (isinstance(value, str) and not value.strip()):
                missing.append(name)
        if any(part in missing for part in required):
            return None, missing
        if missing and not args:
            return None, missing
        return args, []

    def plan(self, goal: str, context: dict | None = None, project_id: str = "",
             options: dict | None = None) -> dict:
        context = dict(context or {})
        options = dict(options or {})
        goal = str(goal or "").strip()
        if not goal:
            raise BadRequest("goal is required")
        ranked = self.rank(goal)
        include = set(options.get("include_tools") or [])
        exclude = set(options.get("exclude_tools") or [])
        if include:
            all_tools = {tool["name"]: tool for tool in self._catalogue()}
            for name in include:
                if name in all_tools and name not in {item["name"] for item in ranked}:
                    ranked.append({
                        "name": name, "score": 10.0, "kind": all_tools[name]["kind"],
                        "categories": all_tools[name]["categories"],
                        "description": all_tools[name]["description"],
                        "matched_terms": ["explicit"], "requires_human": all_tools[name]["requires_human"],
                        "dangerous": all_tools[name]["dangerous"],
                    })
        max_steps = int(options.get("max_steps") or 32)
        from .config import DEFAULT_CONFIG
        configured = self.registry.runtime.config.get("tasks.max_task_steps", 128)
        max_steps = max(1, min(int(configured), max_steps))
        step_args = options.get("step_args") if isinstance(options.get("step_args"), dict) else {}
        allow_dangerous = bool(options.get("allow_dangerous", False))
        steps: list[dict] = []
        skipped: list[dict] = []
        followed: list[dict] = []
        categories_covered: set[str] = set()
        for entry in ranked:
            name = entry["name"]
            if name in exclude:
                continue
            tool = self.registry.resolve(name)
            if tool is None:
                continue
            if (entry.get("dangerous") or entry.get("requires_human")) and not allow_dangerous \
                    and name not in include:
                skipped.append({"tool": name, "reason": "requires explicit authorization/args"})
                continue
            args, missing = self._build_args(
                tool.public(), context, step_args.get(name), project_id)
            if args is None:
                skipped.append({"tool": name, "reason": "missing arguments: " + ", ".join(missing)})
                continue
            missing_agent = _missing_agent_params(tool.public(), args)
            if missing_agent:
                skipped.append({"tool": name,
                                "reason": "agent action requires parameters not supplied: "
                                          + ", ".join(missing_agent)})
                continue
            if len(steps) >= max_steps:
                skipped.append({"tool": name, "reason": "task safety step limit reached"})
                continue
            step_id = "step_" + re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_")[:50]
            base_id = step_id
            suffix = 2
            while any(item["id"] == step_id for item in steps):
                step_id = f"{base_id}_{suffix}"
                suffix += 1
            stage = 2 if ("reporting_evidence" in tool.categories and
                          tool.kind in ("native", "agent")) else 1
            steps.append({
                "id": step_id,
                "tool": name,
                "args": args,
                "depends_on": [],
                "description": f"Planned {name}",
                "planned_stage": stage,
            })
            followed.append(entry)
            categories_covered.update(tool.categories)
        # Reporting steps depend on analysis steps; other independent steps stay parallel.
        analysis_ids = [step["id"] for step in steps
                        if step.get("planned_stage") == 1]
        for step in steps:
            if step.get("planned_stage") == 2 and analysis_ids:
                step["depends_on"] = list(analysis_ids)
            step.pop("planned_stage", None)
        return {
            "goal": goal,
            "project_id": project_id,
            "steps": steps,
            "recommended_tools": followed,
            "all_matches": ranked,
            "skipped_tools": skipped,
            "categories_covered": sorted(categories_covered),
            "ts": utcnow(),
            "notes": ("Dependencies are explicit in depends_on; independent steps may run "
                      "concurrently. Fill missing arguments in context/step_args before submit."),
        }


# ---- template / condition resolution ------------------------------------

class TemplateError(ValueError):
    pass


def resolve_template(value: Any, root: dict) -> Any:
    if isinstance(value, str):
        match = _TEMPLATE_RE.fullmatch(value.strip())
        if match:
            return _lookup_path(match.group(1).strip(), root)
        def replace(found: re.Match) -> str:
            resolved = _lookup_path(found.group(1).strip(), root)
            if isinstance(resolved, (dict, list)):
                return json.dumps(json_safe(resolved), sort_keys=True)
            return str(resolved)
        return _TEMPLATE_RE.sub(replace, value)
    if isinstance(value, dict):
        return {key: resolve_template(item, root) for key, item in value.items()}
    if isinstance(value, list):
        return [resolve_template(item, root) for item in value]
    return value


def _lookup_path(path: str, root: dict) -> Any:
    if not path:
        raise TemplateError("empty template expression")
    parts = path.split(".")
    current: Any = root
    consumed = 0
    # First component may be a direct root key (e.g. context, steps, conflict).
    first = parts[0]
    if isinstance(current, dict) and first in current:
        current = current[first]
        consumed = 1
    elif isinstance(current, dict) and first in _flatten_root_keys(current):
        # Allow context keys to be referenced as ${key} directly.
        current = _flatten_root_keys(current)[first]
        consumed = 1
    else:
        raise TemplateError(f"template reference not found: {path}")
    for part in parts[consumed:]:
        if isinstance(current, dict):
            if part in current:
                current = current[part]
                continue
            # Permit context keys containing dots.
            if consumed == 1 and parts[0] == "context":
                remainder = ".".join(parts[consumed:])
                if remainder in current:
                    return current[remainder]
            raise TemplateError(f"template reference not found: {path} (at {part!r})")
        if isinstance(current, (list, tuple)):
            try:
                current = current[int(part)]
                continue
            except (ValueError, IndexError):
                raise TemplateError(f"template index invalid: {path}") from None
        if hasattr(current, part):
            current = getattr(current, part)
            continue
        raise TemplateError(f"template reference not found: {path} (at {part!r})")
    return current


def _flatten_root_keys(root: dict) -> dict:
    context = root.get("context")
    if isinstance(context, dict):
        return {**root, **context}
    return root


def _parse_literal(text: str) -> Any:
    text = text.strip()
    if not text:
        return ""
    if text.startswith(("'", '"')) and text.endswith(("'", '"')) and len(text) >= 2:
        return text[1:-1]
    lowered = text.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered in ("null", "none"):
        return None
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        pass
    return text


def _eval_when(expression: Any, root: dict) -> bool:
    if expression is None or expression is True:
        return True
    if expression is False:
        return False
    if isinstance(expression, (int, float)):
        return bool(expression)
    if not isinstance(expression, str):
        return bool(expression)
    text = expression.strip()
    if not text:
        return True
    if _TEMPLATE_RE.fullmatch(text):
        try:
            return bool(resolve_template(text, root))
        except TemplateError:
            return False
    match = re.match(r"^(.*?)\s*(==|!=|>=|<=|>|<)\s*(.*?)$", text)
    if match:
        left_raw, op, right_raw = match.groups()
        def resolve_side(raw: str) -> Any:
            raw = raw.strip()
            if _TEMPLATE_RE.search(raw):
                try:
                    return resolve_template(raw, root)
                except TemplateError:
                    return raw
            return _parse_literal(raw)
        left, right = resolve_side(left_raw), resolve_side(right_raw)
        if isinstance(left, str) and isinstance(right, (int, float)):
            try:
                left = float(left)
            except ValueError:
                pass
        if isinstance(right, str) and isinstance(left, (int, float)):
            try:
                right = float(right)
            except ValueError:
                pass
        try:
            if op == "==":
                return left == right
            if op == "!=":
                return left != right
            if op == ">=":
                return left >= right
            if op == "<=":
                return left <= right
            if op == ">":
                return left > right
            if op == "<":
                return left < right
        except TypeError:
            return False
        return False
    lowered = text.lower()
    if lowered in ("false", "0", "no", "off"):
        return False
    if lowered in ("true", "1", "yes", "on"):
        return True
    return True


# ---- findings aggregation ------------------------------------------------

_SIG_FIELDS = (
    "severity", "status", "verdict", "decision", "classification", "permitted",
    "value", "result", "open", "reachable", "confidence", "kind", "evidence",
    "ports", "open_ports", "count", "status_code", "content_type",
)


_ZEUS_CONCLUSION_KINDS = ("confirmed", "hypothesis")
_VALUE_FIELDS = ("value", "values", "ports", "open_ports", "permitted",
                 "classification", "status_code", "content_type", "output")


def _normalise_finding(item: dict, step_id: str, tool: str) -> dict | None:
    if not isinstance(item, dict):
        return None
    target = str(item.get("target") or item.get("asset") or item.get("host")
                 or item.get("url") or "")
    category = str(item.get("category") or item.get("kind")
                   or item.get("type") or "")
    title = str(item.get("title") or item.get("name") or "")
    key = item.get("id") or item.get("key") or item.get("fingerprint")
    if not key:
        # ZEUS ``crypto_engine.Finding`` items are conclusions with a title,
        # detail, kind (confirmed/hypothesis) and evidence class. Key them by
        # title so independent analyses of the same thing can be compared.
        if title and ("evidence" in item or item.get("kind") in _ZEUS_CONCLUSION_KINDS):
            key = title
        elif target and category:
            key = f"{target}|{category}"
        elif category and title:
            key = f"{category}|{title}"
        elif target:
            key = target
        else:
            key = title or digest(item)[:16]
    key = str(key)
    sig_payload = {field: item.get(field) for field in _SIG_FIELDS if field in item}
    if not sig_payload:
        # Fall back to the conclusion/claim fields rather than the whole
        # object, so free-text prose does not manufacture false conflicts.
        sig_payload = {field: item.get(field) for field in _VALUE_FIELDS
                       if field in item}
        if not sig_payload and title:
            sig_payload = {field: item.get(field) for field in
                           ("title", "kind", "status", "permitted",
                            "classification", "severity") if field in item}
        if not sig_payload:
            sig_payload = item
    value_signature = digest(sig_payload)
    return {
        "key": key,
        "target": target,
        "category": category or title or "finding",
        "title": title or category or key,
        "severity": str(item.get("severity") or item.get("level") or "info"),
        "status": str(item.get("status") or item.get("verification") or ""),
        "value_signature": value_signature,
        "fingerprint": digest(item),
        "data": item,
        "sources": [{"step_id": step_id, "tool": tool}],
    }


def _extract_findings_from_result(result: Any, step_id: str, tool: str,
                                  depth: int = 0) -> list[dict]:
    if depth > 4:
        return []
    out: list[dict] = []
    if isinstance(result, list):
        for item in result[:1000]:
            if isinstance(item, dict):
                normalised = _normalise_finding(item, step_id, tool)
                if normalised:
                    out.append(normalised)
        return out
    if not isinstance(result, dict):
        return out
    for list_key in ("findings", "issues", "results"):
        value = result.get(list_key)
        if isinstance(value, list):
            for item in value[:1000]:
                if isinstance(item, dict):
                    normalised = _normalise_finding(item, step_id, tool)
                    if normalised:
                        out.append(normalised)
    if isinstance(result.get("result"), (dict, list)):
        out.extend(_extract_findings_from_result(result["result"], step_id, tool, depth + 1))
    # Synthesize structured findings from common ZEUS result shapes.
    host = result.get("host")
    ports = result.get("open_ports", result.get("ports"))
    if host and isinstance(ports, list):
        item = {
            "id": f"ports:{host}",
            "target": host,
            "category": "ports",
            "title": f"Open ports for {host}",
            "severity": "info",
            "status": "observed",
            "value": sorted(str(port) for port in ports),
            "count": len(ports),
        }
        out.append(_normalise_finding(item, step_id, tool))  # type: ignore[arg-type]
    target = result.get("target")
    if target and ("permitted" in result or "classification" in result):
        item = {
            "id": f"scope:{target}",
            "target": str(target),
            "category": "scope",
            "title": f"Scope verdict for {target}",
            "severity": "info",
            "status": "observed",
            "permitted": result.get("permitted"),
            "classification": result.get("classification"),
            "detail": result.get("reason") or result.get("detail") or "",
        }
        out.append(_normalise_finding(item, step_id, tool))  # type: ignore[arg-type]
    url = result.get("url")
    if url and ("status" in result or "status_code" in result):
        item = {
            "id": f"http:{url}",
            "target": str(url),
            "category": "http",
            "title": f"HTTP response for {url}",
            "severity": "info",
            "status": "observed",
            "status_code": result.get("status_code", result.get("status")),
            "content_type": result.get("content_type", ""),
        }
        out.append(_normalise_finding(item, step_id, tool))  # type: ignore[arg-type]
    return [item for item in out if item]


def aggregate_findings(steps: list[dict], *, include_verification: bool = False) -> dict:
    extracted: list[dict] = []
    for step in steps:
        if step.get("is_verification") and not include_verification:
            continue
        if step.get("status") not in ("completed", "completed_with_errors"):
            continue
        result = step.get("result")
        extracted.extend(_extract_findings_from_result(
            result, step.get("id", ""), step.get("tool", "")))
    # Exact duplicate merge by fingerprint; same key+signature merged too.
    merged: dict[tuple[str, str], dict] = {}
    for finding in extracted:
        merge_key = (finding["key"], finding["value_signature"])
        existing = merged.get(merge_key)
        if existing is None:
            merged[merge_key] = copy.deepcopy(finding)
            merged[merge_key]["occurrences"] = 1
        else:
            existing["occurrences"] = int(existing.get("occurrences", 1)) + 1
            for source in finding["sources"]:
                if source not in existing["sources"]:
                    existing["sources"].append(source)
    findings = list(merged.values())
    by_key: dict[str, list[dict]] = {}
    for finding in findings:
        by_key.setdefault(finding["key"], []).append(finding)
    conflicts: list[dict] = []
    for key, group in sorted(by_key.items()):
        signatures = {item["value_signature"] for item in group}
        if len(signatures) <= 1:
            continue
        target = next((item.get("target") for item in group if item.get("target")), "")
        category = next((item.get("category") for item in group if item.get("category")), "finding")
        conflicts.append({
            "id": "conflict-" + digest({"key": key, "signatures": sorted(signatures)})[:12],
            "key": key,
            "target": target,
            "category": category,
            "message": f"Conflicting values reported for {key!r} ({len(signatures)} distinct claims)",
            "claims": [{
                "value_signature": item["value_signature"],
                "severity": item.get("severity"),
                "status": item.get("status"),
                "title": item.get("title"),
                "sources": item.get("sources", []),
                "data": item.get("data"),
            } for item in sorted(group, key=lambda entry: entry["value_signature"])],
            "verification_step_ids": [],
            "verification": [],
            "resolution": "unverified",
        })
    return {"findings": findings, "conflicts": conflicts,
            "sources": len(steps)}


def _rule_matches(rule: dict, conflict: dict) -> bool:
    category = str(conflict.get("category") or "")
    key = str(conflict.get("key") or "")
    if rule.get("when_category"):
        wanted = rule["when_category"]
        if isinstance(wanted, str):
            wanted = [wanted]
        if category not in wanted and not any(str(item) in key for item in wanted):
            return False
    if rule.get("when_key_contains") and str(rule["when_key_contains"]) not in key:
        return False
    if rule.get("when_category_contains") and str(rule["when_category_contains"]) not in category:
        return False
    return True


def derive_verification_steps(conflicts: list[dict], rules: dict | list | None,
                              existing_steps: list[dict], next_index: int = 1) -> tuple[list[dict], list[dict]]:
    """Build follow-up verification steps for conflicts using configurable rules."""
    normalised_rules: list[dict] = []
    if isinstance(rules, dict):
        for name, value in rules.items():
            if isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        normalised_rules.append(dict(item))
            elif isinstance(value, dict):
                rule = dict(value)
                rule.setdefault("name", name)
                normalised_rules.append(rule)
    elif isinstance(rules, list):
        normalised_rules.extend(item for item in rules if isinstance(item, dict))
    default_rules = [
        {"name": "scope-preview", "when_category": ["scope"],
         "tool": "agent.reconnaissance.scope",
         "args": {"target": "${conflict.target}", "project_id": "${project_id}"}},
        {"name": "ports-rescan", "when_category": ["ports"],
         "tool": "agent.reconnaissance.ports",
         "args": {"host": "${conflict.target}"}},
    ]
    if not normalised_rules:
        normalised_rules = default_rules
    new_steps: list[dict] = []
    unresolved: list[dict] = []
    already_verified = {
        step.get("verification_of") for step in existing_steps
        if step.get("is_verification") and step.get("verification_of")
    }
    for conflict in conflicts:
        conflict_id = str(conflict.get("id") or "")
        if conflict.get("verification_step_ids") or conflict_id in already_verified:
            continue
        chosen = None
        for rule in normalised_rules:
            if _rule_matches(rule, conflict):
                chosen = rule
                break
        if not chosen or not chosen.get("tool"):
            conflict["resolution"] = "manual_review"
            conflict["note"] = ("No verification rule matched; conflicting claims require "
                                "manual review.")
            unresolved.append(conflict)
            continue
        step_id = f"verify_{next_index}"
        next_index += 1
        args = copy.deepcopy(chosen.get("args") or {})
        step = {
            "id": step_id,
            "tool": str(chosen["tool"]),
            "args": args,
            "depends_on": [],
            "is_verification": True,
            "verification_of": conflict_id,
            "verification_conflict_key": conflict["key"],
            "verification_rule": str(chosen.get("name") or chosen["tool"]),
            "description": f"Verify conflict {conflict['key']}",
            "conflict": copy.deepcopy(conflict),
        }
        new_steps.append(step)
        conflict["verification_step_ids"].append(step_id)
        conflict["resolution"] = "verification_pending"
    return new_steps, unresolved


# ---- task engine ---------------------------------------------------------

class TaskEngine:
    def __init__(self, runtime):
        self.runtime = runtime
        self.db = runtime.db
        self.config = runtime.config
        self._lock = threading.RLock()
        self._cancel_events: dict[str, threading.Event] = {}
        self._threads: dict[str, threading.Thread] = {}
        self.reports_dir = Path(runtime.integration_dir) / "reports"
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.planner = ToolPlanner(runtime.registry)

    def close(self) -> None:
        with self._lock:
            for event in self._cancel_events.values():
                event.set()
        for thread in list(self._threads.values()):
            thread.join(timeout=0.2)

    # ---- validation / planning ---------------------------------------
    def plan(self, goal: str, context: dict | None = None, project_id: str = "",
             options: dict | None = None) -> dict:
        return self.planner.plan(goal, context=context, project_id=project_id,
                                 options=options)

    def _normalise_steps(self, raw_steps: list[dict]) -> list[dict]:
        if not isinstance(raw_steps, list) or not raw_steps:
            raise BadRequest("steps must be a non-empty array")
        max_steps = int(self.config.get("tasks.max_task_steps", 128) or 128)
        if len(raw_steps) > max_steps:
            raise BadRequest(f"too many steps ({len(raw_steps)}); safety limit is {max_steps}")
        steps: list[dict] = []
        ids: set[str] = set()
        for index, item in enumerate(raw_steps):
            if not isinstance(item, dict):
                raise BadRequest(f"step #{index + 1} must be an object")
            step = copy.deepcopy(item)
            step_id = str(step.get("id") or f"step_{index + 1}")
            if not _ID_RE.match(step_id):
                raise BadRequest(f"invalid step id {step_id!r}; use letters, digits, _ or -")
            if step_id in ids:
                raise BadRequest(f"duplicate step id: {step_id}")
            ids.add(step_id)
            tool_name = str(step.get("tool") or "").strip()
            if not tool_name:
                raise BadRequest(f"step {step_id} is missing tool")
            if self.runtime.registry.resolve(tool_name) is None:
                raise BadRequest(f"step {step_id} references unknown tool: {tool_name}")
            args = step.get("args", {})
            if args is None:
                args = {}
            if not isinstance(args, dict):
                raise BadRequest(f"step {step_id} args must be an object")
            deps = step.get("depends_on", [])
            if deps is None:
                deps = []
            if isinstance(deps, str):
                deps = [deps]
            if not isinstance(deps, list):
                raise BadRequest(f"step {step_id} depends_on must be an array")
            deps = [str(dep) for dep in deps]
            for dep in deps:
                if dep not in ids and not any(
                        str(other.get("id") or f"step_{i + 1}") == dep
                        for i, other in enumerate(raw_steps)):
                    raise BadRequest(f"step {step_id} depends on unknown step {dep!r}")
            try:
                retry = max(0, min(10, int(step.get("retry", 0) or 0)))
            except (TypeError, ValueError):
                raise BadRequest(f"step {step_id} retry must be an integer") from None
            step.update({
                "id": step_id,
                "tool": tool_name,
                "args": args,
                "depends_on": list(dict.fromkeys(deps)),
                "when": step.get("when"),
                "save_as": str(step.get("save_as") or ""),
                "retry": retry,
                "continue_on_error": bool(step.get("continue_on_error", False)),
                "status": step.get("status") if step.get("status") in
                ("completed", "failed", "skipped", "cancelled") else "pending",
                "result": step.get("result"),
                "error": str(step.get("error") or ""),
                "attempts": int(step.get("attempts", 0) or 0),
                "started": str(step.get("started") or ""),
                "finished": str(step.get("finished") or ""),
                "elapsed_ms": float(step.get("elapsed_ms", 0.0) or 0.0),
            })
            if step.get("timeout_seconds") is not None:
                try:
                    step["timeout_seconds"] = max(0.05, float(step["timeout_seconds"]))
                except (TypeError, ValueError):
                    raise BadRequest(f"step {step_id} timeout_seconds must be a number") from None
            if step.get("is_verification"):
                step["is_verification"] = True
            steps.append(step)
        self._validate_acyclic(steps)
        return steps

    def _validate_acyclic(self, steps: list[dict]) -> None:
        by_id = {step["id"]: step for step in steps}
        visiting: set[str] = set()
        visited: set[str] = set()

        def visit(step_id: str, trail: list[str]) -> None:
            if step_id in visited:
                return
            if step_id in visiting:
                raise BadRequest("dependency cycle detected: " + " -> ".join(trail + [step_id]))
            visiting.add(step_id)
            for dep in by_id[step_id].get("depends_on", []):
                if dep not in by_id:
                    raise BadRequest(f"step {step_id} depends on unknown step {dep!r}")
                visit(dep, trail + [step_id])
            visiting.remove(step_id)
            visited.add(step_id)

        for step in steps:
            visit(step["id"], [])

    # ---- submit / monitor / cancel -----------------------------------
    def submit(self, *, goal: str, steps: list[dict] | None = None,
               plan: dict | None = None, context: dict | None = None,
               options: dict | None = None, project_id: str = "",
               actor: str = "", role: str = "operator",
               auto_plan: bool = False) -> dict:
        goal = str(goal or "").strip()
        if not goal:
            raise BadRequest("goal is required")
        ctx = getattr(self.runtime, "ctx", None)
        if ctx is None:
            raise ToolError("ZEUS context is unavailable", status=503)
        if project_id:
            try:
                ctx.db.project(project_id)
            except Exception:
                raise BadRequest(f"unknown project: {project_id}") from None
        else:
            project_id = str(getattr(ctx, "project_id", "") or "")
        context = dict(context or {})
        options = dict(options or {})
        if plan and not steps:
            steps = plan.get("steps") if isinstance(plan, dict) else None
        if not steps and auto_plan:
            built = self.plan(goal, context=context, project_id=project_id,
                              options=options)
            steps = built.get("steps")
            options.setdefault("plan", built)
            if not steps:
                raise BadRequest("auto-plan found no executable tools; supply steps or "
                                 "context/step_args (see zeus.task.plan detail)")
        normalised = self._normalise_steps(list(steps or []))
        if self.db.count_tasks() >= int(self.config.get("tasks.max_tasks", 2000) or 2000):
            raise BadRequest("task history limit reached; clean old integration tasks")
        task_id = "T-" + secrets.token_hex(6)
        actor = actor or self.runtime.policy.operator_identity
        task = self.db.create_task(
            task_id=task_id, goal=goal, actor=actor, role=role,
            project_id=project_id, options=options, context=context,
            steps=normalised)
        event = threading.Event()
        with self._lock:
            self._cancel_events[task_id] = event
        self.db.add_log(task_id, "task queued", data={"goal": goal, "steps": len(normalised)})
        thread = threading.Thread(target=self._run_task_wrapper, args=(task_id,),
                                  name=f"zeus-task-{task_id}", daemon=True)
        with self._lock:
            self._threads[task_id] = thread
        thread.start()
        return self.status(task_id)

    def _run_task_wrapper(self, task_id: str) -> None:
        try:
            self._run_loop(task_id)
        except Exception as exc:
            self.db.add_log(task_id, f"task runner crashed: {type(exc).__name__}: {exc}",
                            level="error")
            try:
                task = self.db.get_task(task_id) or {}
                if task.get("status") in ("queued", "running"):
                    self.db.update_task(task_id, status="failed",
                                        finished=utcnow(),
                                        error=f"{type(exc).__name__}: {exc}")
            except Exception:
                pass
        finally:
            with self._lock:
                self._cancel_events.pop(task_id, None)

    def _cancel_event(self, task_id: str) -> threading.Event:
        with self._lock:
            event = self._cancel_events.get(task_id)
            if event is None:
                event = threading.Event()
                self._cancel_events[task_id] = event
            return event

    def _is_cancelled(self, task_id: str, event: threading.Event | None = None) -> bool:
        if event is not None and event.is_set():
            return True
        task = self.db.get_task(task_id) or {}
        return bool(task.get("cancel_requested")) or task.get("status") == "cancelled"

    def status(self, task_id: str) -> dict:
        task = self.db.get_task(task_id)
        if task is None:
            raise NotFound(f"unknown task: {task_id}")
        steps = list(task.get("steps") or [])
        counts: dict[str, int] = {}
        for step in steps:
            status = str(step.get("status") or "pending")
            counts[status] = counts.get(status, 0) + 1
        total = len(steps)
        done = sum(counts.get(item, 0) for item in ("completed", "failed", "skipped", "cancelled"))
        return {
            "id": task["id"],
            "goal": task.get("goal", ""),
            "status": task.get("status", ""),
            "project_id": task.get("project_id", ""),
            "actor": task.get("actor", ""),
            "role": task.get("role", ""),
            "parent_id": task.get("parent_id", ""),
            "created": task.get("created", ""),
            "started": task.get("started", ""),
            "finished": task.get("finished", ""),
            "updated": task.get("updated", ""),
            "error": task.get("error", ""),
            "cancel_requested": bool(task.get("cancel_requested")),
            "progress": {
                "total": total,
                "done": done,
                "percent": round((done / total) * 100, 1) if total else 0.0,
                "counts": counts,
            },
            "steps": steps,
            "options": task.get("options", {}),
            "context": task.get("context", {}),
        }

    def list(self, limit: int = 50, status: str = "") -> list[dict]:
        tasks = self.db.list_tasks(limit=limit, status=status)
        out = []
        for task in tasks:
            steps = task.get("steps") or []
            counts: dict[str, int] = {}
            for step in steps:
                name = str(step.get("status") or "pending")
                counts[name] = counts.get(name, 0) + 1
            out.append({
                "id": task["id"], "goal": task.get("goal", ""),
                "status": task.get("status", ""),
                "project_id": task.get("project_id", ""),
                "created": task.get("created", ""),
                "started": task.get("started", ""),
                "finished": task.get("finished", ""),
                "error": task.get("error", ""),
                "progress": {"total": len(steps), "counts": counts},
            })
        return out

    def result(self, task_id: str) -> dict:
        task = self.db.get_task(task_id)
        if task is None:
            raise NotFound(f"unknown task: {task_id}")
        return {
            "task": {key: value for key, value in task.items()
                     if key not in ("report_md",)},
            "result": task.get("result", {}),
            "report_md": task.get("report_md", ""),
        }

    def logs(self, task_id: str, limit: int = 500, since_id: int = 0) -> dict:
        if self.db.get_task(task_id) is None:
            raise NotFound(f"unknown task: {task_id}")
        items = self.db.logs(task_id, limit=limit, since_id=since_id)
        return {"task_id": task_id, "logs": items, "count": len(items)}

    def cancel(self, task_id: str, reason: str = "cancelled") -> dict:
        task = self.db.get_task(task_id)
        if task is None:
            raise NotFound(f"unknown task: {task_id}")
        event = self._cancel_event(task_id)
        event.set()
        with self._lock:
            if task.get("status") not in ("completed", "completed_with_errors",
                                          "failed", "cancelled", "interrupted"):
                self.db.update_task(task_id, cancel_requested=1, status="cancelled",
                                    finished=utcnow(), error=str(reason or "cancelled"))
                self.db.add_log(task_id, f"cancellation requested: {reason}",
                                level="warning", data={"reason": reason})
            else:
                self.db.update_task(task_id, cancel_requested=1)
                self.db.add_log(task_id, "cancellation requested for finished task",
                                level="warning", data={"reason": reason})
        return self.status(task_id)

    def wait(self, task_id: str, timeout: float = 60.0) -> dict:
        deadline = time.monotonic() + max(0.0, float(timeout))
        while True:
            snapshot = self.status(task_id)
            if snapshot["status"] in ("completed", "completed_with_errors",
                                      "failed", "cancelled", "interrupted"):
                return snapshot
            if time.monotonic() >= deadline:
                return snapshot
            time.sleep(0.05)

    # ---- report -------------------------------------------------------
    def report(self, task_id: str, fmt: str = "json") -> dict:
        task = self.db.get_task(task_id)
        if task is None:
            raise NotFound(f"unknown task: {task_id}")
        fmt = str(fmt or "json").lower()
        if fmt in ("md", "markdown"):
            fmt = "markdown"
        report_obj = task.get("report") or {}
        report_md = task.get("report_md") or _render_markdown(task, report_obj)
        if fmt == "json":
            content: Any = report_obj
        elif fmt == "markdown":
            content = report_md
        elif fmt == "html":
            content = _render_html(task, report_md)
        else:
            raise BadRequest("format must be json, markdown or html")
        path = ""
        if fmt == "json":
            target = self.reports_dir / f"{task_id}.json"
            target.write_text(json.dumps(json_safe(report_obj), indent=2,
                                         sort_keys=True) + "\n", encoding="utf-8")
            path = str(target)
        elif fmt == "markdown":
            target = self.reports_dir / f"{task_id}.md"
            target.write_text(report_md, encoding="utf-8")
            path = str(target)
        else:
            target = self.reports_dir / f"{task_id}.html"
            target.write_text(content, encoding="utf-8")
            path = str(target)
        return {"task_id": task_id, "format": fmt, "content": content,
                "report": report_obj, "path": path,
                "status": task.get("status", "")}

    # ---- reassess -----------------------------------------------------
    def reassess(self, task_id: str, *, extra_steps: list[dict] | None = None,
                 rules: dict | None = None, context: dict | None = None,
                 wait: bool = False, wait_timeout: float = 60.0) -> dict:
        task = self.db.get_task(task_id)
        if task is None:
            raise NotFound(f"unknown task: {task_id}")
        if task.get("status") in ("queued", "running"):
            raise Conflict("task is still running; cancel or wait before reassessing")
        steps = list(task.get("steps") or [])
        existing_ids = {step.get("id") for step in steps}
        appended: list[dict] = []
        if extra_steps:
            normalised = self._normalise_steps(extra_steps)
            for step in normalised:
                if step["id"] in existing_ids:
                    raise BadRequest(f"extra step id already exists: {step['id']}")
                appended.append(step)
            self._validate_acyclic(steps + appended)
        # Derive verification for conflicting claims that were not yet verified.
        report_obj = task.get("report") or {}
        conflicts = list(report_obj.get("conflicts") or [])
        if conflicts:
            verification_rules = rules if rules is not None else (
                task.get("options", {}).get("verification_rules")
                or self.config.get("policy.verification_rules") or None)
            next_index = len([step for step in steps if step.get("is_verification")]) + 1
            derived, _unresolved = derive_verification_steps(
                conflicts, verification_rules, steps, next_index=next_index)
            for step in derived:
                if step["id"] not in existing_ids:
                    appended.append(step)
                    existing_ids.add(step["id"])
        if not appended:
            snapshot = self.status(task_id)
            snapshot["reassessed"] = False
            snapshot["note"] = "no additional or verification steps were derived"
            return snapshot
        all_steps = steps + appended
        merged_context = dict(task.get("context") or {})
        if context:
            merged_context.update(context)
        options = dict(task.get("options") or {})
        if rules is not None:
            options["verification_rules"] = rules
        # Reopen task; keep completed results and run pending steps.
        self.db.update_task(task_id, status="queued", steps=all_steps,
                            context=merged_context, options=options,
                            cancel_requested=0, finished="", error="")
        self.db.add_log(task_id, f"reassessment queued with {len(appended)} step(s)",
                        data={"step_ids": [step["id"] for step in appended]})
        with self._lock:
            self._cancel_events[task_id] = threading.Event()
        thread = threading.Thread(target=self._run_task_wrapper, args=(task_id,),
                                  name=f"zeus-task-{task_id}", daemon=True)
        with self._lock:
            self._threads[task_id] = thread
        thread.start()
        if wait:
            return self.wait(task_id, timeout=wait_timeout)
        return self.status(task_id)

    # ---- execution loop ----------------------------------------------
    def _run_loop(self, task_id: str) -> None:
        task = self.db.get_task(task_id)
        if task is None:
            return
        event = self._cancel_event(task_id)
        if self._is_cancelled(task_id, event):
            self._finalise_cancelled(task_id)
            return
        started = task.get("started") or utcnow()
        self.db.update_task(task_id, status="running", started=started)
        self.db.add_log(task_id, "task started")
        steps = list(task.get("steps") or [])
        goal = str(task.get("goal") or "")
        project_id = str(task.get("project_id") or "")
        options = dict(task.get("options") or {})
        initial_context = dict(task.get("context") or {})
        max_workers = max(1, min(32, int(options.get("max_parallel")
                                          or self.config.get("tasks.max_workers", 8) or 8)))
        continue_default = bool(options.get("continue_on_error", False))
        deadline_seconds = options.get("timeout_seconds")
        deadline = (time.monotonic() + float(deadline_seconds)) if deadline_seconds else None
        # Cache completed successful operations for deduplication across waves.
        cache: dict[str, dict] = {}
        for step in steps:
            if step.get("status") == "completed" and not step.get("is_verification"):
                fp = digest({"tool": step.get("tool"), "args": step.get("args")})
                cache.setdefault(fp, step)
        verification_rounds = 0
        max_verify_rounds = max(0, int(self.config.get("tasks.reassess_rounds", 1) or 1))
        abort_failure = False

        while True:
            if self._is_cancelled(task_id, event):
                self._mark_pending_cancelled(steps, task_id)
                self.db.update_task(task_id, steps=steps, status="cancelled",
                                    finished=utcnow())
                self.db.add_log(task_id, "task cancelled", level="warning")
                return
            if deadline is not None and time.monotonic() > deadline:
                abort_failure = True
                self.db.add_log(task_id, "task timeout exceeded", level="error")
                for step in steps:
                    if step.get("status") == "pending":
                        step["status"] = "skipped"
                        step["error"] = "task timeout exceeded"
                self.db.update_task(task_id, steps=steps, error="task timeout exceeded")

            pending = [step for step in steps if step.get("status") == "pending"]
            if not pending:
                if self._is_cancelled(task_id, event):
                    self.db.update_task(task_id, steps=steps, status="cancelled",
                                        finished=utcnow())
                    return
                aggregated = aggregate_findings(steps)
                conflicts_now = aggregated["conflicts"]
                self._attach_verifications(conflicts_now, steps)
                allow_reassess = bool(options.get("reassess", True))
                rules = options.get("verification_rules") or self.config.get(
                    "policy.verification_rules") or None
                if allow_reassess and conflicts_now and \
                        verification_rounds < max_verify_rounds:
                    derived, _unresolved = derive_verification_steps(
                        conflicts_now, rules, steps,
                        next_index=len([s for s in steps if s.get("is_verification")]) + 1)
                    if derived:
                        for verify_step in derived:
                            verify_step["status"] = "pending"
                            steps.append(verify_step)
                        self.db.update_task(task_id, steps=steps)
                        self.db.add_log(
                            task_id,
                            f"derived {len(derived)} conflict verification step(s)",
                            data={"steps": [item["id"] for item in derived]})
                        verification_rounds += 1
                        continue
                break

            # Resolve ready steps; propagate dependency failure/skip.
            ready: list[dict] = []
            for step in pending:
                deps = step.get("depends_on") or []
                by_id = {item["id"]: item for item in steps}
                dep_states = [str(by_id.get(dep, {}).get("status") or "pending")
                              for dep in deps]
                if any(state in ("failed", "cancelled") for state in dep_states):
                    step["status"] = "skipped"
                    step["error"] = "dependency failed or was cancelled"
                    step["finished"] = utcnow()
                    self.db.add_log(task_id, "step skipped on dependency failure",
                                    level="warning", step_id=step["id"])
                    continue
                if any(state == "skipped" for state in dep_states):
                    step["status"] = "skipped"
                    step["error"] = "dependency was skipped"
                    step["finished"] = utcnow()
                    self.db.add_log(task_id, "step skipped because a dependency was skipped",
                                    level="warning", step_id=step["id"])
                    continue
                if any(state not in ("completed", "completed_with_errors")
                       for state in dep_states):
                    continue
                ready.append(step)
            if not ready:
                if not any(step.get("status") == "pending" for step in steps):
                    break
                # Nothing runnable and still pending: a cycle or unsatisfied deps.
                for step in steps:
                    if step.get("status") == "pending":
                        step["status"] = "skipped"
                        step["error"] = "dependencies could not be satisfied"
                self.db.update_task(task_id, steps=steps)
                break

            context_root = self._template_root(task_id, goal, project_id,
                                               initial_context, steps)
            runnable: list[tuple[dict, dict, Any]] = []
            for step in ready:
                # Condition evaluation.
                try:
                    if not _eval_when(step.get("when"), context_root):
                        step["status"] = "skipped"
                        step["error"] = "when condition evaluated false"
                        step["finished"] = utcnow()
                        self.db.add_log(task_id, "step skipped by condition",
                                        step_id=step["id"])
                        continue
                except Exception as exc:
                    step["status"] = "failed"
                    step["error"] = f"condition failed: {exc}"
                    step["finished"] = utcnow()
                    self.db.add_log(task_id, "step condition failed", level="error",
                                    step_id=step["id"])
                    if not (continue_default or step.get("continue_on_error")):
                        abort_failure = True
                    continue
                # Resolve arguments with structured templates.
                try:
                    if step.get("is_verification") and step.get("conflict"):
                        context_root = dict(context_root)
                        context_root["conflict"] = step["conflict"]
                    resolved_args = resolve_template(step.get("args") or {}, context_root)
                except TemplateError as exc:
                    step["status"] = "failed"
                    step["error"] = f"template resolution failed: {exc}"
                    step["finished"] = utcnow()
                    self.db.add_log(task_id, f"step template error: {exc}", level="error",
                                    step_id=step["id"])
                    if not (continue_default or step.get("continue_on_error")):
                        abort_failure = True
                    continue
                step["args_resolved"] = resolved_args
                fingerprint = digest({"tool": step["tool"], "args": resolved_args})
                cached = cache.get(fingerprint)
                if cached is not None and not step.get("is_verification"):
                    step["status"] = "completed"
                    step["result"] = copy.deepcopy(cached.get("result"))
                    step["deduplicated"] = True
                    step["reused_from"] = cached.get("id")
                    step["finished"] = utcnow()
                    step["elapsed_ms"] = 0.0
                    self._store_saved(initial_context, step)
                    self.db.add_log(
                        task_id,
                        f"step deduplicated against {cached.get('id')}",
                        step_id=step["id"],
                        data={"reused_from": cached.get("id"), "tool": step["tool"]})
                    self.db.update_task(task_id, steps=steps)
                    continue
                spec = self.runtime.registry.resolve(step["tool"])
                runnable.append((step, resolved_args, spec))

            if not runnable:
                self.db.update_task(task_id, steps=steps)
                if abort_failure:
                    self._skip_remaining(steps, task_id, "aborted after step failure")
                    break
                continue

            # Within a wave, identical operations are executed only once.
            unique: list[tuple[dict, dict, Any]] = []
            duplicates: list[tuple[dict, dict]] = []
            wave_fp: dict[str, dict] = {}
            for step, args, spec in runnable:
                fp = digest({"tool": step["tool"], "args": args})
                if fp in wave_fp and not step.get("is_verification"):
                    duplicates.append((step, wave_fp[fp]))
                    continue
                wave_fp[fp] = step
                unique.append((step, args, spec))

            results = self._execute_wave(task_id, unique, event,
                                         deadline=deadline,
                                         max_workers=max_workers)
            if results is None:
                # Cancellation/timeout interrupted wave.
                self._mark_pending_cancelled(steps, task_id)
                self.db.update_task(task_id, steps=steps, status="cancelled",
                                    finished=utcnow())
                self.db.add_log(task_id, "task cancelled during execution",
                                level="warning")
                return
            for step, args, spec in unique:
                outcome = results.get(step["id"])
                if outcome is None:
                    step["status"] = "skipped"
                    step["error"] = "execution interrupted"
                    continue
                self._apply_outcome(task_id, step, outcome, initial_context,
                                    steps, cache, fingerprint=digest(
                                        {"tool": step["tool"], "args": args}))
                if outcome.get("ok") and not step.get("is_verification"):
                    cache[digest({"tool": step["tool"], "args": args})] = step
            for dup_step, source in duplicates:
                if source.get("status") == "completed":
                    dup_step["status"] = "completed"
                    dup_step["result"] = copy.deepcopy(source.get("result"))
                    dup_step["deduplicated"] = True
                    dup_step["reused_from"] = source.get("id")
                    dup_step["finished"] = utcnow()
                    self._store_saved(initial_context, dup_step)
                    self.db.add_log(task_id,
                                    f"step deduplicated against {source.get('id')} in wave",
                                    step_id=dup_step["id"],
                                    data={"reused_from": source.get("id")})
                else:
                    dup_step["status"] = "failed"
                    dup_step["error"] = f"deduplicated source {source.get('id')} failed"
                    dup_step["finished"] = utcnow()
                    self.db.add_log(task_id, "deduplicated step failed with source",
                                    level="warning", step_id=dup_step["id"])
                    if not (continue_default or dup_step.get("continue_on_error")):
                        abort_failure = True

            failed_new = [step for step in steps
                          if step.get("status") == "failed"
                          and step.get("id") in {s["id"] for s, _a, _sp in unique}]
            for step in failed_new:
                if not (continue_default or step.get("continue_on_error")):
                    abort_failure = True
            self.db.update_task(task_id, steps=steps, context=initial_context)
            if abort_failure:
                self._skip_remaining(steps, task_id, "aborted after step failure")
                break

        # ---- finalize: aggregate and report -----------------------------
        if self._is_cancelled(task_id, event):
            self.db.update_task(task_id, steps=steps, status="cancelled",
                                finished=utcnow())
            return
        aggregated = aggregate_findings(steps)
        findings = aggregated["findings"]
        conflicts = aggregated["conflicts"]
        self._attach_verifications(conflicts, steps)
        summary = self._summary(steps, findings, conflicts)
        status = "completed"
        errors = [step for step in steps if step.get("status") == "failed"]
        if abort_failure:
            status = "failed"
        elif errors:
            status = "completed_with_errors"
        report_obj = {
            "task_id": task_id,
            "goal": goal,
            "status": status,
            "project_id": project_id,
            "generated": utcnow(),
            "summary": summary,
            "findings": findings,
            "conflicts": conflicts,
            "steps": [{
                "id": step.get("id"),
                "tool": step.get("tool"),
                "status": step.get("status"),
                "error": step.get("error", ""),
                "attempts": step.get("attempts", 0),
                "elapsed_ms": step.get("elapsed_ms", 0.0),
                "started": step.get("started", ""),
                "finished": step.get("finished", ""),
                "deduplicated": bool(step.get("deduplicated")),
                "reused_from": step.get("reused_from", ""),
                "is_verification": bool(step.get("is_verification")),
                "verification_of": step.get("verification_of", ""),
                "result": step.get("result"),
            } for step in steps],
            "context": initial_context,
            "options": options,
        }
        task_obj = {
            "id": task_id, "goal": goal, "status": status,
            "project_id": project_id, "created": task.get("created", ""),
            "started": started, "finished": utcnow(), "actor": task.get("actor", ""),
            "error": "task failed" if status == "failed" else "",
        }
        report_md = _render_markdown(task_obj, report_obj)
        # Persist result and report.
        self.db.update_task(task_id, status=status, steps=steps,
                            context=initial_context, result=report_obj,
                            report=report_obj, report_md=report_md,
                            finished=utcnow(),
                            error="task failed" if status == "failed" else "")
        for fmt, content in (("json", json.dumps(json_safe(report_obj), indent=2,
                                                 sort_keys=True) + "\n"),
                             ("md", report_md)):
            try:
                path = self.reports_dir / f"{task_id}.{fmt}"
                path.write_text(content, encoding="utf-8")
            except OSError:
                pass
        self.db.add_log(task_id, f"task {status}",
                        data={"findings": len(findings), "conflicts": len(conflicts),
                              "steps": len(steps)})

    def _template_root(self, task_id: str, goal: str, project_id: str,
                       context: dict, steps: list[dict]) -> dict:
        steps_map = {}
        for step in steps:
            steps_map[step["id"]] = {
                "result": step.get("result"),
                "status": step.get("status"),
                "ok": step.get("status") in ("completed", "completed_with_errors"),
                "error": step.get("error", ""),
            }
        return {
            "context": context,
            "steps": steps_map,
            "goal": goal,
            "task_id": task_id,
            "project_id": project_id,
        }

    def _store_saved(self, context: dict, step: dict) -> None:
        save_as = str(step.get("save_as") or "")
        if save_as:
            context[save_as] = step.get("result")

    def _execute_wave(self, task_id: str, runnable: list[tuple[dict, dict, Any]],
                      cancel_event: threading.Event, *, deadline: float | None,
                      max_workers: int) -> dict[str, dict] | None:
        if not runnable:
            return {}
        outcomes: dict[str, dict] = {}

        def run_one(step: dict, args: dict, spec: Any) -> dict:
            attempts = 0
            max_attempts = 1 + int(step.get("retry", 0) or 0)
            last_error = ""
            started = time.perf_counter()
            start_stamp = utcnow()
            while attempts < max_attempts:
                if self._is_cancelled(task_id, cancel_event):
                    return {"ok": False, "cancelled": True, "error": "cancelled",
                            "attempts": attempts, "elapsed_ms": 0.0,
                            "started": start_stamp, "finished": utcnow()}
                if deadline is not None and time.monotonic() > deadline:
                    return {"ok": False, "error": "task timeout exceeded",
                            "attempts": attempts, "started": start_stamp,
                            "finished": utcnow(),
                            "elapsed_ms": round((time.perf_counter() - started) * 1000, 2)}
                attempts += 1
                if attempts > 1:
                    self.db.add_log(task_id, f"retrying {step['tool']} (attempt {attempts})",
                                    level="warning", step_id=step["id"])
                    time.sleep(0.05 * (attempts - 1))
                if self._is_cancelled(task_id, cancel_event):
                    return {"ok": False, "cancelled": True, "error": "cancelled",
                            "attempts": attempts, "started": start_stamp,
                            "finished": utcnow(), "elapsed_ms": 0.0}
                try:
                    result = self.runtime.call_tool(
                        step["tool"], args, role="operator",
                        actor=self.runtime.policy.operator_identity,
                        task_id=task_id, step_id=step["id"])
                    elapsed = round((time.perf_counter() - started) * 1000.0, 2)
                    return {"ok": True, "result": result, "error": "",
                            "attempts": attempts, "elapsed_ms": elapsed,
                            "started": start_stamp, "finished": utcnow()}
                except Exception as exc:
                    last_error = f"{type(exc).__name__}: {exc}"
                    error_code = getattr(exc, "code", type(exc).__name__)
                    if error_code in ("POLICY_DENIED", "SCOPE_DENIED", "APPROVAL_REQUIRED",
                                      "PERMISSION_DENIED", "INVALID_REQUEST",
                                      "NOT_FOUND") and attempts < max_attempts:
                        # Retrying a denied/invalid call cannot succeed and would
                        # repeat a denied operation; stop immediately.
                        max_attempts = attempts
                    if attempts < max_attempts:
                        self.db.add_log(task_id, f"step error (will retry): {last_error}",
                                        level="warning", step_id=step["id"])
            elapsed = round((time.perf_counter() - started) * 1000.0, 2)
            return {"ok": False, "error": last_error, "attempts": attempts,
                    "elapsed_ms": elapsed, "started": start_stamp,
                    "finished": utcnow()}

        def submit_call(executor: concurrent.futures.Executor,
                        item: tuple[dict, dict, Any]) -> concurrent.futures.Future:
            step, args, spec = item
            return executor.submit(run_one, step, args, spec)

        safe = [item for item in runnable if item[2] is None or item[2].concurrency_safe]
        unsafe = [item for item in runnable if item[2] is not None
                  and not item[2].concurrency_safe]

        def wait_batch(batch: list[tuple[dict, dict, Any]], workers: int) -> bool:
            if not batch:
                return True
            executor = concurrent.futures.ThreadPoolExecutor(
                max_workers=max(1, min(workers, len(batch))),
                thread_name_prefix=f"zeus-step-{task_id[-6:]}")
            try:
                futures = {submit_call(executor, item): item for item in batch}
                # Per-step timeout tracking.
                step_deadlines = {
                    item[0]["id"]: (time.monotonic() + float(item[0]["timeout_seconds"]))
                    if item[0].get("timeout_seconds") else None
                    for item in batch
                }
                pending = dict(futures)
                while pending:
                    if self._is_cancelled(task_id, cancel_event):
                        for future in pending:
                            future.cancel()
                        executor.shutdown(wait=False, cancel_futures=True)
                        return False
                    if deadline is not None and time.monotonic() > deadline:
                        for future in pending:
                            future.cancel()
                        executor.shutdown(wait=False, cancel_futures=True)
                        for _future, item in pending.items():
                            outcomes[item[0]["id"]] = {
                                "ok": False, "error": "task timeout exceeded",
                                "attempts": 0, "elapsed_ms": 0.0,
                                "started": "", "finished": utcnow()}
                        return True
                    now = time.monotonic()
                    for step_id, limit_at in list(step_deadlines.items()):
                        if limit_at is not None and now > limit_at:
                            for future, item in list(pending.items()):
                                if item[0]["id"] == step_id:
                                    future.cancel()
                                    pending.pop(future, None)
                                    outcomes[step_id] = {
                                        "ok": False, "error": "step timeout exceeded",
                                        "attempts": 0, "elapsed_ms": 0.0,
                                        "started": "", "finished": utcnow()}
                    done, _not_done = concurrent.futures.wait(
                        list(pending), timeout=0.1,
                        return_when=concurrent.futures.FIRST_COMPLETED)
                    for future in done:
                        item = pending.pop(future)
                        step = item[0]
                        try:
                            outcomes[step["id"]] = future.result()
                        except Exception as exc:
                            outcomes[step["id"]] = {
                                "ok": False, "error": f"{type(exc).__name__}: {exc}",
                                "attempts": 1, "elapsed_ms": 0.0,
                                "started": "", "finished": utcnow()}
                return True
            finally:
                executor.shutdown(wait=False, cancel_futures=True)

        if not wait_batch(safe, max_workers):
            return None
        for item in unsafe:
            if self._is_cancelled(task_id, cancel_event):
                return None
            if not wait_batch([item], 1):
                return None
            outcome = outcomes.get(item[0]["id"], {})
            if outcome.get("cancelled"):
                return None
            if deadline is not None and time.monotonic() > deadline \
                    and not outcome.get("ok"):
                return None
        return outcomes

    def _apply_outcome(self, task_id: str, step: dict, outcome: dict,
                       context: dict, steps: list[dict], cache: dict,
                       *, fingerprint: str = "") -> None:
        step["attempts"] = int(outcome.get("attempts", 0) or 0)
        step["elapsed_ms"] = float(outcome.get("elapsed_ms", 0.0) or 0.0)
        step["started"] = outcome.get("started", "")
        step["finished"] = outcome.get("finished", utcnow())
        if outcome.get("ok"):
            step["status"] = "completed"
            step["result"] = redact(json_safe(outcome.get("result")))
            step["error"] = ""
            self._store_saved(context, step)
            self.db.add_log(task_id,
                            f"step completed in {step['elapsed_ms']}ms",
                            step_id=step["id"],
                            data={"tool": step["tool"],
                                  "attempts": step["attempts"]})
        else:
            step["status"] = "failed"
            step["error"] = str(outcome.get("error") or "step failed")
            self.db.add_log(task_id, f"step failed: {step['error']}",
                            level="error", step_id=step["id"],
                            data={"tool": step["tool"],
                                  "attempts": step["attempts"]})
        self.db.update_task(task_id, steps=steps, context=context)

    def _skip_remaining(self, steps: list[dict], task_id: str, reason: str) -> None:
        for step in steps:
            if step.get("status") == "pending":
                step["status"] = "skipped"
                step["error"] = reason
                step["finished"] = utcnow()
        self.db.update_task(task_id, steps=steps)

    def _mark_pending_cancelled(self, steps: list[dict], task_id: str) -> None:
        for step in steps:
            if step.get("status") in ("pending", "running"):
                step["status"] = "cancelled"
                step["error"] = "cancelled"
                step["finished"] = utcnow()
        self.db.update_task(task_id, steps=steps)

    def _finalise_cancelled(self, task_id: str) -> None:
        task = self.db.get_task(task_id) or {}
        steps = list(task.get("steps") or [])
        self._mark_pending_cancelled(steps, task_id)
        self.db.update_task(task_id, status="cancelled", finished=utcnow())
        self.db.add_log(task_id, "task cancelled before start", level="warning")

    def _attach_verifications(self, conflicts: list[dict], steps: list[dict]) -> None:
        by_id = {step.get("id"): step for step in steps}
        for conflict in conflicts:
            verification_steps = [
                step for step in steps
                if step.get("is_verification")
                and step.get("verification_of") == conflict.get("id")
            ]
            entries = []
            for step in verification_steps:
                entries.append({
                    "step_id": step.get("id"),
                    "tool": step.get("tool"),
                    "status": step.get("status"),
                    "ok": step.get("status") == "completed",
                    "error": step.get("error", ""),
                    "result": step.get("result"),
                })
            if entries:
                conflict["verification"] = entries
                if all(entry["ok"] for entry in entries):
                    conflict["resolution"] = "verification_completed"
                elif any(entry["ok"] for entry in entries):
                    conflict["resolution"] = "verification_partial"
                else:
                    conflict["resolution"] = "verification_failed"
            elif not conflict.get("verification_step_ids"):
                conflict.setdefault("resolution", "unverified")

    def _summary(self, steps: list[dict], findings: list[dict],
                 conflicts: list[dict]) -> dict:
        counts: dict[str, int] = {}
        for step in steps:
            status = str(step.get("status") or "pending")
            counts[status] = counts.get(status, 0) + 1
        return {
            "steps": len(steps),
            "step_statuses": counts,
            "findings": len(findings),
            "conflicts": len(conflicts),
            "conflicts_verified": sum(
                1 for conflict in conflicts
                if str(conflict.get("resolution", "")).startswith("verification")),
            "conflicts_manual": sum(
                1 for conflict in conflicts
                if conflict.get("resolution") == "manual_review"),
            "deduplicated": sum(1 for step in steps if step.get("deduplicated")),
        }


# ---- report rendering ----------------------------------------------------

def _render_markdown(task: dict, report: dict) -> str:
    summary = report.get("summary") or {}
    lines = [
        "# ZEUS Integration Task Report", "",
        f"- **Task:** `{task.get('id', report.get('task_id', ''))}`",
        f"- **Goal:** {report.get('goal', task.get('goal', ''))}",
        f"- **Status:** {report.get('status', task.get('status', ''))}",
        f"- **Project:** `{report.get('project_id', task.get('project_id', ''))}`",
        f"- **Created:** {task.get('created', '')}",
        f"- **Started:** {task.get('started', '')}",
        f"- **Finished:** {task.get('finished', '')}",
        "",
        "## Summary", "",
        f"- Steps: {summary.get('steps', len(report.get('steps') or []))}",
        f"- Step statuses: {json.dumps(summary.get('step_statuses', {}), sort_keys=True)}",
        f"- Unique findings: {summary.get('findings', len(report.get('findings') or []))}",
        f"- Conflicts: {summary.get('conflicts', len(report.get('conflicts') or []))}",
        f"- Conflicts verified: {summary.get('conflicts_verified', 0)}",
        f"- Deduplicated steps: {summary.get('deduplicated', 0)}",
        "",
        "## Steps", "",
        "| Step | Tool | Status | Attempts | Elapsed (ms) | Notes |",
        "|---|---|---|---:|---:|---|",
    ]
    for step in report.get("steps") or []:
        note = ""
        if step.get("deduplicated"):
            note = f"deduplicated from {step.get('reused_from')}"
        elif step.get("error"):
            note = str(step["error"]).replace("|", "\\|").replace("\n", " ")[:180]
        if step.get("is_verification"):
            note = ("verification: " + note).strip(": ")
        lines.append(
            f"| {step.get('id', '')} | `{step.get('tool', '')}` | "
            f"{step.get('status', '')} | {step.get('attempts', 0)} | "
            f"{step.get('elapsed_ms', 0)} | {note} |")
    lines += ["", "## Findings", ""]
    findings = report.get("findings") or []
    if not findings:
        lines.append("No structured findings were extracted.")
    for finding in findings[:200]:
        lines.append(f"### [{str(finding.get('severity', 'info')).upper()}] "
                     f"{finding.get('title', finding.get('key', ''))}")
        lines.append("")
        lines.append(f"- Key: `{finding.get('key', '')}`")
        if finding.get("target"):
            lines.append(f"- Target: `{finding.get('target')}`")
        lines.append(f"- Category: {finding.get('category', '')}")
        lines.append(f"- Sources: " + ", ".join(
            f"{src.get('step_id')} ({src.get('tool')})"
            for src in finding.get("sources", [])))
        lines.append(f"- Occurrences: {finding.get('occurrences', 1)}")
        data = redact(finding.get("data"))
        lines += ["", "```json",
                  truncate_text(json.dumps(json_safe(data), indent=2, sort_keys=True), 2500),
                  "```", ""]
    if len(findings) > 200:
        lines.append(f"…and {len(findings) - 200} more findings (see JSON report).")
    lines += ["", "## Conflicts & Verification", ""]
    conflicts = report.get("conflicts") or []
    if not conflicts:
        lines.append("No conflicting findings detected.")
    for conflict in conflicts:
        lines.append(f"### {conflict.get('message', conflict.get('key', 'conflict'))}")
        lines.append("")
        lines.append(f"- Key: `{conflict.get('key', '')}`")
        lines.append(f"- Resolution: {conflict.get('resolution', 'unverified')}")
        if conflict.get("note"):
            lines.append(f"- Note: {conflict['note']}")
        for index, claim in enumerate(conflict.get("claims") or [], 1):
            sources = ", ".join(
                f"{src.get('step_id')} ({src.get('tool')})"
                for src in claim.get("sources", []))
            lines.append(f"- Claim {index}: severity={claim.get('severity')} "
                         f"status={claim.get('status')} sources={sources}")
        for verification in conflict.get("verification") or []:
            lines.append(f"- Verification `{verification.get('step_id')}` "
                         f"(`{verification.get('tool')}`): {verification.get('status')}"
                         + (f" — {verification.get('error')}"
                            if verification.get("error") else ""))
        lines.append("")
    lines += ["## Raw Step Results", ""]
    for step in report.get("steps") or []:
        if step.get("status") not in ("completed", "completed_with_errors"):
            continue
        lines.append(f"### {step.get('id')} — `{step.get('tool')}`")
        lines.append("")
        lines += ["```json",
                  truncate_text(json.dumps(json_safe(step.get("result")),
                                           indent=2, sort_keys=True), 4000),
                  "```", ""]
    lines += ["## Shared Context", ""]
    lines += ["```json",
              truncate_text(json.dumps(json_safe(report.get("context")),
                                       indent=2, sort_keys=True), 4000),
              "```", ""]
    return "\n".join(lines) + "\n"


def _render_html(task: dict, markdown_text: str) -> str:
    import html
    title = html.escape(f"ZEUS Task {task.get('id', '')} Report")
    body = html.escape(markdown_text)
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{title}</title><style>"
        "body{font-family:system-ui,sans-serif;margin:2rem;line-height:1.45;"
        "background:#0f1216;color:#e6edf3}pre{white-space:pre-wrap;"
        "word-break:break-word;background:#161b22;padding:1rem;border-radius:8px}"
        "</style></head><body><h1>" + title + "</h1><pre>" + body + "</pre></body></html>\n"
    )
