"""Fourteen specialized ZEUS AI agents over the owned, offline engines.

Each agent is a thin, deterministic worker: it validates parameters, calls the
real engine module that already owns the capability, and returns a plain JSON
safe envelope. Nothing here fabricates a result: when an engine is absent the
agent raises :class:`AgentActionError` and the manager reports the failure.

Actions listed in ``approval_actions`` are gated: a human approval must have
been granted before the manager will run them (``approved=True``). The manager
hot path (resolve, dispatch, history, status) performs no database or network
I/O so dispatch overhead stays well below the 2 ms budget.

This module intentionally depends only on the standard library at import time.
Engine imports happen lazily inside handlers, so importing the registry is
cheap and cannot create a cycle with :mod:`zeus.database`.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

__all__ = [
    "AGENT_DEFINITIONS", "AGENT_KEYS", "AGENT_ROUTING", "MAX_RECURSION_DEPTH",
    "HISTORY_LIMIT", "SpecializedAgentDefinition", "SpecializedAgent",
    "AgentManager", "AgentError", "UnknownSpecializedAgent", "UnknownAgentAction",
    "AgentActionError", "AgentInvocationError", "ApprovalRequiredError",
    "build_manager", "seed_registry",
]

HISTORY_LIMIT = 500
MAX_RECURSION_DEPTH = 8
_HTTP_LIMIT = 2 * 1024 * 1024


# --------------------------------------------------------------------------- errors

class AgentError(RuntimeError):
    """Base error for the specialized agent registry."""


class UnknownSpecializedAgent(AgentError):
    """Raised when no agent matches the requested name or alias."""


class UnknownAgentAction(AgentError):
    """Raised when an agent does not expose the requested action."""


class AgentActionError(AgentError):
    """Raised when an action's arguments or engine inputs are invalid."""


class AgentInvocationError(AgentError):
    """Raised by ``dispatch(..., raise_errors=True)`` with the failure envelope."""

    def __init__(self, envelope: dict[str, Any]):
        super().__init__(envelope.get("error") or "agent action failed")
        self.envelope = envelope


class ApprovalRequiredError(AgentInvocationError):
    """Raised when a gated action runs without recorded human approval."""


# --------------------------------------------------------------------------- definitions

@dataclass(frozen=True)
class SpecializedAgentDefinition:
    """Static contract for one specialized agent."""

    key: str
    name: str
    purpose: str
    actions: tuple[str, ...]
    approval_actions: tuple[str, ...] = ()
    permissions: str = "read"
    aliases: tuple[str, ...] = ()
    keywords: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if not self.key or not self.key.isidentifier():
            raise ValueError(f"agent key {self.key!r} must be an identifier")
        if not self.name or not self.purpose:
            raise ValueError("a specialized agent needs a name and a purpose")
        if not self.actions:
            raise ValueError(f"agent {self.key!r} declares no actions")
        if len(set(self.actions)) != len(self.actions):
            raise ValueError(f"agent {self.key!r} repeats an action")
        if "status" not in self.actions:
            raise ValueError(f"agent {self.key!r} must expose 'status'")
        unknown = set(self.approval_actions) - set(self.actions)
        if unknown:
            raise ValueError(
                f"agent {self.key!r} gates undeclared actions: {sorted(unknown)}")

    @property
    def gated(self) -> bool:
        return bool(self.approval_actions)


def _defn(key: str, name: str, purpose: str, actions: tuple[str, ...], *,
          gated: tuple[str, ...] = (), aliases: tuple[str, ...] = (),
          keywords: tuple[str, ...] = ()) -> SpecializedAgentDefinition:
    return SpecializedAgentDefinition(
        key=key, name=name, purpose=purpose, actions=actions,
        approval_actions=gated,
        permissions="read, approval" if gated else "read",
        aliases=aliases, keywords=keywords)


AGENT_DEFINITIONS: tuple[SpecializedAgentDefinition, ...] = (
    _defn(
        "cryptography", "Cryptography Agent",
        "Cryptanalysis, classical ciphers, hashing and post-quantum checks.",
        ("status", "analyse", "classical", "pqc", "hash", "known_plaintext",
         "experiments", "keys", "integrity", "research", "report"),
        aliases=("crypto", "cryptanalysis", "cryptography_agent"),
        keywords=("crypto", "cipher", "encrypt", "decrypt", "hash", "hmac",
                  "pqc", "post-quantum", "classical", "base64", "xor", "caesar",
                  "plaintext", "cryptanalysis", "key", "keys", "integrity",
                  "rotation", "certificate", "research", "report")),
    _defn(
        "reconnaissance", "Reconnaissance Agent",
        "Target discovery, port scans, DNS resolution and scope checks.",
        ("status", "scan", "ports", "dns", "scope"),
        aliases=("recon", "scout", "recon_agent"),
        keywords=("recon", "reconnaissance", "scan", "discover", "port",
                  "ports", "dns", "resolve", "subdomain", "target", "scope")),
    _defn(
        "vulnerability_assessment", "Vulnerability Assessment Agent",
        "Advise on weaknesses and correlate CVEs/CVSS against components.",
        ("status", "analyse", "advise", "cvss"),
        aliases=("vuln", "vulnerability", "vuln_assessment", "cve"),
        keywords=("vuln", "vulnerability", "cve", "cvss", "cwe", "advisory",
                  "exploit", "patch", "remediation")),
    _defn(
        "code_intelligence", "Code Intelligence Agent",
        "Static analysis of source: symbols, references, call graphs and gates.",
        ("status", "analyse", "references", "call_graph", "export", "audit",
         "gate"),
        aliases=("code", "codeintel", "explorer"),
        keywords=("code", "source", "ast", "symbol", "function", "reference",
                  "call graph", "complexity", "zdeg", "lint")),
    _defn(
        "network_intelligence", "Network Intelligence Agent",
        "Local interfaces, sockets, listening ports, traffic stats and probes.",
        ("status", "interfaces", "connections", "listening", "stats", "probe"),
        aliases=("network", "net", "netintel"),
        keywords=("network", "interface", "connection", "listening", "socket",
                  "tcp", "probe", "bandwidth", "route", "nic")),
    _defn(
        "web_security", "Web Security Agent",
        "OpenAPI/GraphQL review, secret scanning, browser checks and live probes.",
        ("status", "openapi", "graphql", "secrets", "browser", "live"),
        gated=("live",),
        aliases=("web", "websec", "http"),
        keywords=("web", "http", "https", "openapi", "swagger", "graphql",
                  "browser", "header", "tls", "url", "secret")),
    _defn(
        "infrastructure", "Infrastructure Agent",
        "Host processes, self-protection posture and integrity checks.",
        ("status", "processes", "posture", "integrity"),
        aliases=("infra", "system", "host"),
        keywords=("process", "posture", "integrity", "self-protection", "host",
                  "system", "memory", "cpu", "service")),
    _defn(
        "opsec", "OpSec Agent",
        "Egress leak checks, Tor circuits, MAC rotation and identity refresh.",
        ("status", "leak_check", "rotate_mac", "new_circuit", "new_identity"),
        gated=("rotate_mac", "new_identity"),
        aliases=("opsec_agent", "anonymity"),
        keywords=("opsec", "leak", "tor", "proxy", "mac", "identity", "circuit",
                  "anonymity", "egress")),
    _defn(
        "qa", "QA Agent",
        "Static quality gates, compilation, test runs and the engine selftest.",
        ("status", "zdeg", "compile", "tests", "selftest", "regression", "health"),
        aliases=("quality", "qa_agent"),
        keywords=("test", "tests", "pytest", "quality", "compile", "selftest",
                  "zdeg", "verify", "regression", "health", "baseline")),
    _defn(
        "evolution", "Evolution Agent",
        "Genome state, baselines, mutation, evaluation, promotion and rollback.",
        ("status", "state", "baseline", "propose", "evaluate", "compare",
         "promote", "rollback", "history", "genomes", "capabilities",
         "optimize", "versions"),
        gated=("promote", "rollback"),
        aliases=("evo", "genome"),
        keywords=("evolution", "genome", "mutate", "promote", "rollback",
                  "fitness", "champion", "baseline", "module", "capability",
                  "optimize", "version", "lineage")),
    _defn(
        "research", "Research Agent",
        "Knowledge vault search, notes, tags, reading and source fetching.",
        ("status", "search", "stats", "tags", "notes", "read", "note", "fetch"),
        gated=("fetch",),
        aliases=("vault", "knowledge", "researcher"),
        keywords=("research", "knowledge", "vault", "note", "notes", "tag",
                  "search", "wiki", "document", "fetch")),
    _defn(
        "documentation", "Documentation Agent",
        "Read and outline bundled documentation and README files.",
        ("status", "docs", "search", "read", "outline"),
        aliases=("docs", "doc"),
        keywords=("doc", "docs", "documentation", "readme", "markdown",
                  "outline", "manual", "guide")),
    _defn(
        "reporting", "Reporting Agent",
        "Collect engagement evidence and render HTML, Markdown, JSON, CSV, PDF.",
        ("status", "collect", "render", "generate"),
        aliases=("report", "reports"),
        keywords=("report", "reports", "pdf", "html", "markdown", "csv", "json",
                  "export", "deliverable")),
    _defn(
        "intelligence_coordinator", "Intelligence Coordinator Agent",
        "Routes tasks to the right specialized agent and chains multi-agent work.",
        ("status", "route", "brief", "chain", "dispatch"),
        aliases=("coordinator", "intel", "orchestrator"),
        keywords=("route", "coordinate", "chain", "brief", "plan", "dispatch",
                  "orchestrate", "workflow")),
)

AGENT_KEYS: tuple[str, ...] = tuple(definition.key for definition in AGENT_DEFINITIONS)
AGENT_ROUTING: dict[str, str] = {
    keyword: definition.key
    for definition in AGENT_DEFINITIONS
    for keyword in definition.keywords
}


# --------------------------------------------------------------------------- helpers

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _ctx_service(ctx: Any, name: str) -> Any:
    if ctx is None:
        raise AgentActionError("no application context is attached")
    value = getattr(ctx, name, None)
    if value is None:
        raise AgentActionError(f"service {name!r} is not available")
    return value


def _plain(value: Any) -> Any:
    """Convert dataclasses, notes and engine objects into JSON-safe values."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain(item) for item in value]
    as_dict = getattr(value, "as_dict", None)
    if callable(as_dict):
        return _plain(as_dict())
    as_json = getattr(value, "to_json", None)
    if callable(as_json):
        return _plain(as_json())
    if hasattr(value, "__dict__"):
        return _plain(vars(value))
    return str(value)


def _text(params: dict[str, Any], name: str, default: str = "",
          *, required: bool = False) -> str:
    raw = params.get(name, default)
    value = "" if raw is None else str(raw).strip()
    if required and not value:
        raise AgentActionError(f"parameter {name!r} is required")
    return value


def _int_param(params: dict[str, Any], name: str, default: int | None = None,
               *, minimum: int | None = None,
               maximum: int | None = None) -> int:
    raw = params.get(name)
    if raw is None or raw == "":
        if default is None:
            raise AgentActionError(f"parameter {name!r} is required")
        value = int(default)
    else:
        if isinstance(raw, bool):
            raise AgentActionError(f"parameter {name!r} must be an integer")
        try:
            value = int(raw)
        except (TypeError, ValueError):
            raise AgentActionError(
                f"parameter {name!r} must be an integer") from None
    if minimum is not None and value < minimum:
        raise AgentActionError(f"parameter {name!r} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise AgentActionError(f"parameter {name!r} must be <= {maximum}")
    return value


def _float_param(params: dict[str, Any], name: str, default: float,
                 *, minimum: float | None = None,
                 maximum: float | None = None) -> float:
    raw = params.get(name)
    if raw is None or raw == "":
        value = float(default)
    else:
        if isinstance(raw, bool):
            raise AgentActionError(f"parameter {name!r} must be a number")
        try:
            value = float(raw)
        except (TypeError, ValueError):
            raise AgentActionError(f"parameter {name!r} must be a number") from None
    if minimum is not None and value < minimum:
        raise AgentActionError(f"parameter {name!r} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise AgentActionError(f"parameter {name!r} must be <= {maximum}")
    return value


def _limit(params: dict[str, Any], default: int = 50, maximum: int = 500) -> int:
    return _int_param(params, "limit", default, minimum=1, maximum=maximum)


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        parts = re.split(r"[\s,]+", value.strip())
        return [part for part in parts if part]
    if isinstance(value, (list, tuple, set, frozenset)):
        return [str(item).strip() for item in value if str(item).strip()]
    return [str(value).strip()]


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _resolve_path(raw: str, *roots: Path) -> Path:
    if not raw or not str(raw).strip():
        raise AgentActionError("a path is required")
    candidate = Path(str(raw).strip()).expanduser()
    options = [candidate] if candidate.is_absolute() else [
        *(root / candidate for root in (roots or (_repo_root(),))), candidate]
    for option in options:
        if option.exists():
            return option.resolve()
    raise AgentActionError(f"path not found: {raw}")


def _package_root(raw: str = ".") -> Path:
    path = _resolve_path(raw)
    if path.is_file():
        path = path.parent
    if (path / "zeus").is_dir():
        return path
    if path.name == "zeus" and (path / "__init__.py").is_file():
        return path.parent
    return path


def _http_request(url: str, *, method: str = "GET", data: bytes | None = None,
                  headers: dict[str, str] | None = None,
                  timeout: float = 5.0) -> dict[str, Any]:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise AgentActionError("url must be an absolute http(s) URL")
    request_headers = {"User-Agent": "ZEUS/9.3", "Accept": "*/*"}
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(url, data=data, headers=request_headers,
                                     method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(_HTTP_LIMIT)
            status = int(getattr(response, "status", 200))
            response_headers = {key.lower(): value
                                for key, value in response.headers.items()}
            content_type = response.headers.get("Content-Type", "")
            charset = response.headers.get_content_charset() or "utf-8"
    except urllib.error.HTTPError as exc:
        raw = exc.read(_HTTP_LIMIT)
        status = int(exc.code)
        response_headers = {key.lower(): value
                            for key, value in (exc.headers or {}).items()}
        content_type = (exc.headers or {}).get("Content-Type", "") if exc.headers else ""
        charset = "utf-8"
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise AgentActionError(f"request failed: {exc}") from None
    text = raw.decode(charset, "replace") if raw else ""
    return {"status": status, "url": url, "bytes": len(raw),
            "content_type": content_type, "headers": response_headers,
            "text": text}


class _PageParser(HTMLParser):
    """Minimal, dependency-free HTML structure extractor."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.links: list[dict[str, str]] = []
        self.scripts: list[dict[str, str]] = []
        self.forms: list[dict[str, Any]] = []
        self.meta: dict[str, str] = {}
        self._in_title = False
        self._in_script = False
        self._script_attrs: dict[str, str] = {}
        self._script_body: list[str] = []
        self._form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {str(key).lower(): str(value or "") for key, value in attrs}
        tag = tag.lower()
        if tag == "title":
            self._in_title = True
        elif tag == "a":
            self.links.append({"href": values.get("href", ""),
                               "text": values.get("title", "")})
        elif tag == "script":
            self._in_script = True
            self._script_attrs = values
            self._script_body = []
        elif tag == "meta":
            key = (values.get("name") or values.get("property")
                   or values.get("http-equiv") or "").lower()
            if key:
                self.meta[key] = values.get("content", "")
        elif tag == "form":
            self._form = {"action": values.get("action", ""),
                          "method": values.get("method", "get").upper(),
                          "inputs": []}
            self.forms.append(self._form)
        elif tag in {"input", "select", "textarea"} and self._form is not None:
            self._form["inputs"].append({
                "tag": tag, "name": values.get("name", ""),
                "type": values.get("type", tag)})

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
        elif tag == "script":
            if self._in_script:
                self.scripts.append({"src": self._script_attrs.get("src", ""),
                                     "type": self._script_attrs.get("type", ""),
                                     "inline": "".join(self._script_body)})
            self._in_script = False
        elif tag == "form":
            self._form = None

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
        if self._in_script:
            self._script_body.append(data)


def _parse_html(text: str) -> dict[str, Any]:
    parser = _PageParser()
    try:
        parser.feed(text or "")
        parser.close()
    except Exception as exc:  # malformed markup must not break a probe
        return {"title": "", "links": [], "scripts": [], "forms": [],
                "meta": {}, "error": str(exc)}
    return {"title": parser.title.strip(), "links": parser.links,
            "scripts": parser.scripts, "forms": parser.forms,
            "meta": parser.meta}


def _resolve_addresses(target: str) -> list[str]:
    from .api_backend import _resolve
    return _resolve(target)


def _match_pattern(pattern: str, host: str, ips: list[str]) -> bool:
    pattern = (pattern or "").strip().lower()
    host = (host or "").strip().strip("[]").lower()
    if not pattern:
        return False
    if "/" in pattern:
        try:
            network = ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False
        for address in ips:
            try:
                if ipaddress.ip_address(address) in network:
                    return True
            except ValueError:
                continue
        return False
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and host != pattern[2:]
    return host == pattern or host.endswith("." + pattern)


def _parse_ports(raw: Any) -> list[int] | None:
    if raw is None or raw == "":
        return None
    parts = _string_list(raw)
    ports: list[int] = []
    for part in parts:
        if "-" in part:
            start_text, _, end_text = part.partition("-")
            try:
                start, end = int(start_text), int(end_text)
            except ValueError:
                raise AgentActionError(f"invalid port range {part!r}") from None
            if start < 1 or end > 65535 or end < start:
                raise AgentActionError(f"invalid port range {part!r}")
            ports.extend(range(start, end + 1))
        else:
            try:
                port = int(part)
            except ValueError:
                raise AgentActionError(f"invalid port {part!r}") from None
            if not 1 <= port <= 65535:
                raise AgentActionError(f"port out of range: {port}")
            ports.append(port)
    if len(ports) > 65535:
        raise AgentActionError("too many ports requested")
    return sorted(set(ports))


# --------------------------------------------------------------------------- handlers: crypto

def _repo_db(ctx: Any) -> Any:
    return _ctx_service(ctx, "db")


def _key_manager(ctx: Any) -> Any:
    value = getattr(ctx, "key_intel", None) if ctx is not None else None
    if value is not None:
        return value
    from .key_intel import KeyIntelligenceManager
    secrets_store = getattr(ctx, "secrets", None) if ctx is not None else None
    return KeyIntelligenceManager(_repo_db(ctx), secrets_store)


def _integrity_monitor(ctx: Any) -> Any:
    value = getattr(ctx, "crypto_integrity", None) if ctx is not None else None
    if value is not None:
        return value
    from .crypto_integrity import CryptoIntegrityMonitor
    return CryptoIntegrityMonitor(_repo_db(ctx), _repo_root())


def _research_agent(ctx: Any) -> Any:
    value = getattr(ctx, "crypto_research", None) if ctx is not None else None
    if value is not None:
        return value
    from .crypto_research import CryptoResearchAgent
    crypto = getattr(ctx, "crypto", None) if ctx is not None else None
    return CryptoResearchAgent(_repo_db(ctx), crypto)


def _crypto_reporter(ctx: Any) -> Any:
    value = getattr(ctx, "crypto_report", None) if ctx is not None else None
    if value is not None:
        return value
    from .crypto_report import CryptoReportEngine
    return CryptoReportEngine(_repo_db(ctx), _repo_root())


def _genome_manager(ctx: Any) -> Any:
    value = getattr(ctx, "module_genome", None) if ctx is not None else None
    if value is not None:
        return value
    from .module_genome import ModuleGenomeManager
    return ModuleGenomeManager(_repo_db(ctx), _repo_root())


def _capability_engine(ctx: Any) -> Any:
    value = getattr(ctx, "capabilities", None) if ctx is not None else None
    if value is not None:
        return value
    from .capabilities import CapabilityMappingEngine
    return CapabilityMappingEngine(_repo_db(ctx), _repo_root())


def _optimizer_engine(ctx: Any) -> Any:
    value = getattr(ctx, "optimizer", None) if ctx is not None else None
    if value is not None:
        return value
    from .optimizer import AdaptiveOptimizationEngine
    return AdaptiveOptimizationEngine(_repo_db(ctx))


def _regression_engine(ctx: Any) -> Any:
    value = getattr(ctx, "regression", None) if ctx is not None else None
    if value is not None:
        return value
    from .regression import RegressionTestingEngine
    return RegressionTestingEngine(_repo_db(ctx))


def _version_manager(ctx: Any) -> Any:
    value = getattr(ctx, "version_genome", None) if ctx is not None else None
    if value is not None:
        return value
    from .version_genome import VersionGenomeManager
    return VersionGenomeManager(_repo_db(ctx), _repo_root())


def _health_monitor(ctx: Any) -> Any:
    value = getattr(ctx, "health", None) if ctx is not None else None
    if value is not None:
        return value
    from .health import SystemHealthMonitor
    return SystemHealthMonitor(_repo_db(ctx), _repo_root())


def _cryptography_handlers(ctx: Any, manager: "AgentManager") -> dict[str, Callable]:
    def status(params: dict[str, Any]) -> dict[str, Any]:
        crypto = getattr(ctx, "crypto", None)
        return {"crypto_lab": crypto is not None,
                "methods": sorted(name for name in (
                    "analyse", "classical", "known_plaintext", "pqc_backend",
                    "pqc_self_test", "pqc_hybrid_demo")
                    if crypto is None or hasattr(crypto, name))}

    def analyse(params: dict[str, Any]) -> dict[str, Any]:
        text = _text(params, "text", required=True)
        title = _text(params, "title")
        crypto = getattr(ctx, "crypto", None)
        if crypto is not None and hasattr(crypto, "analyse"):
            return _plain(crypto.analyse(text, title))
        from . import crypto_engine
        return _plain(crypto_engine.analyse_text(text))

    def classical(params: dict[str, Any]) -> dict[str, Any]:
        text = _text(params, "text", required=True)
        cipher = (_text(params, "cipher", "auto") or "auto").lower()
        crypto = getattr(ctx, "crypto", None)
        if crypto is not None and hasattr(crypto, "classical"):
            return _plain(crypto.classical(text, cipher))
        from . import crypto_lab as lab
        payload, layers = lab._material(text)
        if cipher in {"auto", "xor"}:
            candidates = sorted(
                lab.single_byte_xor(payload) + lab.repeating_key_xor(payload),
                key=lambda candidate: candidate.score, reverse=True)
        elif cipher in {"auto", "caesar"}:
            candidates = lab.caesar(payload)
        else:
            candidates = []
        best = candidates[0].as_dict() if candidates else None
        return {"kind": "classical",
                "candidates": [candidate.as_dict() for candidate in candidates],
                "best": best, "layers": layers,
                "confirmed": bool(best and best["kind"] == "confirmed")}

    def pqc_action(params: dict[str, Any]) -> dict[str, Any]:
        mode = (_text(params, "mode", "self_test") or "self_test").lower()
        crypto = getattr(ctx, "crypto", None)
        if mode == "backend":
            if crypto is not None and hasattr(crypto, "pqc_backend"):
                return {"mode": mode, "lines": _plain(crypto.pqc_backend())}
            from . import pqc
            return {"mode": mode, "status": _plain(pqc.backend_status())}
        if mode == "hybrid":
            if crypto is not None and hasattr(crypto, "pqc_hybrid_demo"):
                return {"mode": mode, "lines": _plain(crypto.pqc_hybrid_demo())}
            raise AgentActionError("hybrid PQC demonstration requires the crypto lab")
        if crypto is not None and hasattr(crypto, "pqc_self_test"):
            return {"mode": mode, "lines": _plain(crypto.pqc_self_test())}
        from . import pqc
        return {"mode": mode, "status": _plain(pqc.backend_status())}

    def hash_action(params: dict[str, Any]) -> dict[str, Any]:
        raw = params.get("text", params.get("data", ""))
        text = "" if raw is None else str(raw)
        from . import crypto_engine as ce
        stripped = text.strip()
        data: bytes | None = None
        if (stripped and len(stripped) % 2 == 0
                and re.fullmatch(r"[0-9a-fA-F]+", stripped)
                and not params.get("as_text")):
            try:
                data = bytes.fromhex(stripped)
            except ValueError:
                data = None
        if data is None:
            data = text.encode("utf-8", "replace")
        return {"length": len(data), "hashes": ce.compute_hashes(data),
                "identifications": [
                    _plain(item) for item in ce.identify_hash(stripped)]}

    def known_plaintext_action(params: dict[str, Any]) -> dict[str, Any]:
        ciphertext_hex = _text(params, "ciphertext_hex", required=True)
        plaintext = _text(params, "plaintext", required=True)
        crypto = getattr(ctx, "crypto", None)
        if crypto is not None and hasattr(crypto, "known_plaintext"):
            return _plain(crypto.known_plaintext(ciphertext_hex, plaintext))
        from . import crypto_lab as lab
        try:
            cipher = bytes.fromhex(ciphertext_hex)
        except ValueError:
            cipher = ciphertext_hex.encode("utf-8", "replace")
        return _plain(lab.known_plaintext(
            cipher, plaintext.encode("utf-8", "replace")))

    def experiments(params: dict[str, Any]) -> dict[str, Any]:
        limit = _limit(params, default=50, maximum=500)
        db = getattr(ctx, "db", None)
        if db is not None and hasattr(db, "experiments"):
            return {"experiments": _plain(db.experiments(limit=limit))}
        crypto = getattr(ctx, "crypto", None)
        if crypto is not None and hasattr(crypto, "history"):
            return {"experiments": _plain(crypto.history(limit))}
        raise AgentActionError("experiment history is not available")

    def keys_action(params: dict[str, Any]) -> dict[str, Any]:
        key_manager = _key_manager(ctx)
        op = (_text(params, "op", "inventory") or "inventory").lower()
        if op == "register":
            policy = params.get("policy")
            return key_manager.register(
                _text(params, "name", required=True),
                algorithm=_text(params, "algorithm"),
                purpose=_text(params, "purpose"),
                owner=_text(params, "owner", "operator") or "operator",
                expires=_text(params, "expires"),
                provenance=_text(params, "provenance", "operator") or "operator",
                fingerprint=_text(params, "fingerprint"),
                policy=policy if isinstance(policy, dict) else None)
        if op == "rotate":
            return key_manager.rotate(_text(params, "name", required=True),
                                      fingerprint=_text(params, "fingerprint"),
                                      algorithm=_text(params, "algorithm"),
                                      expires=_text(params, "expires"))
        if op == "use":
            return key_manager.record_use(
                _text(params, "name", required=True),
                _int_param(params, "count", default=1, minimum=1, maximum=1000000))
        if op == "sync":
            if getattr(key_manager, "secret_store", None) is None:
                return {"added": [], "total": len(key_manager.keys()),
                        "store_mode": "unattached"}
            return key_manager.sync_from_store()
        if op == "status":
            return key_manager.status()
        if op == "keys":
            return {"keys": key_manager.keys()}
        if op == "policy":
            policy = params.get("policy")
            if not isinstance(policy, dict):
                raise AgentActionError("'policy' must be an object")
            return key_manager.set_policy(_text(params, "name", required=True),
                                          policy)
        return key_manager.inventory()

    def integrity_action(params: dict[str, Any]) -> dict[str, Any]:
        monitor = _integrity_monitor(ctx)
        op = (_text(params, "op", "verify") or "verify").lower()
        if op == "baseline":
            return monitor.baseline()
        if op == "status":
            return monitor.status()
        return monitor.verify(initialize=bool(params.get("initialize", True)))

    def research_action(params: dict[str, Any]) -> dict[str, Any]:
        researcher = _research_agent(ctx)
        op = (_text(params, "op", "investigate") or "investigate").lower()
        if op == "history":
            return {"research": researcher.history(
                _limit(params, default=20, maximum=200))}
        if op == "pqc":
            return researcher.pqc_status(self_test=bool(params.get("self_test", False)))
        if op == "status":
            return researcher.status()
        return researcher.investigate(
            _text(params, "text", required=True),
            title=_text(params, "title"),
            classical=bool(params.get("classical", False)))

    def report_action(params: dict[str, Any]) -> dict[str, Any]:
        reporter = _crypto_reporter(ctx)
        op = (_text(params, "op", "generate") or "generate").lower()
        if op == "status":
            return reporter.status()
        project_id = _text(params, "project_id") or (
            str(getattr(ctx, "project_id", "") or "") if ctx is not None else "")
        if op == "collect":
            return reporter.collect(project_id or None)
        if op == "render":
            fmt = _text(params, "format", "md") or "md"
            try:
                return {"format": fmt, "content": reporter.render(
                    fmt, project_id=project_id or None)}
            except Exception as exc:
                raise AgentActionError(str(exc)) from None
        fmt = _text(params, "format", "md") or "md"
        output_dir = _text(params, "output_dir")
        directory = None
        if output_dir:
            directory = Path(output_dir).expanduser()
            if not directory.is_absolute():
                directory = _repo_root() / directory
        try:
            path = reporter.generate(fmt, output_dir=directory,
                                     project_id=project_id or None,
                                     report_id=_text(params, "report_id"))
        except Exception as exc:
            raise AgentActionError(str(exc)) from None
        return {"format": fmt, "path": str(path), "filename": path.name,
                "bytes": path.stat().st_size}

    return {"status": status, "analyse": analyse, "classical": classical,
            "pqc": pqc_action, "hash": hash_action,
            "known_plaintext": known_plaintext_action,
            "experiments": experiments, "keys": keys_action,
            "integrity": integrity_action, "research": research_action,
            "report": report_action}


# --------------------------------------------------------------------------- handlers: recon

def _scope_admit(ctx: Any, target: str, action: str, tier: str = "T1") -> None:
    """Apply the installed execution scope before a recon action touches a target."""
    scope = getattr(ctx, "scope", None)
    if scope is None:
        return
    from .security import normalise_host

    host = normalise_host(target) or str(target or "").strip()
    ips: list[str] = []
    try:
        ipaddress.ip_address(host)
        ips = [host]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except (OSError, UnicodeError):
            infos = []
        ips = sorted({str(info[4][0]) for info in infos})
    project_id = str(getattr(ctx, "project_id", "") or "")
    scope.require(project_id, host, action, tier,
                  reason="Reconnaissance sends packets and must stay inside the authorised scope.",
                  category="recon", ips=ips)


def _reconnaissance_handlers(ctx: Any, manager: "AgentManager") -> dict[str, Callable]:
    def status(params: dict[str, Any]) -> dict[str, Any]:
        engine = getattr(ctx, "engine", None)
        result: dict[str, Any] = {"engine": engine is not None,
                                  "scan": hasattr(engine, "scan"),
                                  "ports": hasattr(engine, "scan_ports")}
        if engine is not None and hasattr(engine, "tool_status"):
            result["tools"] = _plain(engine.tool_status())
        return result

    def scan(params: dict[str, Any]) -> dict[str, Any]:
        target = _text(params, "target", required=True)
        timeout = _float_param(params, "timeout", 0.55, minimum=0.05, maximum=30.0)
        engine = _ctx_service(ctx, "engine")
        if not hasattr(engine, "scan"):
            raise AgentActionError("engine.scan is unavailable")
        _scope_admit(ctx, target, f"TCP connect scan of {target}", "T1")
        return _plain(engine.scan(target, timeout=timeout))

    def ports(params: dict[str, Any]) -> dict[str, Any]:
        host = _text(params, "host") or _text(params, "target", required=True)
        parsed = _parse_ports(params.get("ports"))
        timeout = _float_param(params, "timeout", 0.55, minimum=0.05, maximum=30.0)
        engine = _ctx_service(ctx, "engine")
        if not hasattr(engine, "scan_ports"):
            raise AgentActionError("engine.scan_ports is unavailable")
        _scope_admit(ctx, host, f"TCP connect port scan of {host}", "T1")
        open_ports = engine.scan_ports(host, parsed, timeout=timeout)
        return {"host": host, "open_ports": _plain(open_ports),
                "count": len(open_ports) if hasattr(open_ports, "__len__") else 0}

    def dns(params: dict[str, Any]) -> dict[str, Any]:
        host = _text(params, "host", required=True).strip("[]")
        addresses: list[str] = []
        error = ""
        try:
            infos = socket.getaddrinfo(host, None)
        except (OSError, UnicodeError) as exc:
            infos = []
            error = str(exc)
        for info in infos:
            address = str(info[4][0])
            if address not in addresses:
                addresses.append(address)
        hostname = ""
        aliases: list[str] = []
        reverse: list[dict[str, str]] = []
        if not error:
            try:
                hostname, aliases, _ = socket.gethostbyname_ex(host)
            except (OSError, UnicodeError):
                hostname = ""
            for address in addresses[:4]:
                try:
                    name, _alias_list, _ips = socket.gethostbyaddr(address)
                except (OSError, UnicodeError):
                    continue
                reverse.append({"ip": address, "name": name})
        return {"host": host, "addresses": addresses, "hostname": hostname,
                "aliases": list(aliases), "reverse": reverse, "error": error}

    def scope(params: dict[str, Any]) -> dict[str, Any]:
        target = _text(params, "target", required=True)
        allow = _string_list(params.get("allow"))
        deny = _string_list(params.get("deny"))
        project_id = (_text(params, "project_id")
                      or str(getattr(ctx, "project_id", "") or ""))
        if not allow and not deny:
            db = getattr(ctx, "db", None)
            if db is not None and hasattr(db, "project") and project_id:
                project = db.project(project_id) or {}
                allow = list(project.get("allow") or [])
                deny = list(project.get("deny") or [])
        ips = _string_list(params.get("ips"))
        if not ips:
            ips = _resolve_addresses(target)
        engine = getattr(ctx, "engine", None)
        if engine is not None and hasattr(engine, "scope_preview"):
            verdict = engine.scope_preview(allow, deny, target, ips)
            permitted, reason = verdict if isinstance(verdict, tuple) and len(verdict) == 2 else (False, "invalid verdict")
            if not isinstance(permitted, bool):
                permitted, reason = False, "scope preview returned no explicit verdict"
            return {"permitted": permitted, "target": target, "addresses": ips,
                    "reason": str(reason),
                    "classification": "allowlisted" if permitted else "unlisted"}
        denied = any(_match_pattern(pattern, target, ips) for pattern in deny)
        permitted = (not denied) and bool(allow) and any(
            _match_pattern(pattern, target, ips) for pattern in allow)
        reason = ("denylisted" if denied else "allowlisted" if permitted
                  else "out of scope")
        return {"permitted": permitted, "target": target, "addresses": ips,
                "reason": reason,
                "classification": "allowlisted" if permitted else "unlisted"}

    return {"status": status, "scan": scan, "ports": ports, "dns": dns,
            "scope": scope}


# --------------------------------------------------------------------------- handlers: vuln

def _vulnerability_handlers(ctx: Any, manager: "AgentManager") -> dict[str, Callable]:
    def status(params: dict[str, Any]) -> dict[str, Any]:
        from . import vuln_intel
        return {"advisor": bool(vuln_intel.REMEDIATION_LIBRARY),
                "catalogue": len(vuln_intel.CWE_CATALOGUE)}

    def analyse(params: dict[str, Any]) -> dict[str, Any]:
        from . import vuln_intel as vi
        raw_components = params.get("components") or []
        raw_advisories = (params.get("advisories") or params.get("cves") or [])
        if isinstance(raw_components, str):
            raw_components = json.loads(raw_components)
        if isinstance(raw_advisories, str):
            raw_advisories = json.loads(raw_advisories)
        if not isinstance(raw_components, (list, tuple)):
            raise AgentActionError("'components' must be a list")
        if not isinstance(raw_advisories, (list, tuple)):
            raise AgentActionError("'advisories' must be a list")
        components = []
        for entry in raw_components:
            if isinstance(entry, str):
                name, _, version = entry.partition("@")
                entry = {"name": name, "version": version}
            if not isinstance(entry, dict):
                raise AgentActionError("components must be objects or name@version")
            components.append(vi.Component(
                name=str(entry.get("name", "")),
                version=str(entry.get("version", "")),
                ecosystem=str(entry.get("ecosystem", "pypi")),
                location=str(entry.get("location", ""))))
        advisories = []
        for entry in raw_advisories:
            if not isinstance(entry, dict):
                raise AgentActionError("advisories must be objects")
            cve_id = str(entry.get("cve_id") or entry.get("id") or "")
            clean: dict[str, Any] = {
                "cve_id": cve_id,
                "summary": str(entry.get("summary") or entry.get("title") or ""),
            }
            for key in ("cvss", "published", "source", "fixed_version"):
                if entry.get(key) is not None:
                    clean[key] = str(entry[key])
            for key in ("cwe", "products", "references"):
                if key in entry and entry[key] is not None:
                    clean[key] = tuple(_string_list(entry[key]))
            advisories.append(vi.CveRecord(**clean))
        report = vi.build_report(components, advisories)
        rows = []
        for correlation in report.correlations:
            rows.append({
                "component": correlation.component.name,
                "version": correlation.component.version,
                "cve": correlation.cve.cve_id,
                "severity": (correlation.cvss.severity
                             if correlation.cvss else "unknown"),
                "score": (correlation.cvss.base_score
                          if correlation.cvss else 0.0),
                "status": correlation.status,
                "rationale": correlation.rationale,
            })
        return {"counts": report.counts(), "correlations": rows,
                "advisories": len(report.advisories),
                "components": len(components)}

    def advise(params: dict[str, Any]) -> dict[str, Any]:
        cwe = _text(params, "cwe", required=True)
        from . import vuln_intel as vi
        return _plain(vi.advise(cwe))

    def cvss(params: dict[str, Any]) -> dict[str, Any]:
        vector = _text(params, "vector", required=True)
        from . import vuln_intel as vi
        return _plain(vi.parse_cvss(vector))

    return {"status": status, "analyse": analyse, "advise": advise,
            "cvss": cvss}


# --------------------------------------------------------------------------- handlers: code

def _code_handlers(ctx: Any, manager: "AgentManager") -> dict[str, Callable]:
    def status(params: dict[str, Any]) -> dict[str, Any]:
        from . import function_explorer, zdeg
        return {"explorer": function_explorer is not None,
                "gate": hasattr(zdeg, "run_gate")}

    def analyse(params: dict[str, Any]) -> dict[str, Any]:
        path = _resolve_path(_text(params, "path", required=True))
        from . import function_explorer as fx
        analysis = fx.analyse(path)
        if not analysis.ok:
            raise AgentActionError(analysis.error or "analysis failed")
        return _plain(analysis.as_dict())

    def references(params: dict[str, Any]) -> dict[str, Any]:
        raw_root = _text(params, "root") or _text(params, "path") or "zeus"
        root = _resolve_path(raw_root)
        if root.is_file():
            root = root.parent
        symbol = _text(params, "symbol", required=True)
        limit = _limit(params, default=200, maximum=1000)
        from . import function_explorer as fx
        hits = fx.find_references(root, symbol, limit)
        return {"root": str(root), "symbol": symbol,
                "count": len(hits), "references": _plain(hits)}

    def call_graph(params: dict[str, Any]) -> dict[str, Any]:
        path = _resolve_path(_text(params, "path", required=True))
        from . import function_explorer as fx
        analysis = fx.analyse(path)
        if not analysis.ok:
            raise AgentActionError(analysis.error or "analysis failed")
        nodes = [{"name": symbol.name, "kind": symbol.kind,
                  "line": symbol.line, "complexity": symbol.complexity}
                 for symbol in analysis.symbols]
        edges = [{"from": source, "to": target}
                 for source, target in fx.call_edges(analysis)]
        return {"path": str(path), "nodes": nodes, "edges": edges}

    def export_action(params: dict[str, Any]) -> dict[str, Any]:
        path = _resolve_path(_text(params, "path", required=True))
        fmt = (_text(params, "format", "json") or "json").lower()
        if fmt == "markdown":
            fmt = "md"
        if fmt not in {"json", "md", "csv"}:
            raise AgentActionError("format must be json, md or csv")
        from . import function_explorer as fx
        analysis = fx.analyse(path)
        if not analysis.ok:
            raise AgentActionError(analysis.error or "analysis failed")
        content = fx.export(analysis, fmt)
        return {"path": str(path), "format": fmt,
                "content": content, "length": len(content)}

    def audit(params: dict[str, Any]) -> dict[str, Any]:
        root = _package_root(_text(params, "root") or ".")
        from . import zdeg
        violations = zdeg.scan_tree(root)
        return {"root": str(root), "count": len(violations),
                "violations": [{"code": violation.code,
                                "severity": violation.severity,
                                "path": violation.path,
                                "line": violation.line,
                                "detail": violation.detail}
                               for violation in violations]}

    def gate(params: dict[str, Any]) -> dict[str, Any]:
        root = _package_root(_text(params, "root") or ".")
        from . import zdeg
        require_spec = params.get("require_spec")
        if require_spec is None:
            require_spec = (root / zdeg.GOVERNING_SPEC).is_file()
        result = zdeg.run_gate(root, require_spec=bool(require_spec),
                               strict=bool(params.get("strict", False)))
        return _plain(result.to_json())

    return {"status": status, "analyse": analyse, "references": references,
            "call_graph": call_graph, "export": export_action,
            "audit": audit, "gate": gate}


# --------------------------------------------------------------------------- handlers: network

def _psutil():
    try:
        import psutil
    except ImportError:
        raise AgentActionError("psutil is not available") from None
    return psutil


def _network_handlers(ctx: Any, manager: "AgentManager") -> dict[str, Callable]:
    def status(params: dict[str, Any]) -> dict[str, Any]:
        telemetry = getattr(ctx, "telemetry", None)
        try:
            _psutil()
            available = True
        except AgentActionError:
            available = False
        return {"telemetry": telemetry is not None, "psutil": available}

    def interfaces(params: dict[str, Any]) -> dict[str, Any]:
        telemetry = getattr(ctx, "telemetry", None)
        if telemetry is not None and hasattr(telemetry, "interfaces"):
            return {"interfaces": _plain(telemetry.interfaces())}
        psutil = _psutil()
        rows = []
        try:
            addresses = psutil.net_if_addrs()
            stats = psutil.net_if_stats()
        except (psutil.Error, OSError) as exc:
            raise AgentActionError(str(exc)) from None
        for name in sorted(addresses):
            entries = []
            for address in addresses[name]:
                entries.append({"family": str(address.family),
                                "address": address.address,
                                "netmask": address.netmask})
            row = stats.get(name)
            rows.append({"name": name, "addresses": entries,
                         "up": bool(row.isup) if row else False,
                         "speed_mbps": int(row.speed) if row else 0})
        return {"interfaces": rows}

    def _connections(kind: str, listening_only: bool) -> list[dict[str, Any]]:
        psutil = _psutil()
        try:
            raw = psutil.net_connections(kind=kind)
        except (psutil.Error, OSError) as exc:
            raise AgentActionError(str(exc)) from None
        rows = []
        for connection in raw:
            if listening_only and connection.status != psutil.CONN_LISTEN:
                continue
            local = connection.laddr
            remote = connection.raddr
            rows.append({
                "pid": connection.pid,
                "status": connection.status,
                "family": str(connection.type),
                "local": (f"{local.ip}:{local.port}" if local else ""),
                "remote": (f"{remote.ip}:{remote.port}" if remote else ""),
            })
            if len(rows) >= 500:
                break
        return rows

    def connections(params: dict[str, Any]) -> dict[str, Any]:
        rows = _connections(_text(params, "kind", "inet") or "inet", False)
        return {"count": len(rows), "connections": rows}

    def listening(params: dict[str, Any]) -> dict[str, Any]:
        rows = _connections("inet", True)
        return {"count": len(rows), "listening": rows}

    def stats(params: dict[str, Any]) -> dict[str, Any]:
        psutil = _psutil()
        try:
            counters = psutil.net_io_counters(pernic=True)
        except (psutil.Error, OSError) as exc:
            raise AgentActionError(str(exc)) from None
        return {"counters": {name: {"bytes_sent": int(value.bytes_sent),
                                    "bytes_recv": int(value.bytes_recv),
                                    "packets_sent": int(value.packets_sent),
                                    "packets_recv": int(value.packets_recv)}
                              for name, value in counters.items()}}

    def probe(params: dict[str, Any]) -> dict[str, Any]:
        host = _text(params, "host", required=True)
        port = _int_param(params, "port", minimum=1, maximum=65535)
        timeout = _float_param(params, "timeout", 1.0, minimum=0.05, maximum=30.0)
        started = time.perf_counter()
        reachable = False
        error = ""
        try:
            with socket.create_connection((host, port), timeout=timeout):
                reachable = True
        except (OSError, UnicodeError) as exc:
            error = str(exc)
        elapsed = round((time.perf_counter() - started) * 1000.0, 3)
        return {"host": host, "port": port, "open": reachable,
                "latency_ms": elapsed, "error": error}

    return {"status": status, "interfaces": interfaces,
            "connections": connections, "listening": listening,
            "stats": stats, "probe": probe}


# --------------------------------------------------------------------------- handlers: web

_SECURITY_HEADERS = (
    "content-security-policy", "strict-transport-security",
    "x-content-type-options", "x-frame-options", "referrer-policy",
    "permissions-policy",
)


def _parse_cookies(headers: dict[str, str], raw_cookies: list[str]) -> list[dict[str, Any]]:
    cookies = []
    for header in raw_cookies or []:
        parts = [part.strip() for part in header.split(";") if part.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name, _, value = parts[0].partition("=")
        flags = {part.split("=", 1)[0].strip().lower()
                 for part in parts[1:]}
        same_site = ""
        for part in parts[1:]:
            key, _, val = part.partition("=")
            if key.strip().lower() == "samesite":
                same_site = val.strip().lower()
        cookies.append({"name": name.strip(), "value": value.strip(),
                        "secure": "secure" in flags,
                        "httponly": "httponly" in flags,
                        "samesite": same_site})
    return cookies


def _web_handlers(ctx: Any, manager: "AgentManager") -> dict[str, Callable]:
    def status(params: dict[str, Any]) -> dict[str, Any]:
        from . import app_security
        return {"app_security": app_security is not None,
                "gated_actions": ["live"]}

    def openapi(params: dict[str, Any]) -> dict[str, Any]:
        from . import app_security as sec
        spec = params.get("spec")
        url = _text(params, "url")
        if spec is None and url:
            timeout = _float_param(params, "timeout", 5.0, minimum=0.1, maximum=60.0)
            spec = _http_request(url, timeout=timeout)["text"]
        if spec is None:
            raise AgentActionError("provide an OpenAPI 'spec' or 'url'")
        if isinstance(spec, str):
            try:
                spec = json.loads(spec)
            except ValueError:
                try:
                    import yaml
                except ImportError:
                    raise AgentActionError(
                        "YAML OpenAPI documents require PyYAML") from None
                try:
                    spec = yaml.safe_load(spec)
                except Exception as exc:
                    raise AgentActionError(f"invalid OpenAPI document: {exc}") from None
        if not isinstance(spec, dict):
            raise AgentActionError("OpenAPI document must be an object")
        inventory = sec.parse_openapi(spec)
        findings = sec.audit_inventory(inventory)
        return {
            "title": inventory.title, "version": inventory.version,
            "total": inventory.total, "methods": inventory.methods,
            "by_tag": inventory.by_tag(),
            "security_schemes": sorted(inventory.security_schemes),
            "endpoints": [{"method": endpoint.method,
                           "path": endpoint.path,
                           "operation_id": endpoint.operation_id,
                           "security": [list(item) for item in endpoint.security],
                           "tags": list(endpoint.tags)}
                          for endpoint in inventory.endpoints[:500]],
            "findings": [finding.as_dict() for finding in findings],
        }

    def graphql(params: dict[str, Any]) -> dict[str, Any]:
        from . import app_security as sec
        schema = params.get("schema")
        endpoint = _text(params, "endpoint") or _text(params, "url")
        query = _text(params, "query")
        if schema is not None:
            inventory = sec.parse_graphql_schema(str(schema))
            findings = sec.audit_inventory(inventory)
            return {
                "source": "schema", "title": inventory.title,
                "total": inventory.total, "methods": inventory.methods,
                "endpoints": [{"method": endpoint_item.method,
                               "path": endpoint_item.path,
                               "tags": list(endpoint_item.tags)}
                              for endpoint_item in inventory.endpoints[:500]],
                "findings": [finding.as_dict() for finding in findings],
            }
        if not endpoint:
            raise AgentActionError("provide a GraphQL 'endpoint' or 'schema'")
        introspection = query or (
            "query ZeusIntrospection { __schema { queryType { name } "
            "mutationType { name } subscriptionType { name } types { name kind "
            "fields { name } } } }")
        timeout = _float_param(params, "timeout", 5.0, minimum=0.1, maximum=60.0)
        response = _http_request(
            endpoint, method="POST",
            data=json.dumps({"query": introspection}).encode("utf-8"),
            headers={"Content-Type": "application/json"}, timeout=timeout)
        try:
            payload = json.loads(response["text"] or "{}")
        except ValueError:
            payload = {"raw": response["text"][:2000]}
        return {"source": "endpoint", "status": response["status"],
                "response": _plain(payload)}

    def secrets(params: dict[str, Any]) -> dict[str, Any]:
        from . import app_security as sec
        text = params.get("text")
        origin = _text(params, "origin")
        if text is None:
            path = _resolve_path(_text(params, "path", required=True))
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                raise AgentActionError(str(exc)) from None
            origin = origin or str(path)
        if not isinstance(text, str):
            raise AgentActionError("'text' must be a string")
        findings = sec.scan_for_secrets(text, origin)
        return {"count": len(findings),
                "findings": [finding.as_dict() for finding in findings]}

    def browser(params: dict[str, Any]) -> dict[str, Any]:
        from . import app_security as sec
        url = _text(params, "url", required=True)
        timeout = _float_param(params, "timeout", 5.0, minimum=0.1, maximum=60.0)
        headers: dict[str, str] = {}
        parsed = urlsplit(url)
        request_headers = {"User-Agent": "ZEUS/9.3"}
        response = _http_request(url, headers=request_headers, timeout=timeout)
        page = _parse_html(response["text"])
        present = set(response["headers"])
        missing = [header for header in _SECURITY_HEADERS if header not in present]
        raw_cookies = response["headers"].get("set-cookie", "")
        cookie_list = [raw_cookies] if raw_cookies else []
        cookies = _parse_cookies(headers, cookie_list)
        snapshot = sec.BrowserSnapshot(
            url=url,
            cookies=tuple(cookies),
            storage_keys=(),
            scripts=tuple(item["src"] for item in page["scripts"] if item["src"]),
            forms=tuple({"action": form["action"], "method": form["method"]}
                        for form in page["forms"]),
        )
        findings = sec.analyse_browser(snapshot)
        return {"url": url, "status": response["status"],
                "scheme": parsed.scheme,
                "content_type": response["content_type"],
                "bytes": response["bytes"], "title": page["title"],
                "meta": page["meta"],
                "links": page["links"][:100],
                "scripts": page["scripts"][:100],
                "forms": page["forms"][:50],
                "cookies": cookies,
                "missing_security_headers": missing,
                "findings": [finding.as_dict() for finding in findings]}

    def live(params: dict[str, Any]) -> dict[str, Any]:
        url = _text(params, "url")
        host = _text(params, "host")
        port = _int_param(params, "port", 443, minimum=1, maximum=65535)
        if not url and host:
            engine = getattr(ctx, "engine", None)
            if engine is not None and hasattr(engine, "cert_probe"):
                certificate = _plain(engine.cert_probe(host, port))
                return {"approved": True, "host": host, "port": port,
                        "certificate": certificate}
        if not url:
            raise AgentActionError("provide 'url' or 'host' for a live probe")
        timeout = _float_param(params, "timeout", 5.0, minimum=0.1, maximum=60.0)
        response = _http_request(url, timeout=timeout)
        return {"approved": True, "url": url, "status": response["status"],
                "headers": response["headers"],
                "bytes": response["bytes"],
                "preview": response["text"][:2048]}

    return {"status": status, "openapi": openapi, "graphql": graphql,
            "secrets": secrets, "browser": browser, "live": live}


# --------------------------------------------------------------------------- handlers: infrastructure

def _config_flat(config: Any) -> dict[str, Any]:
    if config is None or not hasattr(config, "snapshot"):
        return {}

    def flatten(node: Any, prefix: str = "") -> dict[str, Any]:
        out: dict[str, Any] = {}
        if isinstance(node, dict):
            for key, value in node.items():
                out.update(flatten(value, f"{prefix}{key}."))
        else:
            out[prefix.rstrip(".") or "value"] = node
        return out

    try:
        return flatten(config.snapshot())
    except Exception:
        return {}


def _infrastructure_handlers(ctx: Any, manager: "AgentManager") -> dict[str, Callable]:
    def status(params: dict[str, Any]) -> dict[str, Any]:
        db = getattr(ctx, "db", None)
        return {"telemetry": getattr(ctx, "telemetry", None) is not None,
                "database": db is not None,
                "config": getattr(ctx, "config", None) is not None}

    def processes(params: dict[str, Any]) -> dict[str, Any]:
        limit = _limit(params, default=25, maximum=200)
        sort_by = _text(params, "sort_by", "cpu").lower()
        if sort_by not in {"cpu", "mem"}:
            sort_by = "cpu"
        telemetry = _ctx_service(ctx, "telemetry")
        if not hasattr(telemetry, "processes"):
            raise AgentActionError("telemetry.processes is unavailable")
        return {"processes": _plain(telemetry.processes(limit=limit, sort_by=sort_by))}

    def posture(params: dict[str, Any]) -> dict[str, Any]:
        from . import self_protection as sp
        db = getattr(ctx, "db", None)
        connection = getattr(db, "conn", None) if db is not None else None
        report = sp.assess(connection, _repo_root(), _config_flat(getattr(ctx, "config", None)))
        return _plain(report.to_json())

    def integrity(params: dict[str, Any]) -> dict[str, Any]:
        from . import self_protection as sp
        root = _repo_root()
        db = getattr(ctx, "db", None)
        connection = getattr(db, "conn", None) if db is not None else None
        monitor = sp.IntegrityMonitor(connection, root)
        if params.get("baseline"):
            states = monitor.record_baseline()
            return {"recorded": len(states), "clean": True, "summary": "baseline recorded", "changed": []}
        diff = monitor.compare()
        return {"clean": bool(diff.clean), "summary": diff.summary(),
                "changed": [str(path) for path in diff.changed[:50]],
                "added": [str(path) for path in diff.added[:50]],
                "removed": [str(path) for path in diff.removed[:50]]}

    return {"status": status, "processes": processes, "posture": posture,
            "integrity": integrity}


# --------------------------------------------------------------------------- handlers: opsec

def _opsec_handlers(ctx: Any, manager: "AgentManager") -> dict[str, Callable]:
    def _engine_opsec() -> Any:
        service = _ctx_service(ctx, "engine")
        opsec = getattr(service, "opsec", None)
        if opsec is None:
            raise AgentActionError("opsec engine is unavailable")
        return opsec

    def status(params: dict[str, Any]) -> dict[str, Any]:
        engine = _ctx_service(ctx, "engine")
        opsec = getattr(engine, "opsec", None)
        mode = getattr(opsec, "mode", "") if opsec is not None else ""
        region = getattr(opsec, "region", "") if opsec is not None else ""
        proxy = ""
        if opsec is not None and hasattr(opsec, "https_proxy"):
            try:
                proxy = opsec.https_proxy()
            except Exception:
                proxy = ""
        return {"mode": mode, "region": region, "proxy": proxy,
                "gated_actions": ["rotate_mac", "new_identity"]}

    def leak_check(params: dict[str, Any]) -> dict[str, Any]:
        engine = _ctx_service(ctx, "engine")
        if not hasattr(engine, "leak_check"):
            raise AgentActionError("engine.leak_check is unavailable")
        return _plain(engine.leak_check())

    def rotate_mac(params: dict[str, Any]) -> dict[str, Any]:
        opsec = _engine_opsec()
        if not hasattr(opsec, "rotate_mac"):
            raise AgentActionError("opsec.rotate_mac is unavailable")
        iface = _text(params, "iface") or None
        ok, detail = opsec.rotate_mac(iface)
        return {"ok": bool(ok), "detail": str(detail), "iface": iface or ""}

    def new_circuit(params: dict[str, Any]) -> dict[str, Any]:
        opsec = _engine_opsec()
        if not hasattr(opsec, "new_circuit"):
            raise AgentActionError("opsec.new_circuit is unavailable")
        ok, detail = opsec.new_circuit()
        return {"ok": bool(ok), "detail": str(detail)}

    def new_identity(params: dict[str, Any]) -> dict[str, Any]:
        opsec = _engine_opsec()
        if not hasattr(opsec, "new_identity"):
            raise AgentActionError("opsec.new_identity is unavailable")
        return {"lines": [str(line) for line in opsec.new_identity()]}

    return {"status": status, "leak_check": leak_check,
            "rotate_mac": rotate_mac, "new_circuit": new_circuit,
            "new_identity": new_identity}


# --------------------------------------------------------------------------- handlers: qa

def _qa_handlers(ctx: Any, manager: "AgentManager") -> dict[str, Callable]:
    root = _repo_root()

    def _snapshot() -> dict[str, Any]:
        return {"root": str(root),
                "python": sys.version.split()[0],
                "package": (root / "zeus").is_dir(),
                "engine": (root / "ZEUS_v9.3.py").is_file(),
                "pytest": (root / "tests").is_dir()}

    status_snapshot = _snapshot()

    def status(params: dict[str, Any]) -> dict[str, Any]:
        nonlocal status_snapshot
        if params.get("refresh"):
            status_snapshot = _snapshot()
        return dict(status_snapshot)

    def zdeg(params: dict[str, Any]) -> dict[str, Any]:
        root = _package_root(_text(params, "root") or ".")
        from . import zdeg as gate
        violations = gate.scan_tree(root)
        return {"root": str(root), "count": len(violations),
                "violations": [{"code": violation.code,
                                "severity": violation.severity,
                                "path": violation.path,
                                "line": violation.line,
                                "detail": violation.detail}
                               for violation in violations]}

    def compile_action(params: dict[str, Any]) -> dict[str, Any]:
        root = _package_root(_text(params, "root") or ".")
        package = root / "zeus"
        files = sorted(package.rglob("*.py")) if package.is_dir() else sorted(root.glob("*.py"))
        errors: list[dict[str, Any]] = []
        for path in files:
            try:
                source = path.read_text(encoding="utf-8", errors="replace")
                compile(source, str(path), "exec")
            except (OSError, SyntaxError, ValueError) as exc:
                errors.append({"path": str(path), "error": str(exc),
                               "line": getattr(exc, "lineno", 0) or 0})
        return {"compiled": len(files) - len(errors), "errors": errors,
                "ok": not errors}

    def tests(params: dict[str, Any]) -> dict[str, Any]:
        root = _repo_root()
        command = [sys.executable, "-m", "pytest", "-q"]
        keyword = _text(params, "k")
        if keyword:
            command += ["-k", keyword]
        path = _text(params, "path")
        if path:
            command.append(str(_resolve_path(path)))
        timeout = _float_param(params, "timeout", 180.0, minimum=1.0, maximum=900.0)
        try:
            completed = subprocess.run(command, cwd=str(root), capture_output=True,
                                       text=True, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise AgentActionError(f"test run timed out after {timeout:.0f}s") from exc
        except OSError as exc:
            raise AgentActionError(f"cannot start pytest: {exc}") from None
        output = ((completed.stdout or "") + (completed.stderr or "")).strip()
        lines = [line for line in output.splitlines() if line.strip()]
        return {"ok": completed.returncode == 0, "returncode": completed.returncode,
                "summary": lines[-1] if lines else "",
                "output": output[-4000:], "command": command[1:]}

    def selftest(params: dict[str, Any]) -> dict[str, Any]:
        root = _repo_root()
        script = root / "ZEUS_v9.3.py"
        if not script.is_file():
            raise AgentActionError(f"engine not found: {script}")
        timeout = _float_param(params, "timeout", 180.0, minimum=1.0, maximum=900.0)
        try:
            completed = subprocess.run([sys.executable, str(script), "--selftest"],
                                       cwd=str(root), capture_output=True,
                                       text=True, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise AgentActionError(f"selftest timed out after {timeout:.0f}s") from exc
        except OSError as exc:
            raise AgentActionError(f"cannot start selftest: {exc}") from None
        output = ((completed.stdout or "") + (completed.stderr or "")).strip()
        lines = [line for line in output.splitlines() if line.strip()]
        return {"ok": completed.returncode == 0,
                "returncode": completed.returncode,
                "summary": lines[-1] if lines else "",
                "output": output[-4000:]}

    def regression_action(params: dict[str, Any]) -> dict[str, Any]:
        engine = _regression_engine(ctx)
        op = (_text(params, "op", "status") or "status").lower()
        if op == "baseline":
            metrics = params.get("metrics")
            if not isinstance(metrics, dict):
                raise AgentActionError("'metrics' must be an object")
            return engine.set_baseline(_text(params, "name", "default") or "default",
                                       metrics, revision=_text(params, "revision"))
        if op == "compare":
            metrics = params.get("metrics")
            if not isinstance(metrics, dict):
                raise AgentActionError("'metrics' must be an object")
            return engine.compare(
                metrics,
                baseline_name=_text(params, "baseline", "default") or "default",
                tolerance=_float_param(params, "tolerance", 0.05, minimum=0.0,
                                       maximum=1.0))
        if op == "history":
            return {"runs": engine.history(
                _limit(params, default=20, maximum=200))}
        if op == "regressions":
            return {"regressions": engine.regressions(
                _limit(params, default=50, maximum=200))}
        metrics = params.get("metrics")
        if op == "run" or isinstance(metrics, dict):
            suite = _text(params, "suite", "suite") or "suite"
            baseline = _text(params, "baseline", "") or suite
            tolerance = _float_param(params, "tolerance", 0.05, minimum=0.0,
                                     maximum=1.0)
            if isinstance(metrics, dict):
                return engine.run(suite, metrics, baseline_name=baseline,
                                  tolerance=tolerance)
            passed = _int_param(params, "passed", default=0, minimum=0,
                                maximum=1000000)
            total = _int_param(params, "total", default=0, minimum=1,
                               maximum=1000000)
            duration = _float_param(params, "duration_ms", 0.0, minimum=0.0,
                                    maximum=86400000.0)
            return engine.record_suite(suite, passed, total, duration,
                                       baseline_name=baseline, tolerance=tolerance)
        return engine.status()

    def health_action(params: dict[str, Any]) -> dict[str, Any]:
        monitor = _health_monitor(ctx)
        op = (_text(params, "op", "status") or "status").lower()
        if op == "module":
            return monitor.check_module(_text(params, "module", required=True))
        if op == "snapshot":
            genomes = _genome_manager(ctx)
            try:
                genomes.sync()
            except Exception as exc:
                raise AgentActionError(f"genome sync failed: {exc}") from None
            return monitor.snapshot()
        if op == "errors":
            return {"errors": monitor.errors(
                _text(params, "module") or None,
                unresolved_only=bool(params.get("unresolved", False)))}
        if op == "record_error":
            return monitor.record_error(_text(params, "module", required=True),
                                        _text(params, "error", required=True))
        if op == "resolve_error":
            return {"module": _text(params, "module", required=True),
                    "resolved": monitor.resolve_error(
                        _text(params, "module", required=True))}
        if op == "history":
            return {"history": monitor.history(
                _text(params, "module") or None,
                _limit(params, default=50, maximum=200))}
        return monitor.status()

    return {"status": status, "zdeg": zdeg, "compile": compile_action,
            "tests": tests, "selftest": selftest,
            "regression": regression_action, "health": health_action}


# --------------------------------------------------------------------------- handlers: evolution

def _evolution_handlers(ctx: Any, manager: "AgentManager") -> dict[str, Callable]:
    def _lab() -> Any:
        return _ctx_service(ctx, "evolution")

    def status(params: dict[str, Any]) -> dict[str, Any]:
        return {"lab": getattr(ctx, "evolution", None) is not None,
                "gated_actions": ["promote", "rollback"]}

    def state(params: dict[str, Any]) -> dict[str, Any]:
        lab = _lab()
        if not hasattr(lab, "state"):
            raise AgentActionError("evolution.state is unavailable")
        return _plain(lab.state())

    def baseline(params: dict[str, Any]) -> dict[str, Any]:
        lab = _lab()
        genes = params.get("genes")
        if genes is not None and not isinstance(genes, dict):
            raise AgentActionError("'genes' must be an object")
        if not hasattr(lab, "seed_baseline"):
            raise AgentActionError("evolution.seed_baseline is unavailable")
        return _plain(lab.seed_baseline({str(k): float(v)
                                         for k, v in (genes or {}).items()} or None))

    def propose(params: dict[str, Any]) -> dict[str, Any]:
        lab = _lab()
        rate = _float_param(params, "rate", 0.15, minimum=0.0, maximum=1.0)
        strength = _float_param(params, "strength", 1.0, minimum=0.0, maximum=5.0)
        seed = params.get("seed")
        seed_value = _int_param(params, "seed") if seed not in (None, "") else None
        evidence = params.get("evidence")
        if evidence is not None and not isinstance(evidence, dict):
            raise AgentActionError("'evidence' must be an object")
        parent_uid = _text(params, "parent_uid") or None
        return _plain(lab.propose(rate=rate, strength=strength, seed=seed_value,
                                  evidence=evidence, parent_uid=parent_uid))

    def evaluate(params: dict[str, Any]) -> dict[str, Any]:
        uid = _text(params, "uid", required=True)
        suite = _text(params, "suite", "full") or "full"
        return _plain(_lab().evaluate(uid, suite))

    def compare(params: dict[str, Any]) -> dict[str, Any]:
        uid = _text(params, "uid", required=True)
        baseline_uid = _text(params, "baseline") or None
        return _plain(_lab().compare(uid, baseline_uid))

    def promote(params: dict[str, Any]) -> dict[str, Any]:
        uid = _text(params, "uid", required=True)
        actor = _text(params, "actor") or str(getattr(ctx, "operator", lambda: "operator")()
                                               if callable(getattr(ctx, "operator", None))
                                               else getattr(ctx, "operator", "operator"))
        note = _text(params, "note")
        return _plain(_lab().promote(uid, actor=actor, note=note, approve=True))

    def rollback(params: dict[str, Any]) -> dict[str, Any]:
        reason = _text(params, "reason") or "manual rollback"
        actor = _text(params, "actor") or str(getattr(ctx, "operator", lambda: "operator")()
                                               if callable(getattr(ctx, "operator", None))
                                               else getattr(ctx, "operator", "operator"))
        return _plain(_lab().rollback(reason=reason, actor=actor))

    def history(params: dict[str, Any]) -> dict[str, Any]:
        db = _ctx_service(ctx, "db")
        limit = _limit(params, default=20, maximum=100)
        return {"genomes": _plain(db.genomes(limit=limit)),
                "champions": _plain(db.champions(limit=limit)),
                "runs": _plain(db.evolution_runs(limit=limit)),
                "mutations": _plain(db.mutations(limit=limit))}

    def genomes_action(params: dict[str, Any]) -> dict[str, Any]:
        genomes = _genome_manager(ctx)
        op = (_text(params, "op", "status") or "status").lower()
        if op == "sync":
            return genomes.sync()
        if op == "list":
            return {"genomes": genomes.genomes(_text(params, "status") or None)}
        if op == "get":
            record = genomes.genome(_text(params, "module", required=True))
            if record is None:
                raise AgentActionError(f"unknown module: {params.get('module')}")
            return record
        if op == "diff":
            return genomes.diff()
        if op == "dependencies":
            return {"module": _text(params, "module", required=True),
                    "dependencies": genomes.dependencies(
                        _text(params, "module", required=True),
                        recursive=bool(params.get("recursive", False)))}
        return genomes.status()

    def capabilities_action(params: dict[str, Any]) -> dict[str, Any]:
        engine = _capability_engine(ctx)
        op = (_text(params, "op", "status") or "status").lower()
        if op == "seed":
            return engine.seed_defaults(_genome_manager(ctx),
                                        refresh=bool(params.get("refresh", False)))
        if op == "validate":
            name = _text(params, "name")
            if name:
                return engine.validate(name, evidence=_text(params, "evidence"),
                                       module_manager=_genome_manager(ctx))
            return engine.validate_all(_genome_manager(ctx))
        if op == "list":
            return {"capabilities": engine.capabilities(_text(params, "status") or None)}
        if op == "map":
            return engine.map()
        if op == "locate":
            return {"module": _text(params, "module", required=True),
                    "capabilities": engine.locate(
                        _text(params, "module", required=True))}
        if op == "get":
            record = engine.get(_text(params, "name", required=True))
            if record is None:
                raise AgentActionError(f"unknown capability: {params.get('name')}")
            return record
        return engine.status()

    def optimize_action(params: dict[str, Any]) -> dict[str, Any]:
        engine = _optimizer_engine(ctx)
        op = (_text(params, "op", "analyse") or "analyse").lower()
        if op == "status":
            return engine.status()
        if op == "history":
            return {"runs": engine.history(
                _limit(params, default=20, maximum=200))}
        if op == "tunings":
            return {"tunings": engine.tunings(
                _limit(params, default=50, maximum=200))}
        if op == "tune":
            return engine.tune(_text(params, "parameter", required=True),
                               params.get("value"),
                               rationale=_text(params, "rationale"),
                               old_value=params.get("old_value"),
                               metrics=params.get("metrics")
                               if isinstance(params.get("metrics"), dict) else None)
        if op == "apply":
            return engine.apply(_text(params, "run_id", required=True),
                                rationale=_text(params, "rationale"))
        metrics = params.get("metrics")
        if metrics is not None and not isinstance(metrics, dict):
            raise AgentActionError("'metrics' must be an object")
        return engine.analyse(metrics, subject=_text(params, "subject", "system")
                              or "system")

    def versions_action(params: dict[str, Any]) -> dict[str, Any]:
        manager_ = _version_manager(ctx)
        op = (_text(params, "op", "status") or "status").lower()
        if op == "snapshot":
            return manager_.snapshot(label=_text(params, "label"),
                                     note=_text(params, "note"),
                                     parent=_text(params, "parent"))
        if op == "list":
            return {"versions": manager_.versions(
                _limit(params, default=50, maximum=200))}
        if op == "lineage":
            return {"lineage": manager_.lineage(
                _limit(params, default=100, maximum=1000))}
        if op == "get":
            record = manager_.get(_text(params, "version", required=True))
            if record is None:
                raise AgentActionError(f"unknown version: {params.get('version')}")
            return record
        if op == "diff":
            return manager_.diff(_text(params, "from", required=True),
                                 _text(params, "to") or None)
        if op == "rollback_target":
            return manager_.rollback_target(_text(params, "version") or None)
        return manager_.status()

    return {"status": status, "state": state, "baseline": baseline,
            "propose": propose, "evaluate": evaluate, "compare": compare,
            "promote": promote, "rollback": rollback, "history": history,
            "genomes": genomes_action, "capabilities": capabilities_action,
            "optimize": optimize_action, "versions": versions_action}


# --------------------------------------------------------------------------- handlers: research

def _research_handlers(ctx: Any, manager: "AgentManager") -> dict[str, Callable]:
    def _vault() -> Any:
        vault = getattr(ctx, "vault", None)
        if vault is None:
            raise AgentActionError("knowledge vault is unavailable")
        return vault

    def status(params: dict[str, Any]) -> dict[str, Any]:
        vault = getattr(ctx, "vault", None)
        return {"vault": vault is not None,
                "root": str(getattr(vault, "root", "")) if vault is not None else "",
                "gated_actions": ["fetch"]}

    def search(params: dict[str, Any]) -> dict[str, Any]:
        query = _text(params, "query") or _text(params, "q", required=True)
        limit = _limit(params, default=50, maximum=500)
        hits = _vault().search(query, limit)
        return {"query": query, "count": len(hits), "hits": _plain(hits)}

    def stats(params: dict[str, Any]) -> dict[str, Any]:
        return _plain(_vault().stats())

    def tags(params: dict[str, Any]) -> dict[str, Any]:
        counts = _vault().tags()
        return {"count": len(counts), "tags": counts}

    def notes(params: dict[str, Any]) -> dict[str, Any]:
        limit = _limit(params, default=100, maximum=1000)
        rows = []
        for note in _vault().list_notes()[:limit]:
            rows.append({"path": note.path, "title": note.title,
                         "tags": list(note.tags), "size": note.size,
                         "words": note.words, "mtime": note.mtime,
                         "digest": note.digest})
        return {"count": len(rows), "notes": rows}

    def read(params: dict[str, Any]) -> dict[str, Any]:
        relative = _text(params, "path", required=True)
        note = _vault().read(relative)
        return {"path": note.path, "title": note.title, "body": note.body,
                "tags": list(note.tags), "links": list(note.links),
                "size": note.size, "words": note.words,
                "mtime": note.mtime, "digest": note.digest}

    def note(params: dict[str, Any]) -> dict[str, Any]:
        title = _text(params, "title", required=True)
        body = _text(params, "body")
        folder = _text(params, "folder").strip("/\\")
        created = _vault().create(title, body, folder)
        return {"path": created.path, "title": created.title,
                "size": created.size, "digest": created.digest}

    def fetch(params: dict[str, Any]) -> dict[str, Any]:
        url = _text(params, "url", required=True)
        timeout = _float_param(params, "timeout", 8.0, minimum=0.1, maximum=60.0)
        response = _http_request(url, timeout=timeout)
        saved = ""
        title = _text(params, "title") or _text(params, "note")
        if title:
            saved = _vault().create(
                title, f"Source: {url}\n\n{response['text']}").path
        return {"url": url, "status": response["status"],
                "bytes": response["bytes"],
                "content_type": response["content_type"],
                "saved": saved, "preview": response["text"][:2048]}

    return {"status": status, "search": search, "stats": stats,
            "tags": tags, "notes": notes, "read": read, "note": note,
            "fetch": fetch}


# --------------------------------------------------------------------------- handlers: docs

def _documentation_paths(root: Path) -> list[Path]:
    paths: list[Path] = []
    seen: set[Path] = set()
    for pattern in ("*.md", "docs/**/*.md"):
        for path in sorted(root.glob(pattern)):
            resolved = path.resolve()
            if path.is_file() and resolved not in seen:
                seen.add(resolved)
                paths.append(path)
    return paths


def _documentation_handlers(ctx: Any, manager: "AgentManager") -> dict[str, Callable]:
    root = _repo_root()
    cached_count: list[int] = []

    def _relative(path: Path) -> str:
        return path.resolve().relative_to(root.resolve()).as_posix()

    def _doc_path(raw: str) -> Path:
        candidate = Path(raw.strip()).expanduser()
        if not candidate.is_absolute():
            candidate = root / candidate
        resolved = candidate.resolve()
        if resolved != root.resolve() and root.resolve() not in resolved.parents:
            raise AgentActionError("documentation path escapes the repository")
        if resolved.suffix.lower() != ".md" or not resolved.is_file():
            raise AgentActionError(f"documentation not found: {raw}")
        return resolved

    def _outline(text: str) -> list[dict[str, Any]]:
        headings: list[dict[str, Any]] = []
        in_fence = False
        for number, line in enumerate(text.splitlines(), 1):
            if line.startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            match = re.match(r"^(#{1,6})\s+(.+?)\s*#*$", line)
            if match:
                headings.append({"level": len(match.group(1)),
                                 "title": match.group(2).strip(),
                                 "line": number})
        return headings

    def status(params: dict[str, Any]) -> dict[str, Any]:
        if params.get("refresh") or not cached_count:
            cached_count[:] = [len(_documentation_paths(root))]
        return {"root": str(root), "documents": cached_count[0]}

    def docs(params: dict[str, Any]) -> dict[str, Any]:
        rows = []
        for path in _documentation_paths(root):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rows.append({"path": _relative(path), "title": path.stem,
                         "bytes": len(text.encode("utf-8")),
                         "lines": text.count("\n") + 1})
        return {"count": len(rows), "documents": rows}

    def search(params: dict[str, Any]) -> dict[str, Any]:
        query = _text(params, "query") or _text(params, "q", required=True)
        needle = query.lower()
        limit = _limit(params, default=50, maximum=500)
        hits: list[dict[str, Any]] = []
        for path in _documentation_paths(root):
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for number, line in enumerate(lines, 1):
                index = line.lower().find(needle)
                if index < 0:
                    continue
                start = max(0, index - 60)
                hits.append({"path": _relative(path), "line": number,
                             "snippet": line[start:index + len(query) + 100].strip()})
                if len(hits) >= limit:
                    return {"query": query, "count": len(hits), "hits": hits}
        return {"query": query, "count": len(hits), "hits": hits}

    def read(params: dict[str, Any]) -> dict[str, Any]:
        path = _doc_path(_text(params, "path", required=True))
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise AgentActionError(str(exc)) from None
        return {"path": _relative(path), "content": content,
                "bytes": len(content.encode("utf-8")),
                "lines": content.count("\n") + 1}

    def outline(params: dict[str, Any]) -> dict[str, Any]:
        path = _doc_path(_text(params, "path", required=True))
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise AgentActionError(str(exc)) from None
        headings = _outline(content)
        return {"path": _relative(path), "count": len(headings),
                "outline": headings}

    return {"status": status, "docs": docs, "search": search,
            "read": read, "outline": outline}


# --------------------------------------------------------------------------- handlers: reporting

def _reporting_handlers(ctx: Any, manager: "AgentManager") -> dict[str, Callable]:
    def _project_id(params: dict[str, Any]) -> str:
        project_id = (_text(params, "project_id")
                      or str(getattr(ctx, "project_id", "") or ""))
        if not project_id:
            raise AgentActionError("no project is selected")
        return project_id

    def status(params: dict[str, Any]) -> dict[str, Any]:
        from . import reporting
        return {"formats": sorted(reporting.RENDERERS),
                "project_id": str(getattr(ctx, "project_id", "") or "")}

    def collect(params: dict[str, Any]) -> dict[str, Any]:
        db = _ctx_service(ctx, "db")
        from . import reporting
        project_id = _project_id(params)
        report_id = _text(params, "report_id") or None
        data = reporting.collect(db, project_id, report_id)
        return _plain(data)

    def render(params: dict[str, Any]) -> dict[str, Any]:
        fmt = (_text(params, "format", "html") or "html").lower()
        if fmt == "markdown":
            fmt = "md"
        kind = _text(params, "kind", "Technical") or "Technical"
        subtitle = _text(params, "subtitle")
        report_id = _text(params, "report_id") or None
        db = _ctx_service(ctx, "db")
        from . import reporting
        data = reporting.collect(db, _project_id(params), report_id)
        renderer = reporting.RENDERERS.get(fmt)
        if renderer is None:
            raise AgentActionError(
                f"unsupported format {fmt!r}; choose from {sorted(reporting.RENDERERS)}")
        body = renderer(data, kind, subtitle)
        if isinstance(body, bytes):
            encoded = base64.b64encode(body).decode("ascii")
            return {"format": fmt, "kind": kind, "encoding": "base64",
                    "content": encoded, "bytes": len(body)}
        return {"format": fmt, "kind": kind, "encoding": "utf-8",
                "content": body, "bytes": len(body.encode("utf-8"))}

    def generate(params: dict[str, Any]) -> dict[str, Any]:
        fmt = (_text(params, "format", "html") or "html").lower()
        if fmt == "markdown":
            fmt = "md"
        kind = _text(params, "kind", "Technical") or "Technical"
        subtitle = _text(params, "subtitle")
        report_id = _text(params, "report_id")
        output_dir = _text(params, "output_dir")
        if output_dir:
            directory = Path(output_dir).expanduser()
            if not directory.is_absolute():
                directory = _repo_root() / directory
            directory = directory.resolve()
        else:
            directory = _repo_root() / "artifacts"
        db = _ctx_service(ctx, "db")
        from . import reporting
        try:
            path = reporting.generate(db, _project_id(params), fmt, kind,
                                      subtitle=subtitle, output_dir=directory,
                                      report_id=report_id)
        except ValueError as exc:
            raise AgentActionError(str(exc)) from None
        return {"format": fmt, "kind": kind, "path": str(path),
                "filename": path.name, "bytes": path.stat().st_size}

    return {"status": status, "collect": collect, "render": render,
            "generate": generate}


# --------------------------------------------------------------------------- handlers: coordinator

def _coordinator_handlers(ctx: Any, manager: "AgentManager") -> dict[str, Callable]:
    def status(params: dict[str, Any]) -> dict[str, Any]:
        return {"agents": len(manager.names()), "max_depth": MAX_RECURSION_DEPTH,
                "history": len(manager.history(limit=1))}

    def route(params: dict[str, Any]) -> dict[str, Any]:
        task = _text(params, "task") or _text(params, "query", required=True)
        return manager.route(task)

    def brief(params: dict[str, Any]) -> dict[str, Any]:
        db = getattr(ctx, "db", None)
        summary: dict[str, Any] = {}
        if db is not None:
            project_id = (_text(params, "project_id")
                          or str(getattr(ctx, "project_id", "") or ""))
            project_id = _text(params, "project_id", project_id)
            if project_id:
                try:
                    project = db.project(project_id) or {}
                    findings = db.findings(limit=1000)
                    pending = db.approvals(status="pending") if hasattr(db, "approvals") else []
                    summary = {"project": project, "findings": len(findings),
                               "pending_approvals": len(pending),
                               "tasks": len(db.tasks())}
                except Exception:
                    summary = {}
            try:
                summary["agents"] = [row.get("name") for row in db.agents()]
            except Exception:
                pass
        lab = getattr(ctx, "evolution", None)
        if lab is not None and hasattr(lab, "state"):
            try:
                summary["evolution"] = _plain(lab.state())
            except Exception:
                pass
        summary["registry"] = {"agents": list(manager.names()),
                                "history": len(manager.history(limit=5))}
        return _plain(summary)

    def chain(params: dict[str, Any]) -> dict[str, Any]:
        raw_steps = params.get("steps")
        if isinstance(raw_steps, str):
            try:
                raw_steps = json.loads(raw_steps)
            except ValueError as exc:
                raise AgentActionError(f"invalid steps JSON: {exc}") from None
        if not isinstance(raw_steps, (list, tuple)) or not raw_steps:
            raise AgentActionError("provide a non-empty list of steps")
        if len(raw_steps) > 32:
            raise AgentActionError("a chain may contain at most 32 steps")
        continue_on_error = bool(params.get("continue_on_error", False))
        envelopes = []
        for index, step in enumerate(raw_steps):
            if not isinstance(step, dict):
                raise AgentActionError(f"step {index} must be an object")
            target = str(step.get("agent") or "")
            action = str(step.get("action") or "")
            step_params = step.get("params") or {}
            if not isinstance(step_params, dict):
                raise AgentActionError(f"step {index} params must be an object")
            envelope = manager.dispatch(
                target, action, step_params,
                approved=bool(step.get("approved", False)))
            envelopes.append(envelope)
            if not envelope["ok"] and not continue_on_error:
                break
        ok = all(item["ok"] for item in envelopes)
        return {"count": len(envelopes), "ok": ok,
                "completed": sum(1 for item in envelopes if item["ok"]),
                "steps": envelopes}

    def dispatch(params: dict[str, Any]) -> dict[str, Any]:
        agent = _text(params, "agent", required=True)
        action = _text(params, "action", required=True)
        inner = params.get("params") or {}
        if not isinstance(inner, dict):
            raise AgentActionError("'params' must be an object")
        return manager.dispatch(agent, action, inner,
                                approved=bool(params.get("approved", False)))

    return {"status": status, "route": route, "brief": brief,
            "chain": chain, "dispatch": dispatch}


# --------------------------------------------------------------------------- registry

_HANDLER_BUILDERS: dict[str, Callable[[Any, "AgentManager"], dict[str, Callable]]] = {
    "cryptography": _cryptography_handlers,
    "reconnaissance": _reconnaissance_handlers,
    "vulnerability_assessment": _vulnerability_handlers,
    "code_intelligence": _code_handlers,
    "network_intelligence": _network_handlers,
    "web_security": _web_handlers,
    "infrastructure": _infrastructure_handlers,
    "opsec": _opsec_handlers,
    "qa": _qa_handlers,
    "evolution": _evolution_handlers,
    "research": _research_handlers,
    "documentation": _documentation_handlers,
    "reporting": _reporting_handlers,
    "intelligence_coordinator": _coordinator_handlers,
}


def _build_handlers(key: str, ctx: Any,
                    manager: "AgentManager") -> dict[str, Callable]:
    builder = _HANDLER_BUILDERS.get(key)
    if builder is None:
        raise UnknownSpecializedAgent(f"no handler builder for agent {key!r}")
    definition = _DEFINITIONS_BY_KEY.get(key)
    handlers = builder(ctx, manager)
    if definition is not None:
        missing = set(definition.actions) - set(handlers)
        extra = set(handlers) - set(definition.actions)
        if missing or extra:
            raise AgentError(
                f"agent {key!r} handler mismatch: missing={sorted(missing)} "
                f"extra={sorted(extra)}")
    return handlers


_DEFINITIONS_BY_KEY: dict[str, SpecializedAgentDefinition] = {
    definition.key: definition for definition in AGENT_DEFINITIONS
}


class SpecializedAgent:
    """One specialized agent bound to an application context and manager."""

    def __init__(self, definition: SpecializedAgentDefinition, ctx: Any,
                 manager: "AgentManager"):
        if definition.key not in _HANDLER_BUILDERS:
            raise UnknownSpecializedAgent(f"no handlers for agent {definition.key!r}")
        self.definition = definition
        self.key = definition.key
        self.name = definition.name
        self.ctx = ctx
        self.manager = manager
        self.handlers = _build_handlers(definition.key, ctx, manager)
        self._actions = frozenset(definition.actions)
        self._gated = frozenset(definition.approval_actions)

    def handles(self, action: str) -> bool:
        return action in self._actions

    def needs_approval(self, action: str) -> bool:
        return action in self._gated

    def describe(self) -> dict[str, Any]:
        return {
            "key": self.key, "name": self.name,
            "purpose": self.definition.purpose,
            "actions": list(self.definition.actions),
            "approval_actions": list(self.definition.approval_actions),
            "permissions": self.definition.permissions,
            "aliases": list(self.definition.aliases),
        }

    def invoke(self, action: str, params: dict[str, Any] | None = None) -> Any:
        handler = self.handlers.get(action)
        if handler is None:
            raise UnknownAgentAction(
                f"agent {self.key!r} has no action {action!r}")
        if params is None:
            payload: dict[str, Any] = {}
        elif isinstance(params, dict):
            payload = params
        else:
            raise AgentActionError("action parameters must be an object")
        return handler(payload)


class AgentManager:
    """Registry and dispatcher for the specialized agents.

    The hot path (``resolve``, ``dispatch``, ``status``, ``history``, ``route``)
    touches no database, filesystem or network, which keeps dispatch overhead
    far below the 2 ms budget.
    """

    def __init__(self, ctx: Any, *, history_limit: int = HISTORY_LIMIT):
        self.ctx = ctx
        self._agents: dict[str, SpecializedAgent] = {}
        self._lookup: dict[str, str] = {}
        self._order: list[str] = []
        self._descriptions: dict[str, dict[str, Any]] = {}
        self._history: deque[dict[str, Any]] = deque(maxlen=max(1, int(history_limit)))
        self._local = threading.local()
        self._lock = threading.RLock()
        self.approval_callback: Callable[[str, str, dict[str, Any]], bool] | None = None

    # ---- registry ----
    def _index(self, key: str, extra: tuple[str, ...] = ()) -> None:
        agent = self._agents[key]
        self._lookup[key.lower()] = key
        self._lookup[agent.name.lower()] = key
        self._lookup[f"{agent.name.lower()} agent"] = key
        for alias in (*agent.definition.aliases, *extra):
            self._lookup[alias.strip().lower()] = key

    def register(self, definition: SpecializedAgentDefinition | SpecializedAgent, *,
                 ctx: Any = None, replace: bool = False) -> SpecializedAgent:
        with self._lock:
            if isinstance(definition, SpecializedAgent):
                agent = definition
                definition = agent.definition
                if agent.manager is not self:
                    agent = SpecializedAgent(definition, agent.ctx if ctx is None else ctx, self)
            else:
                if not isinstance(definition, SpecializedAgentDefinition):
                    raise AgentError("register expects a SpecializedAgentDefinition")
                agent = SpecializedAgent(definition, self.ctx if ctx is None else ctx, self)
            key = agent.key
            if key in self._agents and not replace:
                raise AgentError(f"agent {key!r} is already registered")
            if key not in self._agents:
                self._order.append(key)
            self._agents[key] = agent
            self._descriptions[key] = agent.describe()
            self._index(key)
            return agent

    def unregister(self, name: str) -> SpecializedAgent:
        with self._lock:
            agent = self.get(name)
            if agent is None:
                raise UnknownSpecializedAgent(f"unknown agent: {name}")
            key = agent.key
            del self._agents[key]
            self._order = [item for item in self._order if item != key]
            self._descriptions.pop(key, None)
            self._lookup = {lookup: target for lookup, target in self._lookup.items()
                            if target != key}
            return agent

    def resolve(self, name: str) -> SpecializedAgent:
        lookup = self._lookup.get(str(name).strip().lower())
        if lookup is None:
            raise UnknownSpecializedAgent(f"unknown agent: {name}")
        agent = self._agents.get(lookup)
        if agent is None:
            raise UnknownSpecializedAgent(f"unknown agent: {name}")
        return agent

    def get(self, name: str) -> SpecializedAgent | None:
        lookup = self._lookup.get(str(name).strip().lower())
        return self._agents.get(lookup) if lookup is not None else None

    def names(self) -> tuple[str, ...]:
        return tuple(self._order)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name.strip().lower() in self._lookup

    def __len__(self) -> int:
        return len(self._agents)

    def list(self) -> list[dict[str, Any]]:
        return [self._descriptions[key] for key in self._order]

    def describe(self, name: str) -> dict[str, Any]:
        return self.resolve(name).describe()

    def descriptions(self) -> list[dict[str, Any]]:
        return [dict(self._descriptions[key]) for key in self._order]

    def handlers(self, name: str) -> dict[str, Callable]:
        return dict(self.resolve(name).handlers)

    # ---- status ----
    def status(self) -> dict[str, Any]:
        last = self._history[-1] if self._history else None
        return {
            "ready": True,
            "agents": len(self._agents),
            "names": tuple(self._order),
            "gated": {key: list(self._agents[key].definition.approval_actions)
                      for key in self._order
                      if self._agents[key].definition.approval_actions},
            "history": len(self._history),
            "last": (None if last is None else {
                "agent": last["agent"], "action": last["action"],
                "ok": last["ok"], "elapsed_ms": last["elapsed_ms"],
                "ts": last["ts"]}),
            "max_depth": MAX_RECURSION_DEPTH,
        }

    # ---- routing ----
    def route(self, task: str) -> dict[str, Any]:
        text = str(task or "").strip().lower()
        if not text:
            raise AgentActionError("a task description is required to route")
        scores: list[tuple[int, str, list[str]]] = []
        for definition in AGENT_DEFINITIONS:
            if definition.key not in self._agents:
                continue
            hits: list[str] = []
            score = 0
            for keyword in definition.keywords:
                if keyword in text:
                    hits.append(keyword)
                    score += 1 + keyword.count(" ")
            if score:
                scores.append((score, definition.key, hits))
        scores.sort(key=lambda item: (-item[0], self._order.index(item[1])))
        if scores:
            best_score, best_key, matched = scores[0]
        else:
            best_score, best_key, matched = 0, "intelligence_coordinator", []
        total = sum(score for score, _, _ in scores) or 1
        candidates = [{"agent": key, "score": score, "matched": hits}
                      for score, key, hits in scores[:5]]
        agent = self._agents.get(best_key)
        return {
            "task": str(task).strip(),
            "agent": best_key,
            "name": agent.name if agent is not None else "",
            "score": best_score,
            "confidence": round(best_score / total, 3) if best_score else 0.0,
            "matched": matched,
            "candidates": candidates,
        }

    # ---- dispatch ----
    def dispatch(self, agent_name: str, action: str,
                 params: dict[str, Any] | None = None, *, approved: bool = False,
                 raise_errors: bool = False) -> dict[str, Any]:
        started = time.perf_counter()
        stamp = _now_iso()
        depth = int(getattr(self._local, "depth", 0)) + 1
        self._local.depth = depth
        envelope: dict[str, Any] = {
            "agent": str(agent_name), "name": "", "action": str(action),
            "ok": False, "result": None, "error": "", "error_type": "",
            "approval": "not-required", "elapsed_ms": 0.0, "depth": depth,
            "ts": stamp,
        }
        try:
            if depth > MAX_RECURSION_DEPTH:
                raise AgentError(
                    f"agent recursion limit reached ({MAX_RECURSION_DEPTH})")
            agent = self.resolve(agent_name)
            envelope["agent"] = agent.key
            envelope["name"] = agent.name
            if agent.needs_approval(action):
                approved_flag = bool(approved)
                if not approved_flag and self.approval_callback is not None:
                    try:
                        approved_flag = bool(self.approval_callback(
                            agent.key, action, params or {}))
                    except Exception as exc:
                        envelope["error"] = f"approval callback failed: {exc}"
                        envelope["error_type"] = type(exc).__name__
                        return self._finish(envelope, started, raise_errors)
                if not approved_flag:
                    envelope["approval"] = "required"
                    envelope["error_type"] = "ApprovalRequiredError"
                    envelope["error"] = (
                        f"approval required for {agent.key}.{action}")
                    return self._finish(envelope, started, raise_errors)
                envelope["approval"] = "approved"
            else:
                envelope["approval"] = "not-required"
            envelope["result"] = agent.invoke(action, params)
            envelope["ok"] = True
            return self._finish(envelope, started, raise_errors)
        except AgentError as exc:
            envelope["error_type"] = type(exc).__name__
            envelope["error"] = str(exc)
            return self._finish(envelope, started, raise_errors)
        except Exception as exc:
            envelope["error_type"] = type(exc).__name__
            envelope["error"] = str(exc)
            return self._finish(envelope, started, raise_errors)
        finally:
            self._local.depth = depth - 1

    def _finish(self, envelope: dict[str, Any], started: float,
                raise_errors: bool) -> dict[str, Any]:
        envelope["elapsed_ms"] = round(
            (time.perf_counter() - started) * 1000.0, 3)
        self._history.append(envelope)
        if raise_errors and not envelope["ok"]:
            if envelope.get("approval") == "required":
                raise ApprovalRequiredError(envelope)
            raise AgentInvocationError(envelope)
        return envelope

    def invoke(self, agent_name: str, action: str,
               params: dict[str, Any] | None = None, *, approved: bool = False,
               raise_errors: bool = False) -> dict[str, Any]:
        return self.dispatch(agent_name, action, params, approved=approved,
                             raise_errors=raise_errors)

    # ---- history / persistence ----
    def history(self, limit: int = 50, *, agent: str | None = None) -> list[dict[str, Any]]:
        count = max(1, int(limit))
        if agent:
            key = self._lookup.get(str(agent).strip().lower())
            if key is None:
                return []
            rows = [item for item in self._history if item["agent"] == key]
            return [dict(item) for item in rows[-count:]]
        rows = list(self._history)[-count:]
        return [dict(item) for item in rows]

    def mark_run(self, envelope: dict[str, Any]) -> bool:
        """Persist an envelope's outcome to the agent registry row."""
        db = getattr(self.ctx, "db", None)
        if db is None or not hasattr(db, "mark_agent_run"):
            return False
        key = str(envelope.get("agent", ""))
        status = "idle" if envelope.get("ok") else "blocked"
        last_run = str(envelope.get("ts", "")) or None
        try:
            return bool(db.mark_agent_run(key, status=status, last_run=last_run))
        except Exception:
            return False


def build_manager(ctx: Any) -> AgentManager:
    """Create a manager with all fourteen specialized agents registered."""
    manager = AgentManager(ctx)
    for definition in AGENT_DEFINITIONS:
        manager.register(definition, ctx=ctx)
    return manager


def seed_registry(db: Any) -> int:
    """Ensure the database agent registry lists every specialized agent."""
    if db is None or not hasattr(db, "upsert_agent"):
        return 0
    for definition in AGENT_DEFINITIONS:
        db.upsert_agent(definition.key, definition.name,
                        permissions=definition.permissions, status="idle")
    return len(AGENT_DEFINITIONS)


