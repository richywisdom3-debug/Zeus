"""Structured digital genome: gene registry, validation and lineage.

The supplied engine's ``Genome``/``GENOME_SCHEMA`` remain the source of truth for
the planner genes it defines. This module does not replace them: it adds a typed
description for every engine gene and registers *additional* genes owned by the
application (performance, resource, model routing, cryptographic analysis,
mathematical analysis, reliability), returning a plain ``dict[str, float]`` that
``engine.Genome(genes=...)`` accepts unchanged.

Every gene carries an identifier, a category, a type, bounds, an error budget,
dependencies and validation rules, so a mutation can be rejected instead of
silently clamped when it would weaken a security-relevant or reliability
constraint.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

CATEGORIES: dict[str, str] = {
    "analysis": "Analysis depth and thresholds",
    "ai": "AI reasoning configuration",
    "performance": "Performance and pacing",
    "resource": "Resource management",
    "recon": "Reconnaissance configuration",
    "defense": "Defensive analysis",
    "reliability": "Reliability and retries",
    "crypto": "Cryptographic analysis",
    "math": "Mathematical analysis",
    "routing": "Model routing",
}

# Tiers that must never be widened by evolution: they gate intrusive actions.
SECURITY_TIERS = ("T2", "T3", "T4", "T5")


@dataclass(frozen=True)
class Gene:
    """One independently identifiable, validated configuration unit."""

    name: str
    category: str
    kind: str                      # "int" | "float"
    low: float
    high: float
    step: float
    description: str
    unit: str = ""
    default: float | None = None
    deps: tuple[str, ...] = ()
    rules: tuple[Callable[[float], bool], ...] = ()
    rule_hint: str = ""
    error_budget: float | None = None
    origin: str = "app"            # "engine" | "app"
    version: int = 1

    @property
    def identifier(self) -> str:
        return f"ZG-{self.category[:2].upper()}-{self.name}"

    def clamp(self, value: Any) -> float:
        number = float(value)
        number = max(self.low, min(self.high, number))
        return int(round(number)) if self.kind == "int" else round(number, 3)

    def validate(self, value: Any) -> str:
        """Return an empty string when valid, else a reason."""
        try:
            number = float(value)
        except (TypeError, ValueError):
            return "not a number"
        if self.kind == "int" and number != int(number):
            return "must be an integer"
        if number < self.low or number > self.high:
            return f"outside {self.low:g}…{self.high:g}"
        for rule in self.rules:
            try:
                if not rule(number):
                    return self.rule_hint or "rejected by validation rule"
            except Exception as exc:  # a broken rule must fail closed
                return f"rule error: {exc}"
        return ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "identifier": self.identifier, "name": self.name, "category": self.category,
            "kind": self.kind, "min": self.low, "max": self.high, "step": self.step,
            "unit": self.unit, "description": self.description, "default": self.default,
            "dependencies": list(self.deps), "rule": self.rule_hint,
            "error_budget": self.error_budget, "origin": self.origin,
            "version": self.version,
        }


def _at_least(limit: float) -> Callable[[float], bool]:
    return lambda value: value >= limit


def _at_most(limit: float) -> Callable[[float], bool]:
    return lambda value: value <= limit


# Additional genes owned by the application. Engine genes are described below in
# ENGINE_GENES as thin annotations over GENOME_SCHEMA.
APP_GENES: tuple[Gene, ...] = (
    # --- performance / resource ---
    Gene("scan_timeout", "performance", "float", 0.1, 5.0, 0.05,
         "Per-port TCP connect timeout for discovery scans.", unit="s",
         default=0.55, rules=(_at_most(5.0),), rule_hint="must stay ≤ 5 s"),
    Gene("scan_concurrency", "resource", "int", 8, 512, 8,
         "Upper bound on concurrent socket probes.", unit="conns", default=128,
         rules=(_at_least(8),), error_budget=4.0,
         rule_hint="min 8 keeps scans usable"),
    Gene("task_parallel", "resource", "int", 1, 3, 1,
         "Approved task count above which execution fans out in parallel.",
         default=2, deps=("task_workers",)),
    Gene("cache_ttl", "performance", "float", 5.0, 600.0, 5.0,
         "TTL for cached probe/normalise results.", unit="s", default=60.0),
    Gene("telemetry_interval_ms", "resource", "int", 500, 10000, 100,
         "Dashboard telemetry sampling interval.", unit="ms", default=1500),
    # --- analysis ---
    Gene("confidence_floor", "analysis", "float", 0.05, 0.95, 0.05,
         "Findings below this confidence are not surfaced as confirmed.",
         default=0.30, rules=(_at_most(0.95),),
         rule_hint="never above 0.95: confirmation needs corroboration"),
    Gene("fp_filter", "analysis", "float", 0.0, 1.0, 0.05,
         "Aggressiveness of false-positive suppression.", default=0.35),
    Gene("intel_min_confidence", "defense", "float", 0.0, 1.0, 0.05,
         "Confidence floor applied to imported intelligence.", default=0.2),
    # --- cryptographic / mathematical analysis ---
    Gene("crypto_entropy_window", "crypto", "int", 64, 4096, 64,
         "Byte window used for entropy and chi-square analysis.", unit="B",
         default=1024),
    Gene("crypto_chi_square", "crypto", "int", 1, 4, 1,
         "Statistical strictness: 1 lenient … 4 strict.", default=2,
         rules=(_at_most(4),), rule_hint="1..4"),
    Gene("crypto_rounds_pbkdf2", "crypto", "int", 100000, 1200000, 50000,
         "PBKDF2 iteration count used by analysis helpers (never below the "
         "current 210k default unless the operator lowers it deliberately).",
         default=210000, rules=(_at_least(100000),),
         rule_hint="never below 100k iterations"),
    Gene("crypto_keylength_search", "crypto", "int", 1, 4, 1,
         "Key-length hypothesis depth (1 = quick, 4 = exhaustive).", default=2),
    Gene("math_retry", "math", "int", 1, 8, 1,
         "Retries for numeric/mathematical transformations.", default=2),
    # --- AI reasoning / routing ---
    Gene("ai_temperature", "ai", "float", 0.0, 0.9, 0.05,
         "Sampling temperature for assistant calls.", default=0.2,
         rules=(_at_most(0.9),), rule_hint="must stay ≤ 0.9"),
    Gene("ai_context_budget", "ai", "int", 2000, 32000, 500,
         "Character budget for assembled assistant context.",
         unit="chars", default=12000),
    Gene("ai_cache_ttl", "ai", "float", 30.0, 3600.0, 30.0,
         "How long a deterministic model answer is reused.", unit="s",
         default=300.0),
    Gene("routing_auto", "routing", "int", 0, 1, 1,
         "1 = pick the model by role, 0 = always use the operator's model.",
         default=1),
    # --- reliability ---
    Gene("approval_required_tiers", "reliability", "int", 2, 5, 1,
         "Lowest tier that always requires approval. Highest impact: 5 means "
         "every tier is reviewed, 2 is the default policy.", default=2,
         rules=(_at_least(2),),
         rule_hint="approval may never be skipped below T2"),
    Gene("regression_guard", "reliability", "int", 1, 1, 1,
         "1 = a candidate cannot be promoted over a champion on unverified data.",
         default=1),
)

APP_BY_NAME: dict[str, Gene] = {gene.name: gene for gene in APP_GENES}


def engine_gene(name: str, spec: tuple) -> Gene:
    low, high, step, kind = spec
    category = "recon"
    if name in ("prompt_variant",):
        category = "ai"
    elif name in ("task_workers", "rate_rps", "timeout_scale"):
        category = "resource"
    elif name in ("verify_tls",):
        category = "reliability"
    elif name in ("retries",):
        category = "reliability"
    description = {
        "nmap_timing": "Nmap timing template 2–5 (higher is faster and noisier).",
        "nmap_top_ports": "Ports probed when a full scan is requested.",
        "nmap_udp": "Include UDP sweep (1) or stay TCP-only (0).",
        "task_workers": "Executor worker threads.",
        "rate_rps": "Outbound request ceiling per second.",
        "jitter": "Randomise inter-request timing (0/1).",
        "hydra_threads": "Parallel credential attempts per host.",
        "sqlmap_level": "Request/risk balance when testing injection.",
        "sqlmap_risk": "Destructive payload risk ceiling.",
        "crawl_depth": "Web crawl depth.",
        "content_wordlist": "Content discovery wordlist size class (0–2).",
        "retries": "Retry count for failed actions.",
        "timeout_scale": "Multiplier applied to command timeouts.",
        "exploit_breadth": "How many exploit candidates are staged.",
        "cred_reuse": "Reuse discovered credentials elsewhere (0/1).",
        "osint_depth": "OSINT expansion depth.",
        "prompt_variant": "Assistant prompt variant index.",
        "verify_tls": "Verify TLS for outbound requests (1 = verify).",
    }.get(name, name.replace("_", " "))
    rules: tuple[Callable[[float], bool], ...] = ()
    hint = ""
    if name == "verify_tls":
        rules = (_at_least(1),)
        hint = "TLS verification must never be disabled by evolution"
    elif name == "jitter":
        rules = (_at_least(1),)
        hint = "timing jitter must stay enabled"
    return Gene(name, category, kind, float(low), float(high), float(step),
                description, default=float(low) if kind == "float" else None,
                deps=(), rules=rules, rule_hint=hint, origin="engine")


class GeneRegistry:
    """The catalogue of every gene ZEUS exposes, engine and application alike."""

    def __init__(self, engine_schema: dict[str, tuple],
                 engine_defaults: dict[str, float]):
        self.engine_schema = dict(engine_schema)
        self.engine_defaults = dict(engine_defaults)
        self._genes: dict[str, Gene] = {}
        for name, spec in self.engine_schema.items():
            self._genes[name] = engine_gene(name, spec)
        for gene in APP_GENES:
            self._genes[gene.name] = gene

    # ---- lookups ----
    def all(self) -> list[Gene]:
        return list(self._genes.values())

    def get(self, name: str) -> Gene:
        return self._genes[name]

    def by_category(self) -> dict[str, list[Gene]]:
        out: dict[str, list[Gene]] = {key: [] for key in CATEGORIES}
        for gene in self._genes.values():
            out.setdefault(gene.category, []).append(gene)
        return out

    def defaults(self) -> dict[str, float]:
        """Engine defaults plus the documented default for every app gene.

        Hardening overlay: the engine derives ``verify_tls`` from the midpoint of
        its ``(0, 1)`` range, which is ``0`` — TLS verification off. ZEUS never
        ships that as an evolutionary starting point, so the overlay pins
        ``verify_tls``/``jitter`` to ``1``. The original engine values remain
        untouched in ``engine_defaults`` for anyone auditing the difference.
        """
        merged = dict(self.engine_defaults)
        for gene in APP_GENES:
            merged.setdefault(gene.name, gene.clamp(gene.default or gene.low))
        merged["verify_tls"] = 1.0
        merged["jitter"] = 1.0
        return merged

    def clamp(self, values: dict[str, float]) -> dict[str, float]:
        out = dict(values)
        for name, gene in self._genes.items():
            if name in out:
                out[name] = gene.clamp(out[name])
        return out

    def validate(self, values: dict[str, float]) -> list[dict[str, str]]:
        problems: list[dict[str, str]] = []
        for name, value in values.items():
            gene = self._genes.get(name)
            if gene is None:
                problems.append({"gene": name, "reason": "unknown gene"})
                continue
            reason = gene.validate(value)
            if reason:
                problems.append({"gene": name, "reason": reason})
        # dependency rules
        if values.get("task_parallel", 1) > values.get("task_workers", 16):
            problems.append({"gene": "task_parallel",
                             "reason": "cannot exceed task_workers"})
        if values.get("ai_context_budget", 12000) > 0 and \
                values.get("ai_temperature", 0.2) > 0.9:
            problems.append({"gene": "ai_temperature", "reason": "above 0.9"})
        return problems

    def compatible(self, a: dict[str, float], b: dict[str, float]) -> tuple[bool, str]:
        """Two genomes may recombine when their dependency closures agree on
        security-relevant genes."""
        guarded = ("verify_tls", "jitter", "approval_required_tiers",
                   "crypto_rounds_pbkdf2", "regression_guard", "confidence_floor")
        for name in guarded:
            if name in a and name in b and a[name] != b[name]:
                return False, f"{name} differs ({a[name]} vs {b[name]})"
        return True, "compatible"

    def fingerprint(self, values: dict[str, float]) -> str:
        payload = json.dumps({k: values[k] for k in sorted(values)},
                             separators=(",", ":"), default=str)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

    def diff(self, a: dict[str, float], b: dict[str, float]) -> dict[str, tuple]:
        out: dict[str, tuple] = {}
        for name in sorted(set(a) | set(b)):
            if a.get(name) != b.get(name):
                out[name] = (a.get(name), b.get(name))
        return out

    def history(self) -> dict[str, int]:
        """Gene versions actually registered, for the lineage view."""
        return {gene.identifier: gene.version for gene in self._genes.values()}
