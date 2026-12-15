"""Sandboxed evaluation of candidate genomes, with promotion and rollback.

A candidate never touches the live planner genome. It is evaluated in an isolated
copy of the evaluation harness (in-process, pure functions, no network, no
subprocess, no filesystem writes outside the experiment record), scored on the
multi-dimensional fitness model, compared against the current champion, and only
then offered for an explicit promotion decision.

The harness deliberately exercises the *real* engine dataclass and clamp/validate
paths so a candidate is judged against the same code the planner will run, while
still being unable to mutate production state.
"""
from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Callable

from . import fitness as fitness_model
from .genome import GeneRegistry
from .evolution_engine import MutationEngine


class PromotionError(RuntimeError):
    pass


@dataclass
class EvalResult:
    uid: str
    suite: str
    metrics: dict
    report: fitness_model.FitnessReport
    passed: bool
    elapsed_ms: float
    checks: list[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"uid": self.uid, "suite": self.suite, "metrics": self.metrics,
                "fitness": self.report.as_dict(), "passed": self.passed,
                "elapsed_ms": round(self.elapsed_ms, 3), "checks": self.checks}


class Sandbox:
    """Runs deterministic, side-effect-free checks against a gene set."""

    def __init__(self, registry: GeneRegistry,
                 baseline: dict[str, float] | None = None):
        self.registry = registry
        self.baseline = baseline or registry.defaults()

    # ---- individual checks ----
    def _check_bounds(self, genes: dict[str, float]) -> dict:
        problems = self.registry.validate(genes)
        return {"name": "validation", "passed": not problems,
                "detail": problems or "all genes within bounds and rules"}

    def _check_security(self, genes: dict[str, float]) -> dict:
        """Security boundaries may be tightened but never loosened."""
        violations: list[str] = []
        if genes.get("verify_tls", 1) < 1:
            violations.append("verify_tls disabled")
        if genes.get("jitter", 1) < 1:
            violations.append("jitter disabled")
        if genes.get("approval_required_tiers", 2) > 2:
            violations.append("approval floor raised above T2")
        if genes.get("crypto_rounds_pbkdf2", 210000) < 100000:
            violations.append("PBKDF2 rounds below 100k")
        if genes.get("confidence_floor", 0.3) > 0.95:
            violations.append("confidence floor above 0.95")
        return {"name": "security-boundary", "passed": not violations,
                "detail": violations or "no security boundary weakened"}

    def _check_dependencies(self, genes: dict[str, float]) -> dict:
        issues: list[str] = []
        for gene in self.registry.all():
            for dep in gene.deps:
                if dep not in genes:
                    issues.append(f"{gene.name} needs {dep}")
        if genes.get("task_parallel", 1) > genes.get("task_workers", 16):
            issues.append("task_parallel exceeds task_workers")
        return {"name": "dependencies", "passed": not issues,
                "detail": issues or "dependency closure satisfied"}

    def _check_regression(self, genes: dict[str, float]) -> dict:
        """Budget arithmetic: the gene set must be able to meet its own pacing."""
        workers = max(1, int(genes.get("task_workers", 16)))
        rate = max(1.0, float(genes.get("rate_rps", 120)))
        timeout = max(0.1, float(genes.get("scan_timeout", 0.55)))
        retries = int(genes.get("retries", 2))
        # worst-case per-action budget, deliberately conservative
        budget = timeout * (retries + 1)
        allowed = 30.0
        expected = workers / rate + budget
        passed = expected <= allowed
        return {"name": "pacing-budget", "passed": passed,
                "detail": (f"worst-case action {expected:.2f}s vs {allowed:.0f}s budget"
                           if passed else
                           f"candidate needs {expected:.2f}s per action, over the "
                           f"{allowed:.0f}s budget")}

    def _check_stability(self, genes: dict[str, float]) -> dict:
        score = 1.0
        score -= 0.15 if genes.get("jitter", 1) == 0 else 0.0
        score -= 0.10 if genes.get("retries", 0) == 0 else 0.0
        score -= 0.10 if genes.get("scan_timeout", 0.55) < 0.2 else 0.0
        return {"name": "stability-heuristic", "passed": score >= 0.75,
                "detail": f"heuristic stability {score:.2f}"}

    # ---- suite ----
    def evaluate(self, genes: dict[str, float], suite: str = "full") -> EvalResult:
        started = time.perf_counter()
        checks: list[dict] = []
        if suite in ("full", "validation"):
            checks.append(self._check_bounds(genes))
        if suite in ("full", "security"):
            checks.append(self._check_security(genes))
        if suite in ("full", "dependencies"):
            checks.append(self._check_dependencies(genes))
        if suite in ("full", "performance"):
            checks.append(self._check_regression(genes))
        if suite == "full":
            checks.append(self._check_stability(genes))
        elapsed_ms = (time.perf_counter() - started) * 1000.0

        passed = all(check["passed"] for check in checks)
        samples: dict[str, float | None] = {}
        if checks:
            ratio = sum(1 for check in checks if check["passed"]) / len(checks)
            samples["reliability"] = ratio
            # Accuracy is only asserted when a validation check actually ran.
            if any(check["name"] == "validation" for check in checks):
                samples["accuracy"] = 1.0 if passed else 0.0
                samples["fp_rate"] = 1.0 if passed else 0.0
            # Efficiency is derived from the pacing headroom, not invented.
            pacing = next((c for c in checks if c["name"] == "pacing-budget"), None)
            if pacing:
                samples["efficiency"] = 1.0 if pacing["passed"] else 0.4
            samples["coverage"] = ratio
            samples["defensive_quality"] = 1.0 if self._check_security(genes)["passed"] else 0.0
        report = fitness_model.evaluate(samples, volume=0)
        # Persist the measured dimensions alongside run metadata so a stored run
        # can be re-scored later without re-running the sandbox.
        metrics = {name: value for name, value in samples.items() if value is not None}
        metrics.update({"checks": len(checks),
                        "passed": sum(1 for c in checks if c["passed"]),
                        "suite": suite, "genes": len(genes)})
        return EvalResult(f"E-{secrets.token_hex(5)}", suite, metrics, report,
                          passed, elapsed_ms, checks)


class EvolutionLab:
    """Coordinates registry, mutation, sandbox, memory and promotion."""

    def __init__(self, registry: GeneRegistry, db, audit: Callable | None = None,
                 ai=None):
        self.registry = registry
        self.db = db
        self.audit = audit
        self.ai = ai
        self.mutator = MutationEngine(registry)
        self.sandbox = Sandbox(registry)
        self.live: dict[str, float] = dict(registry.defaults())

    # ---- helpers ----
    def _log(self, event: str, detail: dict) -> None:
        if self.audit is not None:
            try:
                self.audit(event, detail)
            except Exception:
                pass

    def _mark_champion(self, uid: str) -> None:
        """Exactly one genome is the champion at any moment.

        The champion is derived from the lineage row, not from the per-genome
        status column, so statuses are repaired here on every promotion and
        rollback rather than trusted.
        """
        champion = self.db.current_champion()
        current = (champion or {}).get("genome_uid", "")
        for record in self.db.genomes(limit=200):
            record_uid = record["uid"]
            if record_uid == uid:
                continue
            if record.get("status") == "champion":
                self.db.update_genome(record_uid, status="retired")
        self.db.update_genome(uid, status="champion")

    def seed_baseline(self, genes: dict[str, float] | None = None) -> dict:
        genes = self.registry.clamp(genes or self.live)
        uid = f"G-{secrets.token_hex(5)}"
        champion = self.db.current_champion()
        self.db.add_genome(uid, genes, generation=0, origin="baseline",
                           fingerprint=self.registry.fingerprint(genes),
                           status="champion" if not champion else "candidate",
                           note="live genome snapshot")
        if not champion:
            # The first snapshot *is* the champion, recorded in the lineage so a
            # later rollback has somewhere to return to.
            self.db.add_champion(f"C-{secrets.token_hex(5)}", uid, 0.0, "",
                                 "system", "initial live genome")
        self.live = dict(genes)
        return self.db.genome(uid) or {"uid": uid, "genes": genes}

    def propose(self, *, rate: float = 0.15, strength: float = 1.0,
                seed: int | None = None, evidence: dict | None = None,
                parent_uid: str | None = None) -> dict:
        parent = self.db.genome(parent_uid) if parent_uid else None
        parent_genes = (parent or {}).get("genes") or self.live
        parent_uid = (parent or {}).get("uid", "")
        generation = int((parent or {}).get("generation", 0)) + 1
        if evidence is None:
            evidence = self.mutator.evidence_from(self.db.evolution_runs(limit=20))
        cand = self.mutator.propose(parent_genes, rate=rate, strength=strength,
                                    seed=seed, parent=parent_uid,
                                    generation=generation, evidence=evidence)
        status = "rejected" if cand.rejected else "candidate"
        self.db.add_genome(cand.uid, cand.genes, generation=generation,
                           parent_a=parent_uid, origin="mutation",
                           fingerprint=self.registry.fingerprint(cand.genes),
                           status=status,
                           note="; ".join(c.reason for c in cand.changes if c.reason)[:400])
        for change in cand.changes:
            self.db.add_mutation(f"M-{secrets.token_hex(5)}", cand.uid, change.gene,
                                 change.strategy, change.old, change.new, rate,
                                 change.accepted, change.reason)
        self._log("evolution.proposed", {"uid": cand.uid, "generation": generation,
                                         "accepted": not cand.rejected,
                                         "changes": len(cand.changes)})
        return cand.as_dict()

    def recombine(self, uid_a: str, uid_b: str, *, seed: int | None = None) -> dict:
        a = self.db.genome(uid_a)
        b = self.db.genome(uid_b)
        if not a or not b:
            raise PromotionError("both parents must be recorded genomes")
        cand = self.mutator.recombine(a["genes"], b["genes"], id_a=uid_a, id_b=uid_b,
                                      seed=seed,
                                      generation=max(a.get("generation", 0),
                                                     b.get("generation", 0)) + 1)
        self.db.add_genome(cand.uid, cand.genes, generation=cand.generation,
                           parent_a=uid_a, parent_b=uid_b, origin="recombination",
                           fingerprint=self.registry.fingerprint(cand.genes),
                           status="rejected" if cand.rejected else "candidate")
        self._log("evolution.recombined", {"uid": cand.uid, "a": uid_a, "b": uid_b,
                                           "rejected": cand.rejected})
        return cand.as_dict()

    def evaluate(self, uid: str, suite: str = "full") -> dict:
        genome = self.db.genome(uid)
        if not genome:
            raise PromotionError(f"unknown genome {uid}")
        result = self.sandbox.evaluate(genome["genes"], suite=suite)
        self.db.add_evolution_run(result.uid, uid, suite, result.metrics,
                                  result.report.total, sandbox=True,
                                  passed=result.passed,
                                  detail=json.dumps(result.report.as_dict()))
        status = "evaluated" if result.passed else "failed"
        if (self.db.current_champion() or {}).get("genome_uid") == uid:
            status = "champion"
        self.db.update_genome(uid, fitness=result.report.total, status=status)
        self._log("evolution.evaluated", {"uid": uid, "fitness": result.report.total,
                                          "passed": result.passed})
        return result.as_dict()

    def compare(self, candidate_uid: str, baseline_uid: str | None = None) -> dict:
        cand = self.db.genome(candidate_uid)
        if not cand:
            raise PromotionError(f"unknown genome {candidate_uid}")
        champ = self.db.current_champion()
        base_uid = baseline_uid or (champ or {}).get("genome_uid", "")
        base = self.db.genome(base_uid) if base_uid else None
        cand_runs = self.db.evolution_runs(candidate_uid, limit=1)
        base_runs = self.db.evolution_runs(base_uid, limit=1) if base_uid else []
        cand_report = (cand_runs[0].get("metrics") if cand_runs else None) or {}
        base_report = (base_runs[0].get("metrics") if base_runs else None) or {}
        cand_fit = fitness_model.evaluate(cand_report)
        base_fit = fitness_model.evaluate(base_report)
        verdict = fitness_model.compare(cand_fit, base_fit)
        return {"candidate": candidate_uid, "baseline": base_uid, "verdict": verdict,
                "candidate_metrics": cand_report, "baseline_metrics": base_report,
                "gene_diff": self.registry.diff((base or {}).get("genes", {}),
                                                cand.get("genes", {}))}

    def promote(self, uid: str, *, actor: str = "operator", note: str = "",
                approve: bool = False) -> dict:
        """Promote a candidate, requiring an explicit approval flag and a pass."""
        if not approve:
            raise PromotionError("promotion requires explicit approval")
        genome = self.db.genome(uid)
        if not genome:
            raise PromotionError(f"unknown genome {uid}")
        runs = self.db.evolution_runs(uid, limit=1)
        if not runs or not runs[0].get("passed"):
            raise PromotionError("candidate has no passing evaluation")
        previous = self.db.current_champion()
        champ_uid = (previous or {}).get("genome_uid", "")
        if champ_uid and champ_uid != uid:
            base_runs = self.db.evolution_runs(champ_uid, limit=1)
            if base_runs:
                from .fitness import evaluate as _evaluate
                cand_fit = _evaluate(runs[0].get("metrics") or {})
                base_fit = _evaluate(base_runs[0].get("metrics") or {})
                if cand_fit.total < base_fit.total - 0.01:
                    raise PromotionError(
                        "candidate regresses against the current champion")
        # Backup before mutation of live state: the gene set being replaced is
        # always recoverable from the previous champion record.
        backup = {"previous_uid": champ_uid, "genes": dict(self.live),
                  "at": time.time()}
        self.db.add_champion(f"C-{secrets.token_hex(5)}", uid,
                             float(runs[0].get("fitness", 0.0)), champ_uid, actor, note)
        self._mark_champion(uid)
        self._log("evolution.promoted", {"uid": uid, "previous": champ_uid,
                                         "backup": backup,
                                         "new_genes": genome["genes"], "actor": actor})
        self.live = dict(genome["genes"])
        return {"uid": uid, "previous": champ_uid, "backup": backup["previous_uid"],
                "champion": self.db.current_champion()}

    def rollback(self, *, reason: str = "manual rollback",
                 actor: str = "operator") -> dict:
        history = [row for row in self.db.champions(limit=40)
                   if row["genome_uid"] != (self.db.current_champion() or {}).get(
                       "genome_uid")]
        if not history:
            raise PromotionError("no previous champion to roll back to")
        current = self.db.current_champion() or {}
        previous = history[0]
        # A rollback is itself a recorded promotion: the lineage stays complete.
        self.db.add_champion(f"C-{secrets.token_hex(5)}", previous["genome_uid"],
                             float(previous.get("fitness", 0.0)),
                             current.get("genome_uid", ""), actor, reason)
        self.db.add_rollback(f"R-{secrets.token_hex(5)}", previous["genome_uid"],
                             current.get("genome_uid", ""), reason, actor)
        self._mark_champion(previous["genome_uid"])
        genome = self.db.genome(previous["genome_uid"])
        if genome:
            self.live = dict(genome["genes"])
        self._log("evolution.rolled_back", {"from": current.get("genome_uid", ""),
                                            "to": previous["genome_uid"],
                                            "reason": reason})
        return {"restored": previous["genome_uid"],
                "from": current.get("genome_uid", "")}

    def state(self) -> dict:
        champion = self.db.current_champion()
        genome = self.db.genome(champion["genome_uid"]) if champion else None
        return {"champion": champion, "genome": genome,
                "generation": (genome or {}).get("generation", 0),
                "population": len(self.db.genomes(limit=500)),
                "runs": len(self.db.evolution_runs(limit=500)),
                "mutation_count": len(self.db.mutations(limit=1000)),
                "fingerprint": self.registry.fingerprint(self.live),
                "gene_count": len(self.registry.all())}
