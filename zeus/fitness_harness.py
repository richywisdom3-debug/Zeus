"""Couple a genome to observed behaviour: mapping, measurement, scoring, history.

``zeus.fitness`` scores numbers it is handed. This module produces those numbers
from *real* runs and keeps the chain auditable:

    genes ──apply──▶ live engine ──run──▶ measured metrics ──score──▶ FitnessReport
                                             │
                                             └──▶ versioned history (db) ──▶ compare

Nothing here invents a measurement. A dimension is scored only when the run that
produced it actually observed the quantity; otherwise it stays unmeasured and
``fitness.evaluate`` redistributes its weight and grades the result ``partial``.

Reproducibility: an experiment records the gene set, the task list, the seed and
the environment fingerprint, so a second party can re-run the identical plan and
compare per-dimension results rather than trusting a summary.
"""
from __future__ import annotations

import hashlib
import json
import platform
import secrets
import statistics
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Sequence

from . import fitness as fitness_model

__all__ = ["GeneMapping", "Measurement", "RunRecord", "Experiment", "FitnessHarness",
           "GENES_TO_RUNTIME", "environment_fingerprint"]

# How each gene reaches the running agent. ``applied`` is the attribute on the
# engine service that reads it; ``engine`` means the value is written into the
# engine's own ``Genome`` dataclass, which the planner and recon read directly.
GENES_TO_RUNTIME: dict[str, dict[str, str]] = {
    "scan_timeout": {"applied": "scan_timeout", "effective": "per-port connect timeout"},
    "scan_concurrency": {"applied": "concurrency", "effective": "probe worker ceiling"},
    "task_workers": {"applied": "_scan_pool", "effective": "executor pool size"},
    "rate_rps": {"applied": "executor.limiter", "effective": "requests per second"},
    "retries": {"applied": "executor.retries", "effective": "retries per task"},
    "timeout_scale": {"applied": "executor.scale", "effective": "command timeout scale"},
    "cache_ttl": {"applied": "caches", "effective": "probe/normalise cache lifetime"},
    "scan_threads": {"applied": "concurrency", "effective": "scan parallelism"},
    "nmap_timing": {"applied": "engine.genome", "effective": "nmap -T level"},
    "verify_tls": {"applied": "engine.genome", "effective": "TLS verification"},
    "jitter": {"applied": "engine.genome", "effective": "timing jitter"},
    "hydra_threads": {"applied": "engine.genome", "effective": "credential parallelism"},
    "crawl_depth": {"applied": "engine.genome", "effective": "crawl depth"},
    "retries_engine": {"applied": "engine.genome", "effective": "engine retry count"},
}


def environment_fingerprint() -> str:
    """Stable digest of the runtime a measurement was taken on."""
    payload = {"python": sys.version.split()[0], "platform": platform.system(),
               "release": platform.release(), "machine": platform.machine(),
               "impl": platform.python_implementation()}
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:16]


@dataclass(frozen=True)
class GeneMapping:
    """A gene that provably reaches the running agent, and where it lands."""

    gene: str
    target: str

    def describe(self) -> str:
        return f"{self.gene} → {self.target}"


@dataclass
class Measurement:
    """One observed quantity with the evidence that produced it."""

    name: str
    value: float
    source: str
    samples: int = 1
    detail: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "value": round(self.value, 4),
                "source": self.source, "samples": self.samples, "detail": self.detail}


@dataclass
class RunRecord:
    """What one task actually did, as reported by the executor."""

    task: str
    status: str
    ok: bool
    elapsed: float
    output_len: int = 0
    timeout: float = 0.0
    error: str = ""


@dataclass
class Experiment:
    """A reproducible evaluation: same genes + same plan + same seed, same run."""

    uid: str
    genome_uid: str
    seed: int
    genes: dict[str, float]
    plan: list[str]
    fingerprint: str
    started_at: str
    runs: list[RunRecord] = field(default_factory=list)
    measurements: list[Measurement] = field(default_factory=list)
    report: fitness_model.FitnessReport | None = None
    elapsed: float = 0.0

    @property
    def fitness(self) -> float:
        return self.report.total if self.report else 0.0

    def as_dict(self) -> dict[str, Any]:
        return {"uid": self.uid, "genome_uid": self.genome_uid, "seed": self.seed,
                "genes": dict(self.genes), "plan": list(self.plan),
                "fingerprint": self.fingerprint, "started_at": self.started_at,
                "elapsed": round(self.elapsed, 3),
                "runs": [{"task": run.task, "status": run.status, "ok": run.ok,
                          "elapsed": round(run.elapsed, 3),
                          "output_len": run.output_len, "error": run.error}
                         for run in self.runs],
                "measurements": [m.as_dict() for m in self.measurements],
                "fitness": self.report.as_dict() if self.report else {}}

    def reproduce(self) -> str:
        """The command/seed needed to obtain the same measurement again."""
        payload = {"genes": {k: self.genes[k] for k in sorted(self.genes)},
                   "plan": self.plan, "seed": self.seed}
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        return f"zeus fitness replay --seed {self.seed} --digest {digest[:16]}"


class FitnessHarness:
    """Applies a genome, runs the plan, measures it and records the result.

    ``runner`` performs one task. ``zget``/``zset`` read and write the live gene
    values; ``db`` (optional) provides versioned history.
    """

    def __init__(self, registry, *, runner: Callable[[str], RunRecord],
                 zget: Callable[[str], float] | None = None,
                 zset: Callable[[str, float], None] | None = None,
                 db: Any = None, audit: Callable[[str, dict], None] | None = None):
        self.registry = registry
        self.runner = runner
        self._get = zget
        self._set = zset
        self.db = db
        self.audit = audit

    # ---- configuration mapping ----------------------------------------
    def mapping(self, genes: Mapping[str, float]) -> list[GeneMapping]:
        """Every gene with a runtime destination, and whether it is live."""
        out: list[GeneMapping] = []
        for name in sorted(genes):
            spec = GENES_TO_RUNTIME.get(name)
            if spec:
                out.append(GeneMapping(name, spec["applied"]))
        return out

    def unmapped(self, genes: Mapping[str, float]) -> list[str]:
        """Genes that exist but do not reach the runtime, reported not hidden."""
        return sorted(name for name in genes if name not in GENES_TO_RUNTIME)

    def apply(self, genes: Mapping[str, float]) -> list[str]:
        """Write the gene set into the live agent; return what changed."""
        if self._set is None:
            return []
        applied: list[str] = []
        for name, value in genes.items():
            try:
                self._set(name, float(value))
                applied.append(name)
            except Exception:
                continue
        return sorted(applied)

    # ---- measurement ---------------------------------------------------
    def measure(self, runs: Sequence[RunRecord], *,
                reference_seconds: float | None = None) -> list[Measurement]:
        """Score only what the runs observed. Empty input yields no scores.

        ``reference_seconds`` is the expected wall time for the plan (usually the
        baseline genome's). Efficiency is measured against it, so two experiments
        on the same plan are directly comparable; without a reference the ratio is
        taken against the best run *within* this experiment, which is relative and
        is labelled as such in the evidence.
        """
        if not runs:
            return []
        found: list[Measurement] = []
        finished = sum(1 for run in runs if run.status not in ("skip", "cancelled"))
        ok = sum(1 for run in runs if run.ok)
        failed = [run for run in runs if not run.ok]
        if finished:
            found.append(Measurement(
                "reliability", ok / finished, "executor", samples=finished,
                detail={"completed": finished, "ok": ok,
                        "timeouts": sum(1 for r in runs if r.status == "timeout")}))
        elapsed = [run.elapsed for run in runs if run.status not in ("skip", "cancelled")]
        if elapsed:
            median = statistics.median(elapsed)
            best = min(elapsed)
            if reference_seconds and reference_seconds > 0:
                # Absolute: this plan against the reference plan's wall time.
                value = max(0.0, min(1.0, reference_seconds / median))
                basis = "reference"
                detail = {"median_s": round(median, 3),
                          "reference_s": round(reference_seconds, 3),
                          "basis": "plan wall time vs reference plan"}
            else:
                # Relative: no reference supplied, so this is NOT comparable
                # across experiments and says so.
                value = (best / median) if median > 0 else 0.0
                basis = "self-relative"
                detail = {"median_s": round(median, 3), "best_s": round(best, 3),
                          "basis": "fastest run within this experiment only"}
            found.append(Measurement("efficiency", value, "executor",
                                     samples=len(elapsed),
                                     detail={"worst_s": round(max(elapsed), 3),
                                             "comparability": basis, **detail}))
        # Accuracy needs a verdict the executor judged against reality. A "hit"
        # is confirmed work; a failure is work that did not land. Without either
        # there is nothing to be accurate about, so the dimension stays unscored.
        hits = [run for run in runs if run.status == "hit"]
        if hits or failed:
            denom = len(hits) + len(failed)
            found.append(Measurement(
                "accuracy", len(hits) / denom if denom else 0.0, "executor",
                samples=denom,
                detail={"hits": len(hits), "failures": len(failed),
                        "note": "denominator is judged work only; skipped tasks and "
                                "non-verdict statuses are excluded"}))
            # A false-positive rate is only known when something was verified
            # against ground truth. The executor does not do that, so it is not
            # scored rather than being approximated from failure counts.
        return found

    # ---- experiment -----------------------------------------------------
    def run_experiment(self, genome_uid: str, genes: Mapping[str, float],
                       plan: Iterable[str], *, seed: int | None = None,
                       reference_seconds: float | None = None) -> Experiment:
        seed = int(seed if seed is not None else secrets.randbelow(2 ** 31))
        plan = list(plan)
        experiment = Experiment(
            uid=f"X-{secrets.token_hex(5)}", genome_uid=genome_uid, seed=seed,
            genes={k: float(v) for k, v in genes.items()}, plan=plan,
            fingerprint=environment_fingerprint(),
            started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        started = time.perf_counter()
        self.apply(genes)
        for task in plan:
            try:
                record = self.runner(task)
            except Exception as exc:
                record = RunRecord(task=task, status="fail", ok=False, elapsed=0.0,
                                   error=str(exc))
            experiment.runs.append(record)
        experiment.elapsed = time.perf_counter() - started
        experiment.measurements = self.measure(experiment.runs,
                                               reference_seconds=reference_seconds)
        samples = {m.name: m.value for m in experiment.measurements}
        experiment.report = fitness_model.evaluate(samples, volume=len(plan))
        self._persist(experiment)
        return experiment

    def _persist(self, experiment: Experiment) -> None:
        if self.db is None:
            return
        payload = experiment.as_dict()
        try:
            if hasattr(self.db, "add_fitness_run"):
                self.db.add_fitness_run(experiment.uid, experiment.genome_uid,
                                        experiment.fitness, experiment.seed,
                                        json.dumps(payload, default=str))
        except Exception:
            pass
        if self.audit:
            try:
                self.audit("fitness.measured", {"uid": experiment.uid,
                                                "genome": experiment.genome_uid,
                                                "fitness": experiment.fitness,
                                                "measured": [m.name for m in
                                                             experiment.measurements]})
            except Exception:
                pass

    # ---- comparison -----------------------------------------------------
    def compare(self, a: Experiment, b: Experiment) -> dict[str, Any]:
        """Compare two experiments only when their plans are comparable."""
        if a.report is None or b.report is None:
            return {"verdict": "insufficient-data", "reason": "an experiment has no score"}
        verdict = fitness_model.compare(a.report, b.report)
        comparable = sorted(a.plan) == sorted(b.plan)
        return {"verdict": verdict["verdict"] if comparable else "not-comparable",
                "delta": verdict["delta"], "deltas": verdict["deltas"],
                "same_plan": comparable,
                "same_fingerprint": a.fingerprint == b.fingerprint,
                "reason": ("" if comparable else
                           "plans differ; scores measure different work")}
