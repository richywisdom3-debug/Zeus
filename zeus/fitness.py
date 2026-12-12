"""Multi-dimensional fitness for evolved genomes.

Volume — how many findings a run produced — is deliberately *not* a term. A
genome that reports more, faster, is not better if it is wrong. Every dimension
is normalised to 0..1 and weighted; the caller supplies raw measurements and
gets a reproducible breakdown back, so the GUI can show exactly why a genome
scored what it scored.

If a dimension has no measurements the genome is marked ``incomplete`` and the
missing weights are redistributed over the dimensions that *were* measured,
proportionally. That keeps scores comparable between partially-measured runs
without inventing data.
"""
from __future__ import annotations

from dataclasses import dataclass, field

DIMENSIONS: dict[str, str] = {
    "accuracy": "Share of surfaced findings that survived verification.",
    "reliability": "Share of runs that completed without a fault.",
    "finding_quality": "Severity-weighted quality of confirmed findings.",
    "fp_rate": "1 − false-positive rate (higher is better).",
    "efficiency": "Throughput achieved against the target rate.",
    "resource": "Headroom left in memory and CPU budgets.",
    "regression": "Speed relative to the champion's benchmark.",
    "coverage": "Test coverage accumulated over the genome's runs.",
    "crypto_accuracy": "Cryptographic conclusions that matched ground truth.",
    "defensive_quality": "Detection quality of the defensive checks.",
}

WEIGHTS: dict[str, float] = {
    "accuracy": 0.22,
    "reliability": 0.14,
    "finding_quality": 0.12,
    "fp_rate": 0.12,
    "efficiency": 0.08,
    "resource": 0.08,
    "regression": 0.06,
    "coverage": 0.04,
    "crypto_accuracy": 0.08,
    "defensive_quality": 0.06,
}


def _unit(value: float | None) -> float | None:
    if value is None:
        return None
    return max(0.0, min(1.0, float(value)))


@dataclass
class FitnessReport:
    """Normalised dimension scores plus the weighted total."""

    measured: dict[str, float] = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)
    total: float = 0.0
    grade: str = "incomplete"
    volume: int = 0

    @property
    def complete(self) -> bool:
        return not self.missing

    def as_dict(self) -> dict:
        return {"dimensions": dict(self.measured), "missing": list(self.missing),
                "total": round(self.total, 4), "grade": self.grade,
                "volume": self.volume}


def evaluate(samples: dict[str, float | None], volume: int = 0) -> FitnessReport:
    """Score raw dimension samples (each 0..1, or ``None`` when unmeasured)."""
    measured: dict[str, float] = {}
    missing: list[str] = []
    for name in DIMENSIONS:
        value = _unit(samples.get(name))
        if value is None:
            missing.append(name)
        else:
            measured[name] = round(value, 4)
    if not measured:
        return FitnessReport({}, list(DIMENSIONS), 0.0, "incomplete", volume)
    weight_sum = sum(WEIGHTS[name] for name in measured)
    total = sum(WEIGHTS[name] * value for name, value in measured.items()) / weight_sum
    if len(measured) >= len(DIMENSIONS) - 1:
        grade = "complete"
    elif len(measured) >= len(DIMENSIONS) // 2:
        grade = "partial"
    else:
        grade = "incomplete"
    return FitnessReport(measured, missing, round(total, 4), grade, volume)


def dimensions_for_display() -> list[dict]:
    return [{"name": name, "weight": WEIGHTS[name], "description": text}
            for name, text in DIMENSIONS.items()]


def compare(a: FitnessReport, b: FitnessReport, tolerance: float = 0.01) -> dict:
    """Classify a candidate against a baseline on the same dimensions."""
    verdict = "tie"
    shared = sorted(set(a.measured) & set(b.measured))
    if not shared:
        # Nothing measured on both sides: direction would be a fabrication.
        verdict = "insufficient-data"
    elif a.total > b.total + tolerance:
        verdict = "better"
    elif a.total < b.total - tolerance:
        verdict = "worse"
    deltas = {name: round(a.measured[name] - b.measured[name], 4) for name in shared}
    return {"verdict": verdict, "delta": round(a.total - b.total, 4),
            "deltas": deltas, "comparable": bool(shared),
            "a_grade": a.grade, "b_grade": b.grade}
