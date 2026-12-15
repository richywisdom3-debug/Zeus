"""Reproducible, evidence-guided mutation and recombination.

The engine's ``Genome.mutate``/``Genome.crossover`` stay in place for the live
planner genome. This module drives *candidate* genomes for experiments: every
candidate is derived from a recorded parent, every changed gene is journaled with
its strategy and reason, and a candidate is rejected when a validation rule — a
security boundary above all — would be crossed.

Determinism: callers pass a ``random.Random`` seeded from the run, so the same
seed and the same parents always produce byte-identical offspring. That is what
makes an experiment reproducible rather than merely repeatable.
"""
from __future__ import annotations

import random
import secrets
from dataclasses import dataclass, field
from typing import Iterable

from .genome import Gene, GeneRegistry


@dataclass
class Change:
    gene: str
    strategy: str
    old: float
    new: float
    accepted: bool
    reason: str = ""

    def as_dict(self) -> dict:
        return {"gene": self.gene, "strategy": self.strategy, "old": self.old,
                "new": self.new, "accepted": self.accepted, "reason": self.reason}


@dataclass
class Candidate:
    genes: dict[str, float]
    parent_a: str = ""
    parent_b: str = ""
    origin: str = "mutation"
    generation: int = 0
    uid: str = field(default_factory=lambda: f"G-{secrets.token_hex(5)}")
    changes: list[Change] = field(default_factory=list)
    seed: int = 0
    rejected: bool = False

    def as_dict(self) -> dict:
        return {"uid": self.uid, "genes": dict(self.genes), "parent_a": self.parent_a,
                "parent_b": self.parent_b, "origin": self.origin,
                "generation": self.generation, "seed": self.seed,
                "rejected": self.rejected,
                "changes": [change.as_dict() for change in self.changes]}


class MutationEngine:
    """Applies bounded, logged mutations to a gene set."""

    def __init__(self, registry: GeneRegistry):
        self.registry = registry

    # ---- single gene ----
    def mutate_gene(self, genes: dict[str, float], gene: Gene, rng: random.Random,
                    strategy: str = "adaptive", strength: float = 1.0) -> Change:
        old = float(genes.get(gene.name, gene.clamp(gene.default or gene.low)))
        if strategy == "uniform":
            new = rng.uniform(gene.low, gene.high)
        elif strategy == "step":
            direction = 1 if rng.random() < 0.5 else -1
            new = old + direction * gene.step * max(1, round(strength))
        elif strategy == "boundary":
            new = gene.high if old < (gene.low + gene.high) / 2 else gene.low
        else:  # adaptive: gaussian around the current value, shrinking with strength
            span = (gene.high - gene.low) or 1.0
            new = old + rng.gauss(0, span * 0.12 * max(0.05, strength))
        new = gene.clamp(new)
        reason = gene.validate(new)
        if reason:
            return Change(gene.name, strategy, old, new, False, reason)
        genes[gene.name] = new
        return Change(gene.name, strategy, old, new, True)

    # ---- whole genome ----
    def propose(self, genes: dict[str, float], *, rate: float = 0.15,
                strength: float = 1.0, seed: int | None = None,
                parent: str = "", generation: int = 0,
                evidence: dict[str, float] | None = None,
                strategies: Iterable[str] = ("adaptive", "step")) -> Candidate:
        """Breed one candidate.

        ``evidence`` maps gene -> performance delta observed in prior runs; genes
        with a negative delta receive a larger mutation step (explore harder) and
        genes with a positive delta receive a smaller one (refine locally).
        """
        seed = int(seed if seed is not None else secrets.randbelow(2 ** 31))
        rng = random.Random(seed)
        child = dict(genes)
        changes: list[Change] = []
        pool = list(strategies)
        for name in sorted(self.registry._genes):  # ordered, deterministic
            gene = self.registry.get(name)
            if rng.random() > rate:
                continue
            adjusted = strength
            if evidence and name in evidence:
                delta = float(evidence[name])
                adjusted = strength * (1.6 if delta < 0 else 0.7)
            strategy = rng.choice(pool) if pool else "adaptive"
            change = self.mutate_gene(child, gene, rng, strategy, adjusted)
            changes.append(change)
        problems = self.registry.validate(child)
        rejected = bool(problems)
        if rejected:
            for change in changes:
                change.accepted = False
                change.reason = change.reason or "candidate failed validation"
        return Candidate(child, parent_a=parent, origin="mutation",
                         generation=generation, changes=changes, seed=seed,
                         rejected=rejected)

    # ---- recombination ----
    def recombine(self, a: dict[str, float], b: dict[str, float], *, id_a: str = "",
                  id_b: str = "", seed: int | None = None,
                  generation: int = 0, per_gene: float = 0.5) -> Candidate:
        ok, why = self.registry.compatible(a, b)
        if not ok:
            return Candidate(dict(a), parent_a=id_a, parent_b=id_b, origin="rejected",
                             generation=generation, seed=0, rejected=True,
                             changes=[Change("genome", "recombine", 0, 0, False, why)])
        seed = int(seed if seed is not None else secrets.randbelow(2 ** 31))
        rng = random.Random(seed)
        genes: dict[str, float] = {}
        changes: list[Change] = []
        for name in sorted(self.registry._genes):
            gene = self.registry.get(name)
            left = a.get(name, gene.clamp(gene.default or gene.low))
            right = b.get(name, gene.clamp(gene.default or gene.low))
            if rng.random() < per_gene:
                genes[name] = float(right)
                if left != right:
                    changes.append(Change(name, "recombine", left, right, True))
            else:
                genes[name] = float(left)
        genes = self.registry.clamp(genes)
        problems = self.registry.validate(genes)
        return Candidate(genes, parent_a=id_a, parent_b=id_b, origin="recombination",
                         generation=max(0, generation), changes=changes, seed=seed,
                         rejected=bool(problems))

    def evidence_from(self, runs: list[dict]) -> dict[str, float]:
        """Derive gene-level evidence from recorded run metrics.

        A gene that changed between the parent and a run scoring below it is
        treated as evidence *against* that gene's direction. No data means no
        evidence — never a fabricated hint.
        """
        evidence: dict[str, float] = {}
        for run in runs:
            metrics = run.get("metrics") or {}
            contributions = metrics.get("gene_deltas") or {}
            if not isinstance(contributions, dict):
                continue
            for name, delta in contributions.items():
                try:
                    evidence[name] = evidence.get(name, 0.0) + float(delta)
                except (TypeError, ValueError):
                    continue
        return {name: round(value, 4) for name, value in evidence.items()}
