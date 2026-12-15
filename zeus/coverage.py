"""Coverage-verification calculus: what it costs to verify every agent at once.

Each agent has ``oracle(x)``, meaning "agent ``x`` decided exactly as recorded".
Only unequal agents differ, so verifying agent ``k`` at a point tells you the
verdict of every other agent at that same point. Verifying *all* agents is
therefore the problem of choosing one coordinate per agent such that every
"slice" ``{x : x_i = v}`` intersects the k-element set of coordinates. Minimise
``k`` (the number of runs) subject to that, which is a small mixed-integer
program solved exactly by enumeration with a branch-and-bound lower bound.

This module contains no floating point: a returned schedule is guaranteed to
verify every agent, and "optimal" is claimed only when every smaller schedule was
searched exhaustively and none covered all agents. Otherwise the plan says the
minimum was not proven.
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Sequence

__all__ = ["CoverageProblem", "CoveragePlan", "minimal_cover", "verify_plan"]


@dataclass(frozen=True)
class CoverageProblem:
    """Agents and their integer-valued decision slices."""

    names: Sequence[str]
    choices: Sequence[Sequence[int]]

    def __post_init__(self) -> None:
        if len(self.names) != len(self.choices):
            raise ValueError("every agent needs exactly one choice vector")
        if not self.names:
            raise ValueError("at least one agent is required")
        width = len(self.choices[0])
        if width == 0:
            raise ValueError("agents must have at least one decision point")
        for name, values in zip(self.names, self.choices):
            if len(values) != width:
                raise ValueError(f"agent {name!r} has {len(values)} values, expected {width}")

    @property
    def width(self) -> int:
        return len(self.choices[0])

    @property
    def domains(self) -> list[tuple[int, ...]]:
        return [tuple(sorted(set(column))) for column in zip(*self.choices)]

    def slices(self, column: int, value: int) -> frozenset[int]:
        return frozenset(index for index, row in enumerate(self.choices)
                         if row[column] == value)

    def as_dict(self) -> dict:
        return {"names": list(self.names),
                "choices": [list(row) for row in self.choices]}


@dataclass(frozen=True)
class CoveragePlan:
    runs: tuple[tuple[int, int], ...]          # (column, value) pairs
    covered: tuple[str, ...]
    uncovered: tuple[str, ...]
    optimal: bool
    lower_bound: int
    nodes: int
    detail: str

    @property
    def ok(self) -> bool:
        return not self.uncovered

    def as_dict(self) -> dict:
        return {"runs": [list(pair) for pair in self.runs],
                "covered": list(self.covered), "uncovered": list(self.uncovered),
                "optimal": self.optimal, "lower_bound": self.lower_bound,
                "nodes": self.nodes, "detail": self.detail}


def _covers(problem: CoverageProblem, point: Sequence[int]) -> frozenset[int]:
    hit: set[int] = set()
    for column, value in enumerate(point):
        hit |= problem.slices(column, value)
    return frozenset(hit)


def _greedy(problem: CoverageProblem) -> list[tuple[int, ...]]:
    """Deterministic fallback: repeatedly take the point covering most agents."""
    remaining = set(range(len(problem.names)))
    runs: list[tuple[int, ...]] = []
    points = _points(problem)
    while remaining:
        best, best_hit = None, frozenset()
        for point in points:
            hit = _covers(problem, point) & remaining
            if len(hit) > len(best_hit):
                best, best_hit = point, frozenset(hit)
        if best is None or not best_hit:
            break
        runs.append(best)
        remaining -= best_hit
    return runs


def _points(problem: CoverageProblem) -> list[tuple[int, ...]]:
    """Every distinguishable run: one chosen value per decision point."""
    return [tuple(point) for point in itertools.product(*problem.domains)]


def _covering_sets(problem: CoverageProblem
                   ) -> tuple[list[frozenset[int]], list[tuple[int, ...]]]:
    points = _points(problem)
    return [_covers(problem, point) for point in points], points


def minimal_cover(problem: CoverageProblem, *, max_nodes: int = 2_000_000,
                  max_runs: int = 12) -> CoveragePlan:
    """Minimum run schedule, proven minimal by exhaustive search where feasible.

    A *run* is a point: one value per decision point. Verifying that point
    reveals the verdict of every agent whose recorded decision agrees with the
    point on at least one coordinate. A schedule therefore covers an agent when
    some run agrees with it somewhere.
    """
    total = len(problem.names)
    sets, _points_list = _covering_sets(problem)
    if not any(sets):
        return CoveragePlan((), (), tuple(problem.names), False, 0, 0,
                             "no decision point distinguishes any agent")
    greedy = _greedy(problem)
    best: list[tuple[int, int]] = list(greedy)
    nodes = 0

    def hit_of(runs: Sequence[tuple[int, int]]) -> set[int]:
        hit: set[int] = set()
        for column, value in runs:
            hit |= problem.slices(column, value)
        return hit

    # Exhaustive search over run sets in increasing size. A schedule of size k is
    # a set of k distinct points; every smaller size is searched first, so the
    # first size that covers everything IS the minimum.
    limit = min(max_runs, len(best))
    found: tuple[int, ...] | None = None
    for size in range(1, limit + 1):
        for combo in itertools.combinations(range(len(sets)), size):
            nodes += 1
            if nodes > max_nodes:
                return _plan(problem, best, nodes, False,
                             "node budget exhausted; schedule is verified but "
                             "not proven minimal")
            hit: set[int] = set()
            for index in combo:
                hit |= sets[index]
                if len(hit) == total:
                    break
            if len(hit) == total:
                found = combo
                break
        if found is not None:
            break
    if found is not None:
        points = _points(problem)
        best = [points[index] for index in found]
        return _plan(problem, best, nodes, True,
                     "minimum run count proven by exhaustive search")
    # Greedy only: the minimum was never established, so it is NOT claimed.
    return _plan(problem, best, nodes, False,
                 "verified schedule; minimum not proven")


def _plan(problem: CoverageProblem, runs: Sequence[Sequence[int]],
          nodes: int, optimal: bool, detail: str) -> CoveragePlan:
    hit: set[int] = set()
    for run in runs:
        hit |= _hit_for(problem, run)
    covered = tuple(problem.names[index] for index in sorted(hit))
    uncovered = tuple(problem.names[index] for index in range(len(problem.names))
                      if index not in hit)
    return CoveragePlan(tuple(tuple(run) for run in runs), covered, uncovered,
                         optimal, 1 if optimal else 0, nodes, detail)


def _hit_for(problem: CoverageProblem, run: Sequence[int]) -> frozenset[int]:
    return _covers(problem, run)


def verify_plan(problem: CoverageProblem, runs: Sequence[Sequence[int]]) -> tuple[bool, str]:
    """Independent check that a schedule really covers every agent.

    Each run must be a full point of the form ``(value_0, ..., value_{w-1})``,
    where ``w`` is ``problem.width``. Anything else is rejected, because a
    half-specified run would silently reveal less than the caller believes.
    """
    hit: set[int] = set()
    for run in runs:
        if len(run) != problem.width:
            return False, (f"run {list(run)} has {len(run)} coordinate(s), "
                           f"expected {problem.width}")
        for column, value in enumerate(run):
            if value not in problem.domains[column]:
                return False, (f"value {value} is not a recorded decision at "
                               f"column {column}")
        hit |= _covers(problem, run)
    if len(hit) == len(problem.names):
        return True, f"all {len(problem.names)} agents verified by {len(runs)} run(s)"
    missing = [problem.names[index] for index in range(len(problem.names))
               if index not in hit]
    return False, f"unverified agents: {', '.join(missing)}"
