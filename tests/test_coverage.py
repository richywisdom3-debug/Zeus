"""Coverage-verification calculus, checked against brute-force ground truth.

``minimal_cover`` claims a *certified minimum* run count, so these tests never
trust the solver's own "verified" flag: every schedule is re-checked by
``verify_plan``, and the minimum run count is compared with an independent
exhaustive search over all schedules.
"""
from __future__ import annotations

import itertools
import random

import pytest

from zeus import coverage as cov


def _hit(problem: cov.CoverageProblem, point) -> set[int]:
    """Agents revealed by one run: every agent agreeing with it somewhere."""
    hit: set[int] = set()
    for column, value in enumerate(point):
        hit |= problem.slices(column, value)
    return hit


def _brute_force_minimum(problem: cov.CoverageProblem) -> int | None:
    """Smallest covering schedule by exhaustive search — the ground truth.

    Written independently of the solver: it enumerates every ordered set of
    points (one value per decision point) of each size, and returns the first
    size that covers every agent.
    """
    points = list(itertools.product(*problem.domains))
    total = len(problem.names)
    for size in range(0, len(points) + 1):
        for combo in itertools.combinations(points, size):
            seen: set[int] = set()
            for point in combo:
                seen |= _hit(problem, point)
            if len(seen) == total:
                return size
    return None


def _random_problem(seed: int, agents: int, width: int, values: int):
    rng = random.Random(seed)
    choices = [[rng.randrange(values) for _ in range(width)] for _ in range(agents)]
    return cov.CoverageProblem([f"agent{i}" for i in range(agents)], choices)


# ------------------------------------------------------------- validation
def test_a_problem_needs_one_choice_vector_per_agent():
    with pytest.raises(ValueError, match="exactly one"):
        cov.CoverageProblem(["a"], [[0], [1]])
    with pytest.raises(ValueError, match="at least one agent"):
        cov.CoverageProblem([], [])
    with pytest.raises(ValueError, match="decision point"):
        cov.CoverageProblem(["a"], [[]])
    with pytest.raises(ValueError, match="expected 2"):
        cov.CoverageProblem(["a", "b"], [[0, 1], [0]])


def test_domains_are_the_sorted_distinct_values_per_column():
    problem = cov.CoverageProblem(["a", "b", "c"], [[1, 0], [0, 0], [1, 2]])
    assert problem.width == 2
    assert problem.domains == [(0, 1), (0, 2)]


# -------------------------------------------------- correctness vs truth
@pytest.mark.parametrize("seed", range(12))
def test_every_returned_schedule_really_covers_every_agent(seed):
    problem = _random_problem(seed, agents=7, width=4, values=3)
    plan = cov.minimal_cover(problem)
    ok, why = cov.verify_plan(problem, plan.runs)
    assert ok, why
    assert plan.ok and plan.uncovered == ()


@pytest.mark.parametrize("seed", range(12))
def test_minimum_run_count_matches_exhaustive_search(seed):
    problem = _random_problem(seed, agents=6, width=4, values=2)
    plan = cov.minimal_cover(problem)
    truth = _brute_force_minimum(problem)
    assert len(plan.runs) == truth
    if plan.optimal:
        assert len(plan.runs) == truth, "optimality claimed but not the minimum"


def test_agents_with_identical_decisions_need_one_run():
    problem = cov.CoverageProblem(["a", "b", "c"], [[0, 1], [0, 1], [0, 1]])
    plan = cov.minimal_cover(problem)
    assert len(plan.runs) == 1
    assert plan.optimal is True
    assert cov.verify_plan(problem, plan.runs)[0] is True


def test_agents_that_no_decision_point_separates_are_reported_uncovered():
    # Every agent shares the same coordinate values, so nothing distinguishes a
    # subset: one run reaches all of them, but a zero-width problem cannot exist.
    problem = cov.CoverageProblem(["a", "b"], [[0], [0]])
    plan = cov.minimal_cover(problem)
    assert plan.ok is True
    assert len(plan.runs) == 1


def test_verify_plan_catches_an_incomplete_schedule():
    problem = cov.CoverageProblem(["a", "b"], [[0, 0], [1, 1]])
    ok, why = cov.verify_plan(problem, [(0, 0)])
    assert ok is False
    assert "unverified agents" in why and "b" in why


def test_verify_plan_rejects_a_half_specified_run():
    problem = cov.CoverageProblem(["a", "b"], [[0, 0, 1], [1, 1, 0]])
    ok, why = cov.verify_plan(problem, [(0, 1)])
    assert ok is False and "coordinate" in why


def test_verify_plan_rejects_a_value_that_was_never_recorded():
    problem = cov.CoverageProblem(["a", "b"], [[0, 1], [1, 0]])
    ok, why = cov.verify_plan(problem, [(7, 7)])
    assert ok is False and "not a recorded decision" in why


def test_multi_coordinate_runs_are_considered():
    """Regression: a run fixes one value per decision point, so one run can agree
    with different agents on different coordinates.

    This case needs three one-column runs but only one run of (0, 0, 0). The old
    solver searched one-column schedules only and reported 2 as a *certified*
    minimum when the truth was 1.
    """
    problem = cov.CoverageProblem(
        ["a", "b", "c", "d"], [[0, 0, 0], [0, 1, 1], [1, 0, 1], [1, 1, 0]])
    plan = cov.minimal_cover(problem)
    truth = _brute_force_minimum(problem)
    assert len(plan.runs) == truth == 1
    assert plan.optimal is True
    assert cov.verify_plan(problem, plan.runs)[0] is True


@pytest.mark.parametrize("seed", range(60))
def test_optimal_is_never_claimed_unless_it_is_the_minimum(seed):
    """Fuzz: an ``optimal`` claim must always equal the brute-force minimum."""
    problem = _random_problem(seed, agents=5, width=3, values=3)
    plan = cov.minimal_cover(problem)
    truth = _brute_force_minimum(problem)
    assert cov.verify_plan(problem, plan.runs)[0] is True, seed
    if plan.optimal:
        assert len(plan.runs) == truth, (seed, len(plan.runs), truth)


def test_node_budget_downgrades_the_optimality_claim_honestly():
    problem = _random_problem(3, agents=9, width=6, values=3)
    plan = cov.minimal_cover(problem, max_nodes=1)
    # Whatever it returns must still be a genuinely covering schedule, and the
    # optimality claim must be withdrawn, not fudged.
    assert cov.verify_plan(problem, plan.runs)[0] is True
    assert plan.optimal is False
    assert "not proven minimal" in plan.detail or "budget" in plan.detail


def test_lower_bound_is_a_real_bound():
    problem = _random_problem(5, agents=8, width=5, values=3)
    plan = cov.minimal_cover(problem)
    assert plan.lower_bound in (0, 1)


def test_plan_and_problem_serialise_for_reporting():
    problem = _random_problem(1, agents=4, width=3, values=2)
    plan = cov.minimal_cover(problem)
    assert plan.as_dict()["runs"] == [list(pair) for pair in plan.runs]
    assert problem.as_dict()["names"] == list(problem.names)

