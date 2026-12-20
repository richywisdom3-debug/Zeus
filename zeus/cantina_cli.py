"""Headless CLI for the Cantina security research platform (directive Part 13,
Appendix C). Dispatched from :func:`zeus.app.main` before the GUI starts; it
never creates a QApplication and never needs a display.

Commands::

    zeus program inspect|register|fetch|revalidate <program>
    zeus programs [--live|--all] [--bounty|--competition] [--json]
    zeus analyze <project> [--engines all] [--json] [--program <slug>]
    zeus verify <finding-id> --project <dir> [--foundry]
    zeus exploit plan|build|simulate|run|verify|replay|ledger|pause|resume|halt
    zeus report build <finding-id> --project <dir> [--with-exploit]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

__all__ = ["main", "dispatch_argv"]

COMMANDS = ("program", "programs", "analyze", "verify", "exploit", "report")


def _state_dir(args: argparse.Namespace) -> Path:
    state = getattr(args, "state_dir", "") or os.environ.get("ZEUS_EXPLOIT_STATE", "")
    return Path(state or ".zeus").expanduser()


def _policy_path(args: argparse.Namespace) -> Path | None:
    explicit = getattr(args, "policy", "") or os.environ.get("ZEUS_EXPLOIT_POLICY", "")
    if explicit:
        return Path(explicit).expanduser()
    for candidate in (Path("config/exploit.policy.yaml"), Path("config/exploit.policy.yml"),
                      Path(".zeus/exploit.policy.yaml")):
        if candidate.is_file():
            return candidate
    return None


def _load_policy(args: argparse.Namespace):
    from .exploit.policy import ExploitPolicy
    path = _policy_path(args)
    if path is None or not path.is_file():
        return None
    policy = ExploitPolicy.from_file(path)
    # runtime paths are always resolved under the state directory
    policy.base_dir = str(_state_dir(args).resolve())
    return policy


def _print(data: Any, *, as_json: bool = False, text: str = "") -> int:
    if as_json:
        print(json.dumps(data, indent=2, sort_keys=True, default=str))
    else:
        print(text if text else json.dumps(data, indent=2, sort_keys=True, default=str))
    return 0


# ---------------------------------------------------------------- program
def _program_store(args: argparse.Namespace):
    from .intel import ProgramStore
    return ProgramStore(_state_dir(args) / "programs")


def _cmd_program(args: argparse.Namespace) -> int:
    store = _program_store(args)
    action = args.program_action
    if action == "inspect":
        profile = store.load(args.program)
        if profile is None:
            print(f"program {args.program!r} is not registered; run 'zeus program register' "
                  f"or 'zeus program fetch'", file=sys.stderr)
            return 2
        data = profile.as_dict()
        data["missing"] = profile.missing
        if args.json:
            return _print(data, as_json=True)
        lines = [f"Program: {profile.name} ({profile.slug})",
                 f"  status: {profile.status}",
                 f"  source: {profile.source}",
                 f"  fetched: {profile.fetched_at}",
                 f"  last validated: {profile.last_validated}",
                 f"  scope assets: {len(profile.scope)}",
                 f"  missing fields: {', '.join(profile.missing) or 'none'}"]
        for asset in profile.scope:
            lines.append(f"    - {asset.name} [{asset.type}] {asset.address} chains={asset.chain_ids}"
                         f"{' OUT OF SCOPE' if asset.out_of_scope else ''}")
        print("\n".join(lines))
        return 0
    if action == "register":
        scope: list[dict[str, Any]] = []
        if args.scope_json:
            payload = json.loads(Path(args.scope_json).read_text(encoding="utf-8"))
            scope = payload if isinstance(payload, list) else payload.get("scope", [])
        if args.address:
            scope.append({"name": args.name or args.program, "type": "contract",
                          "address": args.address,
                          "chain_ids": [int(c) for c in args.chain_ids.split(",") if c]})
        extra: dict[str, Any] = {}
        for key in ("live_testing_allowed", "mainnet_poc_policy", "user_funds_restriction"):
            value = getattr(args, key, None)
            if value is not None:
                extra[key] = value
        profile = store.register(
            args.program, name=args.name or args.program,
            description=args.description or "", classification=args.classification or "",
            scope=scope, testing_restrictions=args.testing_restrictions or "",
            known_issues=args.known_issues or "", known_issue_fingerprints=args.fingerprint or [],
            exclusions=args.exclusions or "", status=args.status or "active", **extra)
        return _print({"registered": profile.slug, "missing": profile.missing},
                      as_json=args.json,
                      text=f"registered {profile.slug}: {len(profile.scope)} scope asset(s); "
                           f"missing: {', '.join(profile.missing) or 'none'}")
    if action == "fetch":
        profile = store.fetch_cantina(args.program, url=args.url or None,
                                      snapshot=args.snapshot or None)
        return _print({"program": profile.slug, "missing": profile.missing,
                       "fetch_error": profile.fetch_error, "source": profile.source},
                      as_json=args.json,
                      text=f"fetched {profile.slug}: source={profile.source} "
                           f"missing={', '.join(profile.missing) or 'none'} "
                           f"error={profile.fetch_error or 'none'}")
    if action == "revalidate":
        result = store.revalidate(args.program)
        return _print(result, as_json=args.json,
                      text=f"revalidated {args.program}: ok={result.get('ok')} "
                           f"changed={result.get('changed')}")
    print("unknown program action", file=sys.stderr)
    return 2


def _cmd_programs(args: argparse.Namespace) -> int:
    """List Cantina bounties/competitions from the live public feed."""
    from .cantina_feed import FeedError, list_programs
    raw_kind = args.programs_kind or "all"
    kind = {"all": "all", "bounty": "bounty", "competition": "competition",
            "bounties": "bounty", "competitions": "competition"}.get(raw_kind, "all")
    try:
        programs = list_programs(kind, live_only=not args.all, query=args.query or "")
    except FeedError as exc:
        print(f"cantina feed error: {exc}", file=sys.stderr)
        return 2
    payload = {"kind": kind, "count": len(programs),
               "programs": [p.as_dict() for p in programs]}
    if args.json:
        return _print(payload, as_json=True)
    if not programs:
        print("no Cantina programs matched")
        return 0
    print(f"{len(programs)} Cantina {kind} program(s):")
    for program in programs:
        reward = f"{program.reward_pot} {program.currency}".strip()
        stale = "  [cached]" if program.cached else ""
        print(f"  {program.name:<38} {program.kind:<8} {program.status:<10} "
              f"{reward:>16}  assets={program.asset_count:<3} {program.url}{stale}")
    return 0


# ---------------------------------------------------------------- analyze
def _analyse(project: str, *, program: str = "", engines: list[str] | None = None):
    from .analyzer import analyze_project
    from .engines.runner import run_engines, summarise
    analysis = analyze_project(project)
    findings = run_engines(analysis, engines or ["all"], program=program)
    return analysis, findings, summarise(findings)


def _prove_findings(args: argparse.Namespace, findings: list, state: Path) -> None:
    """Run the Foundry proof engine over every proofable finding in place."""
    from .exploit.proof import PROOFABLE_RULES, proof_for_finding
    for finding in findings:
        if finding.rule not in PROOFABLE_RULES:
            continue
        proof = proof_for_finding(
            finding, args.project,
            offline=bool(getattr(args, "offline", False)),
            artifacts_dir=state / "proofs" / finding.finding_id)
        finding.status = proof.status
        finding.evidence = dict(finding.evidence or {},
                                foundry_proof={"class_id": proof.class_id,
                                               "confirmed": proof.confirmed,
                                               "returncode": proof.returncode,
                                               "forge": proof.forge, "solc": proof.solc,
                                               "reason": proof.reason,
                                               "artifacts": proof.details.get("artifacts", "")})


def _cmd_analyze(args: argparse.Namespace) -> int:
    analysis, findings, summary = _analyse(args.project, program=args.program or "",
                                           engines=(args.engines or "all").split(","))
    state = _state_dir(args)
    if getattr(args, "prove", False):
        _prove_findings(args, findings, state)
        from .engines.runner import summarise as _summarise
        summary = _summarise(findings)
    state.mkdir(parents=True, exist_ok=True)
    (state / "last_analysis.json").write_text(json.dumps(
        {"project": str(Path(args.project).resolve()),
         "summary": summary, "findings": [f.as_dict() for f in findings]},
        indent=2, sort_keys=True, default=str), encoding="utf-8")
    store = state / "findings"
    store.mkdir(parents=True, exist_ok=True)
    for finding in findings:
        (store / f"{finding.finding_id}.json").write_text(
            json.dumps(finding.as_dict(), indent=2, sort_keys=True, default=str),
            encoding="utf-8")
    data = {"project": args.project, "analysis": analysis.summary(),
            "summary": summary, "findings": [f.as_dict() for f in findings]}
    if args.json:
        return _print(data, as_json=True)
    print(f"project: {args.project} | files: {len(analysis.units)} | "
          f"contracts: {len(analysis.contracts)} | findings: {summary['total']}")
    for finding in findings:
        print(f"  {finding.finding_id}  {finding.severity.upper():<8} {finding.status:<13} "
              f"{finding.engine:<10} {finding.rule:<28} {finding.file}:{finding.line}")
    print("by severity: " + ", ".join(f"{k}={v}" for k, v in summary["by_severity"].items()))
    print("by status:   " + ", ".join(f"{k}={v}" for k, v in summary["by_status"].items()))
    return 0


def _load_finding(args: argparse.Namespace, finding_id: str) -> dict[str, Any] | None:
    state = _state_dir(args)
    stored = state / "findings" / f"{finding_id}.json"
    if stored.is_file():
        return json.loads(stored.read_text(encoding="utf-8"))
    project = getattr(args, "project", "") or ""
    if project:
        _analysis, findings, _summary = _analyse(project)
        for finding in findings:
            if finding.finding_id == finding_id:
                return finding.as_dict()
    last = state / "last_analysis.json"
    if last.is_file():
        for finding in json.loads(last.read_text(encoding="utf-8")).get("findings", []):
            if finding.get("finding_id") == finding_id:
                return finding
    return None


# ---------------------------------------------------------------- verify
def _persist_finding(args: argparse.Namespace, finding_id: str, finding: dict[str, Any]) -> None:
    store = _state_dir(args) / "findings"
    store.mkdir(parents=True, exist_ok=True)
    (store / f"{finding_id}.json").write_text(
        json.dumps(finding, indent=2, sort_keys=True, default=str), encoding="utf-8")


def _cmd_verify(args: argparse.Namespace) -> int:
    finding = _load_finding(args, args.finding_id)
    if finding is None:
        print(f"finding {args.finding_id} not found; run 'zeus analyze' first", file=sys.stderr)
        return 2
    from .exploit import fixtures
    from .exploit.simulator import run_fixture
    from .engines.exploitability import classify
    class_id = classify(finding)
    result: dict[str, Any] = {"finding_id": args.finding_id, "class_id": class_id,
                              "previous_status": finding.get("status")}
    # A finding from a real project can only be confirmed by executing a PoC
    # against that project, never by the regression-fixture harness. The
    # fixture harness is for the shipped fixture findings only.
    is_fixture_finding = str(finding.get("file") or "").startswith("fixture:")
    use_foundry = bool(getattr(args, "foundry", False)) or (
        bool(args.project) and not is_fixture_finding)
    if use_foundry and args.project:
        from .exploit.proof import proof_for_finding
        proof = proof_for_finding(
            finding, args.project,
            offline=bool(getattr(args, "offline", False)),
            artifacts_dir=_state_dir(args) / "proofs" / args.finding_id)
        result.update({"verification": "forge", "proof": proof.as_dict(),
                       "confirmed": proof.confirmed, "status": proof.status,
                       "reason": proof.reason})
        finding["status"] = proof.status
        finding["evidence"] = dict(finding.get("evidence") or {},
                                   foundry_proof={"class_id": proof.class_id,
                                                  "confirmed": proof.confirmed,
                                                  "returncode": proof.returncode,
                                                  "forge": proof.forge, "solc": proof.solc,
                                                  "reason": proof.reason,
                                                  "artifacts": proof.details.get("artifacts", "")})
        _persist_finding(args, args.finding_id, finding)
        return _print(result, as_json=args.json,
                      text=f"{args.finding_id}: {result['status']} ({result['reason']})")
    fx = fixtures.get_fixture(class_id)
    if fx is None:
        result.update({"status": finding.get("status", "INCONCLUSIVE"),
                       "confirmed": False,
                       "reason": f"no PoC harness for class {class_id!r}: status cannot become CONFIRMED; "
                                 "pass --project <dir> to run a Foundry proof"})
    else:
        run = run_fixture(class_id)
        passed = bool(run["passed"])
        result.update({"poc_passed": passed, "confirmed": passed,
                       "verification": "fixture",
                       "status": "CONFIRMED" if passed else "INCONCLUSIVE",
                       "vulnerable_gain": run["vulnerable"].measures.get("attacker_gain", 0),
                       "safe_gain": run["safe"].measures.get("attacker_gain", 0),
                       "reason": ("PoC reproduced the exploit on the vulnerable fixture and failed "
                                  "on the safe fixture") if passed else
                                 "PoC did not reproduce: finding stays INCONCLUSIVE"})
        finding["status"] = result["status"]
        finding["evidence"] = dict(finding.get("evidence") or {},
                                   poc={"class_id": class_id, "passed": passed,
                                        "vulnerable_gain": result["vulnerable_gain"],
                                        "safe_gain": result["safe_gain"]})
        _persist_finding(args, args.finding_id, finding)
    return _print(result, as_json=args.json,
                  text=f"{args.finding_id}: {result['status']} ({result['reason']})")


# ---------------------------------------------------------------- exploit
def _fake_adapter(plan: dict[str, Any]):
    from .exploit.adapter import fake_adapter_for_plan
    return fake_adapter_for_plan(plan)


def _runner_for(args: argparse.Namespace, *, live: bool = False):
    from .exploit.evidence import EvidenceStore
    from .exploit.killswitch import KillSwitch
    from .exploit.ledger import Ledger
    from .exploit.runner import ExploitRunner
    state = _state_dir(args).resolve()
    policy = _load_policy(args)
    if not live:
        # local stages never broadcast: no policy file is needed and the state
        # directory is the single root for evidence, ledger and kill switch
        runner = ExploitRunner(base_dir=state, evidence=EvidenceStore(state / "evidence"),
                               kill_switch=KillSwitch(state / "EXPLOIT_HALT"),
                               ledger=Ledger(state / "exploit_ledger.jsonl"))
        return runner, policy
    if policy is None and live:
        return None, None
    runner = ExploitRunner.from_policy(policy, base_dir=state)
    if getattr(args, "fake", False):
        runner.adapter = None  # resolved per plan
    return runner, policy


def _cmd_exploit(args: argparse.Namespace) -> int:
    action = args.exploit_action
    state = _state_dir(args).resolve()
    if action == "ledger":
        from .exploit.ledger import Ledger
        path = state / "exploit_ledger.jsonl"
        ledger = Ledger(path)
        data = {"path": str(path), "entries": ledger.entries(), "state": ledger.state()}
        if args.json:
            return _print(data, as_json=True)
        print(f"ledger: {path} ({len(data['entries'])} entries)")
        res = data["state"]["reserved_total_usd"]
        print(f"reserved exposure: {res:.2f} USD")
        for eid, items in data["state"]["attempts"].items():
            for item in items:
                print(f"  {eid[:14]}… attempt {item.get('attempt')} {item.get('status')} "
                      f"stage {item.get('stage')}")
        return 0
    if action in ("pause", "resume", "halt"):
        from .exploit.killswitch import KillSwitch
        kill = KillSwitch(state / "EXPLOIT_HALT")
        if action == "halt":
            path = kill.raise_switch(args.note or "operator halt from CLI")
            return _print({"halted": True, "signal": str(path)}, as_json=args.json,
                          text=f"exploit execution HALTED: kill switch written to {path}")
        if action == "pause":
            flag = state / "EXPLOIT_PAUSED"
            flag.parent.mkdir(parents=True, exist_ok=True)
            flag.write_text(args.note or "paused from CLI", encoding="utf-8")
            return _print({"paused": True, "flag": str(flag)}, as_json=args.json,
                          text=f"paused: {flag}")
        flag = state / "EXPLOIT_PAUSED"
        existed = flag.exists()
        if flag.exists():
            flag.unlink()
        return _print({"paused": False, "was_paused": existed}, as_json=args.json,
                      text="resumed" if existed else "not paused")
    if action == "plan":
        finding = _load_finding(args, args.finding)
        if finding is None:
            print(f"finding {args.finding} not found; run 'zeus analyze' or 'zeus verify'",
                  file=sys.stderr)
            return 2
        from .exploit.planner import build_plan, save_plan
        plan = build_plan(finding, program=args.program or "", asset=args.asset or "",
                          chain=args.chain or "local", chain_id=args.chain_id,
                          block=args.block, authority_level=args.level or "E1",
                          class_id=args.class_id or None, code_hash=args.code_hash or "",
                          asset_price_usd=args.price or 1.0)
        out = args.out or str(state / "plans" / f"{plan['exploit_id']}.json")
        save_plan(plan, out)
        plan["plan_file"] = out
        return _print(plan, as_json=args.json,
                      text=f"plan {plan['exploit_id']}: class={plan['exploit_class']} "
                           f"status={plan['status']} feasible={plan['feasible']} -> {out}")
    if action == "build":
        from .exploit.builder import build_transactions, save_built
        from .exploit.planner import load_plan
        plan = load_plan(args.plan)
        built = build_transactions(plan, asset_address=args.asset or "")
        if args.out:
            save_built(built, args.out)
        return _print(built, as_json=args.json,
                      text=f"built {len(built['transactions'])} transaction(s) for "
                           f"{plan.get('exploit_id')}" + (f" -> {args.out}" if args.out else ""))
    if action == "simulate":
        from .exploit.simulator import simulate_fixture, simulate_plan
        from .exploit.planner import load_plan
        if args.plan:
            plan = load_plan(args.plan)
            result = simulate_plan(plan, parameters=plan.get("parameters"))
            payload = result.as_dict()
        elif args.class_id:
            result = simulate_fixture(args.class_id, args.variant or "vulnerable")
            payload = result.as_dict()
        else:
            print("exploit simulate needs --plan or --class", file=sys.stderr)
            return 2
        return _print(payload, as_json=args.json,
                      text=f"simulate: {'PASS' if result.ok else 'FAIL'} ({result.status}) "
                           f"measures={result.measures} gas={result.gas_used} "
                           f"error={result.error or 'none'}")
    if action == "run":
        from .exploit.planner import load_plan
        plan = load_plan(args.plan)
        level = args.level or plan.get("authority_level", "E1")
        if level in ("E0", "E1"):
            runner, _policy = _runner_for(args, live=False)
            result = runner.run_local(plan, finding=_load_finding(args, plan.get("finding_id", "")),
                                      level=level)
        else:
            runner, policy = _runner_for(args, live=True)
            if runner is None:
                print("exploit mode is disabled: no enabled policy file was found "
                      "(set --policy or config/exploit.policy.yaml)", file=sys.stderr)
                return 2
            if args.fake:
                adapter = _fake_adapter(plan)
                runner.adapter = adapter
                if str(plan.get("code_hash", "n/a")) == "n/a":
                    plan["code_hash"] = adapter.code_hash(str(plan.get("asset", "")))
            policy.base_dir = str(state)
            policy.ledger = str(state / "exploit_ledger.jsonl")
            policy.evidence_dir = str(state / "evidence")
            policy.kill_switch = str(state / "EXPLOIT_HALT")
            from .exploit.evidence import EvidenceStore
            from .exploit.killswitch import KillSwitch
            from .exploit.ledger import Ledger
            runner = type(runner)(policy=policy, ledger=Ledger(policy.ledger),
                                  evidence=EvidenceStore(policy.evidence_dir),
                                  kill_switch=KillSwitch(policy.kill_switch),
                                  adapter=runner.adapter, base_dir=state,
                                  profile=runner.profile, store=runner.store)
            result = runner.run_live(plan, level=level,
                                     finding=_load_finding(args, plan.get("finding_id", "")),
                                     simulate_only=args.simulate_only,
                                     exposure_usd=args.exposure,
                                     advance_blocks=args.advance_blocks)
        payload = result.as_dict()
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2, sort_keys=True, default=str),
                                      encoding="utf-8")
        return _print(payload, as_json=args.json,
                      text=f"run {result.exploit_id}: {result.status} (stage {result.stage}, "
                           f"level {result.level})" + (
                          f" notes: {'; '.join(result.reasons)}" if result.reasons else ""))
    if action == "verify":
        from .exploit.evidence import EvidenceStore
        from .exploit.ledger import Ledger
        from .exploit.verifier import verify_attempt
        policy = _load_policy(args)
        adapter = None
        if args.fake:
            adapter = _fake_adapter_for_exploit(state, args.exploit_id)
        if adapter is None:
            from .exploit.adapter import LiveRpcAdapter
            adapter = LiveRpcAdapter.from_env()
        if adapter is None:
            print("exploit verify needs a chain adapter (--fake or ZEUS_RPC_URL)", file=sys.stderr)
            return 2
        depth = args.depth or (policy.confirmation_depth if policy else 2)
        result = verify_attempt(args.exploit_id, args.attempt or 1, adapter=adapter,
                                ledger=Ledger(state / "exploit_ledger.jsonl"),
                                evidence=EvidenceStore(state / "evidence" / "exploits"),
                                required_depth=depth)
        return _print(result, as_json=args.json,
                      text=f"{args.exploit_id}: verified={result['verified']}")
    if action == "replay":
        from .exploit.evidence import EvidenceStore
        from .exploit.ledger import Ledger
        from .exploit.planner import load_plan
        from .exploit.replay import replay_from_evidence, replay_plan
        if args.plan and not args.exploit_id:
            plan = load_plan(args.plan)
            replay = replay_plan(plan)
            result = replay["result"]
            payload = {"exploit_id": replay["exploit_id"],
                       "exploit_id_matches": replay["exploit_id_matches"],
                       "result": result.as_dict()}
            return _print(payload, as_json=args.json,
                          text=f"replay {payload['exploit_id']}: "
                               f"{'deterministic' if replay['exploit_id_matches'] else 'id mismatch'} "
                               f"ok={result.ok} measures={result.measures}")
        if not args.exploit_id:
            print("exploit replay needs <exploit-id> or --plan", file=sys.stderr)
            return 2
        evidence = EvidenceStore(state / "evidence")
        replay = replay_from_evidence(args.exploit_id, evidence=evidence,
                                      ledger=Ledger(state / "exploit_ledger.jsonl"),
                                      attempt=args.attempt)
        return _print(replay, as_json=args.json,
                      text=f"replay {args.exploit_id}: deterministic={replay['deterministic']} "
                           f"manifest_ok={replay['manifest_ok']} "
                           f"ledger={replay['ledger_status'] or 'n/a'} "
                           f"measures={replay['measures']}")
    print("unknown exploit action", file=sys.stderr)
    return 2


def _fake_adapter_for_exploit(state: Path, exploit_id: str):
    """Rebuild the fake chain state for verification from the evidence bundle."""
    from .exploit.adapter import FakeChainAdapter
    directory = state / "evidence" / exploit_id
    attempts = sorted(directory.glob("attempt-*")) if directory.is_dir() else []
    if not attempts:
        return None
    trace = json.loads((attempts[-1] / "trace.json").read_text(encoding="utf-8")) \
        if (attempts[-1] / "trace.json").is_file() else {}
    adapter = FakeChainAdapter()
    return adapter


# ---------------------------------------------------------------- report
def _cmd_report(args: argparse.Namespace) -> int:
    from .exploit.planner import load_plan
    from .exploit.report import build_report
    finding = _load_finding(args, args.finding_id)
    if finding is None:
        print(f"finding {args.finding_id} not found; run 'zeus analyze' first", file=sys.stderr)
        return 2
    plan = load_plan(args.plan) if args.plan else None
    run = json.loads(Path(args.run).read_text(encoding="utf-8")) if args.run else None
    text = build_report(finding, plan=plan, run=run, with_exploit=args.with_exploit,
                        out_path=args.out)
    if args.json:
        return _print({"finding_id": args.finding_id, "report": text,
                       "out": args.out or ""}, as_json=True)
    print(text if not args.out else f"report written to {args.out}")
    return 0


# ---------------------------------------------------------------- parser
def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--state-dir", default="", help="state directory (default .zeus)")
    parser.add_argument("--policy", default="", help="exploit policy file")
    parser.add_argument("--json", action="store_true", help="machine-readable output")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="zeus", description="ZEUS Cantina security research CLI")
    sub = parser.add_subparsers(dest="command")

    program = sub.add_parser("program", help="inspect and revalidate bug-bounty programs")
    program.add_argument("program_action", choices=("inspect", "register", "fetch", "revalidate"))
    program.add_argument("program")
    program.add_argument("--name", default="")
    program.add_argument("--description", default="")
    program.add_argument("--classification", default="")
    program.add_argument("--scope-json", default="")
    program.add_argument("--address", default="")
    program.add_argument("--chain-ids", default="1")
    program.add_argument("--testing-restrictions", default="")
    program.add_argument("--known-issues", default="")
    program.add_argument("--exclusions", default="")
    program.add_argument("--status", default="")
    program.add_argument("--fingerprint", action="append", default=[])
    program.add_argument("--live-testing-allowed", default=None)
    program.add_argument("--mainnet-poc-policy", default=None)
    program.add_argument("--user-funds-restriction", default=None)
    program.add_argument("--url", default="")
    program.add_argument("--snapshot", default="")
    _add_common(program)

    analyze = sub.add_parser("analyze", help="analyse a project with the audit engines")
    analyze.add_argument("project")
    analyze.add_argument("--program", default="")
    analyze.add_argument("--engines", default="all")
    analyze.add_argument("--prove", action="store_true",
                         help="run Foundry PoC proof for every proofable finding")
    analyze.add_argument("--offline", action="store_true",
                         help="pass --offline to forge dependency resolution")
    _add_common(analyze)

    verify = sub.add_parser("verify", help="verify a finding with its reproducible PoC")
    verify.add_argument("finding_id")
    verify.add_argument("--project", default="")
    verify.add_argument("--program", default="")
    verify.add_argument("--foundry", action="store_true",
                        help="execute the proof with Foundry (forge) against --project")
    verify.add_argument("--offline", action="store_true",
                        help="pass --offline to forge dependency resolution")
    _add_common(verify)

    programs = sub.add_parser("programs", help="list live Cantina bounties and competitions")
    programs.add_argument("--all", action="store_true", help="include completed/judging programs")
    programs.add_argument("--query", default="", help="filter by name, company or repo")
    programs.add_argument("--live", action="store_true", help="live programs only (default)")
    programs.add_argument("programs_kind", nargs="?", default="all",
                          choices=("all", "bounty", "competition", "bounties", "competitions"))
    _add_common(programs)

    exploit = sub.add_parser("exploit", help="plan, simulate, execute and replay exploits")
    exploit.add_argument("exploit_action",
                         choices=("plan", "build", "simulate", "run", "verify", "replay",
                                  "ledger", "pause", "resume", "halt"))
    exploit.add_argument("target", nargs="?", default="")
    exploit.add_argument("--finding", default="")
    exploit.add_argument("--project", default="")
    exploit.add_argument("--plan", default="")
    exploit.add_argument("--out", default="")
    exploit.add_argument("--program", default="")
    exploit.add_argument("--asset", default="")
    exploit.add_argument("--chain", default="local")
    exploit.add_argument("--chain-id", type=int, default=31337)
    exploit.add_argument("--block", type=int, default=1)
    exploit.add_argument("--code-hash", default="")
    exploit.add_argument("--class", dest="class_id", default="")
    exploit.add_argument("--variant", default="vulnerable")
    exploit.add_argument("--level", default="E1")
    exploit.add_argument("--price", type=float, default=1.0)
    exploit.add_argument("--exposure", type=float, default=None)
    exploit.add_argument("--simulate-only", action="store_true")
    exploit.add_argument("--fake", action="store_true",
                         help="use the deterministic fake chain adapter (test double)")
    exploit.add_argument("--advance-blocks", type=int, default=0)
    exploit.add_argument("--attempt", type=int, default=0)
    exploit.add_argument("--depth", type=int, default=0)
    exploit.add_argument("--note", default="")
    exploit.add_argument("exploit_id", nargs="?", default="")
    _add_common(exploit)

    report = sub.add_parser("report", help="build a finding report")
    report.add_argument("report_action", choices=("build",))
    report.add_argument("finding_id")
    report.add_argument("--project", default="")
    report.add_argument("--plan", default="")
    report.add_argument("--run", default="")
    report.add_argument("--with-exploit", action="store_true")
    report.add_argument("--out", default="")
    _add_common(report)
    return parser


def dispatch_argv(argv: list[str]) -> bool:
    """True when argv starts with one of this CLI's command groups."""
    return bool(argv) and argv[0] in COMMANDS


def main(argv: list[str]) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    # the positional slots differ per action: normalise into one namespace
    if args.command == "exploit":
        action = args.exploit_action
        if action in ("verify", "replay"):
            # first positional is target or exploit id
            if args.target and not args.exploit_id:
                args.exploit_id = args.target
        elif action == "run":
            if args.target and not args.plan:
                args.plan = args.target
        elif action == "simulate":
            if args.target and not args.plan and not args.class_id:
                if args.target.endswith(".json"):
                    args.plan = args.target
                else:
                    args.class_id = args.target
    handlers = {"program": _cmd_program, "programs": _cmd_programs, "analyze": _cmd_analyze,
                "verify": _cmd_verify, "exploit": _cmd_exploit, "report": _cmd_report}
    try:
        return handlers[args.command](args)
    except BrokenPipeError:
        return 0
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
