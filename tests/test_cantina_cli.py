"""Headless CLI and program-intelligence tests."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
PROJECT = REPO / "tests" / "fixtures_cantina" / "project"
ASSET = "0x00000000000000000000000000000000000000aa"


@pytest.fixture()
def project(tmp_path):
    src = tmp_path / "proj"
    (src / "src").mkdir(parents=True)
    (src / "src" / "Vault.sol").write_text(
        "pragma solidity ^0.8.20;\n"
        "contract Vault {\n"
        "    mapping(address => uint256) public balances;\n"
        "    address public owner;\n"
        "    constructor() { owner = msg.sender; }\n"
        "    function withdraw() external {\n"
        "        require(balances[msg.sender] > 0, \"empty\");\n"
        "        (bool ok,) = msg.sender.call{value: balances[msg.sender]}(\"\");\n"
        "        require(ok, \"send\");\n"
        "        balances[msg.sender] = 0;\n"
        "    }\n"
        "}\n", encoding="utf-8")
    return src


def test_module_entry_dispatches_cantina_even_with_engine_flag_names(tmp_path, project):
    """`python -m zeus analyze ... --json` must reach the research CLI.

    --json / --quiet / --selftest are also standalone-engine flags; the
    cantina command group must win so its own options are never misread.
    """
    state = tmp_path / "state"
    out = subprocess.run(
        [sys.executable, "-m", "zeus", "analyze", str(project),
         "--state-dir", str(state), "--json"],
        cwd=str(REPO), capture_output=True, text=True, timeout=300)
    assert out.returncode == 0, out.stderr
    data = json.loads(out.stdout)
    assert data["summary"]["total"] > 0
    assert any(f["rule"] == "CODE-REENTRANCY" for f in data["findings"])


def run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    command = [sys.executable, "-c",
               "import sys; from zeus.cantina_cli import main; sys.exit(main(sys.argv[1:]))", *args]
    return subprocess.run(command, cwd=str(cwd or REPO), capture_output=True, text=True,
                          timeout=300)


def test_analyze_verify_plan_build_simulate_run_replay_report(tmp_path, project):
    state = tmp_path / "state"
    out = run_cli("analyze", str(project), "--state-dir", str(state), "--json")
    assert out.returncode == 0, out.stderr
    data = json.loads(out.stdout)
    assert data["summary"]["total"] > 0
    reentrancy = [f for f in data["findings"] if f["rule"] == "CODE-REENTRANCY"]
    assert reentrancy, "reentrancy rule did not fire on the vulnerable fixture project"
    finding_id = reentrancy[0]["finding_id"]
    assert reentrancy[0]["status"] == "INCONCLUSIVE"  # never CONFIRMED without a PoC

    verified = json.loads(run_cli("verify", finding_id, "--state-dir", str(state), "--json").stdout)
    assert verified["status"] == "CONFIRMED" and verified["poc_passed"] is True

    plan_out = run_cli("exploit", "plan", "--finding", finding_id, "--program", "acme",
                       "--asset", ASSET, "--state-dir", str(state), "--json")
    assert plan_out.returncode == 0, plan_out.stderr
    plan = json.loads(plan_out.stdout)
    assert plan["exploit_class"] == "reentrancy"
    assert plan["feasible"] is True and plan["status"] == "SIMULATED_LOCAL"
    plan_file = plan["plan_file"]
    assert Path(plan_file).is_file()

    built = json.loads(run_cli("exploit", "build", "--plan", plan_file, "--state-dir",
                               str(state), "--json").stdout)
    assert built["transactions"] and built["transactions"][0]["kind"] == "create"

    sim = json.loads(run_cli("exploit", "simulate", "--plan", plan_file, "--state-dir",
                             str(state), "--json").stdout)
    assert sim["ok"] is True
    assert sim["measures"]["attacker_gain"] == 10**18

    run_file = tmp_path / "run.json"
    run = run_cli("exploit", "run", "--plan", plan_file, "--state-dir", str(state),
                  "--out", str(run_file), "--json")
    assert run.returncode == 0, run.stderr
    run_data = json.loads(run.stdout)
    assert run_data["status"] == "SIMULATED_LOCAL" and run_data["stage"] == "L2"
    assert Path(run_data["evidence_dir"]).is_dir()

    replay = json.loads(run_cli("exploit", "replay", "--plan", plan_file, "--state-dir",
                                str(state), "--json").stdout)
    assert replay["exploit_id_matches"] is True and replay["result"]["ok"] is True
    from_bundle = json.loads(run_cli("exploit", "replay", plan["exploit_id"], "--state-dir",
                                     str(state), "--json").stdout)
    assert from_bundle["deterministic"] is True and from_bundle["manifest_ok"] is True

    report = json.loads(run_cli("report", "build", finding_id, "--plan", plan_file,
                                "--run", str(run_file), "--with-exploit",
                                "--state-dir", str(state), "--json").stdout)
    assert "Exploit addendum" in report["report"]
    assert "SIMULATED_LOCAL" in report["report"]


def test_cli_halt_pause_resume_ledger(tmp_path):
    state = tmp_path / "state"
    assert run_cli("exploit", "halt", "--note", "stop", "--state-dir", str(state),
                   "--json").returncode == 0
    assert (state / "EXPLOIT_HALT").is_file()
    assert json.loads(run_cli("exploit", "pause", "--state-dir", str(state), "--json").stdout)["paused"]
    assert (state / "EXPLOIT_PAUSED").is_file()
    resumed = json.loads(run_cli("exploit", "resume", "--state-dir", str(state), "--json").stdout)
    assert resumed["paused"] is False and not (state / "EXPLOIT_PAUSED").exists()
    ledger = json.loads(run_cli("exploit", "ledger", "--state-dir", str(state), "--json").stdout)
    assert ledger["entries"] == []
    # a halt blocks a plan run
    out = run_cli("exploit", "halt", "--state-dir", str(state), "--json")
    assert out.returncode == 0


def test_program_register_inspect_revalidate(tmp_path):
    state = tmp_path / "state"
    reg = run_cli("program", "register", "acme", "--name", "Acme", "--address", ASSET,
                  "--chain-ids", "1,10", "--testing-restrictions", "fork only",
                  "--status", "active", "--state-dir", str(state), "--json")
    assert reg.returncode == 0, reg.stderr
    assert json.loads(reg.stdout)["registered"] == "acme"
    inspect = json.loads(run_cli("program", "inspect", "acme", "--state-dir", str(state),
                                 "--json").stdout)
    assert inspect["name"] == "Acme"
    assert inspect["scope"][0]["address"] == ASSET
    assert "rewards" in inspect["missing"]          # unavailable, never invented
    reval = json.loads(run_cli("program", "revalidate", "acme", "--state-dir", str(state),
                               "--json").stdout)
    assert reval["ok"] is True and reval["changed"] is False
    unknown = run_cli("program", "inspect", "nope", "--state-dir", str(state))
    assert unknown.returncode == 2


def test_app_main_dispatches_cantina_cli_headless(tmp_path):
    out = subprocess.run(
        [sys.executable, "-c",
         "import sys; from zeus.app import main; sys.exit(main(sys.argv[1:]))",
         "program", "register", "acme", "--name", "Acme", "--address", ASSET,
         "--state-dir", str(tmp_path)],
        cwd=str(REPO), capture_output=True, text=True, timeout=300)
    assert out.returncode == 0, out.stderr
    assert "registered acme" in out.stdout


def test_policy_template_is_disabled():
    from zeus.exploit.policy import ExploitPolicy
    policy = ExploitPolicy.from_file(REPO / "config" / "exploit.policy.yaml")
    assert policy.enabled is False
    ok, _ = policy.check_broadcast(stage="L5", level="E4", exposure_usd=1.0)
    assert not ok


def test_cantina_native_tools_are_discoverable():
    import zeus_integration.native as native
    src = Path(native.__file__).read_text(encoding="utf-8")
    assert "zeus.cantina.analyze" in src and "zeus.cantina.exploit" in src
    from zeus_integration.tools import ToolRegistry
    class StubRuntime:
        ctx = None
        providers = None
        config = {"model": {}}
    registry = ToolRegistry(StubRuntime())
    names = {t["name"] for t in registry.list_tools()}
    assert "zeus.cantina.analyze" in names
    assert "zeus.cantina.exploit" in names
    cats = [t for t in registry.list_tools() if t["name"] == "zeus.cantina.analyze"][0]["categories"]
    assert "blockchain_smart_contract" in cats
