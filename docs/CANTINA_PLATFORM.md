# ZEUS Cantina Security Research Platform

Implements `ZEUS_DIRECTIVE_REV2` inside ZEUS. Every module listed here is
imported by the CLI surface, exercised by `tests/test_cantina_*.py` and runs
headless without a display.

## Capability status (directive: never claim support until integration tested)

| Capability | Status | Code | Evidence |
|---|---|---|---|
| Program intelligence, per-program profiles, revalidation | TESTED | `zeus/intel.py` | `intel.py` API + CLI `zeus program ...` |
| Scope revalidation before assessment / live action | TESTED | `zeus/intel.py`, `zeus/exploit/preconditions.py` | precondition 2 |
| Source analysis (Solidity parser, call graph, data flow) | TESTED | `zeus/srcparse/solidity.py`, `zeus/analyzer.py` | `tests/test_cantina_cli.py` |
| Rule store (35 built-in rules, user rules dir) | TESTED | `zeus/rules/store.py`, `config/rules/*.yaml` | engine tests |
| Technical stack and feature detection | TESTED | `zeus/detect.py` | imported by engine/planner tests |
| Engine 1 code | TESTED | `zeus/engines/code.py` | `test_cantina_cli.py` |
| Engine 2 protocol | TESTED | `zeus/engines/protocol.py` | `test_cantina_cli.py` |
| Engine 3 crypto | TESTED | `zeus/engines/crypto.py` | `test_cantina_cli.py` |
| Engine 4 defi | TESTED | `zeus/engines/defi.py` | `test_cantina_cli.py` |
| Engine 5 wallet | TESTED | `zeus/engines/wallet.py` | `test_cantina_platform.py` |
| Engine 6 crosschain | TESTED | `zeus/engines/crosschain.py` | engine import/run |
| Engine 7 appinfra | TESTED | `zeus/engines/appinfra.py` | engine import/run |
| Engine 8 exploitability | TESTED | `zeus/engines/exploitability.py` | planner tests |
| Finding statuses + PoC gating (CONFIRMED needs PoC) | TESTED | `zeus/engines/base.py`, `zeus/cantina_cli.py::verify` | `test_cantina_cli.py` |
| Exploit class catalogue (30 classes, 11 regression fixtures) | TESTED | `zeus/exploit/catalogue.py`, `fixtures.py` | `test_fixture_vulnerable_passes_safe_does_not` |
| Bounded in-memory EVM + regression fixtures | TESTED | `zeus/exploit/evm.py`, `simulator.py` | 11 vulnerable/safe pairs pass |
| Attack planner, exploit id, profitability model | TESTED | `zeus/exploit/planner.py`, `accountant.py` | `test_plan_schema_has_required_fields` |
| Transaction builder (selectors, calldata) | TESTED | `zeus/exploit/builder.py` | `test_local_ladder_reproduces_and_seals_evidence` |
| Devil's advocate review pass | TESTED | `zeus/exploit/review.py` | run recorded in evidence bundle |
| Preconditions (all 11) | TESTED | `zeus/exploit/preconditions.py` | `test_local_runner_refuses_non_confirmed_finding` |
| Policy enforcement (unknown keys, caps, levels, dry run) | TESTED | `zeus/exploit/policy.py`, `config/exploit.policy.yaml` | `test_policy_*` |
| Kill switch (file + env signal, mid-run) | TESTED | `zeus/exploit/killswitch.py`, `runner.py` | `test_kill_switch_*` |
| Append-only ledger (single-flight, cap, duplicate broadcast, corrections) | TESTED | `zeus/exploit/ledger.py` | `test_ledger_*` |
| Crash recovery (`recover`, pending/unknown reconciliation) | TESTED | `zeus/exploit/runner.py::recover` | `test_crash_recovery_reconciles_pending` |
| Nonce protection (strict sequential cross-process) | TESTED | `zeus/exploit/runner.py::NonceAllocator` | `test_ledger_two_processes_never_share_nonce` |
| Divergence check (live vs simulated pre-state) | TESTED | `zeus/exploit/runner.py::_divergence` | `test_divergence_aborts_live_stage` |
| Guards (chain id, address, code hash) | TESTED | `zeus/exploit/runner.py::_guard` | `test_chain_id_guard_aborts`, `test_code_hash_guard_aborts` |
| Execution ladder L0-L7 | TESTED | `zeus/exploit/runner.py` | local L0-L2, fake-chain L3-L7 |
| Unwind on partial failure / on-chain revert | TESTED | `zeus/exploit/runner.py` | `test_unwind_steps_run_after_onchain_revert` |
| Evidence bundles (sealed manifest, verify) | TESTED | `zeus/exploit/evidence.py` | `test_local_ladder_reproduces_and_seals_evidence` |
| Deterministic replay from bundle | TESTED | `zeus/exploit/replay.py` | `test_replay_is_deterministic` |
| L6 sweep (opt-in) | TESTED | `zeus/exploit/sweeper.py` | `test_sweep_disabled_refuses`, live test |
| L7 verification (confirmation depth) | TESTED | `zeus/exploit/verifier.py` | `test_e4_full_broadcast_executes_verifies_and_sweeps` |
| Report + exploit addendum | TESTED | `zeus/exploit/report.py` | `test_report_addendum_for_each_execution_status` |
| Headless CLI surface (Appendix C) | TESTED | `zeus/cantina_cli.py`, `zeus/app.py` | `test_cantina_cli.py` |
| Live JSON-RPC adapter | INTEGRATED (no live RPC credentials in CI) | `zeus/exploit/adapter.py::LiveRpcAdapter` | fake adapter tests; credential redaction test |
| General Solidity compiler / forge / anvil / slither / z3 | MISSING (not installed on this machine) | — | bounded Python EVM used instead |

## CLI

```
zeus program inspect|register|fetch|revalidate <program>
zeus analyze <project> [--engines all] [--json]
zeus verify <finding-id> [--project <dir>] [--json]
zeus exploit plan|build|simulate|run|verify|replay|ledger|pause|resume|halt
zeus report build <finding-id> [--plan <file>] [--run <file>] [--with-exploit]
```

`--state-dir` places findings, plans, ledger, kill switch, pause flag and
evidence under one directory (default `.zeus`).

## Safety model

* Exploit mode is OFF by default (`config/exploit.policy.yaml` has
  `enabled: false`, `dry_run: true`). Unknown policy keys are rejected.
* Findings are never `CONFIRMED` without a passing reproducible PoC; the PoC
  for each class is the vulnerable/safe fixture pair.
* Authority levels E0–E5 are never raised by ZEUS itself. A live stage requires
  an enabled policy, an operator-granted level, all 11 preconditions, a passing
  devil's advocate review, a clear kill switch, the single-flight reservation
  and the exposure cap.
* Live stages need `ZEUS_RPC_URL` (+ `ZEUS_CHAIN_ID`) and a pre-signed raw
  transaction; credentials are never logged or written to evidence.
* The ledger is append-only JSONL with an exclusive lock; a broadcast is
  refused twice unless explicitly repeated; a pending broadcast is reconciled
  against the chain, never rebroadcast blindly.

## Known limits

* The local simulator is a *bounded* Solidity-subset interpreter, not a
  general EVM; plans are only proven against the shipped regression fixtures.
  Real-EVM production findings must be verified through `zeus verify --project`.
* No live RPC endpoint or signing backend is configured on this machine, so
  live stages are exercised against the deterministic fake chain adapter.
* `fetch_cantina` requires network access; offline it records the fetch error
  and keeps unavailable fields `unavailable` (never invented).

## Foundry proof harness (added)

`zeus/exploit/proof.py` executes a real proof instead of matching a pattern:

* finds the target source file for the finding's contract, copies the project's
  Solidity sources into an isolated temporary Foundry project (the target repo
  is never modified),
* generates a PoC test for the finding class (`CODE-REENTRANCY`,
  `CODE-INIT-UNPROTECTED`, `CODE-TX-ORIGIN`/access control,
  `CODE-SELFDESTRUCT`, `PROTO-UPGRADE-UNPROTECTED`) that deploys the contract
  and attacks it from an unprivileged account,
* compiles with `forge` and the matching installed `solc` (picked from the
  project's pragma across `~/.solc-select` artifacts),
* `CONFIRMED` only when forge compiles and the exploit test passes; compile
  errors, reverts, failed assertions, missing forge/solc all stay
  `INCONCLUSIVE` with the forge output and generated test saved under
  `<state>/proofs/<finding-id>/`.

Commands:

```
zeus analyze <project> --prove          # analyze + Foundry-prove every proofable finding
zeus verify <finding-id> --project <dir>   # proof path is the default for real project findings
```

A finding proven this way is not simulated with the regression fixture in
`zeus exploit plan` (the fixture contract is not the target); the plan carries
the Foundry proof status/artifacts and stays `PLANNED` until target-specific
steps are supplied.

## Live Cantina feed (added)

`zeus/cantina_feed.py` uses the endpoints that respond today:

* `GET https://cantina.xyz/api/v0/bounties` (public bounty programs, 37 live)
* `GET https://cantina.xyz/api/v0/competitions` (audit competitions)

The old `/api/v0/public/competitions` path now returns 404. Records are mapped
to `ProgramProfile` (`source="cantina-feed"`): `assetGroups` -> scope assets
with repository/url and `out_of_scope` flags, per-severity `rewards`, `status`,
`timeframe` deadlines, `kycRequired`, and `instructions` as testing rules.
`program fetch <name>` and `programs [--all] [--query ...]` use this feed.
Successful downloads are cached under `~/.zeus/cantina_feed/`; if the network
is unavailable the cached copy is returned marked `cached=True` (`[cached]` in
the table), never presented as live.

