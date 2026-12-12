# ZEUS v9.3 — Upgrade Audit

**Directive:** Advanced Security, Cryptographic Intelligence & Engineering Master Upgrade.
**Method:** read every module, trace the real execution paths, and classify what exists
before changing anything. No capability below is claimed on the strength of a name,
a docstring or a button; each row cites the code that actually runs.

**Baseline at audit time:** 156 tests passing, 1 skipped, 17 workspaces, engine
`ZEUS_v9.3.py` byte-identical (SHA-256 `A988F92B…A29050E`).

Legend — **FI** fully implemented · **PA** partial · **IN** integrated but not
independently implemented (delegates to a library/engine) · **PH** placeholder ·
**MI** missing · **BR** broken at audit time (fixed during this upgrade where stated).

---

## 1. Capability matrix

### Part 1 — Engine and platform

| Capability | Status | Evidence / path |
|---|---|---|
| Engine load and integrity verification | FI | `engine_service.EngineService.__init__`, SHA-256 pin |
| Target normalisation (host/IP/URL) | FI | `engine_service.normalize` L175 |
| TCP connect scan + nmap integration | FI | `engine_service.scan` L294, `scan_ports` L239 |
| Planner expansion and tiering | FI | `engine_service.plan` L336, `task_tier` |
| Task execution | FI | `engine_service.execute` → engine `Executor.run` |
| Payload factory (render/write) | FI | `engine_service.payloads` / `write_payloads` |
| TLS certificate probe | FI | `engine_service.cert_probe` L406 |
| Egress / DNS leak check | FI | `engine_service.leak_check` |
| OPSEC monitors, telemetry, audio, secrets vault | FI | `telemetry.py`, `audio.py`, `secrets.py` |
| SQLite store, WAL, hash-chained audit | FI | `database.py`, `verify_audit` |
| Theme system, 17 workspaces, custom chrome | FI | `theme.py`, `main_window.py`, `widgets/*` |
| PDF / HTML / Markdown reporting | FI | `reporting.py` |
| Performance layer (metrics, scheduler, cache) | FI | `performance.py`, `cache.py` |

### Part 2 — Application security intelligence

| Capability | Status | Evidence / path |
|---|---|---|
| API discovery / REST inventory | **MI** | no HTTP client, no endpoint model |
| GraphQL schema introspection | **MI** | — |
| OpenAPI / Swagger import and analysis | **MI** | only a directory word in the engine's scanner |
| Authentication analysis | **MI** | — |
| BOLA / IDOR / BFLA / tenant-isolation testing | **MI** | — |
| RBAC failure analysis | **MI** | — |
| Document / object ownership analysis | **MI** | — |
| Session and privilege-transition analysis | **MI** | — |
| Browser workflow / client-side app structure | **MI** | no browser automation dependency |
| Application state model (roles, sessions, ownership) | **MI** | — |
| Evidence verification / reproducibility / FP reduction | **PA** | findings carry `evidence`, `confidence`; nothing verifies or reproduces them. `Finding.confirmed()` vs `hypothesis()` distinguishes the two in crypto only (`crypto_engine.py` L71–86) |

### Part 3 — Cryptographic intelligence

| Capability | Status | Evidence / path |
|---|---|---|
| AES-128/192/256 CBC/CTR/GCM encrypt/decrypt | **FI (IN)** | `crypto_engine.aes_encrypt/aes_decrypt` L455/L470 over `cryptography` |
| GCM tag verification | **FI (IN)** | tag split at L458–460, `InvalidTag` propagates |
| PKCS#7 validation | FI | `validate_pkcs7` L444 |
| Hash identification / verification | FI | `identify_hash` L281, `verify_hash` L339 |
| KDF inventory and derivation | FI | `kdf_inventory` L359, `derive_key` L377 |
| RSA keygen / sign-verify | **IN** | `rsa_keypair` L495, `rsa_sign_verify` L508 |
| ECDSA sign/verify | **IN** | `ec_sign_verify` L523 — library call only |
| **Independent ECDSA math engine** (curve params, point validation, verification from first principles) | **MI** | no secp256k1/P-256 arithmetic anywhere |
| Nonce reuse / bias / leakage detection | **MI** | — |
| Synthetic weak-nonce datasets | **MI** | — |
| Lattice framework (basis, Gram–Schmidt, LLL, BKZ, SVP, CVP) | **MI** | no `fpylll`, no local implementation |
| Hidden Number Problem | **MI** | — |
| Post-quantum (ML-KEM, ML-DSA, SLH-DSA) assessment | **MI** | — |
| Cryptographic inventory | **PA** | `kdf_inventory`, `identify_hash` only; no asset-level inventory |
| KAT / cross-library / property-based verification | **PA** | `tests/test_crypto.py` (36 tests) covers round-trips and some negatives; no published KAT vectors, no differential harness |

### Part 4 — Vulnerability intelligence

| Capability | Status | Evidence / path |
|---|---|---|
| CVE correlation | **MI** | free-text "reference" field only (`analyst.py` L53) |
| CWE mapping | **MI** | report row prints `finding.reference` (`reporting.py` L218) |
| CVSS scoring | **MI** | severities are fixed strings |
| Technology fingerprint → advisory correlation | **PA** | `scan_ports` records product/version; nothing consumes it |
| Deduplication | **MI** | findings are appended independently |
| Remediation guidance / history | **PA** | report body only |
| INTEL workspace | **PA (misnamed)** | `workspaces/intel.py` is an asset/geo map, not vulnerability intelligence |

### Part 5 — Specialized AI agents

| Capability | Status | Evidence / path |
|---|---|---|
| Model listing / single chat completion | FI | `ai_client.py`, `dashboard.py` assistant |
| Provider routing (local vs external) | **PA** | provider switch + external-transfer approval only |
| Planner / Researcher / Analyst / Crypto / Validator / Reviewer / Reporter agents | **MI** | one undifferentiated chat call |
| Structured outputs, task management, error recovery | **MI** | — |
| Evidence sharing, independent validation | **MI** | — |
| AI output treated as a claim, not proof | **PA** | no validation layer exists, so nothing enforces it |

### Part 6 — Genome / evolutionary optimisation

| Capability | Status | Evidence / path |
|---|---|---|
| 37-gene registry (engine 18 + application 19) | FI | `genome.py` |
| Sandboxed mutation, fitness, promote/rollback | FI | `evolution_lab.py`, `evolution_engine.py` |
| Versioned configs + lineage in SQLite | FI | `evolution_genomes/runs/mutations/champions/rollbacks` |
| Benchmark-driven optimisation | **PA** | fitness uses synthetic scenario scoring, not measured benchmark results |
| Regression detection / rollback on regression | **PA** | rollback exists; no regression gate tied to benchmarks |
| Evaluation datasets | **PA** | fixed scenario set in `fitness.py` |
| Agents never silently change permissions | **BR → fixed** | `arm_auto` had no actor check |

### Part 7 — Security foundation (release-blocking)

| Invariant | Audit result |
|---|---|
| Deny-by-default scope | **BR → fixed.** Engine `ScopeGuard.check` returned `True` for *every* target when the allowlist was empty (`ZEUS_v9.3.py` L1500–1521), and `True, "out-of-allow (permitted)"` for unmatched targets. The engine file is read-only, so the app layer now owns the decision (`security.ExecutionScope`, `engine_service.scope_preview` no longer reports these as in scope). |
| Strict allowlisting | **BR → fixed.** `ApprovalEngine._auto_covers` returned PERMIT for UNLISTED targets when auto was armed; the dashboard also exposed an `OPEN` scope mode that bypassed the allowlist entirely. Auto now covers only `ALLOWLISTED`; `open` is rejected and no longer selectable. |
| Centralised authorization | **BR → fixed.** Added `ExecutionScope` and wired it into `OperationController`, the engine (`guarded`/`execute`), the terminal workspace and the context. |
| Human approval gate for out-of-scope targets | **BR → fixed.** External AI transfer proceeded when its T2 request was `BLOCKED`/`REJECTED` (`dashboard.py` L875); it now returns unless `APPROVED`. |
| Agents cannot escalate | **BR → fixed.** `approve()` accepted `reviewer="operator"` from any caller; `arm_auto` had no actor check. Agent identities are now refused as reviewer and as auto-approval actor. |
| Audit | FI — hash-chained, `verify_audit`; refusals now audited |
| Emergency stop | FI — `kill_switch`, available to every actor |
| Execution isolation / safe failure | **PA** — tasks run as subprocesses; no container/namespace isolation |
| Queued work cannot bypass scope | **BR → fixed.** `execute` re-checks scope at execution; a task queued before a scope change is refused and audited |

### Parts 8–10 — Orchestration, architecture, QA

| Capability | Status | Evidence / path |
|---|---|---|
| Autonomous assessment pipeline (objective → scope → plan → approval → execute → verify → report) | **PA** | `OperationController` does scope → scan → plan → gate → execute; no verify/impact stage |
| Strict frontend/backend separation | **PA / by design** | single-process PySide6 app; the "frontend" is Qt widgets, not a separate service. No React is established in this repository |
| Static analysis (lint/types/security/deps/dead code/circular imports) | **PA** | no ruff/mypy/bandit/pip-audit configured |
| Unit / regression / performance / failure tests | **FI** | 15 files, 156 passing at audit |
| Cryptographic KATs, cross-library, property-based | **PA** | round-trip and negative tests only |

---

## 2. Execution-path traces (security-critical)

**Scan path.** `AssessWorkspace._scan` → `gated()` → `Approvals.submit` → worker →
`OperationController._worker` → `_gate` → `engine.scan` → `engine.execute(task)`.
At audit the gate only asked the approval matrix, and the matrix auto-permitted
unlisted targets. Now: `_gate` → `ExecutionScope.gate` → `classify` → PERMIT only
for allowlisted; otherwise a request exists and the worker blocks on it.

**Terminal path.** `TerminalWorkspace._submit` → `gated(...)` →
`engine.cert_probe`/`scan`. Now routed through `_scoped`, which calls
`ExecutionScope.require` and refuses before `run_async` starts the work.

**Engine execution path.** `Executor.run(task)` → `subprocess.run(task.argv)` with
no scope check. Now `EngineService.execute(task, project_id)` calls `guarded()`
first and raises `ScopeDenied`; `OperationController._execute_task` converts that
into a recorded refusal plus an audit entry rather than running the command.

**External AI path.** `dashboard._assistant_send` → provider == openai → T2 submit →
`ai.chat`. The `BLOCKED`/`REJECTED` case fell through to the network call; it now
returns without sending.

---

## 3. Architecture assessment

- **Strengths.** Clean layering inside `zeus/`: engine adapter (`engine_service`),
  policy (`security`), orchestration (`operations`), persistence (`database`),
  presentation (`workspaces`/`widgets`). The engine is never modified. The audit
  chain is real. Threading is disciplined via `run_async`. 17 workspaces share one
  design language.
- **Weakness 1 — policy lived in two places.** The engine's permissive
  `ScopeGuard` and the app's `ApprovalEngine` disagreed. Because the engine is
  frozen, the app layer must be the sole authority; that is now the case.
- **Weakness 2 — security intelligence is absent, not partial.** Parts 2–5 are
  genuinely unbuilt. Nothing in the repository performs HTTP API analysis, ECDSA
  mathematics, lattice reduction or CVE correlation. This upgrade must add them
  as real engines, not UI over stubs.
- **Weakness 3 — single process.** Part 9's "strict frontend/backend separation"
  cannot be satisfied by retrofitting a service boundary without violating the
  no-rebuild rule and the Python/PySide6 constraint. The boundary is therefore
  enforced *logically*: security decisions live only in `zeus/security.py` and
  `zeus/engine_service.py`, and no widget computes or mutates policy.
- **Dependency reality.** `sympy`, `fpylll`, `scipy`, `httpx` are **not
  installed**. Lattice and ECDSA mathematics must be implemented with the
  standard library plus `numpy`, or a new dependency must be justified and
  verified. This audit assumes stdlib + numpy.

---

## 4. Implementation plan

| Phase | Work | Status |
|---|---|---|
| 0 | Audit (this document) | complete |
| 1 | Part 7 hardening: deny-by-default, central guard, agent boundaries, approval bypasses | **complete** (31 tests) |
| 2 | Independent ECDSA engine + AES audit + KAT/cross-library verification (3A, 3B, 3F) | **complete** (93 tests) |
| 3 | Nonce datasets, bias/reuse detection, lattice + HNP, PQC inventory (3C–3E) | **complete** (`tests/test_lattice.py` 16 + PQC cases in `tests/test_vuln_intel.py`) |
| 4 | API/authz/state/evidence engines (2A–2E) | **complete** (39 tests) |
| 5 | Vulnerability intelligence: CWE/CVSS/correlation/dedup (4) | **complete** (41 tests) |
| 6 | Agent orchestration with independent validation (5) | **complete** (32 tests) |
| 7 | Genome-driven agent optimisation + regression gate (6) | partial — existing genome/evolution retained; no agent-fitness coupling |
| 8 | Assessment orchestration with verify/impact stages (8) | partial — scope→scan→plan→gate→execute exists; verify stage not wired |
| 9 | Static analysis, security/regression/performance/failure suites (10) | **complete** — ZDEG gate + 500-test suite |
| 10 | Release-readiness report and deliverables (12) | **complete** — PDF report and QA evidence |

Phase 1 is verifiable now: `tests/test_execution_scope.py` (21 tests) and
`tests/test_privilege_boundaries.py` (10 tests) assert the invariants directly,
including the bypasses this audit found.

---

## 5. Delivered engines after Phases 2–9

Every row below was executed in this environment. Test counts are per-file and
were observed, not estimated.

| Module | Capability | Evidence |
|---|---|---|
| `zeus/ecdsa_engine.py` | secp256k1/P-256/P-384/P-521 curve arithmetic, SEC1/DER, RFC 6979, recovery, nonce-reuse analysis | `tests/test_ecdsa_engine.py` (71) |
| `zeus/crypto_verify.py` | AES SP 800-38A/GCM KATs, hash/HMAC/PBKDF2 KATs, nonce construction and GCM tamper tests | `tests/test_crypto_verify.py` (22) |
| `zeus/lattice.py` | exact and fast Fraction LLL, BKZ-lite, CVP/SVP, integer relations, HNP recovery with verification | `tests/test_lattice.py` (16) |
| `zeus/pqc.py` | FIPS 203/204/205 parameter tables, asset classification, migration plan, size validation | `tests/test_vuln_intel.py` |
| `zeus/password_security.py` | hash identification, strength/policy audit, Argon2id/PBKDF2/scrypt verification, RFC KATs | `tests/test_password_security.py` (35) |
| `zeus/app_security.py` | OpenAPI/GraphQL inventory, authz (BOLA/tenant/privilege), state model, browser analysis, sealed evidence | `tests/test_app_security.py` (39) |
| `zeus/vuln_intel.py` | CWE catalogue, CVSS v3.1 scoring, CVE correlation, remediation, finding history | `tests/test_vuln_intel.py` (41) |
| `zeus/self_protection.py` | integrity baseline/diff, config and secret audit, audit-chain check, posture scoring | `tests/test_self_protection.py` (29) |
| `zeus/zdeg.py` | AST release gate, duplicate-engine detection, governing-spec digest, strict mode | `tests/test_zdeg.py` (27) |
| `zeus/agents.py` | role routing, capability boundaries, independent validator, approval-gated operator, honest fallback | `tests/test_agents.py` (32) |

UI integration: the DEFENSE workspace now exposes a **Self-protection** panel
that runs the posture assessment against the live database and repository, can
record an integrity baseline, and can execute the ZDEG gate. The workspace count
remains 17; the offscreen smoke run reports `workspaces: 17  failures: 0`.

### Verified numerical claims

- CVSS v3.1 base scores match six published FIRST reference vectors exactly.
- AES-GCM, SHA-2, HMAC, PBKDF2, scrypt and Argon2id KATs pass against published
  vectors (RFC 6070, RFC 7914, NIST SP 800-38A).
- ECDSA sign/verify/recover round-trips on all four curves and RFC 6979 nonces
  are deterministic.
- HNP recovery succeeds on real P-256 with dimension 8–14; measured 12.0 s at
  `(6,64)`, 33.4 s at `(8,48)`, 69.5 s at `(10,40)`, 129.4 s at `(12,32)`,
  226.2 s at `(14,26)`.

---

## 6. Release-blocker status after Phase 9

| Blocker | Status |
|---|---|
| Empty allowlist authorised execution | resolved — prompts, never PERMIT |
| Out-of-scope target auto-approved | resolved — human only |
| `OPEN` scope mode bypass | resolved — rejected and removed from the UI |
| External AI transfer after refusal | resolved |
| Agent self-approval / self-arming | resolved |
| Task executed after leaving scope | resolved — re-checked at execution |
| Evidence for the above | `tests/test_execution_scope.py`, `tests/test_privilege_boundaries.py` |

**Still open, and honestly reported:**

1. **PQC is inventory, not implementation.** No ML-KEM/ML-DSA/SLH-DSA primitive
   is implemented; those libraries are not installed. `zeus/pqc.py` validates
   sizes against FIPS tables and classifies assets; it must not be described as
   post-quantum cryptography in operation.
2. **Application-security engines are specification-driven.** They parse OpenAPI
   and GraphQL documents and reason over supplied observations; they do not make
   live HTTP requests, so no finding is marked `proven` without sealed evidence.
3. **`bcrypt` has no verifier.** No bcrypt implementation is installed; the
   engine reports `(None, "no verifier …")` rather than guessing.
4. **Exact LLL does not scale.** Beyond dimension ~16 the `Fraction` reducer is
   too slow; `lll_reduce_fast` is used for HNP and matches the reference on 300
   random bases.
5. **Frontend/backend separation is logical.** A single PySide6 process cannot
   physically separate the UI; policy is centralised so no widget computes or
   mutates security decisions.
6. **Execution isolation is process-level only**, not a sandbox or container.
7. **The genome/agent coupling is partial.** The existing genome and evolution
   framework is preserved and tested, but agent fitness scoring (Part 8's full
   intent) is not connected to orchestration.
8. **`sympy` was evaluated and rejected.** Its `Matrix.lll` raises
   `AssertionError` on the magnitudes required; it is not used and should be
   uninstalled from the environment.
