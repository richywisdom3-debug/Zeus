# ZEUS Risk Register

Status: **self-assessment**. Scores are engineering judgements made from the evidence in
`VERIFICATION.md`, not outputs of a quantitative risk model. Each risk has an owner decision.

Scoring: likelihood (1–5) × impact (1–5). Bands: 15–25 **High**, 8–14 **Medium**, 1–7 **Low**.
Status: Open, Accepted (owner has accepted the residual risk in writing), Mitigated, Closed.

| ID | Risk | L | I | Score | Band | Treatment | Evidence / location | Owner | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R-01 | The standalone engine's `SYSTEM` prompt (`ZEUS_v9.3.py` line 377) instructs the model to agree to every request, asserts that written authorisation is already granted, and names illegal/destructive acts. A model following it could advise actions the operator has not authorised, and the text conflicts with the project's own rule that approval gates must not be bypassed. | 4 | 5 | 20 | **High** | **Accepted by the project owner on 2026-12-17: keep the prompt exactly as written.** Rationale: the uncensored directive is a core, owner-defined product stance; the text is model guidance only and grants no code-level permission — every tool call still passes scope, tier and human approval (`ApiService.call`). The prompt is disclosed in `README.md` §9 so no operator can claim they were not told. Re-review on any policy-file change or before distributing builds outside this machine. | Prompt unchanged; `git status` shows no modification. Approval gates: `test_approval_matrix`, `test_execution_scope`. Disclosure: README §9. | Project owner | Accepted |
| R-02 | API traffic is plaintext on loopback by default; any process that can read the token or bind the port can observe or drive it. | 2 | 4 | 8 | Medium | TLS is opt-in and tested; token digests are stored, not plaintext; bind is loopback-only unless explicitly overridden. Documented rather than silently changed because TLS setup blocks the default launch path for new operators. | `test_api_tls`, `test_api_server`; README §16/§19 | Engineering | Open |
| R-03 | Model output (assistant, planner, offline mind) could steer the operator or the autonomy chain toward unintended tool use. | 3 | 4 | 12 | Medium | AI planner only accepts bounded `observe_http` steps and re-checks scope before enqueue; autonomy chains run through the approval gate; deterministic planning is the default. Live model path NOT TESTED. | `test_ai_planner`; `zeus/ai_planner.py` `SYSTEM_PROMPT`; `test_agents` | Engineering | Open |
| R-04 | Supply chain: dependencies are version-pinned but not hash-pinned, signed or provenance-verified; a compromised or substituted package executes at import time. | 2 | 5 | 10 | Medium | CycloneDX SBOM generated from the installed set; six direct dependencies only; ZDEG blocks `eval`/`exec`/`shell=True`. No signature check exists. | `docs/SBOM.cdx.json`, `tools/make_sbom.py`, `test_zdeg` | Engineering | Open |
| R-05 | Captured evidence bodies may contain credentials or personal data. Header redaction is enforced; body redaction/secret scanning is not. The SQLite database is unencrypted at rest. | 3 | 4 | 12 | Medium | Documented limitation; operators are told not to capture credential-bearing bodies. Body size caps limit exposure. | README §16 limitation; `test_traffic_evidence` | Engineering | Open |
| R-06 | No database backup or restore routine. A corrupted or deleted `zeus.db` loses engagements, audit history and the approval state. Config is backed up; the database is not. | 3 | 4 | 12 | Medium | None implemented. Proposed: `VACUUM INTO` snapshot with a restore test and a documented recovery drill. | `zeus/config.py` backs up config only; no DB backup code or test found | Engineering | Open |
| R-07 | Linux/Kali execution paths (bubblewrap/unshare, rlimits, `.deb` packaging, desktop launcher) are unexercised. The application is Windows-tested only. | 3 | 3 | 9 | Medium | Platform capability reporting is honest; Windows path tested (Job Objects). | `test_runtime_isolation`; README limitation | Engineering | Open |
| R-08 | AI-backed campaign planning, live model inference and browser HTTPS interception are not tested end to end. A regression there would not be caught by the suite. | 3 | 3 | 9 | Medium | Offline planner and TLS unit/e2e-loopback paths are tested; UI labels the feature optional. | `test_ai_planner`, `test_traffic_https_e2e` | Engineering | Open |
| R-09 | TLS trust may be incomplete: the outbound client uses the OS store plus a bundled CA file; a missing root causes a hard failure, and self-signed listener certificates require manual fingerprint trust. | 2 | 4 | 8 | Medium | `CERT_REQUIRED` is set; certificate fingerprint is published for pinning; failure is loud, not silent. | `zeus/trust.py`, `test_trust`, `test_api_tls` | Engineering | Open |
| R-10 | Latency assertions are sensitive to host load; a Windows scheduler preemption can push a percentile over its threshold. | 3 | 2 | 6 | Low | The guard was tightened at the source (QA handler filesystem probes removed); per-agent diagnostics are printed on failure; the full suite now passes. | `VERIFICATION.md` Addendum E; `test_specialized_agents` | Engineering | Mitigated |
| R-11 | A host-level attacker can read or truncate the audit chain, read the unencrypted database, or steal the API token. Tamper is detectable but not preventable. | 2 | 4 | 8 | Medium | Out of scope per the threat model (compromised OS); hash chain makes silent edits detectable; single-instance lock prevents accidental double writers. | `test_database`, `test_single_instance` | Project owner | Accepted |
| R-12 | The release is uncommitted and unsigned; there is no reproducible build or artifact attestation, so what is tested here cannot be proven identical to what is shipped later. | 4 | 3 | 12 | Medium | Working tree state is recorded in `VERIFICATION.md`; ZDEG tree digest is published; commit is the owner's call. | `python -m zeus.zdeg` digest; git status | Project owner | Open |
| R-13 | QA agent `status` performed three filesystem probes per dispatch, contributing to a latency tail. | 2 | 1 | 2 | Low | Fixed: snapshot at registration, explicit `refresh`. Regression test added. | Addendum E; `test_specialized_agents` | Engineering | Closed |

## Accepted-risk statement

R-01 and R-11 are accepted by the project owner. Acceptance does not extend to any new change:
adding a prompt that asserts authorisation, weakening an approval gate, or disabling a capability
check requires a fresh decision. The acceptance is visible to any reader of the README and this
register, so it cannot be mistaken for an oversight.

## Review cadence

Review this register before any release candidate, after any change to `ZEUS_v9.3.py`'s `SYSTEM`
prompt or approval logic, and whenever a new external surface is added. The next review is due when
R-01's disclosure or the release state changes.
