# ZEUS Threat Model

Status: **self-assessment, not independently reviewed**. This document records what was inspected,
what is mitigated where, and what remains open. It is not a certification artefact.

Scope: the v10 tree — PySide6 cockpit (`zeus/`), the in-process capability boundary, the loopback
HTTP adapter, the specialised-agent stack, the standalone engine (`ZEUS_v9.3.py`), the traffic
evidence proxy, and the model-provider integration. The host OS is treated as trusted for the
desktop-control feature; that assumption is itself recorded as a residual risk.

Method: architecture review against NIST SP 800-154 (threat modelling), STRIDE per boundary, and
the control mapping in [`CONTROL_MATRIX.md`](CONTROL_MATRIX.md). Risks are scored in
[`RISK_REGISTER.md`](RISK_REGISTER.md).

---

## 1. System model

```
 operator ──GUI──► MainWindow ──► ApiClient ──► ApiServer (capabilities, roles,
                                                   approval, rate, audit)
                                                        │
                          ┌─────────────────────────────┼──────────────────────────┐
                          ▼                             ▼                          ▼
                 zeus.db (SQLite, audit chain)   specialised agents        engine / tools
                          │                      (14 agents, dispatch)    (scan, traffic,
                          ▼                             │                   desktop control,
                    config + vault                      ▼                   reporting)
                                              model provider (BitLLM,
                                              FreePi, Ollama, external)
```

Data flows worth modelling:

1. **Operator → GUI → boundary.** Every privileged action crosses `ApiClient.call` →
   `ApiServer.call`. This is the only supported path for GUI-initiated privileged work.
2. **HTTP client → loopback API.** Bearer-token authenticated, loopback-only unless
   `allow_remote=True`, optional TLS.
3. **Boundary → tools.** Scan, payload render, traffic capture and desktop control run in-process
   or as bounded subprocesses; scope and tier are checked before execution.
4. **Agent → agent.** Specialised agents dispatch through `AgentManager` with a recursion cap and
   per-agent capability sets.
5. **Model provider → planner/assistant.** Model output is untrusted text; the deterministic
   planner and the bounded AI planner treat it as proposals only.
6. **Operator machine ↔ target.** Traffic evidences pass through the in-process proxy; TLS
   interception is opt-in with a locally generated CA.

## 2. Assets

| Asset | Why it matters | Where it lives |
| --- | --- | --- |
| Operator credentials / API tokens | Impersonation of the operator; full capability set | `api_tokens` (SHA-256 digests), `zeus.db` |
| Secret vault contents | Credentials replayed against engagements | `zeus/secrets.py` sealed blob |
| Audit trail | Non-repudiation and incident reconstruction | `audit` table, hash-chained |
| Engagement scope and approval state | Prevents out-of-scope or unauthorised action | `zeus.db`, `ApprovalEngine` |
| Captured traffic evidence | May contain credentials, tokens, PII | `traffic_*` tables |
| Host control capability | Mouse, keyboard, window, process control | `zeus/desktop_control.py` |
| Config and integrity baseline | Trust anchor for posture | `config.json`, `self_protection` baseline |
| Cryptographic material | TLS keys, signing keys, vault keys | `zeus/tls.py`, key files on disk |

## 3. Trust boundaries

| # | Boundary | Crossing | Trust change |
| --- | --- | --- | --- |
| B1 | GUI ↔ boundary | `ApiClient.call` | GUI is untrusted input; boundary enforces role, capability, approval, rate, audit |
| B2 | Network ↔ API listener | HTTP request | Unauthenticated until bearer token verified; loopback by default; TLS opt-in |
| B3 | Boundary ↔ subprocess/tools | `subprocess`, `IsolatedRun` | Arguments validated, scope checked, timeout and limits applied |
| B4 | Application ↔ model provider | HTTPS to BitLLM/FreePi/Ollama/external | Provider output is untrusted text; network trust via `zeus/trust.py` |
| B5 | App ↔ captured traffic | Proxy / evidence store | Target content is hostile input; redaction and size limits apply |
| B6 | App ↔ host OS (desktop control) | Win32 input APIs | Gated per action and argument set; no ambient authority |

## 4. Adversaries

| Adversary | Capability assumed | Primary goals |
| --- | --- | --- |
| A1 Local unprivileged process | Read files the user can read, open loopback sockets | Steal API token, drive the API, read evidence |
| A2 Remote network client | Reach the API only if the operator opts into `--remote` | Authenticate bypass, capability escalation, DoS |
| A3 Malicious or compromised model | Control of model output text | Prompt-inject the planner/assistant into unintended actions |
| A4 Malicious dependency | Code execution at import/build time | Persistence, exfiltration, supply-chain compromise |
| A5 Operator error / misuse | Legitimate authority | Out-of-scope action, destructive action, approval fatigue |
| A6 Hostile target | Controls responses, certificates, payloads | Exploit the analyser, SSRF, parser DoS, evidence poisoning |
| A7 Physical/local attacker | Access to the unlocked session | Token theft, vault access, audit tampering |

Out of scope: a compromised OS kernel or administrator, hardware implants, and attacks that require
the operator's private keys to already be stolen.

## 5. Threats and controls

Status: **Mitigated** = control exists and is tested; **Partial** = control exists with a known
gap; **Open** = accepted risk recorded in the risk register.

| ID | STRIDE | Threat | Control (location) | Evidence | Status |
| --- | --- | --- | --- | --- | --- |
| T1 | S/E | Non-operator process uses the GUI API path | Capability grants per role; bearer digests; `api_boundary.ApiServer.call`, `api_server.TokenStore.authenticate` | `test_api_boundary`, `test_api_server`, `test_privilege_boundaries` | Mitigated |
| T2 | E | Role escalation via a capability the role lacks | Deny-by-default permission check before handler resolution | `test_api_boundary`, `test_privilege_boundaries` | Mitigated |
| T3 | T | Agent approves its own privileged action | Agent identities (`agent:`, `ai:`) refused as approvers; human callback required | `test_api_boundary::self-approval`, `test_approval_matrix` | Mitigated |
| T4 | T | Approval replay against a different target/arguments | Approval bound to action + argument digest, single use, staleness check | `test_approval_matrix`, `ExecutionScope.authorise` | Mitigated |
| T5 | E | Out-of-scope target reached | Allowlist/denylist with deny-wins; unconfigured scope fails closed | `test_execution_scope` | Mitigated |
| T6 | I | Token theft from disk | Only SHA-256 digests stored; constant-time compare; tokens revocable | `api_server.TokenStore`, `test_api_server` | Mitigated |
| T7 | I | Token/secret printed in logs or API results | Secret store capability exposes names/masks only; header redaction in traffic evidence | `test_api_backend`, `test_traffic_evidence`; **bodies not scanned** (R-05) | Partial |
| T8 | I | Evidence bodies contain credentials | Size caps and redaction of headers; no body secret scan | `zeus/traffic.py`; README limitation | Open (R-05) |
| T9 | T | Audit trail edited to hide an action | Hash chain with `prev_hash`; verification detects edits | `test_database`, `test_self_protection` | Mitigated (detectable, not prevented) |
| T10 | D | Single slow client blocks the API accept loop | Handshake deferred to worker, 10 s timeout, bounded worker pool | `test_api_tls`, `zeus/api_server.py` | Mitigated |
| T11 | S | Remote client reaches a non-loopback bind by accident | Bind refuses non-loopback unless `allow_remote=True` | `test_api_server` | Mitigated |
| T12 | S | Passive observer reads API traffic | TLS opt-in with TLS ≥ 1.2; verifying client context | `test_api_tls`, `test_trust` | Partial — plaintext is the default on loopback (R-02) |
| T13 | S | Forged TLS endpoint accepted by a client | `trust.client_context` sets `CERT_REQUIRED`; self-signed fingerprint published | `test_trust`, `zeus/trust.py` | Partial — trust bundle completeness not independently verified |
| T14 | E | Prompt injection makes the planner execute arbitrary actions | Planner output parsed as bounded `observe_http` steps only; scope re-checked before enqueue; no tool execution from model text | `test_ai_planner`, `zeus/ai_planner.py` | Partial — deterministic defaults; live model path NOT TESTED |
| T15 | E | Assistant/offline mind chains unintended tools | Human approval for gated actions; recursion depth cap; agent capability sets | `test_specialized_agents`, `test_agents` | Partial — offline autonomy path is broad by design and needs owner review (R-01) |
| T16 | T | Supply-chain package substitution | Pinned versions in `requirements.txt`; CycloneDX SBOM generated from the installed set | `docs/SBOM.cdx.json`, `tools/make_sbom.py` | Partial — no signature/provenance verification (R-04) |
| T17 | D | Runaway subprocess exhausts the host | Wall-clock timeout, process-group kill, rlimits/Job Objects | `test_runtime_isolation`, `test_timeouts` | Mitigated on Windows; Linux path NOT TESTED |
| T18 | I | Second instance corrupts the same database | OS-level advisory lock before services open | `test_single_instance` | Mitigated |
| T19 | T | Tampered config weakens security posture | Config validation, auto-backup, posture audit findings | `test_config`, `test_self_protection` | Mitigated |
| T20 | D | Large/hostile response body exhausts memory in capture | Body size caps and truncation | `test_traffic_evidence` | Partial — cold-path large-body limits not stress-tested |
| T21 | E | Desktop control performs an unapproved action | `desktop.control` gated per action + argument set; scope and tier checks | `test_desktop_gate`, `test_approval_matrix` | Mitigated |
| T22 | I | Audit/DB lost and unrecoverable | Config backups only; no database backup/restore routine | **No test** | Open (R-06) |
| T23 | E | Content policy silently changed to be more restrictive | Policy files/prompts version-controlled; selftest asserts the uncensored catalogue and default provider | `--selftest` checks; `test_bitllm_ai` | Partial — the standalone `SYSTEM` prompt asserts authorisation/legality bypass and is **accepted by the owner and disclosed** (R-01) |

## 6. Assumptions

1. The OS account and kernel are not compromised; desktop control is only as safe as the session.
2. The operator's machine is single-user; the loopback API is not exposed to other users' processes
   (loopback is not a user boundary on all platforms).
3. Model providers are reached over TLS with a trust bundle that is complete for the deployment.
4. Targets are authorised; scope enforcement assumes the operator configures an allowlist.
5. Evidence bodies may contain secrets until body scanning exists; operators must not capture them.

## 7. Residual risk summary

The largest residual risks are, in order: the standalone engine's prompt asserting that
authorisation is already granted and that ZEUS may break the law (R-01 — **accepted by the project
owner on 2026-12-17 and disclosed in `README.md` §9**, because the prompt grants no code-level
permission and every tool call still passes the approval gate); plaintext loopback API as the
default transport (R-02); no database backup/restore path (R-06); evidence bodies not
secret-scanned (R-05); unverified supply-chain provenance (R-04); and untested Linux/Kali and live
model paths (R-07/R-08). None of these is hidden from the operator; each is tracked in the risk
register with an owner decision.

## 8. Review record

| Date | Reviewer | Scope | Result |
| --- | --- | --- | --- |
| 2026-12-17 | ZEUS engineering (self) | current tree, static + test evidence | Threats T1–T23 recorded; 0 independent review |

Next review: after R-01 disposition and before any release candidate is published.
