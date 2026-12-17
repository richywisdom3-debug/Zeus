# ZEUS Control Matrix

Status: **self-assessment**. Mapping a control to code is not evidence of compliance, and nothing
here has been assessed by an accredited third party. Frameworks are used as checklists, not as
certification claims. Evidence is the test or inspection that was actually run for this tree.

Frameworks referenced: NIST SP 800-53 Rev. 5, NIST SP 800-207 (Zero Trust), OWASP ASVS 4.0
(selected chapters). Status vocabulary: **Met**, **Partial**, **Gap**, **N/A**.

---

## 1. NIST SP 800-53 Rev. 5

| Control | Requirement (abridged) | Implementation | Evidence | Status | Gap / note |
| --- | --- | --- | --- | --- | --- |
| AC-2 | Manage system accounts | API tokens issued per project, SHA-256 digest stored, revocable | `zeus/api_server.py` `TokenStore`; `test_api_server` | Partial | No expiry/TTL and no scheduled rotation |
| AC-3 | Enforce access permissions | Capability + role check before handler resolution, deny by default | `zeus/api_boundary.py` `ApiServer.call`/`_resolve`; `test_api_boundary`, `test_privilege_boundaries` | Met | — |
| AC-4 | Information flow enforcement | Secret-store capability returns names/masks; traffic header redaction | `test_api_backend`, `test_traffic_evidence` | Partial | Evidence **bodies** are not secret-scanned (R-05) |
| AC-6 | Least privilege | Per-role capability sets; agents restricted to declared actions | `zeus/agents.py` `ROLES`; `zeus/specialized_agents.py`; `test_agents`, `test_specialized_agents` | Met | — |
| AC-7 | Unsuccessful logon attempts | Token lookup scans rows; failures audited? | `api_server.TokenStore.authenticate` | Partial | No lockout/backoff on repeated bad tokens |
| AC-11 | Session lock | GUI session only; no remote session concept | — | N/A | Desktop session lock is the OS's job |
| AC-12 | Session termination | API processes requests statelessly; tokens revocable | `TokenStore`, `test_single_instance` | Partial | No idle timeout |
| AC-17 | Remote access | Loopback default; non-loopback refused unless `allow_remote=True`; TLS opt-in | `zeus/api_server.py` bind validation; `test_api_server`, `test_api_tls` | Partial | Plaintext is the default transport (R-02) |
| AU-2 | Event logging | Every boundary call appends an audit record; DB audit for domain events | `api_boundary.AuditLog`, `database` audit table; `test_api_boundary`, `test_database` | Met | — |
| AU-3 | Record content | actor, role, capability, method, argument digest, outcome, detail, timestamp | `AuditRecord`; `test_api_boundary` | Met | Argument values are digested, not stored verbatim (privacy choice) |
| AU-9 | Protect audit information | Hash chain with `prev_hash`; tampering detectable | `database.py` audit schema; `test_database`, `test_self_protection` | Met | Detectable, not tamper-proof; a host attacker can truncate (R-11) |
| AU-12 | Audit generation | Boundary and gate paths emit records without opt-in | `test_gate_engine_handoff`, `test_api_backend` | Met | — |
| CM-2 | Baseline configuration | Defaults table, validation and repair | `zeus/config.py`; `test_config` | Met | — |
| CM-3 | Configuration change control | Timestamped config backups before writes | `zeus/config.py` backup directory; `test_config` | Partial | No signed manifest or diff review |
| CM-5 | Access restrictions for change | Human approval for gated actions; agents cannot self-approve | `test_approval_matrix`, `test_api_boundary` | Met | — |
| CM-6 | Configuration settings | Security-relevant defaults (loopback, approvals, TLS-off) | `README.md` §17, `test_config` | Partial | TLS default-off is a deliberate usability trade-off (R-02) |
| CP-9 | System backup | Config backups only; no database backup routine | `zeus/config.py` backups | **Gap** | No `VACUUM INTO`/restore test for `zeus.db` (R-06) |
| CP-10 | Recovery and reconstitution | Corrupt config recovery; DB reopen persistence | `test_config`, `test_evolution_memory` | Partial | No documented disaster-recovery procedure or restore drill |
| IA-2 | Identification and authentication | Bearer token, constant-time digest compare, per-project binding | `api_server.TokenStore`; `test_api_server` | Met | Loopback is not a user boundary on all platforms |
| IA-5 | Authenticator management | Token issue/revoke; vault passphrase/keyfile unlock | `TokenStore`, `zeus/secrets.py`; `--selftest` vault checks | Partial | No rotation schedule, no minimum-entropy policy for the vault passphrase |
| RA-3 | Risk assessment | Threat model and risk register maintained in `docs/` | `docs/THREAT_MODEL.md`, `docs/RISK_REGISTER.md` | Partial | Self-assessment only; not reviewed externally |
| SA-11 | Developer testing | 969-test suite, smoke, self-test, ZDEG gate | Addendum E/F in `VERIFICATION.md` | Met | Test adequacy is self-judged |
| SA-15 | Development process | Phased protocol in project `AGENTS.md`; change reports | `VERIFICATION.md` Addenda A–F | Partial | No independent code review recorded |
| SC-7 | Boundary protection | Loopback bind, body limit, bounded worker pool | `zeus/api_server.py`; `test_api_server`, `test_api_tls` | Met | — |
| SC-8 | Transmission confidentiality | Opt-in TLS ≥ 1.2; verifying client context for outbound | `zeus/tls.py`, `zeus/trust.py`; `test_api_tls`, `test_trust` | Partial | Default is plaintext loopback (R-02) |
| SC-12 | Cryptographic key management | Self-signed cert generation, SHA-256 fingerprint publication | `zeus/tls.py`; `test_api_tls` | Partial | No rotation, revocation list or HSM/key-store integration |
| SC-13 | Cryptographic protection | AES-256-GCM, scrypt (n=2^15, r=8, p=1), SHA-256 audit chain | `zeus/secrets.py`, `database.py`; `--selftest`, `test_crypto_verify` | Met | Not FIPS 140-3 validated; algorithm choice ≠ module validation |
| SC-28 | Protection of information at rest | Vault blobs sealed with AES-GCM; audit/evidence tables plaintext | `zeus/secrets.py`; `--selftest` vault checks | Partial | The SQLite database itself is not encrypted (R-05) |
| SI-2 | Flaw remediation | Defect register with severity and disposition | `VERIFICATION.md` Addendum F.3 | Partial | No SLA or external tracker |
| SI-4 | System monitoring | Telemetry sampling, health, audit review | `zeus/telemetry.py`, `zeus/health.py` | Partial | No alerting or anomaly detection |
| SI-7 | Software and information integrity | File baseline + drift detection; secret-name posture findings | `zeus/self_protection.py`; `test_self_protection` | Met | Baseline is local; no signed baseline distribution |
| SR-3 | Supply-chain controls | Pinned requirements; CycloneDX SBOM generated from installed set | `docs/SBOM.cdx.json`, `tools/make_sbom.py` | Partial | No signature or provenance verification (R-04) |
| SR-4 | Provenance | — | — | **Gap** | No signed artifacts, no reproducible-build attestation (R-04) |
| SR-11 | Component authenticity | Version pins only | `requirements.txt` | Partial | Hashes are not pinned in the manifest |

Controls that are not applicable to a single-user desktop application with no server fleet are not
listed. Where a control family has no implementation (for example formal incident response
procedures), it is absent rather than marked "Met".

## 2. NIST SP 800-207 — Zero Trust tenets

| Tenet | Implementation | Evidence | Status |
| --- | --- | --- | --- |
| All data sources and services are resources | Boundary exposes capabilities, not raw objects | `api_boundary.Permission`; `test_api_boundary` | Met |
| All communication is secured regardless of location | Outbound uses verifying contexts; inbound TLS is opt-in | `zeus/trust.py`, `zeus/tls.py` | Partial (R-02) |
| Access is granted per session | Approvals are per action + argument set, single use | `test_approval_matrix` | Met |
| Policy is dynamic and measured | Scope + tier + approval decision per call | `security.ExecutionScope`; `test_execution_scope` | Partial — no continuous risk signal |
| All owned devices are monitored | Integrity baseline and posture checks | `test_self_protection` | Partial — no device inventory |
| Authentication and authorisation are dynamic and enforced before access | Role and capability checks precede handler execution | `api_boundary._resolve` | Met |

## 3. OWASP ASVS 4.0 (selected)

| Chapter | Requirement | Implementation | Evidence | Status |
| --- | --- | --- | --- | --- |
| V2 Authentication | Credential storage is resistant to offline attack | API tokens stored as SHA-256 digests; vault uses scrypt | `test_api_server`, `--selftest` vault checks | Partial (token digest is unsalted SHA-256; acceptable only because tokens are 256-bit random) |
| V3 Session | Session tokens are revocable | Token revoke flag | `test_api_server` | Met |
| V4 Access control | Deny by default, no IDOR through capability methods | Capability + role + project binding | `test_api_boundary`, `test_privilege_boundaries` | Met |
| V5 Validation | Input validation at the boundary | Argument contracts, path/URL validation, body limits | `test_api_backend`, `test_function_explorer`, `test_ai_planner` | Partial (fuzzing limited to targeted modules) |
| V7 Logging | Security events logged without secrets | Audit chain; header redaction | `test_database`, `test_traffic_evidence` | Partial (bodies, R-05) |
| V9 Communication | TLS for all connections | Inbound opt-in; outbound `CERT_REQUIRED` | `test_api_tls`, `test_trust` | Partial |
| V10 Malicious code | No unreviewed dynamic execution | ZDEG blocks `eval`/`exec`/`shell=True` as high severity | `python -m zeus.zdeg`; `test_zdeg` | Met (static rule, false negatives possible) |
| V14 Configuration | Secure defaults, no debug in production | Loopback default; debug flags absent | `test_config`, `test_api_server` | Partial |

## 4. What this matrix does not prove

- No control has been tested by an independent assessor.
- Absence of a finding in ZDEG is not absence of a defect; it is an AST rule set.
- Several controls are "Met" only for the tested platform (Windows 11, Python 3.14.5).
- FIPS 140-3, Common Criteria, ISO 27001 certification and similar claims are **not** made.

Maintenance: update this file when a control's implementation or evidence changes. Last reviewed
2026-12-17 against the tree described in `VERIFICATION.md` Addendum F.
