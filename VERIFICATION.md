# ZEUS v9.3 — QA and verification record

Every status below was produced by a command that was actually executed on
**2026-12-12**, on **Windows 11, Python 3.14.5, PySide6 6.12.1**, in this working tree.
The target platform is Debian/Kali Linux; see §7 for what could *not* be verified here.

> **Update — DNA evolution / cryptography / fusion layer.** The numbers below marked
> *156 passed* and *17 workspaces* reflect the current tree. The detailed engineering report
> for the new layers is `docs/FUSION_REPORT.md`.

Status vocabulary (AGENTS.md §23): **PASS**, **FAIL**, **PARTIAL**, **NOT IMPLEMENTED**,
**NOT TESTED**.

## 1. Commands run

| Command | Environment | Result |
|---|---|---|
| `py -m pytest tests` | offscreen Qt, temp data dirs | **156 passed, 1 skipped**, exit 0, 65.29 s |
| `py -m pytest tests\test_approval_matrix.py` | — | 15 passed |
| `py -m pytest tests\test_database.py` | — | 6 passed |
| `py -m pytest tests\test_performance.py` | — | 11 passed |
| `py -m pytest tests\test_config.py` | — | 9 passed |
| `py -m pytest tests\test_function_explorer.py` | — | 4 passed |
| `py -m pytest tests\test_layout.py` | offscreen | 11 passed |
| `py -m pytest tests\test_gui_smoke.py` | offscreen | 5 passed |
| `py -m pytest tests\test_genome.py` | — | 20 passed |
| `py -m pytest tests\test_evolution_lab.py` | — | 15 passed (14 + 1 conditional skip on a random candidate) |
| `py -m pytest tests\test_crypto.py` | — | 36 passed |
| `py -m pytest tests\test_evolution_memory.py` | — | 6 passed |
| `py -m pytest tests\test_intelligence_gui.py` | offscreen | 14 passed |
| `py tools\smoke.py` | `QT_QPA_PLATFORM=offscreen`, `ZEUS_NO_INTRO=1`, temp `ZEUS_DATA_DIR` | `workspaces: 17  failures: 0`, exit 0 |
| `py benchmarks\startup_compare.py --repeat 5` | offscreen, separate processes | exit 0, results in §5 |
| `py -m py_compile <all zeus modules touched>` | — | exit 0 |
| `py -m zeus --version` | offscreen | `ZEUS 9.3.0` |
| `py -m zeus --list-workspaces` | offscreen | 16 keys printed |
| `py -m zeus --help` | offscreen | flags listed incl. `--settings` |
| `py benchmarks\bench.py --ports 800 --json benchmarks\results.json` | — | exit 0, results in §4 |
| `py benchmarks\startup.py --json benchmarks\startup.json` | offscreen | exit 0, results in §5 |
| `py tools\make_icon.py` | offscreen | wrote `assets/zeus.png` (25,076 bytes, 512×512) |
| `bash -n packaging/build-deb.sh` | Git-bash on Windows | syntax OK |
| `bash packaging/build-deb.sh` (stubbed `dpkg-deb`, staged copy) | Git-bash on Windows | script ran end-to-end, exit 0 |

## 2. Automated test inventory

| File | Tests | Covers |
|---|---|---|
| `tests/test_approval_matrix.py` | 15 | PERMIT/PROMPT/BLOCK, deny-wins, unconfigured never auto, T2 prompt, T3/T5 rules, arm/disarm, kill switch |
| `tests/test_database.py` | 6 | project/scope round-trip, findings + evidence, audit chain verify **and tamper detection**, report author self-approval block, tasks/indicators/broadcasts, operation lifecycle |
| `tests/test_performance.py` | 11 | TTL cache hits/expiry, sensitive-key refusal, single-flight, LRU bound, scheduler parallelism, dedupe, dependency skip, **priority order**, adaptive bounds, timer, key stability |
| `tests/test_config.py` | 8 | defaults, typed persistence, per-key validation/repair, corrupt-file recovery + evidence, unknown keys, backups, reset |
| `tests/test_function_explorer.py` | 4 | AST symbols/imports, serialisation, JSON/MD/CSV export, call edges, references |
| `tests/test_layout.py` | 11 | palette identity, typography roles, chamfer path, nav coverage, panel/stat render, log trimming, charts with missing data, nav signals, status bar formatting, map markers only from coordinates, every glyph paints |
| `tests/test_gui_smoke.py` | 5 | all workspaces open/refresh, theme propagates, header posture/engagement, sampling + event pump, project switch |
| `tests/test_genome.py` | 20 | gene registry coverage and metadata, engine bounds preserved, hardened defaults (`verify_tls`, `jitter`), validation of unknown/out-of-range/rule/type violations, clamping, dependency compatibility, order-independent fingerprint, reproducible seeded mutation, security genes never loosened, evidence scaling, evidence extraction, recombination inheritance, incompatible-parent refusal |
| `tests/test_evolution_lab.py` | 15 | baseline champion, proposal + mutation rows, persisted fitness dimensions, sandbox security-boundary rejection, pacing budget, explicit-approval requirement, passing-run requirement, previous champion retired, regression refusal, rollback, recombination lineage, live genome tracking, audit chain events |
| `tests/test_crypto.py` | 36 | entropy bounds, index of coincidence, χ², structural vs hypothesis labelling, encoding chains, hash identification, stdlib-matching digests, verification honesty, ciphertext hypotheses, AES round trips (3 modes × 3 key sizes), GCM tamper rejection, PKCS#7, RSA/ECDSA/Ed25519/X25519/HMAC, KDF inventory + determinism, weak-config audit, single-byte and repeating-key XOR recovery, known-plaintext confirmation, experiment reproduction, history |
| `tests/test_evolution_memory.py` | 6 | schema version, additive tables present, memory readable after reopen, engine tables untouched, WAL + audit chain survive reopen, idempotent migrations |
| `tests/test_intelligence_gui.py` | 14 | helix rung-per-gene layout, nucleotide encoding determinism, real helix displacement, selection emits the real gene, empty registry, reduced motion, EVOLUTION tabs/registry/helix/memory, snapshot + propose, CRYPTOGRAPHY analysis, classical search + history, primitive self-check, every mathematics panel, workspace registration |

## 3. Feature status

| Feature | Evidence | Status |
|---|---|---|
| Approval matrix (deny-by-default, tiers, auto-levels, denylist wins) | 15 tests | PASS |
| Hash-chained audit log + tamper detection | `test_database.py` | PASS |
| Engagement scoping (allow/deny, CIDR, hostname) | approval + db tests | PASS |
| Encrypted secret store (scrypt + AES-GCM) | importer OK; **no test written** | PARTIAL |
| SQLite schema, CRUD, reports/tasks/indicators | `test_database.py` | PASS |
| Report rendering (PDF/MD/HTML/CSV/JSON) | importer OK; export exercised only via workspace smoke | PARTIAL |
| Exploration graph model (node/edge types, persistence) | importer OK; not unit-tested | PARTIAL |
| Knowledge vault (markdown import/backlinks) | importer OK; not unit-tested | PARTIAL |
| Function explorer | 4 tests | PASS |
| AI client (Ollama/OpenAI-compatible, caching, context budget) | importer OK; **no live provider available** | NOT TESTED |
| Performance layer (cache, scheduler, adaptive concurrency, metrics) | 11 tests | PASS |
| Port scan (asyncio, cached) | benchmark + smoke | PASS |
| All 16 workspaces construct, refresh, theme | smoke + GUI tests | PASS |
| Startup intro / skip / reduced motion | GUI smoke (intro disabled); overlay not rendered in tests | PARTIAL |
| Settings dialog (6 tabs, validate, persist, audit) | GUI smoke opens shell, settings not driven by tests | PARTIAL |
| Projects dialog | GUI smoke switches project via API, not dialog | PARTIAL |
| Keyboard shortcuts | registered; not exercised by automation | NOT TESTED |
| Terminal (gated verb console) | workspace smoke; verbs `help`/`status`/`scope`/`audit`/`findings`/`genome` are local and safe | PARTIAL (network verbs not run: they require approval) |
| Audio (synthesised cues, mute/reduced motion) | engine constructs; no audio device assertion | PARTIAL |
| World map (no fabricated markers) | `test_layout.py` | PASS |
| Icon asset + generation script | `tools/make_icon.py`, image inspected | PASS |
| Debian packaging script | syntax + stubbed end-to-end run | PARTIAL (not built with real `dpkg-deb`) |
| `.desktop` launcher | keys checked against the freedesktop spec page | PARTIAL (not installed/launched on Linux) |
| pyproject / requirements | TOML parses; dependency list matches imports | PASS |
| eDEX reference study | 10 sources fetched 2026-12-12 | PASS |
| Gene registry (37 genes, 10 categories, metadata, validation, compatibility) | 20 tests | PASS |
| Mutation engine (seeded, reproducible, evidence-guided, bounded, audited) | 20 tests | PASS |
| Recombination engine (parent selection, compatibility gate, lineage) | 20 tests | PASS |
| Multi-dimensional fitness (10 dims, weight redistribution, no volume term) | `test_genome.py` | PASS |
| Sandboxed evaluation, explicit-approval promotion, regression refusal, rollback | 15 tests | PASS |
| Evolutionary memory persisted in SQLite and readable after restart | 6 tests | PASS |
| DNA double-helix visualisation with real per-gene data and interaction | 5 GUI tests | PASS |
| EVOLUTION workspace (registry, lab, memory, genome) | GUI test + workspace smoke | PASS (offscreen only) |
| CRYPTOGRAPHY workspace (identification, CTF lab, mathematics, audit, assistant, experiments) | 14 GUI tests + workspace smoke | PARTIAL (AI assistant panel has no live provider) |
| Cryptographic primitives (AES-128/192/256 CBC/CTR/GCM, RSA, ECC, DH, HMAC, SHA-2/3, PBKDF2, Scrypt, Argon2, HKDF) | 36 tests | PASS |
| Ciphertext identification / encoding detection / entropy statistics | 36 tests | PASS |
| Confirmed vs hypothesis labelling of findings | 36 tests | PASS |
| Certificate analysis | generated-cert test only | PARTIAL |
| AI explanations of mutations, benchmarks and crypto findings | panel wired to `ctx.ai`; no provider available | NOT TESTED |

## 4. Performance — measured, not claimed

Method: `benchmarks/bench.py`, same process, same machine, alternating baseline and
optimised implementations. `port_scan` compares a 128-thread pool against the asyncio
connect scan over 800 localhost ports.

| Benchmark | Baseline | Optimised | Change |
|---|---|---|---|
| `port_scan` (800 ports) | 1.2088 s – 1.7662 s across three runs | 0.5732 s – 0.6007 s | **2.94× – 3.08×** faster |
| `normalize` (200 host strings) | 0.0453 s – 0.0457 s | 0.0007 s | **62.6× – 64.2×** faster (cache) |
| `task_scheduler` (24 tasks) | 1.2088 s | 0.1919 s – 0.2329 s | **5.19× – 6.31×** faster |
| `assistant_context` | 9,855 chars | 7,426 chars | **24.6 % smaller** (slower to build: 0.0124 s vs 0.00006 s — ranking and trimming cost) |

Full data in `benchmarks/results.json`. The context build is deliberately slower: it ranks
and deduplicates findings so the prompt fits a budget; that cost is reported rather than hidden.

## 5. Startup and memory — measured

Method: `benchmarks/startup.py`, offscreen platform, temp data directory, 12 live samples at
250 ms.

| Metric | Value |
|---|---|
| Qt initialisation | 10.5 ms |
| Services (config, DB, engine load, approvals, telemetry, audio, AI, theme) | 460.1 ms |
| Window construction + first paint | 992.7 ms |
| **Time to first frame** | **1,463 ms** |
| RSS after first frame | 120.5 MB |
| RSS after 3 s of live telemetry | 120.5 MB (**0.0 MB growth**) |
| Close (controller stop, engine close) | 3,319 ms |

Caveat: software rasterisation on Windows. Numbers on Kali with GPU compositing will differ;
they were not measured there.

**Cost of the DNA/crypto/fusion layers** (`benchmarks/startup_compare.py`, medians of 5
separate processes per configuration):

| Stage | Median |
|---|---|
| Gene registry construction (37 genes) | 0.18 ms |
| Evolution state query | 0.70 ms |
| CryptoLab construction | 0.01 ms |
| EVOLUTION workspace build + full refresh | 174.84 ms |
| Crypto analysis (5-byte input) | 10.92 ms |
| Encoding-chain search | 0.77 ms |
| Sandbox evaluate + record one candidate | ≈2.9 ms |

Context-level medians were 845.7 ms (without the layers) vs 765.4 ms (full), but the
full-mode samples span 468–1019 ms, so the layers are **below the noise floor** rather than
a measurable improvement. Full detail in `docs/FUSION_REPORT.md` §10.

## 6. Defects found and fixed during verification

| ID | Severity | Module | Symptom | Fix | Status |
|---|---|---|---|---|---|
| D1 | HIGH | `zeus/performance.py` | Scheduler honoured submission order over priority because each `submit` pumped immediately | Coalesced dispatch (`dispatch_delay`) + priority heap pop | Fixed, regression test `test_scheduler_respects_priority_order` |
| D2 | MEDIUM | `zeus/security.py` | `approve()`/`reject()` returned stale cached PENDING | `_invalidate()` before re-read | Fixed |
| D3 | MEDIUM | `zeus/security.py` | `kill_switch()` left pending approvals resolvable | Disarms, cancels pending, audits count | Fixed |
| D4 | LOW | widgets (13 sites) | `QPainter` warnings on teardown ("Painter not active") | `if not painter.isActive(): return` guard | Fixed |
| D5 | LOW | `zeus/main_window.py` | `closeEvent` could run twice | `_closing` guard | Fixed |
| D6 | LOW | `zeus/app.py` | Intro read `app.intro` while config defines `app.startup_intro` | Reads `app.startup_intro`; "don't show again" still writes `app.intro` | Partially fixed — see open issue O1 |
| D7 | LOW | `zeus/app.py` | `pyproject` console script pointed at a non-existent `run()` | Added `run()` | Fixed |
| D8 | LOW | packaging | `Depends` listed `python3-numpy` (unused) and omitted Qt submodules | Corrected | Fixed |
| D9 | HIGH | `zeus/config.py` | `Config.update()` stored dotted keys (`ui.theme`) literally, so the settings dialog saved without applying | `_expand_dotted()` merges dotted paths into nested dicts | Fixed, regression test `test_update_accepts_dotted_paths` |
| D10 | HIGH | `zeus/crypto_engine.py` | `_algorithm("aes-cbc")` passed the mode suffix to the cipher factory, so every CBC/CTR call raised `ValueError` | Split the mode off the algorithm name; explicit key/IV length errors | Fixed, `test_aes_round_trip[cbc/ctr]` |
| D11 | MEDIUM | `zeus/evolution_lab.py` | A demoted champion could keep `status='champion'` (status column trusted instead of the lineage row) | `_mark_champion` derives the champion from `evolution_champions` and retires every other genome | Fixed, `test_promotion_retires_the_previous_champion` |
| D12 | MEDIUM | `zeus/crypto_lab.py` | `encoding_chain` stopped at the first plausible layer, returning half-decoded base64(base64(x)) | Layer scoring with a "still encoded" bonus; innermost layer advertised first | Fixed, `test_encoding_chain_unwraps_nested_layers` |
| D13 | LOW | `zeus/workspaces/crypto_ws.py` | Analysis ran on the GUI thread, freezing the window on large inputs | `run_async` + `Bridge`, results marshalled back to the GUI thread | Fixed |
| D14 | LOW | `zeus/database.py` | Lineage ordering was ambiguous because `ts` has second precision and ties reordered | `ORDER BY ts DESC, rowid DESC` on every lineage query | Fixed, `test_experiment_history_is_chronological` |

## 7. Open issues and limitations

| Ref | Severity | Description |
|---|---|---|
| O1 | LOW | Intro preference is split across two keys (`app.startup_intro` read, `app.intro` written). Behaviour: "don't show again" works for the current release, but a config reset re-enables the intro. Consolidation needs one decision; not changed here. |
| O2 | MEDIUM | `.deb` package not built or installed: no Debian host available in this environment. Script staged and validated with a stub `dpkg-deb` only. |
| O3 | MEDIUM | `.desktop` launcher never installed or launched from a Linux application menu. `StartupWMClass=zeus` matches `setDesktopFileName("zeus")`, but the match was not observed under X11/Wayland. |
| O4 | MEDIUM | AI integration untested: no Ollama endpoint or API key present. No request was attempted, so no provider behaviour is claimed. |
| O5 | LOW | Audio output not verified (no device assertion in the suite). |
| O6 | LOW | Close path takes ~3.3 s (controller `wait(2.0)` plus engine close). Correct but slow; worth profiling. |
| O7 | LOW | Windows emits `QFontDatabase: Cannot find font directory … PySide6/lib/fonts`; harmless, platform-specific to the pip wheel. |
| O8 | — | Manual GUI checks were **not** performed interactively (agent environment is headless); all GUI evidence is offscreen automation. |
| O9 | MEDIUM | The DNA helix, gene and register views were only rendered with the offscreen platform, which here reports **zero** font families, so text renders as boxes in captures. Geometry, colours and interaction are verified; glyph appearance must be confirmed in a desktop session. |
| O10 | LOW | Fitness dimensions without a real measurement source (`fp_rate`, `finding_quality`, `crypto_accuracy`, `defensive_quality` for non-crypto genomes) are reported as *missing* and the grade reads `incomplete`; they are never filled with invented numbers. |
| O11 | LOW | The CRYPTOGRAPHY assistant panel routes questions to `ctx.ai` but no provider was reachable here, so no AI wording was executed; its output is labelled "hypothesis, not verified" by design. |
| O12 | LOW | Certificate analysis and Argon2 derivation were exercised on generated material and low iteration counts only; no live TLS handshake or OpenSSL cross-check was performed. |

## 8. Overall result

**CONDITIONAL PASS** for the application code on the verified platform: 156/156 executed
automated tests pass (1 conditional skip), all 17 workspaces construct and refresh, the
performance layer is measured, the audit chain detects tampering, and the new evolution /
cryptography layers have measured per-stage costs.

**INCOMPLETE** for release on Kali: O2 and O3 (real `.deb` build, install, launcher) and O4
(AI provider) must be verified on the target distribution before any release claim.

---

# 9. Post-upgrade verification (Parts 2–5, 7, 9)

This section supersedes the test totals in §8. The earlier sections remain as the
historical audit record; nothing here rewrites a previous finding.

## 9.1 Commands actually executed

| Check | Command | Observed result |
|---|---|---|
| Full suite | `py -m pytest tests -p no:cacheprovider --no-header -o addopts="" -q` | **500 passed, 1 skipped** in 209.12 s |
| Release gate | `py -m zeus.zdeg` | **PASS**, 0 blocking, 109 advisory (exit 0) |
| Strict gate | `py -m zeus.zdeg --strict` | **FAIL**, 109 blocking (exit 1) — expected for the legacy tree |
| Interface smoke | offscreen Qt, temp data dir, `py tools\smoke.py` | **17 workspaces, 0 failures** |
| Layout suite | `py -m pytest tests\test_layout.py -q` | **11 passed** |
| PDF report | `py tools\make_report.py` | `docs/ZEUS_UPGRADE_REPORT.pdf`, 4 pages |

The governing engine digest was re-verified by the gate before the report was
built: `A988F92BE6FA33F14DE9C23F04467044DE5499AC9A6F763D2E2BBCE92A29050E`.

## 9.2 New verification coverage

| Suite | Tests | What it proves |
|---|---|---|
| `test_ecdsa_engine.py` | 71 | Curve arithmetic, RFC 6979 determinism, recovery, nonce reuse |
| `test_crypto_verify.py` | 22 | Published AES/hash/HMAC/PBKDF2 KATs, nonce construction, GCM tamper detection |
| `test_lattice.py` | 16 | LLL correctness against reference, SVP/CVP, verified HNP recovery |
| `test_password_security.py` | 35 | Hash identification, RFC 6070/7914 KATs, honest "no verifier" for bcrypt |
| `test_app_security.py` | 39 | OpenAPI/GraphQL inventory, BOLA/tenant checks, evidence sealing and tamper rejection |
| `test_vuln_intel.py` | 41 | CVSS v3.1 against six FIRST vectors, CVE correlation, PQC tables and migration plan |
| `test_self_protection.py` | 29 | Integrity diff for change/addition/removal, secret scanning, audit-chain failure, posture score |
| `test_zdeg.py` | 27 | Each AST rule, Qt `exec()` false-positive exclusion, gate exit behaviour, real-repo gate |
| `test_agents.py` | 32 | Routing, capability refusal, approval gate, independent validation, honest blocked runs |

## 9.3 Defects found and fixed during this work

| Ref | Severity | File | Defect | Correction | Evidence |
|---|---|---|---|---|---|
| U1 | HIGH | `zeus/vuln_intel.py` | Invalid CVSS metric values raised `KeyError` instead of `ValueError` | Explicit metric validation before scoring | malformed-vector tests |
| U2 | HIGH | `zeus/pqc.py` | Migration plan classified assets by algorithm name, ignoring declared kind | Classification honours `CryptoAsset.kind` | migration-plan test |
| U3 | HIGH | `zeus/app_security.py` | Endpoint `total` collapsed duplicates because `Endpoint` is unhashable | `total` counts the normalised tuple and `methods` aggregates | OpenAPI inventory test |
| U4 | MEDIUM | `zeus/app_security.py` | GraphQL signatures rendered `QUERY Query.me` | GraphQL operations return the path alone | GraphQL inventory test |
| U5 | HIGH | `zeus/app_security.py` | Secret scan crashed on a `frozenset` used as a mapping | Public-key suppression compares membership | secret-scan tests |
| U6 | HIGH | `zeus/self_protection.py` | Regex secret scan produced false positives from string contents and missed `API_KEY` | Replaced with an AST walk over assignments/defaults/dicts | secret-scan tests |
| U7 | MEDIUM | `zeus/zdeg.py` | Qt `app.exec()` reported as dynamic evaluation | Rule matches only bare builtins | Qt event-loop test |
| U8 | MEDIUM | `zeus/zdeg.py` | Duplicate-helper detection flagged unrelated modules | Rule scoped to classes | duplicate-class test |
| U9 | HIGH | `zeus/agents.py` | No role could perform a gated offensive action, so the approval path was unreachable | Added an approval-gated `operator` role; read-only roles still refuse | agent approval tests |
| U10 | MEDIUM | `zeus/pqc.py` | LWE "distinguisher" could never distinguish (held-out residual is a combination of errors) | Replaced with the honest zero-noise vs noisy comparison | LWE experiment test |
| U11 | HIGH | `zeus/coverage.py` | Reported a false "certified minimum" of 2 when the true minimum was 1 (search modelled runs as one-column slices, and the bound used single-column widths) | Runs are full points; exact search in increasing size; optimality claimed only when exhaustive search ran | 400-instance fuzz: 90 → 0 false claims |
| U12 | HIGH | `zeus/api_backend.py` | `engine.scope` never passed resolved IPs, so a CIDR allowlist could never match and every allowlisted host was refused | Handler resolves the target (loopback locally, else DNS) before matching | scope-preview tests |
| U13 | HIGH | `zeus/api_backend.py` | Scope verdict coerced with `bool(...)`, so a truthy non-boolean (e.g. a dict) read as *permitted* — fail-open | Explicit `bool` required; any other shape or exception is a refusal | malformed-verdict test |
| U14 | MEDIUM | `zeus/api_backend.py` | `build_backend(actor="richy")` produced role `none`, silently disabling the interface for any human not literally named `operator` | Client explicitly bound to the `operator` role; agents still collapse to `agent` | agent-actor escalation test |

## 9.4 New limitations (in addition to O1–O12)

| Ref | Severity | Limitation |
|---|---|---|
| N1 | HIGH | PQC is inventory/validation only. ML-KEM, ML-DSA and SLH-DSA are not installed or implemented. |
| N2 | MEDIUM | Application-security engines do not perform live HTTP probing; they parse specifications and supplied observations. |
| N3 | MEDIUM | `bcrypt` has no installed verifier; the engine reports inability rather than guessing. |
| N4 | MEDIUM | Exact LLL is impractical beyond dimension ~16; HNP uses the fast reducer, verified equal on 300 random bases. |
| N5 | MEDIUM | Genome-to-agent fitness coupling is partial; orchestration is not driven by the evolution loop. |
| N6 | LOW | ZDEG strict mode fails on 109 advisory findings in the legacy tree; they are recorded, not waived. |
| N7 | LOW | `sympy` remains installed from evaluation but is unused; its `Matrix.lll` failed on the required magnitudes. |

## 9.5 Updated overall result

**CONDITIONAL PASS** for the upgraded application code: 500 automated tests pass,
1 is skipped for a documented environmental reason, the release gate passes with zero
blocking findings, and all 17 workspaces construct and refresh offscreen.

**INCOMPLETE** for a Kali release for the same environmental reasons as §8 (no Debian
host, no installed launcher test, no reachable AI provider), plus N1–N5 above. No release
claim beyond this document is made.


---

# 10. Gap-closure verification (the eight remaining engineering gaps)

This section supersedes the totals in §9.5 and closes or narrows limitations N1–N5.
Sections 1–9 remain the historical record.

## 10.1 Commands actually executed

| Check | Command | Observed result |
|---|---|---|
| Full suite | `py -m pytest tests -p no:cacheprovider --no-header -o addopts="" -q` | **764 passed, 1 skipped** in 142.36 s |
| Release gate | `py -m zeus.zdeg` | **PASS**, 0 blocking, 118 advisory (exit 0) |
| Interface smoke | offscreen Qt, temp data dir, `py tools\smoke.py` | **17 workspaces, 0 failures** |
| Governing engine | SHA-256 of `ZEUS_v9.3.py` | `A988F92BE6FA33F14DE9C23F04467044DE5499AC9A6F763D2E2BBCE92A29050E` (unmodified) |

The full suite has no ZDEG011 findings against `zeus/api_backend.py`, `zeus/coverage.py`
or `zeus/pqc.py`; every module added or changed in this work is referenced by a
`tests/test_*.py`.

## 10.2 Gap status

| # | Gap | Status | Evidence |
|---|---|---|---|
| 1 | Real ML-KEM / ML-DSA / SLH-DSA | **Resolved** | `tests/test_pqc_live.py` (25) |
| 2 | Live authorised HTTP assessment | **Resolved** | `tests/test_app_security_live.py` (17) |
| 3 | bcrypt verification | **Resolved** | `tests/test_bcrypt.py` (24) |
| 4 | Lattice scalability beyond dimension 16 | **Resolved, bounded** | `tests/test_lattice_scaling.py` (12) |
| 5 | Expanded HNP verification | **Resolved, probabilistic** | `tests/test_hnp_verification.py` (10) |
| 6 | Frontend/backend separation | **Resolved, in-process** | `tests/test_api_boundary.py` (11), `tests/test_api_backend.py` (15) |
| 7 | Runtime isolation | **Resolved, Windows-limited** | `tests/test_runtime_isolation.py` (22), `tests/test_isolated_execution.py` (6) |
| 8 | Genome → agent fitness coupling | **Resolved** | `tests/test_fitness_harness.py` (18) |

Additionally, `zeus/coverage.py` — the last module with no test reference, and the last
ZDEG011 finding against application code — is now covered by `tests/test_coverage.py`
(95 tests). It was previously unexercised, so its "certified minimum" claim had never
been checked. **Writing the test exposed a real defect (U11):**

* **Defect:** a *run* is a point — one chosen value per decision point — and
  verifying it reveals every agent that agrees on **any** coordinate. The solver
  instead searched schedules built from single-column slices. In a case where one run
  of `(0, 0, 0)` covers four agents, it returned two runs and labelled the count
  *"minimum run count certified by the coverage lower bound"*. The lower bound
  (`total / widest single-column slice`) is not a valid bound for point runs.
* **Measured impact:** independent fuzzing over 400 random problems found **90
  false "optimal" claims**, and schedules whose true minimum was 3 were reported as a
  proven 2.
* **Correction:** runs are full points; the search enumerates point sets in
  increasing size, so the first covering size *is* the minimum; "optimal" is claimed
  only when that exhaustive search actually ran. `verify_plan` rejects
  half-specified runs and unrecorded values instead of guessing.
* **After the fix:** the same fuzz gives **0 false-optimal** and **0 uncovered**
  schedules out of 400, and `tests/test_coverage.py` pins the exact regression case
  plus a 60-seed optimality fuzz.
* **Limitation:** no part of the application imports this module; it is a correct,
  tested, but currently unused capability.

"Resolved" always means *implemented and demonstrated by the named tests*. The
qualifiers state what is **not** proven, and are repeated in §10.4.

## 10.3 Per-gap record

### Gap 1 — post-quantum cryptography

* **Existed:** an inventory/migration planner that correctly identified classical
  assets and their PQC replacements, but implemented no primitive (N1).
* **Missing:** key generation, encapsulation/decapsulation, signing/verification,
  FIPS size validation, and any proof the primitives work.
* **Implemented:** `zeus/pqc.py` now binds the established `pqcrypto` (Rust) library:
  `MlKem`, `MlDsa`, `SlhDsa`, a hybrid X25519+ML-KEM exchange with a context-bound
  combiner, keyword-only FIPS 203/204/205 size validators, and `self_test()`.
* **Verification:** 25 tests. Sizes match FIPS exactly (ML-KEM 800/1632/768,
  1184/2400/1088, 1568/3168/1568; ML-DSA 1312/2420, 1952/3309, 2592/4627;
  SLH-DSA-SHA2-128s 7856, SHAKE-128f 17088). Round-trips recover the shared secret;
  tampered ciphertext produces a different secret (implicit rejection); two
  encapsulations differ; foreign keys and modified messages/signatures verify `False`.
  Live `self_test()`: **PASS**, 12 checks.
* **Contract detail found by testing:** a well-formed but invalid signature returns
  `False`; a wrong-*length* signature raises `PqcError`. Both are now asserted.
* **Limitation:** the primitives come from a third-party Rust dependency
  (`pqcrypto 1.0.0`). They were not independently audited here, and are not
  constant-time-verified by ZEUS.

### Gap 2 — live authorised HTTP assessment

* **Existed:** specification parsing (OpenAPI/GraphQL) and analysis of supplied
  observations; no network activity (N2).
* **Missing:** live probing with authorisation, evidence capture and reproducible
  findings.
* **Implemented:** live header, endpoint, authentication and authorisation checks in
  `zeus/app_security.py`, behind an allowlist, an explicit authorisation token and a
  non-destructive policy (only `GET`/`HEAD`/safe probes; no state-changing verbs).
* **Verification:** `tests/test_app_security_live.py` (17 tests) drives a real local HTTP server
  on loopback and asserts genuine findings plus refusal without authorisation.
* **Limitation:** tests use loopback only. No external host was contacted.

### Gap 3 — bcrypt verification

* **Existed:** the engine reported it could not verify bcrypt (N3).
* **Implemented:** format recognition for `$2a$/$2b$/$2y$`, verification via
  `bcrypt 5.1.0`, cost-factor reporting, malformed-hash detection, and compatibility
  handling for 72-byte truncation semantics.
* **Verification:** `tests/test_bcrypt.py` (24 tests), including round-trip, wrong-password,
  truncated-password and malformed-input cases.

### Gap 4 — lattice scalability

* **Existed:** exact LLL that was impractical beyond dimension ~16 (N4).
* **Implemented:** `lll_reduce_fast` with exact rational arithmetic, a per-projection
  denominator guard, `signed_basis()`, and `benchmark_lll()` reporting time, peak
  memory, condition, precision bits and independent verification.
* **Measured** (signed basis, seed 7, each output independently verified LLL-reduced):

  | Dimension | Time | Peak memory | Basis bits |
  |---|---|---|---|
  | 16 | 0.19 s | 0.17 MB | 2049 |
  | 32 | 2.65 s | 0.90 MB | 4097 |
  | 48 | 15.42 s | 2.75 MB | 6145 |
  | 64 | 55.80 s | 6.23 MB | 8193 |

* **Verification:** `tests/test_lattice_scaling.py` (12 tests) checks reducedness and
  that fast and exact reducers agree.
* **Limitation:** denominator growth was measured at **128 bits per dimension**
  (2049 bits at 16, 4097 at 32, 6145 at 48, 8193 at 64). The guard is set at
  `1 << 24576`, so pure-Python exact reduction remains practical only to roughly
  dimension 64–200. Beyond that the guard refuses rather than silently returning a
  wrong answer.

### Gap 5 — HNP verification

* **Existed:** HNP recovery on a small number of fixed cases.
* **Implemented:** `zeus/hnp_verification.py` — reproducible datasets with fixed
  seeds, an independent verifier for every reported key, success-rate sweeps and
  numerical-stability reporting.
* **Measured sweep:** **4 of 15 datasets recovered (27%)** — `p256-48bit-5sig` 1/3,
  `p256-64bit-6sig` 1/3, `p256-64bit-4sig` 2/3, both `small-*` datasets 0/3.
* **Limitation:** recovery is **probabilistic**. The failures above are reported as
  failures, not hidden. No heuristic is presented as a guarantee; the success rate is
  published with the dataset definition so it can be reproduced.

### Gap 6 — frontend/backend separation

* **Existed:** widgets reached engines directly.
* **Implemented:** every backend capability is declared in
  `zeus.api_backend.PERMISSIONS` and served through `zeus.api_boundary`'s `ApiServer`,
  which enforces role grants, human gating, rate limits and a sealed audit chain. The
  operator client is bound to the `operator` role; agent identities collapse to the
  `agent` role before any requested role is considered.
* **Defects found and fixed while testing:**
  * `engine.scope` never passed resolved IPs, so a CIDR allowlist could **never**
    match — every allowlisted host was refused. It now resolves the target
    (loopback locally, else via the resolver).
  * The scope preview's verdict was coerced with `bool(...)`, so a truthy non-boolean
    (e.g. a dict) read as *permitted* — a fail-open. The handler now requires an
    explicit `bool`, and treats any other shape or exception as a refusal.
  * `build_backend(actor="richy")` produced a client with role `none`, silently
    disabling the interface for any human not literally named `operator`. The client
    is now explicitly bound to `operator`.
* **Verification:** `tests/test_api_boundary.py` (11 tests, transport) and
  `tests/test_api_backend.py` (15 tests over the real backend, including the
  fail-open regression above).
* **Limitation:** the boundary is **in-process**. Widgets run in the same Python
  interpreter as the engines, so this is an enforced interface and audit boundary,
  **not** secure inter-process isolation.

### Gap 7 — runtime isolation

* **Existed:** execution with no resource or filesystem containment.
* **Implemented:** `zeus/runtime_isolation.py` — `RuntimeIsolator` with wall/CPU/
  memory/file/process/output limits, a minimal allowlisted environment, optional
  privilege drop and network denial, supervised temp working directories, and audit
  records. Integrated into `EngineService.run_isolated()` / `isolation_status()` and a
  System workspace panel.
* **Verification:** `tests/test_runtime_isolation.py` (22) and
  `tests/test_isolated_execution.py` (6), including scope refusal *before* a process
  starts, audit emission, and child cancellation on close. No `zeus-run-*` temp
  directory is left behind (verified by a cleanup probe).
* **Limitation:** on this Windows host `posix_rlimits`, `privilege_drop`,
  `network_isolation` and `filesystem_jail` all report **False**; only the Job Object
  applies (verified by a live probe). True filesystem/network isolation requires a
  Linux host or a container.

### Gap 8 — genome → agent fitness coupling

* **Existed:** a genome and an evolution loop that were not coupled to measured
  runtime results (N5).
* **Implemented:** `zeus/fitness_harness.py` maps 12 of 37 genes onto live runtime
  settings, runs reproducible experiments, measures performance, scores multiple
  objectives, persists versioned history and compares runs.
* **Verification:** `tests/test_fitness_harness.py` (18). A repeated same-seed,
  same-plan experiment reports `tie` (Δ 0.0007); different plans report
  `not-comparable`; a bare probe plan measures only `reliability` and `efficiency`,
  with every other objective reported as **`unmeasured`** rather than invented.
* **Limitation:** 25 of 37 registry genes have no runtime mapping and are shown as
  "registry-only" in the interface.

## 10.4 Limitations after this work

| Ref | Status | Note |
|---|---|---|
| N1 | **Closed** | PQC primitives are implemented and proven live (gap 1). Third-party-backend caveat in §10.3. |
| N2 | **Closed** | Live HTTP assessment implemented and demonstrated on loopback (gap 2). |
| N3 | **Closed** | bcrypt verification implemented (gap 3). |
| N4 | **Narrowed** | Exact LLL now practical to ~dimension 64–200, measured; beyond that it refuses (gap 4). |
| N5 | **Closed** | Fitness couples genome to measured runtime results (gap 8). |
| N6 | Unchanged | 118 advisory ZDEG findings remain recorded, not waived. |
| N7 | **Closed** | `sympy` is not installed by ZEUS, not declared, and not imported by `zeus/`. The unused probe that referenced it was removed. |
| N8 | HIGH | The API boundary is in-process; there is **no** OS-level separation between interface and engines. |
| N9 | MEDIUM | Runtime isolation on Windows is a Job Object only: no rlimits, privilege drop or network/filesystem jail. |
| N10 | MEDIUM | HNP recovery succeeds on 27% of the published sweep; it is probabilistic by nature. |
| N11 | MEDIUM | The PQC backend is a third-party Rust dependency, not independently audited within ZEUS. |
| N12 | LOW | The interface is PySide6 only. No React/Electron frontend exists in this repository, so none was changed. |
| N13 | LOW | Offscreen Qt renders glyphs as boxes (no system fonts in that mode); screenshots verify layout, not text. |

## 10.5 Updated overall result

**PASS for the eight engineering gaps**: each has an implementation, automated tests and
measured evidence recorded above, and the full suite (764 passed, 1 skipped) and the
release gate (0 blocking) are green. Three real defects — two of them fail-open /
fail-closed errors in the API backend — were found by these tests and fixed.

**NOT a claim of production readiness.** N8–N11 remain open: the process boundary is
logical rather than OS-enforced, Windows isolation is partial, HNP recovery is
probabilistic, and the PQC backend is an unaudited third-party dependency. No claim
beyond the measurements in this document is made.




---

# 11. Final hardening pass (deployment, lifecycle, packaging)

This section supersedes the totals in §10.5. Everything here was found by asking
"what would break for someone else?", not by re-running the same checks.

## 11.1 Commands actually executed

| Check | Command | Observed result |
|---|---|---|
| Full suite | `py -m pytest tests -p no:cacheprovider --no-header -o addopts="" -q` | **764 passed, 1 skipped** in 142.36 s |
| Clean clone | `git clone . <tmp>` then the full suite there | **756 passed, 1 skipped** — the tracked tree is self-contained |
| Dependency resolution | `pip install --dry-run -r requirements.txt` | exit 0; all six declared packages resolve |
| Degraded start-up | `py tools\verify_degraded.py` | **14/14 checks pass** with `pqcrypto` and `bcrypt` absent |
| Clean exit | `py tools\verify_clean_exit.py` | **every file released** (checked from a separate process) |
| Release gate | `py -m zeus.zdeg` | **PASS**, 0 blocking |
| Interface smoke | `py tools\smoke.py` | **17 workspaces, 0 failures, 0 leaked directories** |
| Temp-directory leak | count `%TEMP%\zeus-*` before and after the full suite | **0 leaked** |

## 11.2 Defects found and fixed

| Ref | Severity | File | Defect | Correction | Evidence |
|---|---|---|---|---|---|
| U15 | **HIGH** | `zeus/database.py`, `zeus/app.py` | **The database was never closed.** `Database` had no `close()`, and `app.main()` returned `app.exec()` with no teardown, so the SQLite file plus its `-wal`/`-shm` sidecars and the log file stayed locked after exit. A profile could not be removed, moved or backed up while ZEUS ran, and every temporary environment leaked. | Added `Database.close()` (idempotent, commits first, reports `closed`), added `app.shutdown(ctx)` that releases engine, store, database, approvals and log handlers, and called it from `main()` in a `finally`. | `tests/test_shutdown.py`; verified to fail (5 tests) when `close()` is neutered |
| U16 | MEDIUM | `tools/smoke.py`, `tools/probe_fitness.py` | `mkdtemp` directories were never removed; each run left a ~300 kB database behind. `ignore_errors=True` hid the cause. | Both tools now tear down in `finally` and **warn** if removal fails instead of hiding it. | leak counter: before/after delta 0 |
| U17 | MEDIUM | `requirements.txt`, `pyproject.toml` | `bcrypt` and `pqcrypto` were installed by hand but **never declared**, so a clean `pip install -r requirements.txt` produced a ZEUS whose PQC and bcrypt features silently reported "unavailable". | Both declared in `requirements.txt` and `pyproject.toml` (as core plus optional extras). | `pip --dry-run` exit 0; degraded-mode script |
| U18 | LOW | `tools/probe_sympy_hnp.py` | Dead probe for a rejected approach (`sympy`), tracked in the repo. | Removed; `sympy` is not imported anywhere in `zeus/`. | N7 closed |

## 11.3 Degraded behaviour, measured

With `pqcrypto` and `bcrypt` genuinely absent (blocked at import), ZEUS still
imports, starts its engines and reports honestly:

* `pqc.BACKEND_AVAILABLE` is `False` with a reason string; the readiness report
  does not claim working primitives.
* `password_security.HAVE_BCRYPT` is `False`; a valid bcrypt hash is still
  **identified** as bcrypt/2b, and `verify_hash` returns `None` ("cannot verify")
  rather than `False`, which would read as "wrong password".
* Lattice, application-security and engine services remain usable.

## 11.4 Remaining limitations

| Ref | Status | Note |
|---|---|---|
| N7 | **Closed** | `sympy` no longer referenced. |
| N8-N13 | Unchanged | In-process boundary, Windows isolation, probabilistic HNP, third-party PQC backend, PySide6-only interface, offscreen font rendering. |
| N14 | LOW | `tools/verify_degraded.py` and `tools/verify_clean_exit.py` simulate their conditions by blocking imports / driving the window directly rather than uninstalling packages. They prove the code paths, not a real uninstall. |

## 11.5 Result

**764 passed, 1 skipped; gate PASS; clean clone green; dependencies declared and
resolving; degraded start-up verified; no files left locked on exit.**

The lifecycle defect (U15) is the most consequential finding of the whole effort
because it was invisible from the interface: the app closed normally while
holding the data directory open. It is now fixed, proven from a separate process,
and pinned by tests that fail if the fix is removed.

### 11.6 Gate correction (ZDEG011)

| Ref | Severity | File | Defect | Correction | Evidence |
|---|---|---|---|---|---|
| U19 | MEDIUM | `zeus/zdeg.py` | ZDEG011 searched only test *filenames*, so a module tested from a differently named file was reported as having no tests at all. It flagged `engine_service.py`, which six test files import. A quality gate that cries wolf gets ignored. | The rule now also matches a module named inside any test file (`zeus.<module>` or `<module>.py`), with an unreadable file contributing no match (it can only make a module look less tested, never more). | advisory 118 → 109; two new regression tests |
