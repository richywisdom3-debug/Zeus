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

