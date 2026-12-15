# ZEUS v9.3 — DNA evolutionary intelligence, cryptography and fusion

Engineering report for the *DNA Evolutionary Intelligence & Advanced Cryptography Fusion*
directive, executed as **EXTEND. INTEGRATE. FUSE. NEVER REPLACE.**

Every status in this document was produced by a command executed in this working tree on
**2026-12-12**, on **Windows 11, Python 3.14.5, PySide6 6.12.1**. Where something was not
executed it is labelled **NOT TESTED** instead of being asserted.

---

## 1. Audited architecture (before editing)

The shipped engine `ZEUS_v9.3.py` was read, not modified (SHA-256 unchanged:
`A988F92B…A29050E`, mtime 2026-12-12 01:08).

| Component | Location | Contract | Decision |
|---|---|---|---|
| `CryptoVault` | engine L400 | MAGIC `ZEUSV1`, Scrypt (N=2¹⁷ wrap / 2¹⁵ blob), AES-256-GCM | **kept as the only secret store**; not wrapped, not duplicated, never touched by evolution |
| `GENOME_SCHEMA` | engine L1149 | 18 genes with `(lo, hi, step, type)` | extended in-memory by a registry overlay; the dict itself is read-only |
| `DEFAULT_GENOME` | engine L1170 | 18 default values | read; hardened defaults are applied on top (see §4) |
| `Genome` | engine L1177 | `get`, `clamp`, `mutate`, `crossover` | left intact; the new mutation/recombination engines sit beside it and produce clamped, validated children |
| `Evolution` | engine L1946 | fitness, `record`, population, champion, `next_generation`, `audit`, `propose_patch`, `verify`, `promote`, `hot_cycle` | left intact; `EvolutionLab` records into its own tables and hands the live genome back |
| tables `genomes`, `metrics`, `journal` | engine | used by the engine | **not modified, not renamed, not repopulated** |

Consequence for data safety: there is no migration of engine tables, no rewrite of user
genomes and no change to the vault format. Everything new lives in `zeus/` plus additive
`evolution_*` / `crypto_experiments` tables (§5).

---

## 2. Components created

| File | Purpose | Lines |
|---|---|---|
| `zeus/genome.py` | gene registry: 10 categories, 37 genes (18 engine + 19 app), dataclass `Gene` with id/name/description/kind/range/step/default/deps/rules/error budget/version, `clamp`, `validate`, `compatible`, `fingerprint`, `diff`, `history` | 570 |
| `zeus/fitness.py` | 10-dimensional fitness (`accuracy, reliability, finding_quality, fp_rate, efficiency, resource_use, regression, coverage, crypto_accuracy, defensive_quality`), weight redistribution over measured dimensions, `compare` verdicts incl. `insufficient-data` | 190 |
| `zeus/evolution_engine.py` | mutation engine (`uniform/step/boundary/adaptive`, seeded, evidence-scaled, dependency-checked) and recombination engine (parent selection, per-gene inheritance, compatibility gate, lineage) | 380 |
| `zeus/evolution_lab.py` | `Sandbox` (isolated evaluation), `EvolutionLab` (propose → evaluate → compare → promote/rollback, backups, audit) | 430 |
| `zeus/crypto_engine.py` | cryptographic analysis: entropy/χ²/IoC/byte statistics, encoding detection, ciphertext identification, hash ID, primitives (AES-128/192/256 CBC/CTR/GCM, RSA-PSS, ECDSA, Ed25519, X25519, HMAC, SHA-2/3, PBKDF2, Scrypt, Argon2, HKDF), certificate analysis, weak-config audit | 760 |
| `zeus/crypto_lab.py` | CTF/analysis lab: single-byte & repeating-key XOR, Caesar, frequency analysis, encoding chains, known-plaintext verification, experiment recording + reproduction | 430 |
| `zeus/widgets/dna.py` | `HelixView` (interactive B-DNA double helix), `GeneDraw`, `HelixLegend` | 425 |

## 3. Components extended (not replaced)

| File | Change |
|---|---|
| `zeus/context.py` | `_bootstrap_labs()` builds `ctx.registry`, `ctx.evolution`, `ctx.crypto`; every action is written to the existing hash-chained audit log |
| `zeus/database.py` | additive tables + methods (§5); all lineage queries break timestamp ties with `rowid DESC` |
| `zeus/workspaces/evolution.py` | rewritten around the existing engine editors: StatTiles, `HelixView`, gene detail view, REGISTRY / LAB / MEMORY / GENOME tabs. The original genome editors and APPLY/MUTATE/RESET/SAVE controls are preserved in the GENOME tab |
| `zeus/workspaces/__init__.py`, `zeus/widgets/nav.py` | register the new `CRYPTOGRAPHY` workspace (`crypto`), `EVOLUTION` glyph switched to the new helix |
| `zeus/icons.py` | new `helix` glyph, painted by the same `paint_glyph` path as the other 34 |
| `zeus/config.py` | defect D9 fix (§8) |
| `zeus/workspaces/crypto_ws.py` | CRYPTOGRAPHY workspace: IDENTIFICATION, CTF LAB, MATHEMATICS, AUDIT, ASSISTANT, EXPERIMENTS |

## 4. Gene registry

* 37 genes across 10 categories: `analysis, ai, performance, resource, recon, defensive,
  reliability, crypto, math, routing`.
* Every gene carries: `identifier` (`ZG-<CAT>-<name>`), name, category, kind, low/high/step,
  description, unit, default, dependencies, validation rules, error budget, origin
  (`engine`/`app`) and version.
* Engine genes keep the engine's own `(lo, hi, step, type)`; the overlay adds metadata only.
* **Hardened defaults, deliberately different from the engine midpoint:** `verify_tls=1` and
  `jitter=1`. The engine's midpoint default would compute `verify_tls=0`; the registry never
  proposes below the hardened value and rejects it in `validate` and in `compatible`.
* `regression_guard` is pinned to `1` (a genome cannot evolve itself into skipping the
  sandbox): range `[1, 1]`, which the tests assert explicitly.

Mutation engine:

* strategies `uniform`, `step`, `boundary`, `adaptive`;
* seeded (`random.Random(seed)`) → the same output for the same seed (tested);
* evidence from recorded runs scales the step (worse-than-expected gene ⇒ wider
  exploration, better ⇒ finer refinement);
* every mutation is clamped, validated, dependency-checked and written to
  `evolution_mutations`; a rejected change is stored with its reason.

Recombination:

* parents from `evolution_genomes`, per-gene 50 % inheritance, `registry.compatible()` gate;
* incompatible parents produce a `rejected` child whose changes carry the refusal reason;
* generation = `max(parent generations) + 1`, `parent_a`/`parent_b` recorded.

## 5. Database changes (additive only)

Six tables, all `CREATE TABLE IF NOT EXISTS`, three indexes. `SCHEMA_VERSION` stays `2`.

| Table | Contents |
|---|---|
| `evolution_genomes` | uid, created, generation, parent_a, parent_b, origin, genes, fingerprint, fitness, status, note |
| `evolution_runs` | evaluation record: suite, sandbox, metrics (measured dimensions + checks), fitness, passed, detail |
| `evolution_mutations` | gene, strategy, old/new value, rate, accepted, reason |
| `evolution_champions` | promotion history: genome, fitness, previous champion, actor, note |
| `evolution_rollbacks` | from/to genome, reason, actor |
| `crypto_experiments` | title, kind, input, result, genome uid, fingerprint, reproducible, project id |

Methods added: `add_genome, genomes, genome, update_genome, add_evolution_run,
evolution_runs, add_mutation, mutations, add_champion, champions, current_champion,
add_rollback, rollbacks, add_experiment, experiments, experiment`.

## 6. DNA visualisation

`HelixView` draws a B-DNA double helix (10.5 base pairs per turn, 2π/10.5 rad per rung):

* two backbones sampled as sine/cosine paths in helix space, run-split at the depth sign so
  the strand passing behind the axis is drawn at 70 % alpha — real depth, not a ribbon;
* one visible base-pair rung per gene, both nucleotide labels (`A C G T`), hydrogen-bond
  hint at the axis, gene label on the front side only;
* colour = gene category, brightness = value inside the range; selected rung gets a
  bracket, hovered rung gets a halo; a 50 ms phase timer drives the rotation and is
  disabled when the theme sets `reduced_motion`;
* hover/click/keyboard select emit the **real gene dict**; the detail view prints
  identifier, name, category, kind, value + range, dependencies, version, origin, evolution
  history (from `evolution_mutations`), fitness contribution (from the latest
  `evolution_runs`) and validation status. Nothing is invented: a missing measurement is
  printed as `—`.
* with no registry rows the widget paints an explicit empty state instead of a fake helix.

Captured offscreen render of the real workspace (37 genes from the live registry, no mock
data): [`evolution-workspace-offscreen.png`](evolution-workspace-offscreen.png). The boxes are
the headless platform's missing fonts (L1), not a rendering fault.

## 7. Cryptography engine

* **Coverage:** AES-128/192/256 in CBC/CTR/GCM, RSA-3072 (PSS sign/verify), ECDSA P-256/384,
  Ed25519, X25519, HMAC-SHA256, SHA-2 & SHA-3 families, PBKDF2, Scrypt, Argon2id, HKDF,
  PKCS#7 padding validation, certificate parsing (subject, issuer, validity, key/signature
  algorithm) and weak-configuration audit.
* **Honesty rule:** every finding is tagged `confirmed` or `hypothesis`.
  * confirmed + `structural` — provable from the data alone (hex, base64 validity, PEM,
    bcrypt/argon2 formats, PKCS#7 structure);
  * confirmed + `verified` — a check actually ran (hash match, signature verification,
    AEAD tag);
  * hypothesis — statistical guesses (cipher family, key length, hash by length only),
    always with a confidence < 1.0.
* AES-GCM tamper rejection is tested with `cryptography.exceptions.InvalidTag`.
* `analyse_text` returns input bytes, statistics, encodings, hashes, findings and the
  confirmed/hypothesis split; `CryptoLab` records each analysis in `crypto_experiments` and
  `reproduce(id)` re-runs it and compares digests.

`CryptoVault` remains the only thing that stores keys. The crypto engine hashes, derives and
verifies; it does not replace the vault and never imports it.

## 8. Fusion workflow (implemented, gated)

```
benchmark/evaluate ─► record run (evolution_runs) ─► fitness (10 dims)
        │                                              │
        ▼                                              ▼
 evidence (gene deltas) ─► propose / recombine ─► sandbox (validation, security
                                                   boundary, dependencies, pacing
                                                   budget, stability heuristic)
                                                          │
                              compare vs champion (tolerance 0.01) ─► refuse regressions
                                                          │
                            explicit promotion approval ─► backup + champion row + audit
                                                          │
                                              rollback restores the previous champion
```

* `Sandbox` rejects any genome that would set `verify_tls=0`, break a dependency, exceed the
  pacing budget (workers × rate × timeout × retries > 30 s worst case) or fail validation.
* `promote()` raises `PromotionError` without `approve=True`, without a passing run, or on
  any regression against the champion.
* Evolution **cannot** mutate production keys, vault secrets, authorisation controls,
  security boundaries or crypto parameters: those are not genes, and genes that touch
  crypto are read-only overlays on analysis thresholds (`crypto_chi_square`,
  `crypto_rounds_pbkdf2`, `crypto_keylength_search`), each validated against its own bounds.
* Source-patch proposals remain `Evolution.propose_patch` in the engine — separate from
  genome mutation and never auto-applied.

## 9. Tests performed (all executed)

| Command | Result |
|---|---|
| `py -m pytest tests` | **156 passed, 1 skipped** in 65.29 s |
| `py tools\smoke.py` (offscreen, temp data dir) | `workspaces: 17  failures: 0` |
| `py -m zeus --list-workspaces` | 17 keys incl. `crypto` |
| `py -m zeus --version` | `ZEUS 9.3.0` |
| `py -m py_compile` on all touched modules | exit 0 |
| `py benchmarks\bench.py --ports 200` | exit 0 (§10) |
| `py benchmarks\startup.py --json …` | exit 0 (§10) |
| `py benchmarks\startup_compare.py --repeat 5` | exit 0 (§10) |

New test files:

| File | Tests | Covers |
|---|---|---|
| `tests/test_genome.py` | 20 | registry coverage, gene metadata, engine bounds preserved, hardened defaults, validation of unknown/out-of-range/rule/type violations, clamping, dependency compatibility, order-independent fingerprint, reproducible mutation, no loosening of security genes, evidence scaling, evidence extraction, recombination inheritance, incompatible-parent refusal |
| `tests/test_evolution_lab.py` | 15 | baseline champion, proposal + mutation rows, persisted dimensions, security-boundary rejection, pacing budget, approval requirement, passing-run requirement, previous champion retired, regression refusal, rollback, recombination lineage, live genome tracking, audit chain |
| `tests/test_crypto.py` | 36 | entropy bounds, IoC, χ², structural vs hypothesis labels, encoding chains, hash ID, stdlib-matching digests, verification honesty, ciphertext hypotheses, AES round trips in 3 modes + 3 key sizes, GCM tamper, PKCS#7, RSA/ECDSA/Ed25519/X25519/HMAC, KDF inventory, deterministic KDFs, weak-config audit, single-byte & repeating-key XOR recovery, known-plaintext confirmation, experiment reproduction, history |
| `tests/test_evolution_memory.py` | 6 | schema version, new tables on a fresh DB, memory readable after reopen, engine tables untouched, WAL + audit chain survive reopen, idempotent migrations |
| `tests/test_intelligence_gui.py` | 14 | rung-per-gene layout, nucleotide encoding determinism, real helix displacement, selection emits real gene, empty registry, reduced motion, EVOLUTION tabs/registry/helix, snapshot+propose, CRYPTOGRAPHY analysis, classical search + history, primitive self-check, every math panel, workspace registration |

One test is skipped by design: `test_live_genome_tracks_the_champion` skips when the random
candidate fails its checks (nothing to promote), rather than asserting on a coin flip.

Existing suites were re-run unchanged: approval matrix (15), database (6), config (9),
performance (11), function explorer (4), layout (11), GUI smoke (5), timeouts (4),
performance/timeouts untouched.

## 10. Performance — measured, not claimed

**Context build** (`benchmarks/startup_compare.py`, 5 separate processes per mode, medians,
offscreen):

| Metric | Without new layers | Full application | Delta |
|---|---|---|---|
| Qt init | 21.0 ms | 22.2 ms | +1.2 ms (noise) |
| Services (config, DB, engine, approvals, telemetry, audio, AI, theme) | 845.7 ms | 765.4 ms | −80.3 ms |
| RSS after services | 86.8 MB | 86.8 MB | 0.0 MB |

Raw samples show why a context-level delta is not a usable attribution: baseline
`[867.0, 875.4, 836.1, 845.7, 840.1]`, full `[765.4, 1019.4, 890.2, 515.6, 468.0]` — the
spread of the full mode (±200 ms) exceeds any plausible cost of the new code. **The honest
conclusion is that the new layers are below the noise floor of context startup**, not that
they made startup faster.

**Per-stage cost, measured in the same process** (medians of 5 runs):

| Stage | Median |
|---|---|
| Gene registry construction (37 genes) | 0.18 ms |
| Evolution state query (champion + lineage) | 0.70 ms |
| CryptoLab construction | 0.01 ms |
| EVOLUTION workspace build + full refresh (registry tree, helix, memory) | 174.84 ms |
| Crypto analysis of a 5-byte input (entropy, encodings, hashes, cipher ID) | 10.92 ms |
| Encoding-chain search | 0.77 ms |
| Evaluate + record one candidate in the sandbox | ~2.9 ms |

**First frame** (`benchmarks/startup.py --json benchmarks/startup_after.json`): Qt 12.0 ms,
services 579.9 ms, window+first paint 993.7 ms, **first frame 1,585.5 ms**, RSS 129.8 MB,
0.3 MB growth over 3 s, close 3,378.9 ms. The previous build of this tree measured
1,463.3 ms / 120.5 MB; both runs are single samples on a software-rasterised offscreen
platform, so **1,463 → 1,586 ms is not a regression claim** — it is run-to-run variance in
an environment without GPU compositing. It is reported rather than hidden.

**Existing benchmarks unchanged** (`bench.py --ports 200`): port scan 1.77×, normalize
60×, task scheduler 6.2×, assistant context 24.6 % smaller. The new modules are not imported
by those paths.

## 11. Defects found and fixed during this work

| ID | Severity | Module | Symptom | Fix |
|---|---|---|---|---|
| D9 | HIGH | `zeus/config.py` | `Config.update()` stored dotted keys (`ui.theme`) literally, so the settings dialog appeared to save but never applied | `_expand_dotted()` merges dotted paths into nested dicts; regression test `test_update_accepts_dotted_paths` |
| D10 | HIGH | `zeus/crypto_engine.py` | `_algorithm("aes-cbc")` passed the mode suffix to the cipher factory → `ValueError` for every CBC/CTR call | `_algorithm` splits on `-`; explicit key-length and IV-length errors |
| D11 | MEDIUM | `zeus/evolution_lab.py` | After a promotion, a stale champion could keep `status='champion'` because status was written but never repaired | `_mark_champion` derives the champion from the lineage row and retires every other genome |
| D12 | MEDIUM | `zeus/crypto_lab.py` | `encoding_chain` stopped at the first plausible layer, so base64(base64(x)) returned half-decoded text | Layers are scored with a "still encoded" bonus; the innermost layer is advertised first |
| D13 | LOW | `zeus/workspaces/crypto_ws.py` | Analysis ran on the UI thread for large inputs | `run_async` + `Bridge`, results marshalled back to the GUI thread |
| D14 | LOW | `zeus/database.py` | Lineage ordering was ambiguous because `ts` has second precision and ties reordered | `ORDER BY ts DESC, rowid DESC` on every lineage query |

## 12. Limitations and items not implemented

| Ref | Item | Status |
|---|---|---|
| L1 | Manual interactive GUI review | **NOT TESTED** — headless agent environment; all GUI evidence is offscreen automation, and the offscreen platform here has *zero font families*, so text renders as boxes in previews. Fonts are resolved normally in the real desktop session |
| L2 | AI explanations of mutations/benchmarks | wired to `ctx.ai` with a "hypothesis, not verified" label; **no provider available in this environment, so no AI response was executed** |
| L3 | Real-world ciphertext corpus validation | the CTF lab is validated on synthetic ciphertext (known plaintext, XOR, Caesar, encoding chains); no external corpus was used |
| L4 | Argon2 parameter benchmarking | Argon2id derivation is exercised at low iteration counts for test speed; no memory/time calibration of production Argon2 parameters was run |
| L5 | Certificate analysis | tested on generated keys/certs, not on a live TLS handshake |
| L6 | OpenSSL compatibility | no cross-check against `openssl enc` / `openssl dgst` output was performed |
| L7 | Fitness dimensions without a real data source (`fp_rate`, `finding_quality`, `crypto_accuracy`, `defensive_quality` for non-crypto genomes) | reported as **missing**, not filled with invented numbers; weights are redistributed over measured dimensions and the grade reads `incomplete` |
| L8 | Source-patch proposals | remain the engine's `propose_patch` (separate from genome mutation, never auto-applied); the new GUI does not expose them |

## 13. Overall result

* All engine interfaces, tables, defaults and the `CryptoVault` are intact; `ZEUS_v9.3.py`
  is byte-identical.
* 156 automated tests pass (1 conditional skip), 17/17 workspaces construct and refresh.
* Measured cost of the new intelligence layers is sub-millisecond at startup and bounded
  (≈175 ms for a full EVOLUTION refresh, ≈11 ms per crypto analysis) — both reported above.
* Everything that was not executed is labelled **NOT TESTED** in §12.
* No git commit or push has been made: the working tree is ready for review.
