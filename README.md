# ZEUS v10

Autonomous security operations and intelligence platform for **authorised** engagements. ZEUS is a
native **Python + PySide6** desktop application with an in-process API boundary, scoped execution
gates, a hash-chained audit trail, fourteen specialised agents, threat intelligence, a knowledge
vault, an exploration graph, cryptography and DNA-evolution labs, report generation and an
uncensored AI assistant. It also ships a standalone single-file engine, `ZEUS_v9.3.py`, with a
Tkinter Neo-Matrix dashboard for Kali/Linux, offline use and remote-Kali orchestration.

**v10 closes the external-validation loop** on top of that v9.3 core (the engine and its 58-test
selftest are untouched):

- **traffic evidence** — a loopback HTTP/HTTPS recording proxy with mandatory header redaction,
  size caps, a local CA and first-class evidence links (`zeus/traffic.py`);
- **planner → intent → worker campaigns** — durable, lease-claimed, budgeted, pausable, resumable
  and scope/approval gated (`zeus/planner_loop.py`);
- **asset + exploration graph with coverage anchors** — deterministic deduplicated assets, lineage
  edges, forward/reverse anchor lookup and honest coverage counters (`zeus/dual_graph.py`);
- **authenticated network API server** — the *same* `ApiServer` boundary over loopback HTTP, adding
  no policy of its own (`zeus/api_server.py`, `python -m zeus --serve`);
- **AI degraded mode** — when model endpoints are dead, ZEUS stays usable and says so: bounded
  fail-fast, cool-down, model failover, explicit status, automatic recovery.

**No React, no TypeScript, no JavaScript, no Electron, no HTML/CSS frontend.** Every ZEUS screen is
Qt Widgets and QPainter; the standalone engine uses Tk.

> **Verification status (this session):** `866 passed, 1 skipped` of 867 pytest tests on Windows 11
> (Python 3.14.5, PySide6 6.12.1); `tools/smoke.py` 19 workspaces / 0 failures; standalone
> `--selftest` 58/58; `python -m zeus.zdeg` PASS. Full evidence, benchmarks and limitations are in
> [`VERIFICATION.md`](VERIFICATION.md) and [Â§31](#31-v10--integrated-external-validation-workflow).

---

## 1. Overview

### Launching it

| Platform | How you launch |
| --- | --- |
| Windows | double-click **`Zeus.vbs`** (no console window) or `Zeus.bat`; or `python -m zeus` |
| Kali/Debian | run `./install_kali.sh` once, then **Applications → ZEUS**, or type `zeus` |
| Any | `python -m zeus` (window + API), `python -m zeus --serve` (API only), `python -m zeus --no-api` (window only) |

One launch brings up the whole system: the cockpit window, the in-process boundary, the embedded
agent stack and the authenticated API on `http://127.0.0.1:8765`. Nothing else has to be started
separately.

ZEUS combines two products in one repository:

1. **PySide6 desktop application (`zeus/`, run with `python -m zeus`)** — the full cockpit:
   19 workspaces (including the v10 Validation workspace for campaigns, traffic evidence and
   coverage), specialised agents, approval matrix, runtime isolation, VPN management,
   cryptography/PQC lab, DNA evolution lab, reporting, and AI assistant. It loads the standalone
   engine by path for scanning, payloads, OPSEC and scope primitives instead of duplicating them.
2. **Standalone single-file engine (`ZEUS_v9.3.py`, run with `./zeus-cli`)** — a Kali-first
   recon → plan → exploit → report orchestrator with a Tk dashboard, offline mind, reflex shell and
   remote-Kali execution. It has no PySide6 dependency and keeps its own CLI.

Both share a common goal: make security tooling auditable, scope-aware and measurable instead of a
collection of unlogged shell commands.

## 2. Mission

Provide an operator-grade, **local-first** security operations workspace that:

- refuses to act outside an authorised scope unless a human approves it;
- records what happened in a tamper-evident audit chain;
- routes work across specialised agents and real engine primitives instead of faking results;
- measures its own performance honestly (including reporting where sub-2 ms is *not* achieved);
- evolves its planner genome under explicit validation, promotion and rollback controls;
- lets an operator verify every claim from the repository: tests, benchmarks, audit log and reports.

## 3. Key capabilities

- **Scoped execution and approvals** — deny-by-default project allowlists, denylist precedence,
  risk tiers `T0`–`T5`, auto-approve levels with kill switch, optional approval timeout.
- **Gated operator terminal** — fixed verb set (`scan`, `probe`, `payloads`, `stage`, `leak`,
  `vpn status|route|up|down`, `audit`, `findings`, `genome`, …) with no raw shell.
- **14 specialised agents** — registry with aliases, task routing, scope admission, status and
  execution history, reachable through the in-process API boundary.
- **Unified orchestration** — background operation pipeline (`authorize → scan → plan → gated
  execute`), task scheduler with priority, multi-agent role routing with independent validation,
  and a coordinator agent for cross-domain tasks.
- **In-process API boundary** — declared capabilities, role permissions, rate limits, argument
  validation, approval gating and hash-chained API audit records (`zeus/api_boundary.py`,
  `zeus/api_backend.py`). The desktop app uses it in-process; v10 also exposes the same boundary
  over authenticated loopback HTTP (`zeus/api_server.py`) without adding a second policy layer.
- **v10 external validation loop** — recorded traffic evidence (`traffic.py`), planner → intent →
  worker campaigns (`planner_loop.py`), asset + exploration graph coverage (`dual_graph.py`), an
  authenticated loopback **network** HTTP API (`api_server.py`, `python -m zeus --serve`) and AI
  degraded mode. Details and measured latency in §31.
- **AI assistant (`chat` workspace)** — uncensored BitLLM default, provider/model selectors,
  streaming tokens, automatic fallback when BitLLM is unavailable and an explicit degraded status
  (bounded fail-fast, cool-down, automatic recovery); FreePi, OpenAI-compatible and Ollama
  providers are supported.
- **Cryptography lab** — classical ciphers/encodings, hash/entropy statistics, ECDSA/lattice/PQC
  (ML-KEM, ML-DSA, SLH-DSA when `pqcrypto` is installed), password and bcrypt analysis, keys,
  integrity verification and verification reports.
- **DNA evolution lab** — gene registry, mutations/recombination, sandboxed evaluation, fitness
  harness, promotion/rollback, version/module genomes, adaptive optimisation, regression testing,
  capability mapping and health monitoring.
- **Runtime isolation** — subprocess execution with resource limits and platform sandboxing
  (bubblewrap/unshare on Linux where available).
- **VPN management** — generic OpenVPN/WireGuard start/stop/status/route via terminal verbs, API
  capabilities and the standalone engine (provider-agnostic).
- **Knowledge, intel and graph** — Markdown vault with wikilinks/backlinks, IOC intelligence with
  provenance/confidence, and an attack-path graph model.
- **Reporting** — PDF (ReportLab), HTML, Markdown, JSON and CSV exports built from recorded state.
- **Standalone offline autonomy** — Python fallbacks for missing Kali tools, OfflineMind, Reflex
  shell, approval gate and remote-Kali SSH execution.

## 4. Architecture

```
┌──────────────────────────────────────────────────────────────────────────┐
│ PySide6 front end (zeus/main_window.py, zeus/workspaces/*, widgets/*)    │
│  NavRail → 19 workspaces (chat landing, ops dashboard, analyst, …)       │
└───────────────────────────────┬──────────────────────────────────────────┘
                                │ ApiClient (in-process API boundary)
┌───────────────────────────────▼──────────────────────────────────────────┐
│ zeus/api_backend.py  — permissions, validation, approval gating, audit   │
├──────────────────────────────────────────────────────────────────────────┤
│ AppContext services (zeus/context.py):                                  │
│  approvals · specialized agents · vpn · scope · engine · db · api ·      │
│  telemetry · secrets · knowledge · graph · reports · evolution · crypto  │
└───────────────┬───────────────────────────────┬──────────────────────────┘
                │ EngineService adapter         │ Pure/Python subsystems
┌───────────────▼───────────────────┐   ┌────────▼─────────────────────────┐
│ ZEUS_v9.3.py (loaded by path)     │   │ crypto_* · evolution_* · zdeg ·  │
│ recon/scan/plan/payload/opsec/vpn │   │ fitness · regression · health ·  │
│ scope guard · audit · DB · tools  │   │ optimizer · api_boundary · ...   │
└───────────────────────────────────┘   └──────────────────────────────────┘
┌──────────────────────────────────────────────────────────────────────────┐
│ Storage: config.json (atomic), SQLite + audit chain, encrypted vault,    │
│ Markdown knowledge vault, evolution journal, report exports, VPN state   │
└──────────────────────────────────────────────────────────────────────────┘
```

The governing engine file is never rewritten by the app; `zeus/zdeg.py` pins its SHA-256
(`GOVERNING_SPEC`). The GUI performs consequential calls through the API boundary; headless tools
and the standalone engine may call engines directly.

## 5. Repository structure

```
zeus/                  PySide6 application package (services, widgets, workspaces)
  workspaces/          19 workspace views (chat, ops, analyst, payloads, validation, evolution, …)
  widgets/             reusable Qt widgets (nav, header, terminal view, panels, …)
ZEUS_v9.3.py           standalone single-file engine + Tk dashboard (loaded by path)
zeus-cli               launcher for the standalone engine / Tk UI
install_kali.sh        Kali/Debian installer for the standalone engine
zeus-cli.desktop       desktop entry for the standalone Tk dashboard
packaging/             zeus.desktop, build-deb.sh (PySide6 desktop app .deb)
tests/                 46 pytest files, 867 collected tests
tools/                 smoke.py (offscreen shell exercise), make_icon.py
benchmarks/            bench.py, latency.py, startup.py, startup_compare.py + measured JSON
docs/                  SPEC.md, AGENTS.md, UI design specs, FUSION_REPORT.md
assets/                icons and image assets
VERIFICATION.md        engineering/QA record: commands, results, defects, limitations
```

Runtime files written by the standalone engine (`ai_config.json`, `zeus_memory.db`,
`zeus_system.log`, `vault/`, `vpn/`, `wireguard/`, `payloads/`, `wordlists/`, `artifacts/`,
`classified_reports/`, `evolution_journal/`, `*.bak`) are git-ignored.

## 6. Modules and subsystems

| Area | Modules (in `zeus/`) | Responsibility |
|---|---|---|
| App shell | `app.py`, `main_window.py`, `context.py`, `theme.py`, `icons.py`, `audio.py`, `startup.py` | bootstrap, window/nav, context wiring, theming, audio cues |
| API boundary | `api_boundary.py`, `api_backend.py` | capabilities, roles, rate limits, validation, audit, backend registration |
| Network API server | `api_server.py` | authenticated loopback HTTP adapter over the same boundary: bearer tokens (SHA-256 digests), roles, rate limits, body caps, per-request audit, `--serve` headless mode |
| Traffic evidence | `traffic.py` | recording HTTP/HTTPS proxy, local CA, header redaction, body caps/truncation, SQLite evidence store, evidence links, JSON/HAR export |
| Planner loop | `planner_loop.py` | durable campaigns/goals/intents/attempts/events, lease-claimed workers, dependencies, budgets, pause/resume/stop, restart recovery, scope+approval gating |
| Dual graph | `dual_graph.py` | deterministic asset nodes/edges, exploration lineage, coverage anchors with forward/reverse lookup, coverage/untested queries, integrity checks, export |
| Validation workspace | `validation.py`, workspace `validation.py` | campaign control, live traffic evidence, coverage view and report hand-off |
| Approvals & security | `security.py`, `app_security.py`, `self_protection.py`, `runtime_isolation.py` | decision matrix, app hardening, integrity baseline/posture, sandboxed runs |
| Engine & execution | `engine_service.py`, `operations.py`, `agents.py`, `specialized_agents.py`, `performance.py` | engine adapter, operation pipeline, multi-agent roles, 14 specialised agents, bounded concurrency/metrics |
| Persistence | `database.py`, `config.py`, `secrets.py`, `cache.py` | SQLite schema/audit chain, atomic JSON config, AES-GCM vault, TTL cache |
| AI | `ai_client.py`, `agents.py`, workspace `assistant.py` | provider selection, uncensored model filtering, streaming, fallback |
| Cryptography | `crypto_engine.py`, `crypto_lab.py`, `crypto_integrity.py`, `crypto_verify.py`, `crypto_report.py`, `crypto_research.py`, `ecdsa_engine.py`, `lattice.py`, `pqc.py`, `password_security.py`, `key_intel.py` | ciphers/encodings/hashes, entropy, ECDSA, lattices, PQC, passwords, key analysis, verification reports |
| Evolution | `evolution_engine.py`, `evolution_lab.py`, `genome.py`, `module_genome.py`, `version_genome.py`, `capabilities.py`, `fitness.py`, `fitness_harness.py`, `optimizer.py`, `regression.py`, `health.py`, `performance.py` | DNA evolution stack (see §13) |
| Intelligence | `knowledge.py`, `graph_model.py`, `vuln_intel.py`, `agents.py` | knowledge vault, attack-path graph, vulnerability intelligence, research/coordinator agents |
| Reporting | `reporting.py`, workspace `reports.py` | PDF/HTML/MD/JSON/CSV from recorded state |
| Source analysis | `function_explorer.py`, `coverage.py` | read-only Python AST/function exploration and coverage views |
| Networking | `vpn.py`, engine `VPNTunnel` | OpenVPN/WireGuard status, route, up, down |
| Standalone engine | `ZEUS_v9.3.py` | tools/fallback pipeline, planner, payloads, OPSEC, DB, reports, Tk UI, VPN, selftest |

## 7. Agents

The specialised registry (`zeus/specialized_agents.py`) exposes **14 agents** with aliases, task
routing and per-agent handlers over real engines:

| Agent key | Aliases | Focus |
|---|---|---|
| `cryptography` | `crypto`, `cryptanalysis` | cipher/hash identification, key and PQC helpers |
| `reconnaissance` | `recon`, `scout` | target normalisation, probes, scoped recon |
| `vulnerability_assessment` | `vuln`, `cve` | vulnerability/intel analysis |
| `code_intelligence` | `code`, `explorer` | AST/source exploration |
| `network_intelligence` | `network`, `net` | host/network posture |
| `web_security` | `web`, `websec` | HTTP/TLS/web checks |
| `infrastructure` | `infra`, `system`, `host` | system telemetry and host state |
| `opsec` | `opsec_agent`, `anonymity` | egress/DNS leak and proxy posture |
| `qa` | `quality` | validation and quality checks |
| `evolution` | `evo`, `genome` | genome/lab operations |
| `research` | `vault`, `knowledge` | knowledge vault research |
| `documentation` | `docs`, `doc` | documentation helpers |
| `reporting` | `report`, `reports` | report generation |
| `intelligence_coordinator` | `coordinator`, `intel` | cross-domain coordination |

Each dispatch returns a uniform envelope (`ok`, agent, action, result/error, timing) and is
recorded in agent history. `agents.py` adds role-separated multi-agent orchestration with
independent validation of model outputs (a validator refusal is not treated as acceptance).
Scope admission (`_scope_admit`) prevents scoped agents from acting on out-of-scope targets.

## 8. AI providers and models

### PySide6 application (`zeus/ai_client.py`)

| Provider | Default endpoint | Default model | Auth |
|---|---|---|---|
| `bitllm` (default) | `http://127.0.0.1:7778/v1` | `junmo-k/GLM-5.3-Flash-FP4-Local-Piecrust-Abliterated-MLX` | `BITLLM_API_KEY` / `T3_PI_ENDPOINT_KEY` or `local` |
| `freepi` | `https://inference.freepi.ai/v1` | `deepseek-v4.1-flash-1214-uncensored` | `FREEPI_API_KEY` |
| `openai` (external/compatible) | configured base URL | configured uncensored model | `OPENAI_API_KEY` |
| `ollama` | `http://127.0.0.1:11434` | configured | `OLLAMA_API_KEY` (default `ollama`) |
| `disabled` | — | — | — |

- BitLLM model lists are filtered to **uncensored** names (`uncensored` / `abliterated`).
- Streaming (`on_token`) is used when enabled; the app falls back to a secondary provider when
  BitLLM is unreachable.
- **Important:** the `127.0.0.1:7778` BitLLM node is a local gateway on a peer-to-peer network.
  Model weights and inference run on BitLLM peers, so generation latency is remote and variable,
  not a local sub-2 ms operation. Measured this session: time-to-first-token 1.95 s – 16.92 s
  (median 15.31 s, 3 samples), total 2.13 s – 17.08 s (median 15.52 s) for a one-word reply.

### Standalone engine (`ZEUS_v9.3.py`)

- Default provider `bitllm`; built-in model defaults are
  `deepseek-v4.1-flash-1214-uncensored` (fast and deep), with selectable uncensored models such
  as `lyber/kimi-k3.1-pro-uncensored`, `lyber/deepseek-v4.1-flash-1214-uncensored`,
  `qwen/qwen4-35b-a3b-uncensored`, `qwen3.8-27b-uncensored`.
- Also supports `freepi` and `ollama` providers via `--provider` / `ZEUS_AI_PROVIDER`.
- Saves selection in `ai_config.json` (local runtime file). Offline, **OfflineMind** selects
  commands locally and **Reflex** executes them in a persistent shell.

## 9. Tools and integrations

- **Native Kali/Debian tools** used when present: `nmap`, `hydra`, `sqlmap`, `whois`, `dig`,
  `smbclient`, `redis-cli`, `ftp`, `curl`, `netcat`, `enum4linux`, `nikto`, `whatweb`,
  `gobuster`, `ldap-utils`, `proxychains4`, `tor`, `openvpn`, `wireguard-tools`, `iproute2`,
  `socat`, `openssh-client`, `metasploit-framework`, `seclists`, `wordlists`.
- **Python fallbacks** in `ZEUS_v9.3.py` keep the pipeline working without binaries: port scan +
  banner grab, HTTP fingerprint, content discovery, SQLi probe, SMB negotiate, Redis ping,
  FTP/HTTP/SSH credential checks.
- **Remote Kali** via SSH (`--remote user@host[:port]`) with wordlist upload, path mapping and
  nmap XML retrieval.
- **AI protocol**: OpenAI-compatible `/v1/chat/completions` and `/v1/models` over HTTP.
- **Ollama / FreePi / external OpenAI-compatible endpoints**.
- **VPN tooling**: OpenVPN `.ovpn` and WireGuard `.conf`, `ip` interface/route inspection,
  privileged prefix handling (`sudo`/Windows).
- **Vault/knowledge**: Markdown notes compatible with an Obsidian-style vault.
- **Reports**: ReportLab PDF, HTML, Markdown, JSON, CSV.

## 10. Unified coordination

- **Single context** (`AppContext`) owns all services and is shared by workspaces, the API boundary
  and background operations.
- **EngineService** wraps `ZEUS_v9.3.py` by path, so GUI and engine share one scope guard, audit
  log and database.
- **Operation pipeline** (`operations.py`): `authorize → scan → plan → gated execute`, with
  progress callbacks and recorded rows.
- **Specialised manager**: alias resolution → routing → handler dispatch → history; the
  `intelligence_coordinator` agent coordinates cross-domain tasks.
- **Multi-agent orchestrator** (`agents.py`): role separation, independent validation, refusal on
  unverified outputs.
- **Task scheduler**: prioritised tasks persisted in SQLite with claim/complete lifecycle.
- **API boundary**: one permission/audit path for GUI and API callers; agent identities cannot
  self-approve.

## 11. Parallel execution

- `EngineService` uses a bounded `ThreadPoolExecutor` (max 128) for concurrent scans; the
  standalone engine uses bounded pools for port scanning and task work (`task_workers` gene,
  capped by worker limits).
- `performance.py` provides bounded worker pools, adaptive concurrency, dependency-aware job
  scheduling, streaming completion callbacks and metrics; background operation threads report
  progress to the UI via Qt signals.
- Runtime isolation pumps stdout/stderr on separate reader threads with timeouts.
- **Honest boundary:** parallel speedups were measured for ZEUS's own scheduling/scan paths
  (see §24); AI inference runs on remote BitLLM peers and is not parallelised locally by ZEUS.

## 12. Cybersecurity capability

- **Recon/scan**: target normalisation, TLS certificate probe, connect scan with planner
  expansion, payload catalogue preview/staging, egress/DNS leak test.
- **Approval matrix** (normative): denylist wins; no allowlist ⇒ `UNCONFIGURED` ⇒ prompt; `T0`/`T1`
  may auto-permit only under allowlist + armed policy; `T2`+ always requires its own decision;
  `T4`/`T5` auto-approval requires explicit confirmation; invalid tier/failure fails closed.
- **Runtime isolation**: resource limits (CPU/memory/files/processes) and optional bubblewrap or
  unshare sandbox prefixes on Linux; capability reporting per platform.
- **Self-protection**: file integrity baseline, tamper detection, posture score, audit-chain
  verification.
- **VPN**: generic tunnel up/down with recorded state, route lookup per target, interface
  listing, OpenVPN log tail, tier-4 approval for up/down.
- **Defense / assess / opsec workspaces**: hardening checks, scope previews, leak/proxy posture.
- **Intelligence**: IOC provenance/confidence, vulnerability intel, attack-path graph.
- **Standalone engine**: full pipeline, approval gate (`--approval ask`), offline fallback,
  remote Kali, OPSEC modes.

## 13. Cryptography

| Module | What it does |
|---|---|
| `crypto_engine.py` | cipher/encoding/hash identification, classical ciphers, entropy/statistics |
| `crypto_lab.py` | experiment runner and history for CTF/cryptanalysis work |
| `ecdsa_engine.py` | ECDSA key/nonce analysis |
| `lattice.py` | lattice reduction/analysis primitives (pure Python) |
| `pqc.py` | ML-KEM, ML-DSA, SLH-DSA (FIPS 203/204/205) via `pqcrypto`; reports unavailable honestly if missing |
| `password_security.py` | password strength/verification incl. bcrypt when installed |
| `key_intel.py` | key parsing/fingerprints/identification |
| `crypto_integrity.py`, `crypto_verify.py` | integrity checks and verification workflows |
| `crypto_report.py`, `crypto_research.py` | reports and research notes |
| `hnp_verification.py` | hidden-number-problem verification sweeps/benchmarks |

All cryptography tests pass in this environment, including live PQC (`pqcrypto 1.0.0`).

## 14. DNA evolution

The evolution system evaluates candidate **planner genomes** without touching live state:

| Capability | Implementation |
|---|---|
| Evolution Core | `evolution_engine.py` (`MutationEngine`, candidates/changes) + `evolution_lab.py` |
| DNA Visualization | Evolution workspace helix/lineage views in `workspaces/evolution.py` |
| Module Genome Manager | `module_genome.py` (`ModuleGenomeManager`) |
| Capability Mapping | `capabilities.py` (`CapabilityMappingEngine`) |
| Performance Intelligence | `performance.py` metrics + `fitness_harness.py` runs |
| Defect Detection | validation/bounds/security sandbox checks, `zdeg.py`, self-protection |
| Mutation Engine | `evolution_engine.py` (`MutationEngine`) |
| Evolution Experiment Engine | `evolution_lab.py` (`Sandbox`, `EvolutionLab`) |
| Adaptive Optimization | `optimizer.py` (`AdaptiveOptimizationEngine`) |
| Regression Testing | `regression.py` (`RegressionTestingEngine`) |
| Evolution Validation | sandbox checks + multi-dimensional `fitness.py` scoring + promotion gate |
| Rollback Manager | `EvolutionLab` promotion/rollback with version records |
| Version Genome Manager | `version_genome.py` (`VersionGenomeManager`) |
| Evolution History | experiment records in SQLite/`evolution_journal/`, agent history |
| System Health Monitor | `health.py` (`SystemHealthMonitor`) |

Promotion requires passing sandbox checks and beating the champion under the fitness model; live
genomes change only on explicit promotion, and rollback restores the previous champion.

## 15. Performance

Measurements are refreshed in `benchmarks/*.json`; methodology and raw numbers are in
[`VERIFICATION.md`](VERIFICATION.md).

- **Optimised components** (`benchmarks/bench.py --ports 800`):
  - port scan normalisation: 0.2278 s → 0.0044 s (**51.4×**)
  - port scan: 1.8029 s → 1.0524 s (**1.71×**)
  - task scheduler: 1.2113 s → 0.2536 s (**4.78×**)
  - assistant context: 9,855 → 7,426 chars (**24.6% smaller**)
- **Startup** (`benchmarks/startup.py`, offscreen): first frame 5,689.5 ms, services 2,079.4 ms,
  window 3,560.1 ms, RSS 135 MB, workspace refresh 229.8 ms, close 3,971.2 ms.
- **Sub-2 ms local operations** (`benchmarks/latency.py`, median, nearest-rank percentiles):
  cache hit 0.0016 ms; cache `get_or_compute` hit 0.0020 ms; `cache_key_for` 0.0137 ms;
  `cache_is_cacheable` 0.0027 ms; approval `evaluate` T0 0.0964 ms; agent resolve 0.0012 ms;
  agent describe 0.0027 ms; agent route 0.0328 ms; agent status (all) 0.0059 ms; agent history
  0.0016 ms; dispatch status (all 14) 0.0391 ms (p95 1.3813 ms, p99 1.8254 ms);
  API list agents 0.1072 ms; API route 0.1783 ms. **All 13 local metrics have median < 2 ms;
  all 13 also had p95 and p99 < 2 ms in this run** (one `api_boundary_route` sample hit 3.27 ms).
- **Where sub-2 ms does not hold:** HTTP `/v1/models` on the local BitLLM gateway (median 4.05 ms),
  loopback TCP connect (median 1.27 ms, p95 11.77 ms), internet TCP connect (median 13.34 ms),
  ICMP ping gateway (median 2.0 ms) and internet (median 9.0 ms), and model inference (seconds;
  remote P2P peers). See `VERIFICATION.md` for full tables.
- `tests/test_specialized_agents.py` asserts mean and median < 2 ms, with p95/p99 < 5 ms and a
  10 ms worst-case sanity bound for Windows scheduler outliers; every percentile is printed.
  Isolated reruns observed median 0.029–0.032 ms, p95 1.20–1.32 ms, p99 1.77–2.93 ms and worst
  2.41–3.80 ms over 560 dispatch calls (an earlier 140-call run had p95 2.50 ms under load —
  reported honestly, not hidden).

## 16. Security model

- **Deny by default.** Absent allowlist ⇒ `UNCONFIGURED` ⇒ never auto-approved.
- **Denylist wins** over every allowlist and auto-approve level.
- **Tiers** `T0` passive → `T5` outbound transfer; `T2`+ always needs its own decision.
- **Auto levels** `OFF` / `SESSION` / `PROJECT` / `PERMANENT`; arming `T4`/`T5` requires explicit
  confirmation; kill switch disarms and cancels pending requests.
- **Fail closed** on invalid tier, failed scope lookup or missing configuration.
- **Audit**: decisions, settings saves, approvals, API calls and timeouts are hash-chained;
  `verify_audit()` detects tampering.
- **Optional approval timeout** rejects stale approvals.
- **Secrets**: encrypted vault (scrypt + AES-256-GCM); capability-gated, masked unless
  `secrets.reveal` is held and a human approves. Secrets never appear in plaintext config/logs.
- **API boundary**: role permissions (operator/agent/auditor), capability checks, rate limits,
  argument contracts, agent self-approval impossible.
- **Runtime isolation**: subprocess sandboxing and limits; isolation capabilities reported
  honestly per platform.
- **Integrity**: `ZEUS_v9.3.py` SHA-256 pinned in `zdeg.py`; self-protection baseline checks.

## 17. Reporting

`zeus/reporting.py` builds reports **only from recorded state** (findings, operations, approvals
read from the database) and exports PDF (ReportLab), HTML, Markdown, JSON and CSV. The Reports
workspace drafts and reviews reports; the standalone engine emits Markdown, JSON, SARIF and HTML
reports. Evidence includes the audit trail, crypto verification reports and benchmark JSON files.

## 18. API and frontend

- **Frontend**: Qt Widgets + QPainter, built in `zeus/`; no web stack. 19 workspaces:
  `chat` (AI ASSISTANT, landing view), `ops` (Dashboard), `analyst`, `payloads`, `evolution`,
  `crypto`, `opsec`, `system`, `assess`, `defense`, `reports`, `tasks`, `intel`, `knowledge`,
  `graph`, `explorer`, `validation`, `approvals`, `terminal`.
- **API**: in-process boundary (`ApiClient` → `ApiServer`), exposed capability groups include
  `system.status`, `engine.scan`, `gating.*`, `agent.specialized`, `agent.invoke`, `vpn.*`,
  `secrets.catalogue/reveal`, `report.build`, `self_protection.audit` and others registered in
  `api_backend.py`. All calls are validated, rate-limited and audited.
- **Network API**: `python -m zeus --serve [--host H] [--port P] [--remote]` exposes that same
  boundary over loopback HTTP with bearer tokens; every request is one adjudicated
  `ApiServer.call`, so roles, approvals, rate limits and audit apply unchanged. `GET /health` is
  unauthenticated; everything else needs `Authorization: Bearer <token>` (see §31). Plaintext
  HTTP is loopback-only unless `--remote` is passed explicitly; there is no TLS listener.
- **Standalone UI**: Tkinter Neo-Matrix dashboard in `ZEUS_v9.3.py`.
- **Theme**: eDEX-style dark cockpit; palettes `matrix` (default), `tron`, `blade`, `amber`,
  `mono`, accent override and reduced-motion mode.
- **Shortcuts**: `Ctrl+1`…`Ctrl+9` workspaces, `F11` fullscreen, `Ctrl+,` settings,
  `Ctrl+Shift+A` approvals, `Ctrl+Shift+P` payloads, `Ctrl+Shift+R` reports,
  `Ctrl+Shift+O` projects, `Ctrl+R` refresh, `Esc` exits fullscreen or returns to OPS.

## 19. Hardware requirements

- **Minimum**: dual-core CPU, 4 GB RAM, 1 GB free disk, 1280×720 display.
- **Recommended**: 4+ cores, 8 GB RAM, 1920×1080 display.
- **Verified this session**: Windows 11 (`10.0.26300`), Intel64 14 logical CPUs, 23.4 GB RAM,
  Python 3.14.5, PySide6 6.12.1; offscreen Qt tests; RSS ~135 MB at first frame.
- **Linux target**: Kali/Debian with Python 3.11+ and Qt 6.5+; Wi-Fi adapter only needed for radio
  features (not used by the current workspace set).
- Model inference is offloaded to BitLLM peers; no local GPU is required by ZEUS itself.

## 20. Dependencies

Required (`requirements.txt`): `PySide6>=6.5`, `psutil>=5.9`, `reportlab>=4.0`,
`cryptography>=41`, `pqcrypto>=1.0`, `bcrypt>=4.0`.

Optional: `pyqtgraph` (richer charts), `pytest` (tests). Not used: numpy, mpmath, sympy, scipy
(see `requirements.txt`). The standalone engine needs only Python 3 + Tk (+ optional
`cryptography`), and uses Kali tools when present.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
```

## 21. Native Kali installation

### One command, then launch from the menu

```bash
./install_kali.sh
```

That installs **both** launchers and **both** menu entries:

| Where | What it opens |
| --- | --- |
| Applications menu → **ZEUS** | the PySide6 cockpit (green Matrix UI) — this is the app |
| `zeus` | same cockpit from a terminal |
| Applications menu → **ZEUS Engine** | the single-file Tk engine (terminal fallback) |
| `zeus-cli` | same engine from a terminal |

```bash
zeus                                # open the cockpit
zeus --no-api                       # cockpit without the network API
zeus-cli --selftest && zeus-cli     # engine self-check, then the Tk dashboard
```

The cockpit starts the authenticated API on `http://127.0.0.1:8765` **with** the window (one
launch starts everything); the bearer token is kept in
`~/.local/share/zeus/api-token.txt` (`%LOCALAPPDATA%\ZEUS\api-token.txt` on Windows).
`./install_kali.sh --gui-only` installs just the cockpit, `--engine-only` just the engine, and
`--no-deps` skips apt. PySide6 comes from `python3-pyside6.*`; if your distro lacks those
packages the installer says so and `python3 -m pip install PySide6` works instead.

### PySide6 desktop app (.deb)

```bash
sudo apt install dpkg-dev
./packaging/build-deb.sh                 # -> dist/zeus-ops_9.3.0_all.deb
sudo apt install ./dist/zeus-ops_9.3.0_all.deb
```

Installs `/usr/bin/zeus`, `/usr/share/applications/zeus.desktop` and the icon; data stays outside
the package. Uninstall: `sudo apt remove zeus-ops` (optionally remove the data directory).
**Not re-verified this session:** an actual `.deb` build/install on Kali (the script and
dependencies were updated; Linux packaging was not executed here).

### Data directories

| OS | Data directory |
|---|---|
| Linux | `$XDG_DATA_HOME/zeus` or `~/.local/share/zeus` |
| Windows | `%LOCALAPPDATA%\ZEUS` |
| macOS | `~/Library/Application Support/ZEUS` |
| any | `ZEUS_DATA_DIR=<path>` override |

## 22. Configuration

The PySide6 app reads `<data-dir>/config.json` with validation, atomic writes, backup recovery and
defaults merged in (`zeus/config.py`): `app` (version, geometry, reduced motion), `ui` (theme,
accent, font, density, animations), `audio`, `security` (auto-approve level/tiers/classifications,
confirmation, timeout), `project` (name, scope mode), `paths` (wordlist, vault, wordlists dir),
`ai` (provider, URLs, models, role models, personality, streaming), `terminal`, `monitoring`,
`network` (timeout, TLS verify), `knowledge`. Format an older config is upgraded by merge.

The standalone engine writes `ai_config.json` in the repo/install directory for provider/model
selection and creates its databases, vault, journal, payloads, reports and VPN state alongside
`ZEUS_v9.3.py`.

## 23. Environment variables

| Variable | Effect |
|---|---|
| `ZEUS_DATA_DIR` | Override app data directory |
| `ZEUS_NO_INTRO` | Skip startup intro |
| `ZEUS_OPERATOR` | Operator name recorded in audit/approvals |
| `ZEUS_SECRET_PASSPHRASE` / `ZEUS_VAULT_PASS` | Vault passphrase (scrypt) |
| `ZEUS_AI_PROVIDER` | Default AI provider (standalone/app where honoured) |
| `BITLLM_BASE_URL`, `BITLLM_URL` | BitLLM gateway URL (default `http://127.0.0.1:7778/v1`) |
| `BITLLM_API_KEY`, `T3_PI_ENDPOINT_KEY` | BitLLM API key (default `local`) |
| `BITLLM_MODEL`, `BITLLM_MODEL_FAST`, `BITLLM_MODEL_DEEP` | BitLLM model overrides |
| `FREEPI_BASE_URL`, `FREEPI_URL`, `FREEPI_API_KEY`, `FREEPI_MODEL*` | FreePi configuration |
| `OPENAI_API_KEY` | OpenAI-compatible provider key |
| `OLLAMA_BASE_URL`, `OLLAMA_API_KEY`, `OLLAMA_MODEL` | Ollama configuration |
| `ZEUS_WORDLIST` | Standalone engine wordlist path |
| `ZEUS_VPN_CONFIG`, `ZEUS_VPN_AUTH` | Standalone VPN config/auth defaults |
| `ZEUS_ISOLATED` | Request isolated runtime where supported |
| `ZEUS_UNCENSORED_DIRECTIVE` | Standalone uncensored system directive toggle |
| `QT_QPA_PLATFORM=offscreen` | Headless Qt for tests/smoke runs |

Never commit real keys; `.gitignore` excludes runtime state and `ai_config.json` (which stores
only provider/model names).

## 24. CLI usage

### PySide6 desktop app

```bash
python3 -m zeus                  # full interface (opens AI ASSISTANT workspace)
python3 -m zeus --no-intro       # skip boot sequence
python3 -m zeus --settings       # open settings
python3 -m zeus --data-dir /tmp/zeus-data
python3 -m zeus --version        # ZEUS 9.3.0
python3 -m zeus --list-workspaces
python3 -m zeus --engine --selftest
python3 -m zeus --selftest       # any engine flag is forwarded to ZEUS_v9.3.py
python3 -m zeus --help           # engine help
```

### Standalone engine / Tk dashboard

```bash
zeus-cli
zeus-cli --selftest
zeus-cli --toolcheck
zeus-cli 10.10.10.5
zeus-cli 10.10.10.5 --plan-only
zeus-cli 10.10.10.5 --opsec direct --approval ask
zeus-cli 10.10.10.5 --remote kali@192.168.1.50
zeus-cli --autonomy "scan 10.10.10.5" "!whoami"
zeus-cli --provider bitllm --model lyber/kimi-k3.1-pro-uncensored
zeus-cli --install-deps
```

The terminal workspace additionally accepts `vpn status`, `vpn route <host>`,
`vpn up <config> [auth]` and `vpn down` (tier-4 gated).

## 25. Testing

```bash
QT_QPA_PLATFORM=offscreen python3 -m pytest tests -p no:cacheprovider -o addopts="" -q
```

Latest full run (this session): **866 passed, 1 skipped** in 158.56 s across 46 test files
(867 collected). The single skip is a conditional random-candidate skip in
`tests/test_evolution_lab.py:156`. Covers config, database/audit chain, approval matrix, execution
scope, API boundary/backend, the v10 network API server, traffic evidence, the dual asset/
exploration graph, the planner/worker campaign loop, AI degraded-mode availability, GUI smoke/
layout/intelligence views, BitLLM AI, crypto/PQC/ECDSA/lattice/verification, evolution
lab/memory/partials/fitness/genome/zdeg, isolation, privilege boundaries, self-protection,
shutdown/timeouts, specialised agents, VPN, password security and vulnerability intel.

The v10 suites added or expanded in this session:

| File | Tests | Covers |
| --- | --- | --- |
| `tests/test_traffic_evidence.py` | 10 | loopback proxy capture, redaction, truncation, persistence, evidence links, scope refusal, HAR export |
| `tests/test_dual_graph.py` | 9 | deterministic assets/dedupe, inferred edges, lineage, anchors, coverage, hooks, migration |
| `tests/test_planner_loop.py` | 14 | atomic leases, dependencies, budgets, pause/resume/stop, restart recovery, scope/approval gating |
| `tests/test_api_server.py` | 13 | bearer auth, roles, rate limits, validation, size caps, audit chain, no secret leakage, shutdown |
| `tests/test_ai_degraded_mode.py` | 8 | dead endpoint, fail-fast, failover, no stream replay, cool-down, recovery, thread safety |
| `tests/test_validation_loop_integration.py` | 3 | full scope to report chain, plus approved and refused approval-gate paths |

Other checks:

```bash
python3 tools/smoke.py           # 19 workspaces built/refreshed, 0 failures
python3 ZEUS_v9.3.py --selftest  # 58/58 passed
python3 -m zeus.zdeg             # passes with no blocking findings
```

`test_bitllm_ai.py` was made hermetic by monkeypatching live model listing, and its expectations
updated to the new uncensored default model. `test_layout.py` expects `chat` as the first
workspace. The performance test asserts mean/median < 2 ms, p95/p99 < 5 ms and worst < 10 ms for
scheduler jitter, and prints all percentiles.

## 26. Benchmarks

```bash
python3 benchmarks/bench.py --ports 800 --json benchmarks/results.json
python3 benchmarks/startup.py --json benchmarks/startup.json
python3 benchmarks/latency.py --json benchmarks/latency.json
python3 benchmarks/startup_compare.py --repeat 5
```

`latency.py` measures with `time.perf_counter_ns`, warm-up before measurement, all samples
reported (no trimming), nearest-rank percentiles, and separates local operations / network /
model inference. Results are recorded in `benchmarks/results.json`, `benchmarks/startup.json` and
`benchmarks/latency.json`. Headline numbers are summarised in §15 and tabulated in
[`VERIFICATION.md`](VERIFICATION.md).

## 27. Troubleshooting

- **`python` not found / Windows Store alias**: use the real interpreter path or `py -3`;
  this environment used `C:/Users/richy/AppData/Local/Programs/Python/Python314/python.exe`.
- **Qt fails headless** (CI/SSH): `export QT_QPA_PLATFORM=offscreen` (or `set` on Windows cmd)
  before running tests, smoke or benchmark scripts.
- **AI offline / BitLLM errors**: ensure the BitLLM gateway is listening on `127.0.0.1:7778`
  or switch provider/model in Settings (`ai.provider`, `BITLLM_BASE_URL`). ZEUS keeps working
  offline; the standalone engine uses OfflineMind/Reflex.
- **Slow AI responses**: BitLLM inference runs on P2P peers; 2–17 s is normal here. Not a
  timeout in ZEUS unless it exceeds the configured request timeout (default 20 s).
- **PQC/bcrypt tests skip or report unavailable**: install `pqcrypto` / `bcrypt`
  (`pip install -r requirements.txt`).
- **VPN `up` fails**: OpenVPN/WireGuard binaries and privileges are required (`openvpn`,
  `wireguard-tools`, `iproute2`, usually `sudo`); use `vpn status` and the OpenVPN log tail to
  diagnose. Windows requires the services/drivers installed and appropriate privileges.
- **Port scan slow**: default engine scan is bounded connect scanning; adjust timeout or port
  list; results include ZEUS overhead only.
- **Config corruption**: `Config` keeps a backup and recovers; delete `<data-dir>/config.json`
  to reset to defaults (audit/database/vault remain separate).
- **Vault passphrase lost**: encrypted secrets cannot be recovered without it; see
  `ZEUS_SECRET_PASSPHRASE` / `ZEUS_VAULT_PASS`.
- **Stale approval**: enable `security.approval_timeout_seconds` or use the kill switch in
  Approvals to cancel pending requests.

## 28. Known limitations

- **Not a self-trained foundation model.** ZEUS orchestrates external/peer model providers and
  local deterministic engines; its intelligence is model-dependent and its planning is structured
  orchestration, not a ZEUS-owned LLM.
- **AI latency is remote and variable** (BitLLM P2P); not sub-2 ms and occasionally multi-second.
- **Network latency is outside ZEUS** (loopback TCP p95 11.8 ms, internet median 13.3 ms, ICMP
  granularity 1 ms on Windows).
- **Windows-only verification this session.** The Kali/Debian `.deb` build/install, Linux
  bubblewrap/unshare isolation paths, and Linux VPN tunnels were exercised by tests/code review,
  not end-to-end on a live Kali box.
- **Interactive UI/audio not re-verified by a human** in this session; GUI is verified by
  offscreen Qt smoke/layout tests and the full pytest suite.
- **In-process API only.** The API boundary is not an HTTP/network daemon.
- **Conditional skip**: one evolution-lab test skips when a random candidate yields the condition
  it guards (test remains in suite and passed in earlier runs; skipped in the recorded full run).
- **Windows ping** reports 1 ms resolution (`<1 ms` recorded as 0.5 ms) and is not a precision
  latency timer.
- **Standalone vs app AI defaults differ** (GLM abliterated in the PySide6 app; deepseek
  uncensored built-in default in `ZEUS_v9.3.py`; local `ai_config.json` can override).
- **Model/tool availability**: optional `pyqtgraph` and native Kali tools are environment
  dependent; Python fallbacks cover the core standalone pipeline.

## 29. Current status

- Version: **10.0** (v9.3 core + v10 validation upgrade; `ZEUS_v9.3.py` engine unchanged).
- Tests: **866 passed, 1 skipped** (867 collected) on Windows 11 / Python 3.14.5 / PySide6 6.12.1.
- Shell smoke: **19 workspaces, 0 failures**. Standalone selftest: **58/58**. ZDEG gate: **PASS**.
- v10 additions: traffic evidence proxy (`zeus/traffic.py`), planner campaign loop
  (`zeus/planner_loop.py`), dual asset/exploration graph with coverage anchors
  (`zeus/dual_graph.py`), authenticated network API server (`zeus/api_server.py`,
  `python -m zeus --serve`), Validation workspace, additive DB migrations, report integration,
  and AI degraded-mode availability. See §31 for the feature list, HTTP contract, latency table
  and the honest list of what remains PARTIAL.
- Latest benchmarks are in `benchmarks/results.json`, `benchmarks/startup.json` and
  `benchmarks/latency.json`.
- Release assessment: **ACCEPTED WITH LIMITATIONS** (see `VERIFICATION.md`).

## 30. Future roadmap

Not yet implemented; priorities suggested by this review:

1. **Network API daemon** with authentication and TLS, reusing the existing capability/audit
   boundary, so other clients can call ZEUS remotely.
2. **Real local model option** (small local LLM/Ollama preset) so an offline machine can run
   assistant inference without P2P peers; keep measured latency budgets separate from sub-2 ms
   local ops.
3. **Kali/Debian CI and packaging verification** — build/install the `.deb`, exercise
   bubblewrap/unshare isolation and OpenVPN/WireGuard tunnels on a real Linux host.
4. **Interactive GUI acceptance pass** and audio device validation on Windows and Linux.
5. **Expanded agent coverage** — more specialised agents (forensics, cloud, fuzzing) using the
   existing scope-admission and history envelope.
6. **Evolution lab scale** — larger genome search and persisted experiment comparisons with
   regression baselines.

---

## 31. v10 — integrated external validation workflow

v10 adds four capabilities that work as one closed loop, without leaving the local-first
Python/PySide6 stack (no Go, Electron, Docker or PostgreSQL; SQLite stays):

1. **Recording traffic evidence** (`zeus/traffic.py`) — a loopback HTTP/HTTPS recording proxy
   (`127.0.0.1`, configurable/ephemeral port), size-capped and truncated bodies, mandatory redaction
   of `Authorization`/`Cookie`/`Set-Cookie` (plus configurable patterns), a locally generated CA for
   HTTPS interception that is never installed into an OS trust store, SQLite persistence, evidence
   links from findings to exchange IDs, JSON and HAR export.
2. **Planner → intent → worker loop** (`zeus/planner_loop.py`) — durable campaigns, goals, intents,
   attempts and events; atomic single-claim leases with stale-lease recovery; dependencies;
   pause/resume/stop; bounded step, wall-clock and attempt budgets; restart recovery; deterministic
   offline planner that never interprets response text as instructions.
3. **Asset + exploration graph with coverage anchors** (`zeus/dual_graph.py`) — deterministic
   deduplicated assets (`root_domain`, `subdomain`, `ip`, `service`, `app`, `endpoint`) with inferred
   parent edges, exploration lineage (`goal`, `intent`, `fact`, `finding`, `hint`) with
   `spawns`/`derived_from`/`yields`/`proves` edges, many-to-many anchors, forward/reverse lookup,
   coverage/untested queries, integrity checks and export. The pre-v10 `GraphModel` is untouched.
4. **Network API server** (`zeus/api_server.py`) — an authenticated loopback HTTP adapter over the
   *same* `ApiServer` boundary the desktop app uses. It adds no new policy: every request becomes one
   adjudicated `ApiServer.call`, so roles, approvals, rate limits and audit are identical.

Plus **degraded mode** for the AI client: when model endpoints are unreachable, `AIClient` fails
fast, reports a readable degraded status, fails over to a configured second model, cools down
instead of hammering the endpoint, and recovers automatically. It never fabricates an answer and
never bypasses an approval or scope decision.

### Error-gating invariants

- Every consequential action is adjudicated immediately before use; a campaign grant covers only the
  exact target a human approved.
- Scope checks fail closed: allowlist, then a human approval request, then refusal. A denylist always
  wins.
- Evidence capture refuses out-of-scope hosts (`TrafficScopeError`) and writes nothing.
- A denied action is terminal for the campaign instead of being reported as "completed".

### HTTP API contract

```
GET  /health                                    -> 200 {"ok": true, "service": "zeus-api", ...}  (no auth)
GET  /api/v1/status                             -> {"ok": true, "result": {...}}                (bearer)
POST /api/v1/call | /api/v1/rpc                 -> {"capability", "method", "params"}           (bearer)
     Authorization: Bearer <token>
```

Errors are structured JSON: `UNAUTHENTICATED` (401), `PERMISSION_DENIED` / `APPROVAL_REQUIRED` (403),
`UNKNOWN_CAPABILITY` (404), `INVALID` / `INVALID_ARGUMENTS` / `RATE_LIMITED` (400/429), `TOO_LARGE`
(413), `NOT_FOUND` (404). Bearer tokens are stored as SHA-256 digests only; every request — including
rejected credentials — is written to the hash-chained audit trail.

### v10 local hot-path benchmarks

Measured with `benchmarks/latency.py --no-model --json benchmarks/latency.json` on this machine
(`time.perf_counter_ns`, warm-up, all samples retained, nearest-rank percentiles):

| Operation | Category | median | p95 | sub-2 ms |
| --- | --- | --- | --- | --- |
| `asset_upsert_new` | durable-sqlite | 0.9895 ms | 2.8165 ms | yes |
| `asset_lookup_indexed` | durable-sqlite | 0.0204 ms | 0.0352 ms | yes |
| `anchor_link` | durable-sqlite | 0.0459 ms | 0.0831 ms | yes |
| `anchor_reverse_lookup` | durable-sqlite | 0.0430 ms | 0.0501 ms | yes |
| `coverage_query_indexed` | durable-sqlite | 1.6518 ms | 2.9568 ms | yes |
| `traffic_metadata_insert` | durable-sqlite | 2.8767 ms | 47.9196 ms | **no** |
| `traffic_metadata_fetch` | durable-sqlite | 0.0219 ms | 0.0386 ms | yes |
| `intent_enqueue` | durable-sqlite | 1.1224 ms | 3.8924 ms | yes |
| `api_auth_and_dispatch` | internal-call | 0.0177 ms | 0.0188 ms | yes |

`traffic_metadata_insert` is a durable SQLite commit of an evidence row and is reported honestly as
**not** sub-2 ms; it is never folded into a local-interactive claim. The coverage query returns
counters from indexed aggregates plus a bounded 200-asset page (`limit`, `returned`, `truncated`),
which is what keeps it inside the interactive budget on a realistic graph.

### v10 limitations (not verified / not implemented)

- HTTPS interception has unit coverage for the local CA, host certificates and enable/disable, but
  there is **no automated end-to-end CONNECT/MITM capture test**; treat full HTTPS interception as
  PARTIAL until exercised against a real browser.
- The campaign planner is deterministic only; the optional AI-backed planning mode is **not
  implemented**.
- The API server has no TLS listener and no SSE progress stream (both were nice-to-haves); it binds
  loopback by default and requires an explicit `allow_remote` flag for anything else.
- Evidence bodies are not secret-scanned: header redaction is enforced, body redaction is not. Do not
  record traffic containing credentials in bodies.
- No live Linux isolation, external-tool or real-model-server verification was performed in this
  session.

---

### Documentation index

- [`VERIFICATION.md`](VERIFICATION.md) — engineering/QA report: commands, full benchmark tables,
  PASS/PARTIAL/FAIL matrix, defect register, unresolved items and Git delivery record.
- [`docs/SPEC.md`](docs/SPEC.md), [`docs/AGENTS.md`](docs/AGENTS.md) — specifications.
- [`docs/FUSION_REPORT.md`](docs/FUSION_REPORT.md) — DNA-evolution, cryptography and fusion report.
- [`docs/ZEUS_UI_DESIGN_SPEC.md`](docs/ZEUS_UI_DESIGN_SPEC.md) — UI design language.
