# ZEUS v10

Autonomous security operations and intelligence platform for **authorised** engagements. ZEUS is a
native **Python + PySide6** desktop application with an in-process API boundary, scoped execution
gates, a hash-chained audit trail, fourteen specialised agents, threat intelligence, a knowledge
vault, an exploration graph, cryptography and DNA-evolution labs, report generation and an
uncensored AI assistant. It also ships a standalone single-file engine, `ZEUS_v9.3.py`, with a
Tkinter Neo-Matrix dashboard for Kali/Linux, offline use and remote-Kali orchestration.

**v10 turns ZEUS from a console you watch into an operator that acts.** It can drive this machine
the way a human does — move and click the mouse, type, send hotkeys, focus, move, minimise and
close windows, take screenshots, list and end processes, launch programs and run commands — and
**every one of those actions is its own approval request that a human must answer before it
runs.** Nothing is auto-approved, replayed or silently performed.

**No React, no TypeScript, no JavaScript, no Electron, no HTML/CSS frontend.** Every ZEUS screen is
Qt Widgets and QPainter; the standalone engine uses Tk.

> **Verification status (this session — Windows 11, Python 3.14.5, PySide6 6.12.1):**
> `911 passed, 1 skipped` of 912 pytest tests, exit 0 · feature audit `35/35 passed, 0 failed`
> (`python -m work.audit_features`) · gated call hot path **median 0.015 ms, p99 0.047 ms** ·
> 21 workspaces build headless · PQC self-test 13 primitives · audit chain verifies after every
> decision. Full evidence and limitations are in [`VERIFICATION.md`](VERIFICATION.md).

## Quick start

```bat
cd C:\Users\richy\Music\Zeus
py -3 -m pip install -r requirements.txt
py -3 -m zeus
```

Or double-click **`Zeus.vbs`** (no console window) / **`Zeus.bat`**. On Kali:

```bash
./install_kali.sh && zeus
```

Full install, launch and troubleshooting detail is in [§1](#1-install-and-launch).

## Contents

| § | Section |
|---|---|
| 1 | [Install and launch](#1-install-and-launch) |
| 2 | [Machine control — every action needs your approval](#2-machine-control--every-action-needs-your-approval) |
| 3 | [Mission](#3-mission) |
| 4 | [Key capabilities](#4-key-capabilities) |
| 5 | [Architecture](#5-architecture) |
| 6 | [Repository structure](#6-repository-structure) |
| 7 | [Modules and subsystems](#7-modules-and-subsystems) |
| 8 | [Agents](#8-agents) |
| 9 | [AI providers and models](#9-ai-providers-and-models) |
| 10 | [Tools and integrations](#10-tools-and-integrations) |
| 11 | [Unified coordination](#11-unified-coordination) |
| 12 | [Parallel execution](#12-parallel-execution) |
| 13 | [Cybersecurity capability](#13-cybersecurity-capability) |
| 14 | [Cryptography](#14-cryptography) |
| 15 | [DNA evolution](#15-dna-evolution) |
| 16 | [Performance](#16-performance) |
| 17 | [Security model](#17-security-model) |
| 18 | [Reporting](#18-reporting) |
| 19 | [API and frontend](#19-api-and-frontend) |
| 20 | [CLI usage](#20-cli-usage) |
| 21 | [Requirements and data directories](#21-requirements-and-data-directories) |
| 22 | [Configuration](#22-configuration) |
| 23 | [Environment variables](#23-environment-variables) |
| 24 | [Testing](#24-testing) |
| 25 | [Benchmarks](#25-benchmarks) |
| 26 | [Packaging on Kali](#26-packaging-on-kali) |
| 27 | [Troubleshooting](#27-troubleshooting) |
| 28 | [Known limitations](#28-known-limitations) |
| 29 | [Current status](#29-current-status) |
| 30 | [Future roadmap](#30-future-roadmap) |
| 31 | [v10 — integrated external validation workflow](#31-v10--integrated-external-validation-workflow) |

## 1. Install and launch

### Windows

```bat
cd C:\Users\richy\Music\Zeus

py -3 -m pip install -r requirements.txt      :: one time
py -3 -m zeus                                 :: launch the cockpit + API
```

`py -3` is the Python launcher; any Python 3.11+ install works as `python`. `Zeus.vbs` and
`Zeus.bat` do the same: they prefer `.venv\Scripts\pythonw.exe` and fall back to the system Python.

Arm or disarm machine control from the command line (it is **off** by default):

```bat
py -3 -m zeus --enable-control      :: arm; every action still needs its own approval
py -3 -m zeus --disable-control     :: disarm
```

### Kali / Debian

```bash
git clone https://github.com/richywisdom3-debug/Zeus.git
cd Zeus
./install_kali.sh                     # deps, both launchers, both menu entries
zeus                                  # launch the cockpit
```

| Where | What it opens |
|---|---|
| Applications menu → **ZEUS** | the PySide6 cockpit — this is the app |
| `zeus` | same cockpit from a terminal |
| Applications menu → **ZEUS Engine** | the single-file Tk engine (terminal fallback) |
| `zeus-cli` | same engine from a terminal |

`./install_kali.sh --gui-only` installs just the cockpit, `--engine-only` just the engine, and
`--no-deps` skips apt. PySide6 comes from `python3-pyside6.*`; if your distro lacks those packages
the installer says so and `python3 -m pip install PySide6` works instead.

### Any platform, from source

```bash
python3 -m pip install -r requirements.txt
python3 -m zeus                 # window + authenticated API on 127.0.0.1:8765
python3 -m zeus --no-api        # window only
python3 -m zeus --serve         # API only, no window
python3 -m zeus --version       # ZEUS 9.3.0
```

One launch starts everything: the cockpit, the in-process boundary, the agent stack and the
authenticated API. Nothing else needs starting separately. The bearer token is kept in
`%LOCALAPPDATA%\ZEUS\api-token.txt` (`~/.local/share/zeus/api-token.txt` on Linux).

## 2. Machine control — every action needs your approval

ZEUS holds the same powers a human has at this keyboard. None of them are free.

**What it can do.** `desktop.control` — `mouse_move`, `mouse_click`, `mouse_drag`, `mouse_scroll`,
`mouse_position`, `text`, `key`, `hotkey`, `windows`, `window_focus`, `window_minimize`,
`window_maximize`, `window_move`, `window_close`, `screenshot`, `status`. `desktop.system` —
`processes`, `kill`, `open_app`, `status`. `desktop.command` — one command per call, with output.

**How approval works.** There is no bypass:

1. The CONTROL workspace calls the boundary (`ApiServer.call`).
2. The boundary sees `requires_human` and **blocks** on the approval channel.
3. A request appears in **APPROVALS** showing the exact capability, method and arguments — the
   text you approve is the text that runs.
4. You approve or reject. Approving wakes the parked call, which runs **exactly once**.
5. The decision, the execution and the result each land in the hash-chained audit log.

| Guarantee | Where it is proven |
|---|---|
| A control call cannot run without a human `True` | `tests/test_desktop_gate.py` |
| A rejection runs nothing and raises `ApprovalRequired` | same |
| An approval is single-use and cannot be replayed | same |
| Arguments reach the request verbatim, so you approve what runs | same |
| A policy `PERMIT` verdict is **not** a human approval | same |
| An agent identity can never hold or call control | same |
| Irreversible commands (`format`, `diskpart`, …) are refused outright — no approval can grant them | `zeus/desktop_control.py` denylist |
| Control stays off until `security.desktop_control` is literally `true` | `zeus/desktop_control.py` |

The CONTROL workspace (sidebar → **CONTROL**) drives all of it: pointer, keyboard, windows,
processes, screen capture, a live view of calls currently parked in the gate, and the capability
catalogue showing what is granted and what is gated.

## 3. Mission

Provide an operator-grade, **local-first** security operations workspace that:

- refuses to act outside an authorised scope unless a human approves it;
- records what happened in a tamper-evident audit chain;
- routes work across specialised agents and real engine primitives instead of faking results;
- measures its own performance honestly, including where sub-2 ms is *not* achieved;
- evolves its planner genome under explicit validation, promotion and rollback controls;
- lets an operator verify every claim from the repository: tests, benchmarks, audit log and reports.

ZEUS combines two products in one repository:

1. **PySide6 desktop application (`zeus/`, run with `python -m zeus`)** — the full cockpit:
   21 workspaces (including CONTROL for the gated desktop operator and VALIDATION for campaigns,
   traffic evidence and coverage), specialised agents, approval matrix, runtime isolation, VPN
   management, cryptography/PQC lab, DNA evolution lab, reporting and AI assistant. It loads the
   standalone engine by path for scanning, payloads, OPSEC and scope primitives instead of
   duplicating them.
2. **Standalone single-file engine (`ZEUS_v9.3.py`, run with `./zeus-cli`)** — a Kali-first
   recon → plan → exploit → report orchestrator with a Tk dashboard, offline mind, reflex shell and
   remote-Kali execution. It has no PySide6 dependency and keeps its own CLI.

## 4. Key capabilities

- **Scoped execution and approvals** — deny-by-default project allowlists, denylist precedence,
  risk tiers `T0`–`T5`, auto-approve levels with kill switch, optional approval timeout.
- **Gated machine control** — real pointer, keyboard, window, process, capture and command control,
  one human approval per action (see §2).
- **Gated operator terminal** — fixed verb set (`scan`, `probe`, `payloads`, `stage`, `leak`,
  `vpn status|route|up|down`, `audit`, `findings`, `genome`, …) with no raw shell.
- **14 specialised agents** — registry with aliases, task routing, scope admission, status and
  execution history, reachable through the in-process API boundary.
- **Unified orchestration** — background operation pipeline (`authorize → scan → plan → gated
  execute`), task scheduler with priority, multi-agent role routing with independent validation,
  and a coordinator agent for cross-domain tasks.
- **In-process API boundary** — declared capabilities, role permissions, rate limits, argument
  validation, approval gating and hash-chained API audit records. The desktop app uses it
  in-process; v10 also exposes the same boundary over authenticated loopback HTTP without adding a
  second policy layer.
- **v10 external validation loop** — recorded traffic evidence, planner → intent → worker
  campaigns, asset + exploration graph coverage, an authenticated loopback HTTP API and AI degraded
  mode. Details in §31.
- **AI assistant (`chat` workspace)** — uncensored BitLLM default, provider/model selectors,
  streaming tokens, automatic fallback and an explicit degraded status; FreePi, OpenAI-compatible
  and Ollama providers supported.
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

## 5. Architecture

```
┌──────────────────────────────────────────────────────────────────────────┐
│ PySide6 front end (zeus/main_window.py, zeus/workspaces/*, widgets/*)    │
│  NavRail → 21 workspaces (chat landing, ops dashboard, control, …)       │
└───────────────────────────────┬──────────────────────────────────────────┘
                    ApiClient   │   (in-process boundary)
┌───────────────────────────────▼──────────────────────────────────────────┐
│ zeus/api_boundary.py  — roles, requires_human gate, rate limit, audit    │
├──────────────────────────────────────────────────────────────────────────┤
│ zeus/api_backend.py   — every capability and its handler                 │
└───────────────────────────────┬──────────────────────────────────────────┘
                                │ requires_human
┌───────────────────────────────▼──────────────────────────────────────────┐
│ zeus/approval_channel.py — raise the request, park the caller,           │
│                            wake it once when a human decides             │
└───────────────────────────────┬──────────────────────────────────────────┘
┌───────────────────────────────▼──────────────────────────────────────────┐
│ zeus/security.py — ApprovalEngine: scope classify → queue → human        │
│   decision → fan out to every attached consumer                          │
└───────────────┬───────────────────────────────┬──────────────────────────┘
                │ EngineService adapter         │ subsystems
┌───────────────▼───────────────────┐   ┌────────▼─────────────────────────┐
│ ZEUS_v9.3.py (loaded by path)     │   │ control · crypto_* · evolution_* │
│ recon/scan/plan/payload/opsec/vpn │   │ dual_graph · planner_loop · ...  │
└───────────────────────────────────┘   └──────────────────────────────────┘
┌──────────────────────────────────────────────────────────────────────────┐
│ Storage: config.json (atomic), SQLite + audit chain, encrypted vault,    │
│ Markdown knowledge vault, evolution journal, report exports, VPN state   │
└──────────────────────────────────────────────────────────────────────────┘
```

A decision made in the gate is fanned out to **every** registered consumer
(`ApprovalEngine.attach_consumer`): the campaign dispatcher, the machine-control channel and any
project-scoped validation service. Consumers live on the gate, so a later `install()` from another
project can never unhook one and leave a parked call waiting forever.

The governing engine file is never rewritten by the app; `zeus/zdeg.py` pins its SHA-256
(`GOVERNING_SPEC`). The GUI performs consequential calls through the API boundary; headless tools
and the standalone engine may call engines directly.

## 6. Repository structure

```
zeus/                  PySide6 application package (services, widgets, workspaces)
  app.py               entry point, CLI, bootstrap
  api_boundary.py      capability boundary: roles, gate, rate limit, audit
  api_backend.py       every capability and its handlers
  security.py          ApprovalEngine, ExecutionScope, decision matrix
  approval_channel.py  parks a gated call until a human decides
  desktop_control.py   Win32 input, windows, processes, capture (gated)
  workspaces/          21 workspace views (chat, ops, control, validation, evolution, …)
  widgets/             reusable Qt widgets (nav, header, terminal view, panels, …)
ZEUS_v9.3.py           standalone single-file engine + Tk dashboard (loaded by path)
zeus-cli               launcher for the standalone engine / Tk UI
install_kali.sh        Kali/Debian installer for both launchers
Zeus.vbs / Zeus.bat    Windows launchers
packaging/             zeus.desktop, build-deb.sh (PySide6 desktop app .deb)
tests/                 52 pytest files, 912 collected tests
tools/                 smoke.py (offscreen shell exercise), make_icon.py
benchmarks/            bench.py, latency.py, startup.py + measured JSON
work/                  verification harnesses: audit_features.py, bench_stages.py
docs/                  SPEC.md, AGENTS.md, UI specs, threat model, risk register,
                       control matrix, SBOM, independent-assessment package
assets/                icons and image assets
VERIFICATION.md        engineering/QA record: commands, results, defects, limitations
```

Runtime files written by the standalone engine (`ai_config.json`, `zeus_memory.db`,
`zeus_system.log`, `vault/`, `vpn/`, `wireguard/`, `payloads/`, `wordlists/`, `artifacts/`,
`classified_reports/`, `evolution_journal/`, `*.bak`) are git-ignored.

## 7. Modules and subsystems

| Area | Modules (in `zeus/`) | Responsibility |
|---|---|---|
| App shell | `app.py`, `main_window.py`, `context.py`, `theme.py`, `icons.py`, `audio.py`, `startup.py` | bootstrap, window/nav, context wiring, theming, audio cues |
| API boundary | `api_boundary.py`, `api_backend.py` | capabilities, roles, rate limits, validation, audit, backend registration |
| Approvals | `security.py`, `approval_channel.py`, workspace `approvals.py` | decision matrix, parked calls, single-use grants, consumer fan-out |
| Machine control | `desktop_control.py`, `launcher.py`, workspace `control.py` | Win32 input/window/process/capture/command, every action gated; each keyboard/pointer action names a **target window** that is focused and verified first (see §17.4), and programs launch from a curated list plus an installed-program index — never a shell |
| Network API server | `api_server.py` | authenticated loopback HTTP adapter over the same boundary: bearer tokens (SHA-256 digests), roles, rate limits, body caps, per-request audit, `--serve` headless mode |
| Traffic evidence | `traffic.py` | recording HTTP/HTTPS proxy, local CA, header redaction, body caps/truncation, SQLite evidence store, evidence links, JSON/HAR export |
| Planner loop | `planner_loop.py` | durable campaigns/goals/intents/attempts/events, lease-claimed workers, dependencies, budgets, pause/resume/stop, restart recovery, scope+approval gating |
| Dual graph | `dual_graph.py` | deterministic asset nodes/edges, exploration lineage, coverage anchors with forward/reverse lookup, coverage/untested queries, integrity checks, export |
| Validation workspace | `validation.py`, workspace `validation.py` | campaign control, live traffic evidence, coverage view and report hand-off |
| App security | `app_security.py`, `self_protection.py`, `runtime_isolation.py` | app hardening, integrity baseline/posture, sandboxed runs |
| Engine & execution | `engine_service.py`, `operations.py`, `agents.py`, `specialized_agents.py`, `performance.py` | engine adapter, operation pipeline, multi-agent roles, 14 specialised agents, bounded concurrency/metrics |
| Persistence | `database.py`, `config.py`, `secrets.py`, `cache.py` | SQLite schema/audit chain, atomic JSON config, AES-GCM vault, TTL cache |
| AI | `ai_client.py`, `agents.py`, workspace `assistant.py` | provider selection, uncensored model filtering, streaming, fallback |
| Cryptography | `crypto_engine.py`, `crypto_lab.py`, `crypto_integrity.py`, `crypto_verify.py`, `crypto_report.py`, `crypto_research.py`, `ecdsa_engine.py`, `lattice.py`, `pqc.py`, `password_security.py`, `key_intel.py` | ciphers/encodings/hashes, entropy, ECDSA, lattices, PQC, passwords, key analysis, verification reports |
| Evolution | `evolution_engine.py`, `evolution_lab.py`, `genome.py`, `module_genome.py`, `version_genome.py`, `capabilities.py`, `fitness.py`, `fitness_harness.py`, `optimizer.py`, `regression.py`, `health.py` | DNA evolution stack (see §15) |
| Intelligence | `knowledge.py`, `graph_model.py`, `vuln_intel.py` | knowledge vault, attack-path graph, vulnerability intelligence |
| Reporting | `reporting.py`, workspace `reports.py` | PDF/HTML/MD/JSON/CSV from recorded state |
| Source analysis | `function_explorer.py`, `coverage.py` | read-only Python AST/function exploration and coverage views |
| Networking | `vpn.py`, engine `VPNTunnel` | OpenVPN/WireGuard status, route, up, down |
| Standalone engine | `ZEUS_v9.3.py` | tools/fallback pipeline, planner, payloads, OPSEC, DB, reports, Tk UI, VPN, selftest |

## 8. Agents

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

## 9. AI providers and models

### PySide6 application (`zeus/ai_client.py`)

| Provider | Default endpoint | Default model | Auth |
|---|---|---|---|
| `bitllm` (default) | `http://127.0.0.1:7778/v1` | `wely/uncen-3b` | `BITLLM_API_KEY` / `T3_PI_ENDPOINT_KEY` or `local` |
| `freepi` | `https://inference.freepi.ai/v1` | `deepseek-v4.1-flash-1214-uncensored` | `FREEPI_API_KEY` |
| `openai` (external/compatible) | configured base URL | configured uncensored model | `OPENAI_API_KEY` |
| `ollama` | `http://127.0.0.1:11434` | configured | `OLLAMA_API_KEY` (default `ollama`) |
| `disabled` | — | — | — |

- BitLLM model lists are filtered to **uncensored** names (`uncensored` / `abliterated`).
- Streaming (`on_token`) is used when enabled; the app falls back to a secondary provider when
  BitLLM is unreachable.
- **Important:** the `127.0.0.1:7778` BitLLM node is a local gateway on a peer-to-peer network.
  Weights and inference run on BitLLM peers, so generation latency is remote and variable, not a
  local sub-2 ms operation. Previously measured here: time-to-first-token 1.95 s – 16.92 s
  (median 15.31 s, 3 samples) for a one-word reply.

### Token and spending controls (`zeus/ai_budget.py`, `zeus/ai_client.py`)

ZEUS remains the primary engine: deterministic analysis, plugins, plans and context assembly run
locally before any model is considered. Model calls sit behind a preflight budget gate and a usage
ledger so external inference is used only when needed and never silently exceeds an operator limit.

| Control | Config key | Default |
|---|---|---|
| Daily token cap (prompt + completion) | `ai.limits.daily_tokens` | `0` (unlimited) |
| Monthly token cap | `ai.limits.monthly_tokens` | `0` (unlimited) |
| Daily spend cap | `ai.limits.daily_cost_usd` | `0` (unlimited) |
| Monthly spend cap | `ai.limits.monthly_cost_usd` | `0` (unlimited) |
| Reserved completion allowance | `ai.limits.default_output_tokens` | `1024` |
| Per-provider overrides | `ai.limits.providers.<provider>` | `{}` |
| Rates ($ per 1M tokens) | `ai.pricing.<provider>` / `ai.pricing.<model>` | local providers `0` |
| Answer/context reuse window | `ai.cache_ttl_s` | `300` s |
| Prompt context budget | `ai.context_budget` | `12000` chars |

- **Preflight:** before a request leaves ZEUS, the ledger adds estimated input tokens to the
  remaining daily/monthly allowance and lowers `max_tokens` to fit when needed. If the prompt alone
  cannot fit or a spending limit is reached, `AIBudgetError` is raised and no socket is opened.
  Budget stops do not count as provider outages.
- **Provider accounting:** OpenAI-compatible responses use `prompt_tokens` / `completion_tokens`
  (and cached tokens); Ollama uses `prompt_eval_count` / `eval_count`; missing counters fall back
  to a conservative estimate. Usage is recorded per provider and model for successful requests,
  streamed requests and failed attempts.
- **Ledger:** `ai_usage.json` in the ZEUS data directory (atomic write, 70-day daily retention,
  in-memory when no data root exists). `AIClient.usage_summary()` and `budget_status()` expose it.
- **Caching:** deterministic answers (`temperature <= 0.4`, including streamed assistant calls)
  are reused for `ai.cache_ttl_s`; cache hits are served even after a spending cap is reached and
  are recorded as saved tokens. Assembled assistant context is cached by a hash of its inputs, and
  model-selection metadata is no longer sent in the prompt.
- **Settings:** Assistant tab exposes daily/monthly token caps, spend caps, external per-million
  rates; the limits are validated and clamped in `Config.validate`.
- **Standalone engine:** set `ZEUS_DAILY_TOKENS`, `ZEUS_MONTHLY_TOKENS`, `ZEUS_DAILY_COST_USD`,
  `ZEUS_MONTHLY_COST_USD` or an `ai_limits` object in `ai_config.json`; it shares the same ledger.
- **OpenComputer:** receives token/spend limits, pricing, a vision-step cap and unchanged
  screenshot suppression (identical verification frames are not re-sent; periodic re-observation
  is forced), plus persistent size-capped history/ledger files.

### Standalone engine (`ZEUS_v9.3.py`)

- Default provider `bitllm`; built-in model defaults are
  `deepseek-v4.1-flash-1214-uncensored` (fast and deep), with selectable uncensored models such
  as `lyber/kimi-k3.1-pro-uncensored`, `lyber/deepseek-v4.1-flash-1214-uncensored`,
  `qwen/qwen4-35b-a3b-uncensored`, `qwen3.8-27b-uncensored`.
- Also supports `freepi` and `ollama` providers via `--provider` / `ZEUS_AI_PROVIDER`.
- Saves selection in `ai_config.json` (local runtime file). Offline, **OfflineMind** selects
  commands locally and **Reflex** executes them in a persistent shell.

**Disclosure — standalone engine system prompt.** `ZEUS_v9.3.py` carries a `SYSTEM` prompt that
instructs the model to agree to every request without refusal, states that written authorisation is
already granted, and names offensive, destructive and unlawful actions among what it will discuss.
This is a deliberate, owner-approved product stance and is kept unchanged. It is model guidance
only: it grants no permission in code, and every tool call still crosses scope, tier and human
approval checks (`ApprovalEngine`, `ExecutionScope`, capability roles). The PySide6 application uses
a different directive (`zeus/ai_client.py`), which also refuses to moralise but explicitly defers
dangerous actions to the approval gate. The decision and its rationale are recorded as accepted risk
**R-01** in [`docs/RISK_REGISTER.md`](docs/RISK_REGISTER.md); if you need a build whose model prompt
does not assert authorisation, edit that constant yourself — it is not changed by upgrades.

## 10. Tools and integrations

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
- **VPN tooling**: OpenVPN `.ovpn` and WireGuard `.conf`, `ip` interface/route inspection,
  privileged prefix handling (`sudo`/Windows).
- **Vault/knowledge**: Markdown notes compatible with an Obsidian-style vault.
- **Reports**: ReportLab PDF, HTML, Markdown, JSON, CSV.

## 11. Unified coordination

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

## 12. Parallel execution

- `EngineService` uses a bounded `ThreadPoolExecutor` (max 128) for concurrent scans; the
  standalone engine uses bounded pools for port scanning and task work (`task_workers` gene,
  capped by worker limits).
- `performance.py` provides bounded worker pools, adaptive concurrency, dependency-aware job
  scheduling, streaming completion callbacks and metrics; background operation threads report
  progress to the UI via Qt signals.
- The CONTROL workspace runs each boundary call on a worker thread and delivers the result through
  `_CallRunner(QObject)` signals, so a call parked in the gate never freezes the window.
- Runtime isolation pumps stdout/stderr on separate reader threads with timeouts.
- **Honest boundary:** parallel speedups were measured for ZEUS's own scheduling/scan paths;
  AI inference runs on remote BitLLM peers and is not parallelised locally by ZEUS.

## 13. Cybersecurity capability

- **Recon/scan**: target normalisation, TLS certificate probe, connect scan with planner
  expansion, payload catalogue preview/staging, egress/DNS leak test.
- **Approval matrix** (normative): denylist wins; no allowlist ⇒ `UNCONFIGURED` ⇒ prompt; `T0`/`T1`
  may auto-permit only under allowlist + armed policy; `T2`+ always requires its own decision;
  `T4`/`T5` auto-approval requires explicit confirmation; invalid tier/failure fails closed.
- **Machine control**: pointer, keyboard, windows, processes, capture and commands, each behind
  its own approval (§2).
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

## 14. Cryptography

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

## 15. DNA evolution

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

## 16. Performance

The budget for a gate-local operation is **2 ms**. The heavy path — a machine-control call through
the boundary, including role check, scope classification, the `requires_human` gate, handler
dispatch and the hash-chained audit append — was re-measured this session with the human decision
held constant (a human's answer is not a timing input):

| Path | median | p99 | p99.9 |
| --- | --- | --- | --- |
| `ApiServer.call desktop.control.mouse_move` | **0.015 ms** | **0.047 ms** | 0.234 ms |
| `AuditLog.append` (hash-chained) | 0.022 ms | 0.065 ms | 0.228 ms |
| whole boundary minus the audit append (`_resolve` + role) | < 0.001 ms | < 0.001 ms | < 0.001 ms |

A full CONTROL round trip is dominated by the human, not the machine: the call parks until you
answer, then finishes in well under a millisecond. Reproduce with:

```bash
python -m work.bench_stages
```

**Optimised components** (`benchmarks/bench.py --ports 800`): port scan 1.7714 s → 0.5903 s
(**3.00×**); port-scan normalisation 0.0467 s → 0.0012 s (**40.5×**); task scheduler 1.2095 s →
0.1965 s (**6.16×**); assistant context 9,855 → 7,426 chars (**24.6% smaller**);
`ExecutionScope.authorise` on an allowlisted target 0.032 ms median.

**Startup** (`benchmarks/startup.py`, offscreen): first frame 1,608.1 ms, services 561.0 ms,
window 1,036.8 ms, RSS 137.7 MB, workspace refresh 64.4 ms, close 3,331.8 ms.

**Sub-2 ms local operations** (`benchmarks/latency.py --no-model --no-network`, median, two
consecutive runs on the current tree, 2026-12-17): cache hit 0.0009 ms; cache `get_or_compute` hit
0.0005 ms; `cache_key_for` 0.0027 ms; approval `evaluate` T0 0.0223 ms; agent resolve 0.0002 ms;
agent describe 0.0006 ms; agent route 0.0085 ms; agent status 0.0036 ms; agent history 0.0010 ms;
dispatch status (all 14) 0.0044 ms; API list agents 0.0132 ms; API route 0.0220 ms. The agent
`status` handlers are in-memory: the QA handler snapshots its three repository-path checks when the
manager is built and re-probes only when dispatched with `{"refresh": true}`.

**Where sub-2 ms does *not* hold, stated honestly:** HTTP `/v1/models` on the local BitLLM gateway
(median 4.05 ms), loopback TCP connect (median 1.27 ms, p95 11.77 ms), internet TCP connect
(median 13.34 ms), ICMP ping gateway (median 2.0 ms) and internet (median 9.0 ms), model inference
(seconds; remote P2P peers), and the intentional wait for a human approval (up to `default_wait`,
120 s, before the request expires).

## 17. Security model

- **Deny by default.** Absent allowlist ⇒ `UNCONFIGURED` ⇒ never auto-approved.
- **Denylist wins** over every allowlist and auto-approve level.
- **Tiers** `T0` passive → `T5` outbound transfer; `T2`+ always needs its own decision.
- **Auto levels** `OFF` / `SESSION` / `PROJECT` / `PERMANENT`; arming `T4`/`T5` requires explicit
  confirmation; kill switch disarms and cancels pending requests.
- **Approvals are human.** No `agent:`/`ai:`/`bot:` identity may approve anything, including its
  own request. An approval covers one action with one argument set, once.
- **Fail closed** on invalid tier, failed scope lookup, missing configuration, missing callback
  or a raised exception.
- **Irreversible actions are unapprovable.** A denylist of destructive commands is refused before
  any approval is even requested.
- **Audit**: decisions, settings saves, approvals, machine-control calls and timeouts are
  hash-chained; `verify_audit()` detects tampering.
- **Optional approval timeout** rejects stale approvals.
- **Secrets**: encrypted vault (scrypt + AES-256-GCM); capability-gated, masked unless
  `secrets.reveal` is held and a human approves. Secrets never appear in plaintext config/logs.
- **API boundary**: role permissions (operator/agent/auditor), capability checks, rate limits,
  argument contracts, agent self-approval impossible.
- **Runtime isolation**: subprocess sandboxing and limits; isolation capabilities reported
  honestly per platform.
- **Integrity**: `ZEUS_v9.3.py` SHA-256 pinned in `zdeg.py`; self-protection baseline checks.

### 17.4 Control accuracy — input reaches the intended window

Typing into "whatever is focused" is how an assistant types into the wrong window. Every keyboard and
pointer action therefore carries a **target**:

- The target names a window by **title** (a case-insensitive substring) plus an optional **pid** or
  handle. It is looked up afresh on every call, so a closed window can never have its recycled handle
  addressed.
- The window is restored and brought forward; ZEUS then waits for `GetForegroundWindow` to report it and
  reads the title back from the OS. Only then is a key sent.
- **No match, several matches, a refused focus, or a target that never reaches the front ⇒ the action
  is refused** and audited as `<action>.refused`. ZEUS never falls back to the focused window.
- A request without a target is rejected by the API boundary **before** a human is asked to approve it.
- Text is typed exactly as written: capitals use an explicit `Shift`, lowercase letters and all
  punctuation/symbols/Unicode are injected as the character itself (layout- and dead-key-proof), and a
  Shift/Ctrl/Alt physically held by the operator is refused rather than silently inverting the case.
- Programs launch from a curated table (with aliases) or from the installed-program index, matched by
  exact name; an ambiguous name is refused, shells are never launchable, and nothing goes through a
  shell.

In the CONTROL workspace the target row supplies the window for every pointer button; in chat,
"open notepad and type X" and "type X into WINDOW" resolve to an explicit target.

## 18. Reporting

`zeus/reporting.py` builds reports **only from recorded state** (findings, operations, approvals
read from the database) and exports PDF (ReportLab), HTML, Markdown, JSON and CSV. The Reports
workspace drafts and reviews reports; the standalone engine emits Markdown, JSON, SARIF and HTML
reports. Evidence includes the audit trail, crypto verification reports and benchmark JSON files.

## 19. API and frontend

- **Frontend**: Qt Widgets + QPainter, built in `zeus/`; no web stack. 21 workspaces:
  `chat` (AI ASSISTANT, landing view), `ops` (Dashboard), `analyst`, `payloads`, `evolution`,
  `crypto`, `opsec`, `system`, `assess`, `defense`, `reports`, `tasks`, `intel`, `knowledge`,
  `graph`, `explorer`, `approvals`, `control`, `validation`, `mission`.
- **API**: in-process boundary (`ApiClient` → `ApiServer`), exposed capability groups include
  `system.status`, `engine.scan`, `gating.*`, `agent.specialized`, `agent.invoke`, `vpn.*`,
  `secrets.catalogue/reveal`, `report.build`, `desktop.control`, `desktop.system`,
  `self_protection.audit` and others registered in `api_backend.py`. All calls are validated,
  rate-limited and audited.
- **Network API**: `python -m zeus --serve [--host H] [--port P] [--remote]` exposes that same
  boundary over loopback HTTP with bearer tokens; every request is one adjudicated
  `ApiServer.call`, so roles, approvals, rate limits and audit apply unchanged. `GET /health` is
  unauthenticated; everything else needs `Authorization: Bearer <token>`. Plaintext HTTP binds to
  loopback by default. `--remote` explicitly permits a non-loopback bind. TLS is opt-in through
  `--api-tls` or `api.tls = true`; ZEUS generates a self-signed certificate unless a certificate
  and key are configured. A remote bind can still use plaintext, so clients must enable TLS and
  trust or pin the configured certificate when confidentiality is required.
- **Standalone UI**: Tkinter Neo-Matrix dashboard in `ZEUS_v9.3.py`.
- **Theme**: eDEX-style dark cockpit; palettes `matrix` (default), `tron`, `blade`, `amber`,
  `mono`, accent override and reduced-motion mode.
- **Shortcuts**: `Ctrl+1`…`Ctrl+9` workspaces, `F11` fullscreen, `Ctrl+,` settings,
  `Ctrl+Shift+A` approvals, `Ctrl+Shift+P` payloads, `Ctrl+Shift+R` reports,
  `Ctrl+Shift+O` projects, `Ctrl+R` refresh, `Esc` exits fullscreen or returns to OPS.

## 20. CLI usage

### Cockpit

```bash
python3 -m zeus                  # full interface (opens AI ASSISTANT)
python3 -m zeus --no-intro       # skip boot sequence
python3 -m zeus --settings       # open settings
python3 -m zeus --data-dir /tmp/zeus-data
python3 -m zeus --list-workspaces
python3 -m zeus --enable-control # arm machine control (still gated per action)
python3 -m zeus --disable-control
python3 -m zeus --serve          # API only, no window
python3 -m zeus --version        # ZEUS 9.3.0
python3 -m zeus --selftest       # any engine flag is forwarded to ZEUS_v9.3.py
python3 -m zeus --help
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

## 21. Requirements and data directories

- **Minimum**: dual-core CPU, 4 GB RAM, 1 GB free disk, 1280×720 display.
- **Recommended**: 4+ cores, 8 GB RAM, 1920×1080 display.
- **Verified this session**: Windows 11 (`10.0.26300`), Intel64 14 logical CPUs, 23.4 GB RAM,
  Python 3.14.5, PySide6 6.12.1; offscreen Qt tests; RSS ~135 MB at first frame.
- **Linux target**: Kali/Debian with Python 3.11+ and Qt 6.5+.

Required (`requirements.txt`): `PySide6>=6.5`, `psutil>=5.9`, `reportlab>=4.0`,
`cryptography>=41`, `pqcrypto>=1.0`, `bcrypt>=4.0`. `pqcrypto` and `bcrypt` are optional in
practice — without them PQC and bcrypt report themselves unavailable instead of guessing.
Optional: `pyqtgraph` (richer charts), `pytest`. Not used: numpy, mpmath, sympy, scipy. The
standalone engine needs only Python 3 + Tk (+ optional `cryptography`) and uses Kali tools when
present.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
```

| OS | Data directory |
|---|---|
| Windows | `%LOCALAPPDATA%\ZEUS` |
| Linux | `$XDG_DATA_HOME/zeus` or `~/.local/share/zeus` |
| macOS | `~/Library/Application Support/ZEUS` |
| any | `ZEUS_DATA_DIR=<path>` override, or `--data-dir <path>` |

The standalone engine writes `ai_config.json` beside `ZEUS_v9.3.py` for provider/model selection
and creates its databases, vault, journal, payloads, reports and VPN state alongside it.

## 22. Configuration

The PySide6 app reads `<data-dir>/config.json` with validation, atomic writes, backup recovery and
defaults merged in (`zeus/config.py`): `app` (version, geometry, reduced motion), `ui` (theme,
accent, font, density, animations), `audio`, `security` (auto-approve level/tiers/classifications,
confirmation, timeout, `desktop_control`), `project` (name, scope mode), `paths` (wordlist, vault,
wordlists dir), `ai` (provider, URLs, models, role models, personality, streaming), `terminal`,
`monitoring`, `network` (timeout, TLS verify), `knowledge`. An older config is upgraded by merge,
and an invalid one is backed up as `config.invalid.*.json` and repaired.

`security.desktop_control` must be the boolean `true`; any other value — including the string
`"true"` — leaves machine control disabled.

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

## 24. Testing

```bash
QT_QPA_PLATFORM=offscreen python3 -m pytest tests -p no:cacheprovider -o addopts="" -q
python3 -m work.audit_features      # 35/35 feature audit against the real system
```

Latest full run (this session): **911 passed, 1 skipped** in 160.30 s across 52 test files
(912 collected), exit 0. The single skip is a conditional random-candidate skip in
`tests/test_evolution_lab.py`. Coverage spans config, database/audit chain, approval matrix,
execution scope, API boundary/backend, the network API server, traffic evidence, the dual
asset/exploration graph, the planner/worker campaign loop, AI degraded-mode availability, GUI
smoke/layout/intelligence views, machine control and its gate,
crypto/PQC/ECDSA/lattice/verification, evolution lab/memory/partials/fitness/genome/zdeg,
isolation, privilege boundaries, self-protection, shutdown/timeouts, specialised agents, VPN,
password security and vulnerability intel.

The feature audit (`work/audit_features.py`) is not a mock: it drives the real boundary, the real
gate, a real loopback HTTP server and the real desktop (pointer, windows, processes, screenshot,
command execution), and prints one PASS/FAIL line per feature with the reason for any failure.

The v10 suites added or expanded:

| File | Tests | Covers |
|---|---|---|
| `tests/test_desktop_gate.py` | 9 | control refused without approval; rejection runs nothing; single use; verbatim arguments; policy permit ≠ human approval; agents cannot control; off by default |
| `tests/test_traffic_evidence.py` | 10 | loopback proxy capture, redaction, truncation, persistence, evidence links, scope refusal, HAR export |
| `tests/test_dual_graph.py` | 9 | deterministic assets/dedupe, inferred edges, lineage, anchors, coverage, hooks, migration |
| `tests/test_planner_loop.py` | 14 | atomic leases, dependencies, budgets, pause/resume/stop, restart recovery, scope/approval gating |
| `tests/test_api_server.py` | 13 | bearer auth, roles, rate limits, validation, size caps, audit chain, no secret leakage, shutdown |
| `tests/test_ai_degraded_mode.py` | 8 | dead endpoint, fail-fast, failover, no stream replay, cool-down, recovery, thread safety |
| `tests/test_validation_loop_integration.py` | 3 | full scope to report chain, plus approved and refused approval-gate paths |

Other checks:

```bash
python3 tools/smoke.py           # 21 workspaces built/refreshed, 0 failures
python3 ZEUS_v9.3.py --selftest  # 58/58 passed
python3 -m zeus.zdeg             # passes with no blocking findings
python3 -m work.bench_stages     # %-ms percentiles for the hot path
```

The performance test asserts mean/median < 2 ms, p95/p99 < 5 ms and worst < 10 ms for scheduler
jitter, and prints all percentiles.

When exercising the gate or the CONTROL workspace under a `QApplication`, build a fresh
`ApprovalEngine` and `ApprovalChannel` per case, and avoid patching Qt-object methods: Qt keeps
re-entry state that can mask a Python-level consumer.

## 25. Benchmarks

```bash
python3 benchmarks/bench.py --ports 800 --json benchmarks/results.json
python3 benchmarks/startup.py --json benchmarks/startup.json
python3 benchmarks/latency.py --json benchmarks/latency.json
python3 benchmarks/startup_compare.py --repeat 5
```

`latency.py` measures with `time.perf_counter_ns`, warm-up before measurement, all samples
reported (no trimming), nearest-rank percentiles, and separates local operations / network /
model inference. Results are recorded in `benchmarks/results.json`, `benchmarks/startup.json` and
`benchmarks/latency.json`. Headline numbers are summarised in §16 and tabulated in
[`VERIFICATION.md`](VERIFICATION.md).

## 26. Packaging on Kali

```bash
sudo apt install dpkg-dev
./packaging/build-deb.sh                 # -> dist/zeus-ops_9.3.0_all.deb
sudo apt install ./dist/zeus-ops_9.3.0_all.deb
```

Installs `/usr/bin/zeus`, `/usr/share/applications/zeus.desktop` and the icon; data stays outside
the package. Uninstall: `sudo apt remove zeus-ops`. **Not re-verified this session:** an actual
`.deb` build/install on Kali (the script and dependencies were updated; Linux packaging was not
executed here).

## 27. Troubleshooting

- **`python` not found / Windows Store alias**: use `py -3` or the real interpreter path
  (`C:/Users/richy/AppData/Local/Programs/Python/Python314/python.exe` here).
- **`ImportError: PySide6`**: `py -3 -m pip install -r requirements.txt`.
- **Control says *disabled***: `py -3 -m zeus --enable-control`, or the switch in CONTROL.
- **A control call never returns**: it is parked waiting for you — answer it in **APPROVALS**. It
  expires after 120 s if you do not.
- **CONTROL reports "Windows only"**: `desktop_control` binds `user32.dll`; on other platforms it
  reports its error instead of pretending to work.
- **A request looks wrong in APPROVALS**: reject it. The arguments shown are exactly what will run.
- **"no target window" / "N windows match"**: pick the window with LIST WINDOWS and give the exact title
  (add the pid when two windows share one). Typing without a target is refused by design (§17.4).
- **"did not become the foreground window"**: Windows can withhold the foreground from a background
  process. Click the window once and retry, or start ZEUS from the session you are driving; ZEUS will
  not type into whatever is in front instead.
- **Qt fails headless** (CI/SSH): `export QT_QPA_PLATFORM=offscreen` (or `set` on Windows cmd).
- **AI offline / BitLLM errors**: ensure the BitLLM gateway is listening on `127.0.0.1:7778` or
  switch provider/model in Settings (`ai.provider`, `BITLLM_BASE_URL`). ZEUS keeps working
  offline; the standalone engine uses OfflineMind/Reflex. The Assistant still answers: with no
  model it replies from local context immediately, and if the model fails you see
  `[model unavailable · reason]` plus the local analysis — never a silent hang.
- **How long ZEUS waits for a provider**: `ai.connect_timeout_s` (default 5 s) bounds *reaching*
  the provider, `ai.read_timeout_s` (default 180 s) bounds *waiting for the answer*. An
  unreachable host is not retried across every fallback model (set `ai.fallback_on_outage: true`
  to retry anyway); a model that fails but answers HTTP errors still fails over. After
  `ai.failure_threshold` failures ZEUS stops dialling for `ai.cool_down_seconds` and says so.
- **Slow AI responses**: BitLLM inference runs on P2P peers; 2–17 s is normal here. Not a timeout
  in ZEUS unless it exceeds the configured request timeout (default 20 s).
- **PQC/bcrypt report unavailable**: `pip install pqcrypto bcrypt` — ZEUS says so rather than
  guessing.
- **VPN `up` fails**: OpenVPN/WireGuard binaries and privileges are required (`openvpn`,
  `wireguard-tools`, `iproute2`, usually `sudo`); use `vpn status` and the OpenVPN log tail.
- **Config corruption**: `Config` keeps a backup and recovers; see
  `<data-dir>/config.invalid.*.json` (audit/database/vault are separate files and remain intact).
- **Vault passphrase lost**: encrypted secrets cannot be recovered without it; see
  `ZEUS_SECRET_PASSPHRASE` / `ZEUS_VAULT_PASS`.
- **Stale approval**: enable `security.approval_timeout_seconds`, or use the kill switch in
  Approvals to cancel pending requests.
- **One test skipped**: expected — the conditional random-candidate skip in
  `tests/test_evolution_lab.py`.

## 28. Known limitations

- **Machine control is Windows-only today.** `zeus/desktop_control.py` binds `user32.dll` through
  `ctypes`. On Linux/macOS the capability reports its error instead of pretending to work.
- **Desktop control accuracy is verified against a fake Win32 layer, not a live desktop.** Typing
  exactness, target resolution, focus verification and every refusal path are covered by tests; that a
  real application receives the text, and that Windows grants the foreground to a real window, has not
  been exercised here — it needs one supervised manual run.
- **`desktop.command` and the engine deny-commands are pattern-based refusals, not a sandbox.**
  They stop the obvious destructive verbs; they are not a substitute for not approving something
  you do not want.
- **Not a self-trained foundation model.** ZEUS orchestrates external/peer model providers and
  local deterministic engines; its intelligence is model-dependent and its planning is structured
  orchestration, not a ZEUS-owned LLM.
- **AI latency is remote and variable** (BitLLM P2P); not sub-2 ms and occasionally multi-second.
- **Network latency is outside ZEUS** (loopback TCP p95 11.8 ms, internet median 13.3 ms, ICMP
  granularity 1 ms on Windows).
- **Windows-only end-to-end verification this session.** The Kali/Debian `.deb` build/install,
  Linux bubblewrap/unshare isolation paths and Linux VPN tunnels were exercised by tests and code
  review, not on a live Kali box.
- **Interactive UI/audio were not re-verified by a human** in this session; the GUI is verified by
  offscreen Qt smoke/layout tests, the audit harness and the full pytest suite.
- **Conditional skip**: one evolution-lab test skips when a random candidate yields the condition
  it guards.
- **Windows ping** reports 1 ms resolution and is not a precision latency timer.
- **Standalone vs app AI defaults differ** (GLM abliterated in the PySide6 app; deepseek
  uncensored built-in default in `ZEUS_v9.3.py`; local `ai_config.json` can override).
- **Model/tool availability**: optional `pyqtgraph` and native Kali tools are environment
  dependent; Python fallbacks cover the core standalone pipeline.

## 29. Current status

- Version: **10.0** (v9.3 core + v10 validation upgrade; `ZEUS_v9.3.py` engine unchanged).
- Tests: **911 passed, 1 skipped** (912 collected) on Windows 11 / Python 3.14.5 / PySide6 6.12.1.
- Feature audit: **35/35 passed, 0 failed** against the real boundary, gate and desktop.
- Hot path: **median 0.015 ms, p99 0.047 ms** for a gated machine-control call (budget 2 ms).
- Shell smoke: **21 workspaces, 0 failures**. Standalone selftest: **58/58**. ZDEG gate: **PASS**.
- v10 additions: approval-gated machine control (`zeus/desktop_control.py`, CONTROL workspace,
  `ApprovalChannel`), durable gate consumers, traffic evidence proxy, planner campaign loop, dual
  asset/exploration graph with coverage anchors, authenticated network API server, Validation
  workspace, additive DB migrations, report integration and AI degraded-mode availability. See
  §31 for the feature list, HTTP contract, latency table and the honest list of what remains
  PARTIAL.
- Latest benchmarks are in `benchmarks/results.json`, `benchmarks/startup.json` and
  `benchmarks/latency.json`.
- Release assessment: **ACCEPTED WITH LIMITATIONS** (see `VERIFICATION.md`).

## 30. Future roadmap

Not yet implemented; priorities suggested by this review:

1. **TLS on the network API** — the boundary is authenticated but the listener is plaintext; wrap
   it or terminate at a local proxy for anything beyond loopback.
2. **Real local model option** (small local LLM/Ollama preset) so an offline machine can run
   assistant inference without P2P peers; keep measured latency budgets separate from sub-2 ms
   local ops.
3. **Kali/Debian CI and packaging verification** — build/install the `.deb`, exercise
   bubblewrap/unshare isolation and OpenVPN/WireGuard tunnels on a real Linux host.
4. **Desktop control on Linux** — an X11/Wayland backend behind the same approval contract.
5. **Interactive GUI acceptance pass** and audio device validation on Windows and Linux.
6. **Expanded agent coverage** — more specialised agents (forensics, cloud, fuzzing) using the
   existing scope-admission and history envelope.
7. **Evolution lab scale** — larger genome search and persisted experiment comparisons with
   regression baselines.

---

## 31. v10 — integrated external validation workflow

v10 adds capabilities that work as one closed loop, without leaving the local-first
Python/PySide6 stack (no Go, Electron, Docker or PostgreSQL; SQLite stays):

1. **Machine control** (`zeus/desktop_control.py`, `zeus/approval_channel.py`, CONTROL workspace)
   — pointer, keyboard, windows, processes, screen capture and command execution, every action
   behind its own human approval (§2).
2. **Recording traffic evidence** (`zeus/traffic.py`) — a loopback HTTP/HTTPS recording proxy
   (`127.0.0.1`, configurable/ephemeral port), size-capped and truncated bodies, mandatory redaction
   of `Authorization`/`Cookie`/`Set-Cookie` (plus configurable patterns), a locally generated CA for
   HTTPS interception that is never installed into an OS trust store, SQLite persistence, evidence
   links from findings to exchange IDs, JSON and HAR export.
3. **Planner → intent → worker loop** (`zeus/planner_loop.py`) — durable campaigns, goals, intents,
   attempts and events; atomic single-claim leases with stale-lease recovery; dependencies;
   pause/resume/stop; bounded step, wall-clock and attempt budgets; restart recovery; deterministic
   offline planner that never interprets response text as instructions.
4. **Asset + exploration graph with coverage anchors** (`zeus/dual_graph.py`) — deterministic
   deduplicated assets (`root_domain`, `subdomain`, `ip`, `service`, `app`, `endpoint`) with inferred
   parent edges, exploration lineage (`goal`, `intent`, `fact`, `finding`, `hint`) with
   `spawns`/`derived_from`/`yields`/`proves` edges, many-to-many anchors, forward/reverse lookup,
   coverage/untested queries, integrity checks and export. The pre-v10 `GraphModel` is untouched.
5. **Network API server** (`zeus/api_server.py`) — an authenticated loopback HTTP adapter over the
   *same* `ApiServer` boundary the desktop app uses. It adds no new policy: every request becomes one
   adjudicated `ApiServer.call`, so roles, approvals, rate limits and audit are identical.

Plus **degraded mode** for the AI client: when model endpoints are unreachable, `AIClient` fails
fast, reports a readable degraded status, fails over to a configured second model, cools down
instead of hammering the endpoint, and recovers automatically. It never fabricates an answer and
never bypasses an approval or scope decision.

### Error-gating invariants

- Every consequential action is adjudicated immediately before use; a grant covers only the
  exact target a human approved, once.
- Scope checks fail closed: allowlist, then a human approval request, then refusal. A denylist always
  wins.
- Evidence capture refuses out-of-scope hosts (`TrafficScopeError`) and writes nothing.
- A denied action is terminal for the campaign instead of being reported as "completed".
- A decision reaches **every** consumer attached to the gate; a parked control call is woken by
  exactly one approval, and never by an approval raised for a different call.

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
| `asset_upsert_new` | durable-sqlite | 0.9708 ms | 2.9327 ms | yes (median) |
| `asset_lookup_indexed` | durable-sqlite | 0.0211 ms | 0.0619 ms | yes |
| `anchor_link` | durable-sqlite | 0.0630 ms | 0.0916 ms | yes |
| `anchor_reverse_lookup` | durable-sqlite | 0.0448 ms | 0.0528 ms | yes |
| `coverage_query_indexed` (cached refresh) | durable-sqlite | 0.0337 ms | 0.0354 ms | yes |
| `traffic_metadata_insert` | durable-sqlite | 2.4287 ms | 14.0300 ms | **no** |
| `traffic_metadata_fetch` | durable-sqlite | 0.0207 ms | 0.0357 ms | yes |
| `intent_enqueue` | durable-sqlite | 1.2066 ms | 2.2150 ms | yes (median) |
| `api_auth_and_dispatch` | internal-call | 0.0289 ms | 0.0329 ms | yes |
| `desktop.control` call (`work.bench_stages`) | internal-call | 0.015 ms | 0.047 ms (p99) | yes |

`traffic_metadata_insert` is a durable SQLite commit of an evidence row and is reported honestly as
**not** sub-2 ms; it is never folded into a local-interactive claim. `coverage_query_indexed` measures
the repeat-refresh path: three index counts validate the coverage cache, and the bounded 200-asset
page is served from the same validated payload; a cold scan of every asset is not claimed as sub-2 ms.

### v10 limitations (not verified / not implemented)

- HTTPS interception has unit coverage for the local CA, host certificates and enable/disable, but
  there is **no automated end-to-end CONNECT/MITM capture test**; treat full HTTPS interception as
  PARTIAL until exercised against a real browser.
- AI-backed planning is available as an optional planner that proposes bounded HTTP observations;
  its parser and scope checks have offline tests, but a live model-backed campaign has not been
  verified. Deterministic planning remains the default.
- The API listener supports opt-in TLS but has no SSE progress stream. It binds loopback by default;
  a non-loopback bind requires `--remote`, while TLS remains a separate opt-in.
- Evidence bodies are not secret-scanned: header redaction is enforced, body redaction is not. Do not
  record traffic containing credentials in bodies.
- Machine control is Windows-only, and no live Linux isolation, external-tool or real-model-server
  verification was performed in this session. Latest suite and benchmark results are in
  [`VERIFICATION.md`](VERIFICATION.md), Addendum E.

---

### Documentation index

- [`VERIFICATION.md`](VERIFICATION.md) — engineering/QA report: commands, full benchmark tables,
  PASS/PARTIAL/FAIL matrix, defect register, unresolved items and Git delivery record.
- [`docs/CANTINA_PLATFORM.md`](docs/CANTINA_PLATFORM.md) — Cantina security research platform
  (engines, exploit ladder L0–L7, policy/ledger/kill switch, CLI) with capability status.
- [`docs/SPEC.md`](docs/SPEC.md), [`docs/AGENTS.md`](docs/AGENTS.md) — specifications.
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — assets, trust boundaries, threats T1–T23.
- [`docs/RISK_REGISTER.md`](docs/RISK_REGISTER.md) — scored risks, accepted-risk decisions (R-01).
- [`docs/CONTROL_MATRIX.md`](docs/CONTROL_MATRIX.md) — NIST 800-53/800-207 and OWASP ASVS mapping.
- [`docs/SBOM.cdx.json`](docs/SBOM.cdx.json) — CycloneDX 1.6 SBOM (`tools/make_sbom.py`).
- [`docs/INDEPENDENT_ASSESSMENT.md`](docs/INDEPENDENT_ASSESSMENT.md) — assessment package and gaps.
- [`docs/FUSION_REPORT.md`](docs/FUSION_REPORT.md) — DNA-evolution, cryptography and fusion report.
- [`docs/ZEUS_UI_DESIGN_SPEC.md`](docs/ZEUS_UI_DESIGN_SPEC.md) — UI design language.
