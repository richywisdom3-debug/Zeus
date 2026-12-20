# ZEUS v10

Autonomous security operations, intelligence and smart-contract research platform for **authorised**
engagements.

ZEUS is one local-first system with four entry points that share the same context, safety gates and
data:

| Entry point | Command | What it is |
|---|---|---|
| **Cockpit** | `python3 -m zeus` | PySide6 desktop application — 21 workspaces, 14 specialised agents, API boundary, approvals, reporting |
| **Cantina research platform** | `python3 -m zeus analyze\|verify\|exploit\|report\|program …` | Headless smart-contract audit: Solidity parsing, 8 engines, exploit ladder L0–L7, policy, ledger, evidence bundles |
| **Integration adapter** | `zeus-integration serve\|mcp\|discover\|status\|prepare\|tokens` | Authenticated local HTTP API + MCP stdio server + multi-tool task orchestrator over the real platform (215 tools) |
| **Standalone engine** | `zeus-cli` / `ZEUS_v9.3.py` | Single-file recon → plan → exploit → report engine with a Tk dashboard for Kali/Linux, offline use and remote-Kali orchestration |

**No React, no TypeScript, no JavaScript, no Electron, no HTML/CSS frontend.** Every ZEUS screen is Qt
Widgets and QPainter; the standalone engine uses Tk.

> **Verification status this session:** full suite `1227 passed, 2 skipped` of 1229 pytest tests,
> exit 0 (Windows 11, Python 3.14, `QT_QPA_PLATFORM=offscreen py -3 -m pytest -q -p no:cacheprovider`,
> 75 test files) · Cantina CLI + platform + live suites 58/58 · integration discovery live (Kali):
> 27 capabilities, 66 boundary methods, 14 agents / 90 actions, 215 tools. Full evidence and
> limitations are in [`VERIFICATION.md`](VERIFICATION.md).

## Quick start

### Windows

```bat
cd C:\Users\richy\Music\Zeus
py -3 -m pip install -r requirements.txt
py -3 -m zeus
```

Or double-click **`Zeus.vbs`** (no console window) / **`Zeus.bat`**.

### Kali / Debian

```bash
git clone https://github.com/richywisdom3-debug/Zeus.git
cd Zeus
./install_kali.sh
zeus                      # cockpit
zeus-integration prepare  # integration config + bearer tokens
```

Full install, launch and troubleshooting detail is in [§1](#1-install-and-launch).

## Give ZEUS a task — how everything works together

Every capability is reachable from a **task**; a task is the unit that ties discovery, scope, tools,
approval, execution, verification and reporting into one auditable chain.

```bash
# 1. Ask the platform what it can do right now (215 tools, 14 agents, 27 capabilities)
zeus-integration discover --summary

# 2. Give it a goal; it plans the steps from the live tool catalogue, runs them
#    (DAG, concurrency, templates, dedup), verifies conflicts and writes a report
zeus-integration --data-dir ~/.local/share/zeus mcp      # MCP clients: tools/call zeus.orchestrate
#    or over the local HTTP API:
#    POST /api/v1/orchestrate  {"goal": "...", "context": {...}}
```

```
goal ──► ToolPlanner ──► steps (DAG) ──► TaskEngine ──► tools / agents / boundary
                                              │              │
                                              │              ├─ scope + approval gate (z/execution)
                                              │              ├─ hash-chained audit
                                              │              └─ cantina engines / exploit ladder / desktop / …
                                              ▼
                                  findings + conflicts + verification steps
                                              ▼
                                  json / markdown / html report files
```

- **`zeus.task.plan`** ranks the live tool catalogue against the goal and returns steps with
  dependencies (no execution). **`zeus.orchestrate`** auto-plans and runs. **`zeus.task.submit`**
  runs an explicit step list. Results template into later steps (`${steps.<id>.result…}`),
  identical calls are deduplicated, findings are aggregated and conflicting claims are detected,
  verified and re-assessed.
- **Every step runs through the same policy as the cockpit**: scope allow/deny lists, approval
  channel for out-of-scope or dangerous tools, role-based permissions (operator vs observer),
  hash-chained audit. The integration layer adds no second policy.
- **HTTP** (`zeus-integration serve`): `GET /health` is open; everything else needs a bearer token.
  Tasks: `POST /api/v1/orchestrate | /api/v1/tasks`, `GET /api/v1/tasks/…/{result|report|logs|status}`,
  `POST …/{cancel|reassess}`. Tools: `GET /api/v1/tools`, `POST /api/v1/tools/call`. Discovery:
  `/api/v1/discover`, `/api/v1/capabilities`, `/api/v1/agents`, `/api/v1/modules`. Providers:
  `/api/v1/providers*`, `/v1/models`, `/v1/chat/completions`.
- **MCP** (`zeus-integration mcp`): JSON-RPC 2.0 over stdio exposing the same tool catalogue and
  task resources; observer role is read-only.

## Contents

| § | Section |
|---|---|
| 1 | [Install and launch](#1-install-and-launch) |
| 2 | [Machine control — every action needs your approval](#2-machine-control) |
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
| 15 | [Cantina smart-contract research platform](#15-cantina-smart-contract-research-platform) |
| 16 | [DNA evolution](#16-dna-evolution) |
| 17 | [Performance](#17-performance) |
| 18 | [Security model](#18-security-model) |
| 19 | [Reporting](#19-reporting) |
| 20 | [API and frontend](#20-api-and-frontend) |
| 21 | [CLI usage](#21-cli-usage) |
| 22 | [Requirements and data directories](#22-requirements-and-data-directories) |
| 23 | [Configuration](#23-configuration) |
| 24 | [Environment variables](#24-environment-variables) |
| 25 | [Testing](#25-testing) |
| 26 | [Benchmarks](#26-benchmarks) |
| 27 | [Packaging on Kali](#27-packaging-on-kali) |
| 28 | [Troubleshooting](#28-troubleshooting) |
| 29 | [Known limitations](#29-known-limitations) |
| 30 | [Current status](#30-current-status) |
| 31 | [Roadmap](#31-roadmap) |
| 32 | [Integration adapter](#32-integration-adapter) |
| 33 | [Documentation index](#33-documentation-index) |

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
| `zeus-integration` | integration adapter CLI (HTTP API, MCP server, discovery) |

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

The Cantina CLI runs headless with no window and no display:

```bash
python3 -m zeus program inspect <slug>
python3 -m zeus analyze <project-dir> --engines all --json
python3 -m zeus exploit plan <finding-id> --project <dir>
```

The integration adapter runs headless too:

```bash
zeus-integration prepare            # writes integration/config.json + bearer tokens
zeus-integration discover --summary # live capability snapshot
zeus-integration serve              # authenticated local HTTP API
zeus-integration mcp                # MCP stdio server
```

## 2. Machine control

ZEUS holds the same powers a human has at this keyboard. None of them are free.

**What it can do.** `desktop.control` — `mouse_move`, `mouse_click`, `mouse_drag`, `mouse_scroll`,
`mouse_position`, `text`, `key`, `hotkey`, `windows`, `window_focus`, `window_minimize`,
`window_maximize`, `window_move`, `window_close`, `screenshot`, `status`. `desktop.system` —
`processes`, `kill`, `open_app`, `status`. `desktop.command` — one command per call, with output.
The Win32 layer is `zeus/desktop_control.py`; the Linux X11 layer is `zeus/desktop_x11.py`
(libX11 + XTEST via ctypes — the same approval gate, target verification and audit path).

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
| Pointer/keyboard actions name a **target window** and refuse if it is not focused | `tests/test_control_targeting.py` (53 tests) |

The CONTROL workspace (sidebar → **CONTROL**) drives all of it: pointer, keyboard, windows,
processes, screen capture, a live view of calls currently parked in the gate, and the capability
catalogue showing what is granted and what is gated.

## 3. Mission

ZEUS is an operator-grade, **local-first** security operations workspace that:

- refuses to act outside an authorised scope unless a human approves it;
- records what happened in a tamper-evident audit chain;
- routes work across specialised agents and real engine primitives instead of faking results;
- measures its own performance honestly, including where sub-2 ms is *not* achieved;
- evolves its planner genome under explicit validation, promotion and rollback controls;
- lets an operator verify every claim from the repository: tests, benchmarks, audit log and reports.

**Durable missions.** The AI ASSISTANT landing view is a conversation; `zeus/mission.py` gives that
conversation a durable *mission* — goal, programme, in-scope assets and history — so "continue" or
"keep researching" picks up where the last conversation stopped. No authority is created by a
mission: every target is proposed and only becomes testable after `ExecutionScope` returns PERMIT;
a denylist always wins. The MISSION workspace shows and controls the durable state.

ZEUS combines four products in one repository:

1. **PySide6 desktop application (`zeus/`, run with `python -m zeus`)** — the full cockpit:
   21 workspaces, 14 specialised agents, approval matrix, runtime isolation, VPN management,
   cryptography/PQC lab, DNA evolution lab, reporting and AI assistant. It loads the standalone
   engine by path for scanning, payloads, OPSEC and scope primitives.
2. **Standalone single-file engine (`ZEUS_v9.3.py`, run with `./zeus-cli`)** — a Kali-first
   recon → plan → exploit → report orchestrator with a Tk dashboard, offline mind, reflex shell and
   remote-Kali execution. It has no PySide6 dependency and keeps its own CLI.
3. **Cantina smart-contract research platform (`zeus/cantina_cli.py`, `zeus/engines/`,
   `zeus/exploit/`)** — headless audit pipeline for Solidity projects: program intelligence, source
   parsing, 8 engines, exploit class catalogue with regression fixtures, bounded in-memory EVM,
   attack planner, execution ladder L0–L7, policy, ledger, kill switch and evidence bundles.
4. **Integration adapter (`zeus_integration/`, `zeus-integration`)** — an external, non-invasive
   layer that boots the real platform headlessly and exposes a dynamic tool catalogue (215 tools)
   over an authenticated local HTTP API, an MCP stdio server and a multi-tool task orchestrator.

## 4. Key capabilities

- **Scoped execution and approvals** — deny-by-default project allowlists, denylist precedence,
  risk tiers `T0`–`T5`, auto-approve levels with kill switch, optional approval timeout.
- **Gated machine control** — real pointer, keyboard, window, process, capture and command control
  on Windows (Win32) and Linux/X11 (XTEST), one human approval per action (see §2).
- **Gated operator terminal** — fixed verb set (`scan`, `probe`, `payloads`, `stage`, `leak`,
  `vpn status|route|up|down`, `audit`, `findings`, `genome`, …) with no raw shell.
- **14 specialised agents** — registry with aliases, task routing, scope admission, status and
  execution history, reachable through the in-process API boundary.
- **Task orchestration** — `zeus.task.*`: plan from a goal, DAG steps, concurrency, templates,
  dedup, findings aggregation, conflict detection + verification steps, reassessment, reports,
  logs and cancellation; backed by SQLite.
- **Unified orchestration** — background operation pipeline (`authorize → scan → plan → gated
  execute`), task scheduler with priority, multi-agent role routing with independent validation,
  and a coordinator agent for cross-domain tasks.
- **In-process API boundary** — declared capabilities, role permissions, rate limits, argument
  validation, approval gating and hash-chained API audit records. The desktop app uses it
  in-process; the network API server and integration adapter expose the same boundary.
- **Cantina smart-contract platform** — 8 engines (code, protocol, crypto, defi, wallet,
  crosschain, appinfra, exploitability), 30 exploit classes with 11 vulnerable/safe fixtures,
  bounded EVM, L0–L7 execution ladder, E0–E5 authority policy, append-only ledger, kill switch,
  deterministic replay and sealed evidence bundles (see §15).
- **AI assistant (`chat` workspace)** — uncensored BitLLM default, provider/model selectors,
  streaming tokens, automatic fallback and an explicit degraded status; FreePi, OpenAI-compatible
  and Ollama providers supported. Budget and usage ledger in `zeus/ai_budget.py`.
- **Offline solver** — `zeus/offline_solver.py`: deterministic local answers when every model is
  unreachable (arithmetic computed, fenced code executed in a bounded subprocess, short programs
  returned runnable, honest limits otherwise).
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
  provenance/confidence, an attack-path graph model and the v10 dual asset/exploration graph.
- **Reporting** — PDF (ReportLab), HTML, Markdown, JSON and CSV exports built from recorded state;
  task reports in JSON/Markdown/HTML written to disk.
- **Standalone offline autonomy** — Python fallbacks for missing Kali tools, OfflineMind, Reflex
  shell, approval gate and remote-Kali SSH execution.

## 5. Architecture

```
┌──────────────────────────────────────────────────────────────────────────┐
│ Entry points:                                                            │
│  zeus (PySide6 cockpit, 21 workspaces)                                   │
│  zeus <cantina command> (headless audit / exploit CLI)                   │
│  zeus-integration (HTTP API, MCP stdio, task orchestrator)               │
│  zeus-cli / ZEUS_v9.3.py (standalone Tk engine)                          │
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
│ recon/scan/plan/payload/opsec/vpn │   │ dual_graph · planner_loop ·      │
│                                   │   │ mission · cantina engines/exploit│
└───────────────────────────────────┘   └──────────────────────────────────┘
┌──────────────────────────────────────────────────────────────────────────┐
│ zeus_integration — headless runtime over the real AppContext:            │
│   ToolRegistry (215 tools) → TaskEngine (DAG, dedup, verify, report)     │
│   HTTP API · MCP stdio · ProviderManager · IntegrationAuth/Policy        │
└──────────────────────────────────────────────────────────────────────────┘
┌──────────────────────────────────────────────────────────────────────────┐
│ Storage: config.json (atomic), SQLite + audit chain, encrypted vault,    │
│ Markdown knowledge vault, evolution journal, report exports, VPN state,  │
│ .zeus/ (Cantina state: findings, plans, ledger, evidence, programs)      │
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
  app.py               entry point, CLI, bootstrap, cantina CLI dispatch
  cantina_cli.py       headless Cantina CLI (program/analyze/verify/exploit/report)
  api_boundary.py      capability boundary: roles, gate, rate limit, audit
  api_backend.py       every capability and its handlers
  security.py          ApprovalEngine, ExecutionScope, decision matrix
  approval_channel.py  parks a gated call until a human decides
  desktop_control.py   Win32 input, windows, processes, capture (gated)
  desktop_x11.py       X11/XTEST implementation of the same control (gated)
  mission.py           durable conversational mission state
  offline_solver.py    deterministic offline assistant fallback
  ai_budget.py         token/spend caps and usage ledger
  analyzer.py          language-agnostic project analysis (call graph, deps)
  srcparse/            Solidity structural parser
  detect.py            stack / contract feature detection
  intel.py             Cantina program intelligence and scope revalidation
  engines/             8 audit engines + runner + finding model
  exploit/             exploit catalogue, bounded EVM, planner, builder, policy,
                       preconditions, runner (L0–L7), ledger, kill switch,
                       evidence, replay, review, report, sweep, verifier
  rules/               rule store + config/rules/*.yaml
  workspaces/          21 workspace views (chat, ops, control, validation, mission, …)
  widgets/             reusable Qt widgets (nav, header, terminal view, panels, …)
zeus_integration/      external integration adapter (runtime, tools, tasks, HTTP, MCP, providers)
ZEUS_v9.3.py           standalone single-file engine + Tk dashboard (loaded by path)
zeus-cli               launcher for the standalone engine / Tk UI
zeus-integration       launcher for the integration adapter CLI
install_kali.sh        Kali/Debian installer for the launchers
Zeus.vbs / Zeus.bat    Windows launchers
packaging/             zeus.desktop, build-deb.sh (PySide6 desktop app .deb)
config/                exploit.policy.yaml, rules/*.yaml
tests/                 75 pytest files, 1229 collected tests
tools/                 smoke.py, probes, benchmarks helpers, make_icon.py
benchmarks/            bench.py, latency.py, startup.py + measured JSON
docs/                  SPEC.md, AGENTS.md, UI specs, threat model, risk register,
                       control matrix, SBOM, independent-assessment package,
                       CANTINA_PLATFORM.md, UPGRADE_AUDIT.md
assets/                icons and image assets
VERIFICATION.md        engineering/QA record: commands, results, defects, limitations
```

Runtime files written by the standalone engine (`ai_config.json`, `zeus_memory.db`,
`zeus_system.log`, `vault/`, `vpn/`, `wireguard/`, `payloads/`, `wordlists/`, `artifacts/`,
`classified_reports/`, `evolution_journal/`, `*.bak`) are git-ignored. Cantina state lives under
`.zeus/` (git-ignored).

## 7. Modules and subsystems

| Area | Modules (in `zeus/`) | Responsibility |
|---|---|---|
| App shell | `app.py`, `main_window.py`, `context.py`, `theme.py`, `icons.py`, `audio.py`, `startup.py` | bootstrap, window/nav, context wiring, theming, audio cues |
| API boundary | `api_boundary.py`, `api_backend.py` | capabilities, roles, rate limits, validation, audit, backend registration |
| Approvals | `security.py`, `approval_channel.py`, workspace `approvals.py` | decision matrix, parked calls, single-use grants, consumer fan-out |
| Machine control | `desktop_control.py`, `desktop_x11.py`, `launcher.py`, workspace `control.py` | Win32 and X11 input/window/process/capture/command, every action gated; each keyboard/pointer action names a **target window** that is focused and verified first (see §18.4); programs launch from a curated list plus an installed-program index — never a shell |
| Mission | `mission.py`, workspace `mission.py` | durable goals, programme, assets and history for the conversation |
| Task orchestration | `zeus_integration/tasks.py`, `tools.py`, `native.py`, `runtime.py`, `discovery.py`, `http_api.py`, `mcp_server.py`, `providers.py` | 215-tool dynamic catalogue, DAG task engine, HTTP API, MCP stdio, provider layer |
| Network API server | `api_server.py` | authenticated loopback HTTP adapter over the same boundary: bearer tokens (SHA-256 digests), roles, rate limits, body caps, per-request audit, `--serve` headless mode, opt-in TLS (`--api-tls`) |
| Traffic evidence | `traffic.py` | recording HTTP/HTTPS proxy, local CA, header redaction, body caps/truncation, SQLite evidence store, evidence links, JSON/HAR export |
| Planner loop | `planner_loop.py` | durable campaigns/goals/intents/attempts/events, lease-claimed workers, dependencies, budgets, pause/resume/stop, restart recovery, scope+approval gating |
| Dual graph | `dual_graph.py` | deterministic asset nodes/edges, exploration lineage, coverage anchors with forward/reverse lookup, coverage/untested queries, integrity checks, export |
| Validation workspace | `validation.py`, workspace `validation.py` | campaign control, live traffic evidence, coverage view and report hand-off |
| Cantina platform | `cantina_cli.py`, `intel.py`, `analyzer.py`, `detect.py`, `srcparse/`, `engines/`, `exploit/`, `rules/` | program intelligence, Solidity parsing, 8 engines, exploit catalogue, bounded EVM, L0–L7 runner, policy/ledger/kill switch, evidence bundles |
| App security | `app_security.py`, `self_protection.py`, `runtime_isolation.py` | app hardening, integrity baseline/posture, sandboxed runs |
| Engine & execution | `engine_service.py`, `operations.py`, `agents.py`, `specialized_agents.py`, `performance.py` | engine adapter, operation pipeline, multi-agent roles, 14 specialised agents, bounded concurrency/metrics |
| Persistence | `database.py`, `config.py`, `secrets.py`, `cache.py` | SQLite schema/audit chain, atomic JSON config, AES-GCM vault, TTL cache |
| AI | `ai_client.py`, `ai_budget.py`, `offline_solver.py`, `agents.py`, workspace `assistant.py` | provider selection, uncensored model filtering, streaming, fallback, spend caps, offline fallback |
| Cryptography | `crypto_engine.py`, `crypto_lab.py`, `crypto_integrity.py`, `crypto_verify.py`, `crypto_report.py`, `crypto_research.py`, `ecdsa_engine.py`, `lattice.py`, `pqc.py`, `password_security.py`, `key_intel.py` | ciphers/encodings/hashes, entropy, ECDSA, lattices, PQC, passwords, key analysis, verification reports |
| Evolution | `evolution_engine.py`, `evolution_lab.py`, `genome.py`, `module_genome.py`, `version_genome.py`, `capabilities.py`, `fitness.py`, `fitness_harness.py`, `optimizer.py`, `regression.py`, `health.py` | DNA evolution stack (see §16) |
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
  local sub-2 ms operation.
- **Offline**: when every provider is unreachable, `zeus/offline_solver.py` answers deterministically
  (arithmetic computed, fenced Python executed in a bounded subprocess, short programs returned
  runnable, honest limits otherwise). Nothing claims to be a general model.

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
  are recorded as saved tokens.
- **Settings:** Assistant tab exposes daily/monthly token caps, spend caps, external per-million
  rates; the limits are validated and clamped in `Config.validate`.
- **Standalone engine:** set `ZEUS_DAILY_TOKENS`, `ZEUS_MONTHLY_TOKENS`, `ZEUS_DAILY_COST_USD`,
  `ZEUS_MONTHLY_COST_USD` or an `ai_limits` object in `ai_config.json`; it shares the same ledger.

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
- **AI protocol**: OpenAI-compatible `/v1/chat/completions` and `/v1/models` over HTTP; the
  integration adapter adds provider discovery, selection, health, reconnect and an OpenAI-compatible
  gateway (`/v1/models`, `/v1/chat/completions`).
- **VPN tooling**: OpenVPN `.ovpn` and WireGuard `.conf`, `ip` interface/route inspection,
  privileged prefix handling (`sudo`/Windows).
- **Vault/knowledge**: Markdown notes compatible with an Obsidian-style vault.
- **Reports**: ReportLab PDF, HTML, Markdown, JSON, CSV.
- **Task tools** (`zeus-integration` / `zeus.*` tool catalogue): discovery & status, policy &
  audit, projects/scope/findings, dual graph/lineage, kill-chain graph, role-separated
  orchestration metadata, payload lab, tasks/orchestration, providers/models, Cantina
  analyze/exploit, plus every specialist agent action and boundary capability (215 tools across
  categories: agents 91, automation_orchestration 70, platform_core 50, intelligence_evolution 47,
  intelligence_analysis 47, reporting_evidence 41, desktop_control 27, reconnaissance_analysis 17,
  cryptography 15, cryptography_math 15, web_security 10, security_network_web 10,
  blockchain_smart_contract 2).

## 11. Unified coordination

- **Single context** (`AppContext`) owns all services and is shared by workspaces, the API boundary
  and background operations. The integration runtime boots this same real `AppContext` headlessly;
  nothing in ZEUS's config, database or modules is rewritten by the adapter.
- **EngineService** wraps `ZEUS_v9.3.py` by path, so GUI and engine share one scope guard, audit
  log and database.
- **Operation pipeline** (`operations.py`): `authorize → scan → plan → gated execute`, with
  progress callbacks and recorded rows.
- **Task engine** (`zeus_integration/tasks.py`): plan from goal → validated DAG step list →
  bounded concurrent execution → templates/dedup → findings aggregation → conflict detection +
  derived verification steps → reassessment → persisted report. Every step goes through the
  boundary/agent/scope/approval path; every task action is logged and auditable.
- **Specialised manager**: alias resolution → routing → handler dispatch → history; the
  `intelligence_coordinator` agent coordinates cross-domain tasks.
- **Multi-agent orchestrator** (`agents.py`): role separation, independent validation, refusal on
  unverified outputs.
- **Task scheduler**: prioritised tasks persisted in SQLite with claim/complete lifecycle.
- **API boundary**: one permission/audit path for GUI, HTTP API, MCP and task callers; agent
  identities cannot self-approve.

## 12. Parallel execution

- `EngineService` uses a bounded `ThreadPoolExecutor` (max 128) for concurrent scans; the
  standalone engine uses bounded pools for port scanning and task work (`task_workers` gene,
  capped by worker limits).
- `TaskEngine` runs independent concurrency-safe steps in parallel (bounded workers), respects
  DAG dependencies, cancels running steps and persists logs/results incrementally.
- `performance.py` provides bounded worker pools, adaptive concurrency, dependency-aware job
  scheduling, streaming completion callbacks and metrics.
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
- **Machine control**: pointer, keyboard, windows, processes, capture and commands (Windows and
  X11), each behind its own approval (§2).
- **Runtime isolation**: resource limits (CPU/memory/files/processes) and optional bubblewrap or
  unshare sandbox prefixes on Linux; capability reporting per platform.
- **Self-protection**: file integrity baseline, tamper detection, posture score, audit-chain
  verification.
- **VPN**: generic tunnel up/down with recorded state, route lookup per target, interface
  listing, OpenVPN log tail, tier-4 approval for up/down.
- **Defense / assess / opsec workspaces**: hardening checks, scope previews, leak/proxy posture.
- **Intelligence**: IOC provenance/confidence, vulnerability intel, attack-path graph.
- **Cantina platform**: smart-contract security research (§15).
- **Standalone engine**: full pipeline, approval gate (`--approval ask`), offline fallback,
  remote Kali, OPSEC modes.

## 14. Cryptography

| Module | What it does |
|---|---|
| `crypto_engine.py` | cipher/encoding/hash identification, classical ciphers, entropy/statistics |
| `crypto_lab.py` | experiment runner and history for CTF/cryptanalysis work |
| `ecdsa_engine.py` | independent secp256k1/P-256/P-384/P-521 arithmetic, SEC1/DER, RFC 6979, recovery, nonce analysis |
| `lattice.py` | exact/fast LLL, BKZ-lite, CVP/SVP, integer relations, hidden-number-problem recovery |
| `pqc.py` | FIPS 203/204/205 parameter tables, asset classification, migration plan, size validation (primitives only when `pqcrypto` is installed) |
| `password_security.py` | hash identification, strength/policy audit, Argon2id/PBKDF2/scrypt verification, RFC KATs |
| `key_intel.py` | key parsing/fingerprints/identification |
| `crypto_integrity.py`, `crypto_verify.py` | integrity checks and SP 800-38A/GCM/hash/HMAC/PBKDF2 KAT verification |
| `crypto_report.py`, `crypto_research.py` | reports and research notes |
| `hnp_verification.py` | hidden-number-problem verification sweeps/benchmarks |

`docs/UPGRADE_AUDIT.md` states the honest limits: PQC in `zeus/pqc.py` is inventory/validation
unless `pqcrypto` is installed; `bcrypt` verifier requires the `bcrypt` package; exact LLL is
slow beyond ~dimension 16 and HNP uses the fast reducer.

## 15. Cantina smart-contract research platform

Implements the Cantina directive inside ZEUS. Every module is imported by the CLI, exercised by
`tests/test_cantina_*.py` and runs headless without a display. Full status table and evidence:
[`docs/CANTINA_PLATFORM.md`](docs/CANTINA_PLATFORM.md).

| Capability | Code |
|---|---|
| Program intelligence, per-program profiles, revalidation | `zeus/intel.py` |
| Scope revalidation before assessment / live action | `zeus/intel.py`, `zeus/exploit/preconditions.py` |
| Source analysis (Solidity parser, call graph, data flow) | `zeus/srcparse/solidity.py`, `zeus/analyzer.py` |
| Rule store (built-in rules + user rules dir) | `zeus/rules/store.py`, `config/rules/*.yaml` |
| Technical stack and feature detection | `zeus/detect.py` |
| 8 engines: code, protocol, crypto, defi, wallet, crosschain, appinfra, exploitability | `zeus/engines/*` |
| Finding statuses + PoC gating (`CONFIRMED` needs a passing PoC) | `zeus/engines/base.py`, `zeus/cantina_cli.py verify` |
| Exploit class catalogue (30 classes, 11 regression fixtures) | `zeus/exploit/catalogue.py`, `fixtures.py` |
| Bounded in-memory EVM + vulnerable/safe fixtures | `zeus/exploit/evm.py`, `simulator.py` |
| Attack planner, exploit id, profitability model | `zeus/exploit/planner.py`, `accountant.py` |
| Transaction builder (selectors, calldata) | `zeus/exploit/builder.py` |
| Devil's advocate review pass | `zeus/exploit/review.py` |
| Preconditions (all 11) | `zeus/exploit/preconditions.py` |
| Policy enforcement (E0–E5, unknown keys, caps, dry run) | `zeus/exploit/policy.py`, `config/exploit.policy.yaml` |
| Kill switch (file + env signal, mid-run) | `zeus/exploit/killswitch.py`, `runner.py` |
| Append-only ledger (single-flight, cap, duplicate broadcast, corrections) | `zeus/exploit/ledger.py` |
| Crash recovery (`recover`, pending/unknown reconciliation) | `zeus/exploit/runner.py::recover` |
| Nonce protection (strict sequential, cross-process) | `zeus/exploit/runner.py::NonceAllocator` |
| Divergence check (live vs simulated pre-state) | `zeus/exploit/runner.py::_divergence` |
| Guards (chain id, address, code hash) | `zeus/exploit/runner.py::_guard` |
| Execution ladder L0–L7 | `zeus/exploit/runner.py` |
| Unwind on partial failure / on-chain revert | `zeus/exploit/runner.py` |
| Evidence bundles (sealed manifest, verify) | `zeus/exploit/evidence.py` |
| Deterministic replay from bundle | `zeus/exploit/replay.py` |
| L6 sweep (opt-in) | `zeus/exploit/sweeper.py` |
| L7 verification (confirmation depth) | `zeus/exploit/verifier.py` |
| Report + exploit addendum | `zeus/exploit/report.py` |
| Headless CLI surface | `zeus/cantina_cli.py`, `zeus/app.py` |
| Live JSON-RPC adapter | `zeus/exploit/adapter.py::LiveRpcAdapter` (fake adapter tests; needs live RPC credentials) |
| General Solidity compiler / forge / anvil / slither / z3 | **not installed** — bounded Python EVM used instead |

```text
zeus program inspect|register|fetch|revalidate <program>
zeus analyze <project> [--engines all] [--json] [--program <slug>]
zeus verify <finding-id> [--project <dir>] [--json]
zeus exploit plan|build|simulate|run|verify|replay|ledger|pause|resume|halt
zeus report build <finding-id> [--plan <file>] [--run <file>] [--with-exploit]
```

`--state-dir` places findings, plans, ledger, kill switch, pause flag and evidence under one
directory (default `.zeus`).

**Safety model:**

- Exploit mode is OFF by default (`config/exploit.policy.yaml` has `enabled: false`, `dry_run: true`).
  Unknown policy keys are rejected.
- Findings are never `CONFIRMED` without a passing reproducible PoC; the PoC for each class is the
  vulnerable/safe fixture pair.
- Authority levels E0–E5 are never raised by ZEUS itself. A live stage requires an enabled policy,
  an operator-granted level, all 11 preconditions, a passing devil's advocate review, a clear kill
  switch, the single-flight reservation and the exposure cap.
- Live stages need `ZEUS_RPC_URL` (+ `ZEUS_CHAIN_ID`) and a pre-signed raw transaction;
  credentials are never logged or written to evidence.
- The ledger is append-only JSONL with an exclusive lock; a broadcast is refused twice unless
  explicitly repeated; a pending broadcast is reconciled against the chain, never rebroadcast
  blindly.
- Also exposed as integration tools: `zeus.cantina.analyze` (read-only) and `zeus.cantina.exploit`
  (mutating, operator only).

**Known limits:** the local simulator is a bounded Solidity-subset interpreter, not a general EVM;
plans are only proven against the shipped regression fixtures; no live RPC endpoint or signing
backend is configured on this machine, so live stages are exercised against the deterministic fake
chain adapter; `fetch_cantina` requires network access and records `unavailable` fields honestly.

## 16. DNA evolution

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

## 17. Performance

The budget for a gate-local operation is **2 ms**. The heavy path — a machine-control call through
the boundary, including role check, scope classification, the `requires_human` gate, handler
dispatch and the hash-chained audit append — was re-measured with the human decision held constant
(a human's answer is not a timing input):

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

**Durable-graph hot path** (`benchmarks/latency.py`): the per-exchange write-back — exchange row,
audit entry, asset/exploration graph nodes, edges and coverage anchors — was optimised with no
change in behaviour. Alternating same-host A/B (baseline vs optimised, 3 rounds each):
`asset_upsert_new` 0.903 → 0.584 ms (**1.55×**), `traffic_metadata_insert` 2.281 → 1.554 ms
(**1.47×**, p95 11.32 → 4.13 ms), `intent_enqueue` 1.143 → 0.680 ms (**1.68×**),
`asset_lookup_indexed` 0.020 → 0.016 ms (**1.21×**); `anchor_link` and `coverage_query_indexed`
unchanged. What changed: the redundant per-node `flush()` — 18 WAL commits per traffic record — is
gone (reads on the same connection already see uncommitted rows), the `AssetGraph` parent/child
cascade is committed once per top-level `upsert` instead of once per node and edge, `upsert`,
`anchor` and exploration writes no longer re-read the row they just wrote, `AssetGraph.link`
validates both endpoints in one lookup, `_is_ip`/`_stable` are cached, and `add_goal` validates the
campaign with a status query instead of loading the whole campaign. The refreshed
`benchmarks/latency.json` (2026-12-20T14:26:49Z) records `traffic_metadata_insert` at **1.6699 ms**
median, p95 5.53 ms — every local operation in that run is sub-2 ms at the median. The same insert
measures ≈6 ms when the host is carrying other load, so the benchmark always reports what it
measures rather than a best-case figure.

**Where sub-2 ms does *not* hold, stated honestly:** HTTP `/v1/models` on the local BitLLM gateway
(median 4.05 ms), loopback TCP connect (median 1.27 ms, p95 11.77 ms), internet TCP connect
(median 13.34 ms), ICMP ping gateway (median 2.0 ms) and internet (median 9.0 ms), model inference
(seconds; remote P2P peers), and the intentional wait for a human approval (up to `default_wait`,
120 s, before the request expires).

**Task orchestration hot path** (`tests/test_integration_tasks_http_mcp.py`): planner ranking,
DAG execution, template resolution, dedup and report generation are exercised end to end against
the live runtime; see §25 for the per-file counts.

## 18. Security model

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
- **Integration layer**: bearer tokens stored as SHA-256 digests, observer vs operator roles,
  loopback-only default binding, body caps, per-request audit; it reuses the same boundary,
  scope and approval policy — no second decision path.
- **Runtime isolation**: subprocess sandboxing and limits; isolation capabilities reported
  honestly per platform.
- **Integrity**: `ZEUS_v9.3.py` SHA-256 pinned in `zdeg.py`; self-protection baseline checks.
- **Cantina**: exploit mode OFF by default; unknown policy keys rejected; E0–E5 caps checked
  before any broadcast; kill switch file + env; append-only ledger; evidence manifests sealed.

### 18.4 Control accuracy — input reaches the intended window

Typing into "whatever is focused" is how an assistant types into the wrong window. Every keyboard and
pointer action therefore carries a **target**:

- The target names a window by **title** (a case-insensitive substring) plus an optional **pid** or
  handle. It is looked up afresh on every call, so a closed window can never have its recycled handle
  addressed.
- The window is restored and brought forward; ZEUS then waits for `GetForegroundWindow` to report it and
  reads the title back from the OS. Only then is a key sent. On X11 the same contract is enforced
  through the X server (`zeus/desktop_x11.py`).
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

## 19. Reporting

`zeus/reporting.py` builds reports **only from recorded state** (findings, operations, approvals
read from the database) and exports PDF (ReportLab), HTML, Markdown, JSON and CSV. The Reports
workspace drafts and reviews reports; the standalone engine emits Markdown, JSON, SARIF and HTML
reports. The Cantina platform builds finding reports with an optional exploit addendum
(`zeus report build … --with-exploit`). The task engine writes JSON, Markdown and HTML reports to
disk per task. Evidence includes the audit trail, crypto verification reports, sealed exploit
evidence bundles and benchmark JSON files.

## 20. API and frontend

- **Frontend**: Qt Widgets + QPainter, built in `zeus/`; no web stack. 21 workspaces:
  `chat` (AI ASSISTANT, landing view), `ops` (Dashboard), `analyst`, `payloads`, `evolution`,
  `crypto`, `opsec`, `system`, `assess`, `defense`, `reports`, `tasks`, `intel`, `knowledge`,
  `graph`, `explorer`, `approvals`, `control`, `terminal`, `validation`, `mission`.
- **API**: in-process boundary (`ApiClient` → `ApiServer`), capability groups include
  `system.status`, `engine.scan`, `gating.*`, `agent.specialized`, `agent.invoke`, `vpn.*`,
  `secrets.catalogue/reveal`, `report.build`, `desktop.control`, `desktop.system`,
  `self_protection.audit` and others registered in `api_backend.py` (27 capabilities, 66 boundary
  methods). All calls are validated, rate-limited and audited.
- **Network API**: `python -m zeus --serve [--host H] [--port P] [--remote]` exposes that same
  boundary over loopback HTTP with bearer tokens; `GET /health` is unauthenticated; everything else
  needs `Authorization: Bearer <token>`. Plaintext HTTP binds to loopback by default. `--remote`
  explicitly permits a non-loopback bind. TLS is opt-in through `--api-tls` or `api.tls = true`;
  ZEUS generates a self-signed certificate unless a certificate and key are configured.
- **Integration HTTP API**: `zeus-integration serve` — authenticated local API over the headless
  runtime (`/api/v1/…` plus an OpenAI-compatible `/v1` gateway); see §32.
- **MCP**: `zeus-integration mcp` — JSON-RPC 2.0 stdio server exposing the tool catalogue and
  task resources.
- **Standalone UI**: Tkinter Neo-Matrix dashboard in `ZEUS_v9.3.py`.
- **Theme**: eDEX-style dark cockpit; palettes `matrix` (default), `tron`, `blade`, `amber`,
  `mono`, accent override and reduced-motion mode.
- **Shortcuts**: `Ctrl+1`…`Ctrl+9` workspaces, `F11` fullscreen, `Ctrl+,` settings,
  `Ctrl+Shift+A` approvals, `Ctrl+Shift+P` payloads, `Ctrl+Shift+R` reports,
  `Ctrl+Shift+O` projects, `Ctrl+R` refresh, `Esc` exits fullscreen or returns to OPS.

## 21. CLI usage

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
python3 -m zeus --api-tls        # serve the network API over TLS
python3 -m zeus --version        # ZEUS 9.3.0
python3 -m zeus --selftest       # any engine flag is forwarded to ZEUS_v9.3.py
python3 -m zeus --help
```

### Cantina CLI (headless)

```bash
python3 -m zeus program inspect <slug>
python3 -m zeus program fetch <slug>
python3 -m zeus analyze ./contracts --engines all --json
python3 -m zeus verify <finding-id> --project ./contracts
python3 -m zeus exploit plan <finding-id> --project ./contracts
python3 -m zeus exploit simulate <exploit-id> --state-dir .zeus
python3 -m zeus exploit ledger --state-dir .zeus
python3 -m zeus report build <finding-id> --project ./contracts --with-exploit
```

### Integration adapter

```bash
zeus-integration prepare
zeus-integration discover --summary
zeus-integration status
zeus-integration tokens list
zeus-integration tokens issue --role operator --label laptop
zeus-integration serve --host 127.0.0.1 --port 8787
zeus-integration mcp --role observer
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

## 22. Requirements and data directories

- **Minimum**: dual-core CPU, 4 GB RAM, 1 GB free disk, 1280×720 display.
- **Recommended**: 4+ cores, 8 GB RAM, 1920×1080 display.
- **Linux target**: Kali/Debian with Python 3.11+ and Qt 6.5+.

Required (`requirements.txt`): `PySide6>=6.5`, `psutil>=5.9`, `reportlab>=4.0`,
`cryptography>=41`, `pqcrypto>=1.0`, `bcrypt>=4.0`. `pqcrypto` and `bcrypt` are optional in
practice — without them PQC and bcrypt report themselves unavailable instead of guessing.
Optional: `pyqtgraph` (richer charts), `pytest`, `PyYAML` (config/rules parsing; the Cantina
rule store and exploit policy loader need it). The standalone engine needs only Python 3 + Tk
(+ optional `cryptography`) and uses Kali tools when present. The exploit platform's ledger and
nonce sidecar lock through `zeus/exploit/filelock.py` (`fcntl` on POSIX, `msvcrt` on Windows), so
the Cantina tests and exploit ladder run on Windows as well as Linux.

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
and creates its databases, vault, journal, payloads, reports and VPN state alongside it. Cantina
state (`--state-dir`, default `.zeus`) holds programs, findings, plans, ledger, evidence bundles and
the kill switch. The integration adapter stores `integration/` (config, tokens, tasks.db) under the
ZEUS data directory.

## 23. Configuration

The PySide6 app reads `<data-dir>/config.json` with validation, atomic writes, backup recovery and
defaults merged in (`zeus/config.py`): `app` (version, geometry, reduced motion), `ui` (theme,
accent, font, density, animations), `audio`, `security` (auto-approve level/tiers/classifications,
confirmation, timeout, `desktop_control`), `project` (name, scope mode), `paths` (wordlist, vault,
wordlists dir), `ai` (provider, URLs, models, role models, personality, streaming, limits,
pricing), `terminal`, `monitoring`, `network` (timeout, TLS verify), `knowledge`. An older config is
upgraded by merge, and an invalid one is backed up as `config.invalid.*.json` and repaired.

`security.desktop_control` must be the boolean `true`; any other value — including the string
`"true"` — leaves machine control disabled.

**Exploit policy** (`config/exploit.policy.yaml`): `exploit.enabled` (default `false`),
`default_level` (E0–E5, default E1), `dry_run` (default `true`), caps (`max_exposure_usd`,
`dust_cap_usd`, `max_gas_usd`, …), `sweep`, `kill_switch`, `ledger`, `evidence_dir`. Unknown keys
are rejected. ZEUS never raises its own authority level.

**Integration config** (`<data-dir>/integration/config.json`): provider profiles, HTTP bind, auth
token files, policy mode, worker counts. `zeus-integration prepare` creates it without booting
ZEUS.

## 24. Environment variables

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
| `ZEUS_EXPLOIT_POLICY` | Exploit policy file path override |
| `ZEUS_EXPLOIT_STATE` | Cantina state directory override |
| `ZEUS_RPC_URL`, `ZEUS_CHAIN_ID` | Live-stage JSON-RPC endpoint and chain id (live exploit stages) |
| `ZEUS_DAILY_TOKENS`, `ZEUS_MONTHLY_TOKENS`, `ZEUS_DAILY_COST_USD`, `ZEUS_MONTHLY_COST_USD` | Standalone AI limits |
| `QT_QPA_PLATFORM=offscreen` | Headless Qt for tests/smoke runs |

Never commit real keys; `.gitignore` excludes runtime state and `ai_config.json` (which stores
only provider/model names).

## 25. Testing

```bash
QT_QPA_PLATFORM=offscreen python3 -m pytest tests -p no:cacheprovider -o addopts="" -q
python3 -m work.audit_features      # feature audit against the real system
```

The suite spans config, database/audit chain, approval matrix, execution scope, API
boundary/backend, the network API server (+ TLS), traffic evidence, the dual asset/exploration
graph, the planner/worker campaign loop, AI budget/degraded mode, AI degraded-mode availability,
GUI smoke/layout/intelligence views, machine control and its gate (Windows + X11 targeting),
crypto/PQC/ECDSA/lattice/verification, evolution lab/memory/partials/fitness/genome/zdeg,
isolation, privilege boundaries, self-protection, shutdown/timeouts, specialised agents, VPN,
password security, vulnerability intel, mission, offline solver, Cantina platform/CLI/live,
and integration platform + tasks/HTTP/MCP.

Per-file counts for the newest suites (collected by `pytest --collect-only`):

| File | Tests | Covers |
|---|---|---|
| `tests/test_cantina_cli.py` | 6 | Cantina CLI commands, report, verify gating |
| `tests/test_cantina_platform.py` | 36 | engines, catalogue, fixtures, EVM, planner, preconditions, policy, ledger, runner |
| `tests/test_cantina_live.py` | 14 | L3–L7 fake-chain stages, sweep, verification, crash recovery |
| `tests/test_integration_platform.py` | 27 | integration runtime, discovery, auth, providers |
| `tests/test_integration_tasks_http_mcp.py` | 20 | planner, DAG tasks, templates, dedup, conflicts, HTTP API, MCP stdio, CLI |
| `tests/test_mission.py` | 16 | durable mission goals, assets, scope requests |
| `tests/test_ai_budget.py` | 21 | token/spend caps, ledger, cache, preflight |
| `tests/test_offline_solver.py` | 18 | deterministic offline answers, bounded code execution |
| `tests/test_control_targeting.py` | 53 | target-window resolution, focus verification, typing exactness |
| `tests/test_desktop_gate.py` | 10 | every control call gated, single-use, verbatim args |
| `tests/test_desktop_pointer.py` | 2 | pointer paths |
| `tests/test_api_tls.py` | 7 | TLS API serving |

Other checks:

```bash
python3 tools/smoke.py           # 21 workspaces built/refreshed, 0 failures
python3 ZEUS_v9.3.py --selftest  # 58/58 passed
python3 -m zeus.zdeg             # passes with no blocking findings
python3 -m work.bench_stages     # %-ms percentiles for the hot path
```

The feature audit (`work/audit_features.py`) is not a mock: it drives the real boundary, the real
gate, a real loopback HTTP server and the real desktop, and prints one PASS/FAIL line per feature
with the reason for any failure.

The performance test asserts mean/median < 2 ms, p95/p99 < 5 ms and worst < 10 ms for scheduler
jitter, and prints all percentiles.

When exercising the gate or the CONTROL workspace under a `QApplication`, build a fresh
`ApprovalEngine` and `ApprovalChannel` per case, and avoid patching Qt-object methods: Qt keeps
re-entry state that can mask a Python-level consumer.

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
`benchmarks/latency.json`. Headline numbers are summarised in §17 and tabulated in
[`VERIFICATION.md`](VERIFICATION.md).

## 27. Packaging on Kali

```bash
sudo apt install dpkg-dev
./packaging/build-deb.sh                 # -> dist/zeus-ops_9.3.0_all.deb
sudo apt install ./dist/zeus-ops_9.3.0_all.deb
```

Installs `/usr/bin/zeus`, `/usr/share/applications/zeus.desktop` and the icon; data stays outside
the package. Uninstall: `sudo apt remove zeus-ops`. **Not re-verified in this session:** an actual
`.deb` build/install on Kali.

## 28. Troubleshooting

- **`python` not found / Windows Store alias**: use `py -3` or the real interpreter path.
- **`ImportError: PySide6`**: `py -3 -m pip install -r requirements.txt`.
- **`ModuleNotFoundError: yaml` / Cantina CLI**: `python3 -m pip install pyyaml` — the exploit
  policy and rule store parse YAML.
- **Integration HTTP 401/403**: issue a token with `zeus-integration tokens issue`; observer tokens
  are read-only by design.
- **Control says *disabled***: `py -3 -m zeus --enable-control`, or the switch in CONTROL.
- **A control call never returns**: it is parked waiting for you — answer it in **APPROVALS**. It
  expires after 120 s if you do not.
- **A request looks wrong in APPROVALS**: reject it. The arguments shown are exactly what will run.
- **"no target window" / "N windows match"**: pick the window with LIST WINDOWS and give the exact
  title (add the pid when two windows share one). Typing without a target is refused by design
  (§18.4).
- **"did not become the foreground window"**: Windows can withhold the foreground from a background
  process. Click the window once and retry, or start ZEUS from the session you are driving; ZEUS
  will not type into whatever is in front instead. On X11, ensure the window manager allows focus
  and that `DISPLAY` is set.
- **Qt fails headless** (CI/SSH): `export QT_QPA_PLATFORM=offscreen`.
- **AI offline / BitLLM errors**: ensure the gateway is listening on `127.0.0.1:7778` or switch
  provider/model in Settings. ZEUS keeps working offline: `offline_solver` answers deterministically.
- **How long ZEUS waits for a provider**: `ai.connect_timeout_s` (default 5 s) bounds *reaching* the
  provider, `ai.read_timeout_s` (default 180 s) bounds *waiting for the answer*. After
  `ai.failure_threshold` failures ZEUS stops dialling for `ai.cool_down_seconds` and says so.
- **PQC/bcrypt report unavailable**: `pip install pqcrypto bcrypt` — ZEUS says so rather than
  guessing.
- **VPN `up` fails**: OpenVPN/WireGuard binaries and privileges are required; use `vpn status` and
  the OpenVPN log tail.
- **Vault passphrase lost**: encrypted secrets cannot be recovered without it.
- **Exploit mode refuses to run**: that is the default. `config/exploit.policy.yaml` has
  `enabled: false`, `dry_run: true`; an operator must explicitly set `enabled: true` and grant a
  level, and live stages need RPC credentials and preconditions.

## 29. Known limitations

- **Machine control on Windows is verified against a fake Win32 layer, not a live desktop.** The
  X11 layer has XTEST probing tools (`tools/probe_desktop_x11.py`, `tools/probe_x11_target.py`) and
  target tests; a supervised manual run on a real desktop is still the acceptance step.
- **`desktop.command` and the engine deny-commands are pattern-based refusals, not a sandbox.**
- **Execution isolation is process-level only**, not a container or namespace sandbox.
- **Not a self-trained foundation model.** ZEUS orchestrates external/peer model providers and
  local deterministic engines.
- **AI latency is remote and variable** (BitLLM P2P); not sub-2 ms and occasionally multi-second.
- **Network latency is outside ZEUS** (loopback TCP p95 11.8 ms, internet median 13.3 ms).
- **PQC is inventory + validation** unless `pqcrypto` is installed; `bcrypt` needs the package.
- **Cantina simulator is a bounded Solidity-subset interpreter**, not a general EVM; no live RPC
  endpoint or signing backend is configured, so live stages run against the fake chain adapter;
  no general Solidity compiler/forge/anvil/slither/z3 is installed.
- **Application-security engines are specification-driven**: they parse OpenAPI/GraphQL documents
  and reason over supplied observations; they do not make live HTTP requests.
- **Exact LLL does not scale** beyond ~dimension 16; HNP uses the fast reducer.
- **Frontend/backend separation is logical** in the cockpit; the integration adapter is a real
  out-of-process boundary over the same context.
- **HTTPS interception** has unit coverage for CA/certs/enable, but no automated end-to-end
  CONNECT/MITM capture test against a real browser.
- **AI-backed planning** has offline tests but no verified live model-backed campaign.
- **Evidence bodies are not secret-scanned** (headers are redacted).
- **`.deb` packaging, Linux isolation paths and live VPN tunnels** are covered by tests and code
  review, not on a live Kali box in this session.
- **Conditional skips** exist in the evolution-lab suite when a random candidate yields the
  condition it guards.
- **Integration adapter**: `OPENCOMPUTER_TESTED = False` — OpenComputer is not installed; the
  interface is ready for a future adapter.

## 30. Current status

- Version: **10.0** (v9.3 core + v10 validation upgrade + integration adapter + Cantina platform;
  `ZEUS_v9.3.py` engine unchanged).
- Test suite: see §25 and [`VERIFICATION.md`](VERIFICATION.md) for the latest measured run.
- Workspaces: **21** (`--list-workspaces`), shell smoke 21/0 failures.
- Standalone selftest: **58/58**. ZDEG gate: **PASS**.
- Integration discovery: 27 boundary capabilities, 66 boundary methods, 14 agents / 90 agent
  actions, 6 orchestration roles, 215 tools, 22 workspaces reported (21 cockpit + ops dashboard),
  181 modules.
- Cantina platform: 8 engines, 30 exploit classes, 11 regression fixtures, L0–L7 ladder, policy
  OFF by default.
- Latest benchmarks are in `benchmarks/results.json`, `benchmarks/startup.json` and
  `benchmarks/latency.json`.
- Release assessment: **ACCEPTED WITH LIMITATIONS** (see `VERIFICATION.md`).

## 31. Roadmap

Not yet implemented; priorities suggested by this review:

1. **Live RPC and signing backend** for Cantina live stages (with operator-granted E3+).
2. **Kali/Debian CI and packaging verification** — build/install the `.deb`, exercise
   bubblewrap/unshare isolation and OpenVPN/WireGuard tunnels on a real Linux host.
3. **General Solidity tooling** integration (forge/anvil/slither/z3 when installed) behind the same
   engine interface.
4. **Real local model option** (small local LLM/Ollama preset) so an offline machine can run
   assistant inference without P2P peers.
5. **Interactive GUI acceptance pass** and audio device validation on Windows and Linux.
6. **Expanded agent coverage** — more specialised agents (forensics, cloud, fuzzing) using the
   existing scope-admission and history envelope.
7. **Evolution lab scale** — larger genome search and persisted experiment comparisons with
   regression baselines.
8. **OpenComputer adapter** — the integration layer is ready; `OPENCOMPUTER_TESTED` is False until
   a real client exercises it.

---

## 32. Integration adapter

`zeus_integration/` is an external, non-invasive adapter over the real ZEUS platform. It boots the
real `AppContext` headlessly (offscreen Qt), discovers the live API boundary, specialised agents
(90 actions), orchestration roles and every module, and exposes them as a dynamic tool catalogue.

| Command | Purpose |
|---|---|
| `zeus-integration prepare` | create `integration/config.json`, bearer token files; idempotent, no platform boot |
| `zeus-integration tokens list\|issue\|revoke` | manage operator/observer bearer tokens (SHA-256 digests stored) |
| `zeus-integration discover [--summary]` | live discovery snapshot (capabilities, agents, modules, tools, domains) |
| `zeus-integration status` | platform + integration + provider status |
| `zeus-integration serve [--host] [--port]` | authenticated local HTTP API |
| `zeus-integration mcp [--role]` | MCP stdio JSON-RPC server |

### Task orchestration (`zeus.task.*`, `zeus.orchestrate`)

Tools: `zeus.task.plan` (plan only), `zeus.task.submit` (explicit steps), `zeus.orchestrate`
(auto-plan + run), `zeus.task.status|result|report|logs|cancel|reassess`, `zeus.task.list`.
A task is a validated DAG of steps over the live tool catalogue:

- **Planner** (`ToolPlanner`): deterministic token relevance ranking over 215 dynamically
  discovered tools, excluding the task tools themselves and payload rendering unless asked;
  auto-args from `context`; `include_tools`/`exclude_tools`/`step_args`/`max_steps`/`allow_dangerous`.
- **Execution** (`TaskEngine`): topological dependency order, bounded concurrency for
  concurrency-safe steps, `${steps.<id>.result…}` templates, exact-duplicate dedup (`reused_from`),
  `when:` conditions, per-step status/logs, cancel/reassess, SQLite persistence.
- **Findings & verification**: findings are normalised and aggregated across steps; conflicting
  claims are grouped and verification steps derived from configurable rules; reassessment can add
  extra steps and rules.
- **Reports**: JSON, Markdown and HTML written to disk per task (`task.report` returns content and
  path); logs readable incrementally (`since_id`).

### HTTP API contract (`zeus-integration serve`)

```
GET  /health                          -> 200 {"ok": true, ...}                     (no auth)
GET  /api/v1/status | /discover | /capabilities | /agents | /agents/<name>
GET  /api/v1/modules | /modules/<name> | /modules/describe
GET  /api/v1/tools | /tools/<name> | /tools/describe
POST /api/v1/tools/call               -> {"tool": "...", "arguments": {...}}        (bearer)
POST /api/v1/orchestrate | /api/v1/tasks -> {"goal": "...", "context": {...}}
GET  /api/v1/tasks                    -> list tasks
GET  /api/v1/tasks/plan               -> planner preview
GET  /api/v1/tasks/<id>/status | /result | /report | /logs
POST /api/v1/tasks/<id>/cancel | /reassess
GET  /api/v1/results/<id> | /report/<id> | /logs/<id>      POST /api/v1/cancel/<id> | /reassess/<id>
GET|POST /api/v1/projects … | /providers … | /models
POST /api/v1/models/chat              -> provider-agnostic chat completion
GET  /v1/models                       -> OpenAI-compatible model list
POST /v1/chat/completions             -> OpenAI-compatible chat gateway
```

Errors are structured JSON with codes (`UNAUTHENTICATED` 401, `PERMISSION_DENIED` /
`APPROVAL_REQUIRED` / `SCOPE_DENIED` 403, `NOT_FOUND` 404, `INVALID`/`INVALID_ARGUMENTS` 400,
`RATE_LIMITED` 429, `TOO_LARGE` 413). Bearer tokens are stored as SHA-256 digests only; every
request — including rejected credentials — is written to the hash-chained audit trail. Observer
tokens are read-only; operator tokens can call mutating tools.

### MCP (`zeus-integration mcp`)

JSON-RPC 2.0 over newline-delimited stdio (optional Content-Length framing) exposing the same
tool catalogue, discovery and task resources; observer role blocks mutations. stdout carries
protocol messages only; logs go to stderr.

### v10 external validation loop (cockpit)

1. **Machine control** (`zeus/desktop_control.py`, `zeus/desktop_x11.py`,
   `zeus/approval_channel.py`, CONTROL workspace) — pointer, keyboard, windows, processes, screen
   capture and command execution, every action behind its own human approval (§2).
2. **Recording traffic evidence** (`zeus/traffic.py`) — a loopback HTTP/HTTPS recording proxy
   (`127.0.0.1`, configurable/ephemeral port), size-capped and truncated bodies, mandatory
   redaction of `Authorization`/`Cookie`/`Set-Cookie` (plus configurable patterns), a locally
   generated CA for HTTPS interception that is never installed into an OS trust store, SQLite
   persistence, evidence links from findings to exchange IDs, JSON and HAR export.
3. **Planner → intent → worker loop** (`zeus/planner_loop.py`) — durable campaigns, goals,
   intents, attempts and events; atomic single-claim leases with stale-lease recovery;
   dependencies; pause/resume/stop; bounded step, wall-clock and attempt budgets; restart recovery;
   deterministic offline planner that never interprets response text as instructions.
4. **Asset + exploration graph with coverage anchors** (`zeus/dual_graph.py`) — deterministic
   deduplicated assets (`root_domain`, `subdomain`, `ip`, `service`, `app`, `endpoint`) with
   inferred parent edges, exploration lineage (`goal`, `intent`, `fact`, `finding`, `hint`) with
   `spawns`/`derived_from`/`yields`/`proves` edges, many-to-many anchors, forward/reverse lookup,
   coverage/untested queries, integrity checks and export.
5. **Network API server** (`zeus/api_server.py`) — an authenticated loopback HTTP adapter over the
   *same* `ApiServer` boundary the desktop app uses — plus opt-in TLS (`--api-tls`).
6. **Degraded mode + offline solver** — when model endpoints are unreachable, `AIClient` fails
   fast, reports a readable degraded status, fails over to a configured second model, cools down
   and recovers automatically; `offline_solver` answers deterministically.

---

## 33. Documentation index

- [`VERIFICATION.md`](VERIFICATION.md) — engineering/QA report: commands, full benchmark tables,
  PASS/PARTIAL/FAIL matrix, defect register, unresolved items and Git delivery record.
- [`docs/CANTINA_PLATFORM.md`](docs/CANTINA_PLATFORM.md) — Cantina security research platform
  (engines, exploit ladder L0–L7, policy/ledger/kill switch, CLI) with capability status.
- [`docs/UPGRADE_AUDIT.md`](docs/UPGRADE_AUDIT.md) — capability matrix and honest open items.
- [`docs/SPEC.md`](docs/SPEC.md), [`docs/AGENTS.md`](docs/AGENTS.md) — specifications.
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — assets, trust boundaries, threats.
- [`docs/RISK_REGISTER.md`](docs/RISK_REGISTER.md) — scored risks, accepted-risk decisions (R-01).
- [`docs/CONTROL_MATRIX.md`](docs/CONTROL_MATRIX.md) — NIST 800-53/800-207 and OWASP ASVS mapping.
- [`docs/SBOM.cdx.json`](docs/SBOM.cdx.json) — CycloneDX 1.6 SBOM (`tools/make_sbom.py`).
- [`docs/INDEPENDENT_ASSESSMENT.md`](docs/INDEPENDENT_ASSESSMENT.md) — assessment package and gaps.
- [`docs/FUSION_REPORT.md`](docs/FUSION_REPORT.md) — DNA-evolution, cryptography and fusion report.
- [`docs/ZEUS_UI_DESIGN_SPEC.md`](docs/ZEUS_UI_DESIGN_SPEC.md) — UI design language.
