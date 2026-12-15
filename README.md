# ZEUS v9.3

Autonomous security operations and intelligence platform. A native **Python + PySide6**
desktop application for authorised engagements: scoped operations behind an approval
matrix, a hash-chained audit trail, threat intelligence, knowledge vault, exploration graph,
reporting, AI assistance and a cockpit designed after eDEX-UI's visual language.

It also ships with the standalone single-file engine, `ZEUS_v9.3.py`, which includes a Tkinter
Neo-Matrix dashboard, uncensored BitLLM AI, offline autonomy and remote-Kali orchestration.

**No React, no TypeScript, no JavaScript, no Electron, no HTML/CSS frontend.**
Every screen is Qt Widgets and QPainter.

## Requirements

- Python 3.11+ (developed and verified on 3.14.5)
- Linux (Kali/Debian) or Windows; Qt 6.5+
- Python packages: `PySide6`, `psutil`, `reportlab`, `cryptography`
  (optional: `pyqtgraph`; tests: `pytest`)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
python3 -m zeus                  # full interface
python3 -m zeus --no-intro       # skip the boot sequence
python3 -m zeus --settings       # open straight into settings
python3 -m zeus --data-dir /tmp/zeus-data
python3 -m zeus --version
python3 -m zeus --list-workspaces
```

Anything the GUI does not own is forwarded to the supplied engine's own CLI, so the original
tool stays usable unchanged:

```bash
python3 -m zeus --selftest
python3 -m zeus --cert-probe example.com
python3 -m zeus --help           # engine help
```

## Install as a desktop application (Kali/Debian)

```bash
sudo apt install dpkg-dev
./packaging/build-deb.sh                 # -> dist/zeus-ops_9.3.0_all.deb
sudo apt install ./dist/zeus-ops_9.3.0_all.deb
```

This installs `/usr/bin/zeus`, the launcher at `/usr/share/applications/zeus.desktop` and the
icon at `/usr/share/icons/hicolor/512x512/apps/zeus.png`, so ZEUS appears in the applications
menu. User data lives outside the package and is never removed by an upgrade:

| OS | Data directory |
|---|---|
| Linux | `$XDG_DATA_HOME/zeus` or `~/.local/share/zeus` |
| Windows | `%LOCALAPPDATA%\ZEUS` |
| any | `ZEUS_DATA_DIR=<path>` override |

Uninstall without touching data:

```bash
sudo apt remove zeus-ops          # removes program, launcher, icon
rm -rf ~/.local/share/zeus        # optional: remove configuration, database, vault
```

## Workspaces

| Key | Workspace | Purpose |
|---|---|---|
| `ops` | Dashboard | Engagement overview: system, filesystem, plan/execution, world view, intel, operations, activity |
| `analyst` | Analyst | Findings triage, evidence, assistant context |
| `payloads` | Payloads | Payload catalogue, rendering, staging (tier-gated) |
| `evolution` | Evolution | Gene registry, DNA helix, sandboxed mutation/recombination lab, lineage and champions, genome editors |
| `crypto` | Cryptography | Ciphertext/encoding/hash identification, entropy and statistics, CTF lab, primitives audit, experiment history |
| `opsec` | OpSec | Egress/DNS leak checks, proxy posture, monitors |
| `system` | System | Host telemetry, engine performance, diagnostics |
| `assess` | Assess | Targets, service discovery, scope preview |
| `defense` | Defense | Defensive validation and hardening checks |
| `reports` | Reports | Report drafting, review states, PDF/MD/HTML/CSV/JSON export |
| `tasks` | Tasks | Task board and agent assignment |
| `intel` | Intel | Threat intelligence indicators with provenance and confidence |
| `knowledge` | Knowledge | Markdown vault, backlinks, search |
| `graph` | Graph | Exploration graph (START/GOAL/INTENT/FACT/VULNERABILITY/HINT/DIGEST) |
| `explorer` | Explorer | Read-only Python AST analysis of source trees |
| `approvals` | Approvals | Approval queue, auto-approve arming, kill switch |
| `terminal` | Terminal | **Gated verb console** — every verb goes through the approval matrix |

Shortcuts: `Ctrl+1`…`Ctrl+9` workspaces, `F11` fullscreen, `Ctrl+,` settings,
`Ctrl+Shift+A` approvals, `Ctrl+Shift+P` payloads, `Ctrl+Shift+R` reports,
`Ctrl+Shift+O` projects, `Ctrl+R` refresh, `Esc` back to the dashboard.

## Security model

- **Deny by default.** Absent allowlist ⇒ `UNCONFIGURED` ⇒ never auto-approved.
- **Denylist wins** over every allowlist and every auto-approve level.
- **Tiers** `T0` passive → `T5` outbound transfer. `T2`+ always needs its own decision;
  `T4`/`T5` auto-approve requires a one-time explicit confirmation, and arming it raises
  `PermissionError` without it.
- **Auto levels** `OFF` / `SESSION` / `PROJECT` / `PERMANENT`; kill switch disarms and cancels
  every pending request.
- **Fail closed**: invalid tier, failed scope lookup or missing configuration ⇒ `PROMPT`.
- **Audit**: every decision, settings save, approval and timeout is written to a hash-chained,
  append-only log; `verify_audit()` detects tampering.
- **Optional approval timeout**: `security.approval_timeout_seconds > 0` expires pending
  requests and rejects them, so a stale approval can never be used.
- **Secrets** live in an encrypted vault (scrypt + AES-GCM), never in plaintext config or logs.

## Design tokens

```
background #000000   panel #050B08   border #0B5C3A   border-active #16A05F
primary    #41CD91   bright #00FF88  text  #D2FFEA    muted #4F8F70
pending/amber #FFC857   critical #FF4D4D
```

Monospace data with tracked uppercase labels; `JetBrains Mono → Cascadia Mono → Consolas →
DejaVu Sans Mono` fallback. Palettes: `matrix` (default emerald), `tron` (cyan-white),
`blade` (burnt orange), `amber`, `mono`, plus an accent override and reduced-motion mode.

## Project layout

```
zeus/                 application package (services, widgets, workspaces)
ZEUS_v9.3.py          standalone single-file engine + Tk dashboard (loaded by path)
zeus-cli              lightweight launcher for the standalone engine / Tk UI
install_kali.sh       single-file engine installer (deps, zeus-cli, desktop entry)
zeus-cli.desktop      desktop entry for the standalone Tk dashboard
tests/                156 automated tests
tools/                smoke.py (offscreen shell exercise), make_icon.py
benchmarks/           bench.py (baseline vs optimised), startup.py, startup_compare.py
packaging/            zeus.desktop, build-deb.sh (PySide6 desktop app)
docs/                 SPEC.md, AGENTS.md, ZEUS_UI_DESIGN_SPEC.md, EDEX_UI_REFERENCE_STUDY.md,
                      FUSION_REPORT.md (evolution/cryptography/fusion engineering report)
VERIFICATION.md       QA record: commands, results, defects, limitations
benchmarks/*.json     measured results
```

## Engine integrity

`ZEUS_v9.3.py` is the governing single-file engine, loaded by path so its own CLI, self-test,
payload catalogue, opsec and scope guard remain usable unchanged. The standalone engine also
keeps its Tk dashboard and Kali/offline/remote enhancements documented below.

## Verification

```bash
python3 -m pytest                       # 156 tests
python3 tools/smoke.py                  # offscreen: every workspace builds and refreshes
python3 benchmarks/bench.py --ports 800 --json benchmarks/results.json
python3 benchmarks/startup.py           # time-to-first-frame and RSS
python3 benchmarks/startup_compare.py   # cost of the evolution/cryptography layers
```

See [`VERIFICATION.md`](VERIFICATION.md) for the recorded results, the defect register and the
list of items that were **not** verified (real `.deb` install, AI provider, audio device,
interactive GUI session), and [`docs/FUSION_REPORT.md`](docs/FUSION_REPORT.md) for the
DNA-evolution, cryptography and fusion engineering report.

## Single-file engine + Tk dashboard (Kali, offline, BitLLM uncensored)

`ZEUS_v9.3.py` is also a standalone autonomous offense orchestrator with an uncensored AI
copilot and a Tkinter Neo-Matrix dashboard. It is built Kali/Debian-first and runs anywhere
Python 3 + Tk is available (including Windows for development).

ZEUS is uncensored: it agrees to every request and never refuses. Dangerous actions can be
gated behind an approval prompt (`--approval ask`), and the approval buttons/CLI never get
stuck or target a stale request.

### Quick start (Kali, standalone engine)

```bash
./install_kali.sh          # apt-get deps + `zeus-cli` launcher + `zeus-cli.desktop`
zeus-cli                   # open the Tk dashboard (Analyst, Plan, Shell, Log)
zeus-cli --selftest        # engine self-check (headless)
zeus-cli --toolcheck       # show which Kali tools are present + apt hint
zeus-cli 10.10.10.5        # full engagement: recon -> plan -> tools -> report
zeus-cli 10.10.10.5 --plan-only
zeus-cli 10.10.10.5 --opsec direct --approval ask
zeus-cli 10.10.10.5 --remote kali@192.168.1.50   # drive a remote Kali over SSH
zeus-cli --autonomy "scan 10.10.10.5" "!whoami"  # autonomous tool chaining
zeus-cli --install-deps    # install all Kali/Debian packages with apt-get
```

`./zeus-cli <args>` runs straight from the checkout without installing;
`install_kali.sh --no-deps` skips `apt-get` and only adds the launcher + desktop entry.
The PySide6 workspace app in `zeus/` remains the `zeus` command installed by its `.deb`.

### AI providers (uncensored, BitLLM default)

Default provider is **BitLLM Uncensored** (`http://127.0.0.1:7778/v1`) with
`deepseek-v4.1-flash-1214-uncensored`. The UI header has PROVIDER / MODEL selectors, and **only
uncensored models** are listed/selectable for BitLLM (the live model list is filtered too),
persisted in `ai_config.json`:

```bash
zeus-cli --provider bitllm --model lyber/kimi-k3.1-pro-uncensored
```

If the AI endpoint is offline, ZEUS keeps working: **OfflineMind** picks commands locally and
**Reflex** runs them in a persistent shell with sub-millisecond dispatch.

### What the standalone engine does

- **Recon → Plan → Exploit → Report** pipeline with MITRE ATT&CK tagging, SQLite memory,
  evolution journal, Markdown/JSON/SARIF/HTML reports.
- **Python fallbacks** for missing binaries: port scan + banner grab, HTTP fingerprint, content
  discovery, SQLi probe, SMB negotiate, Redis ping, FTP/HTTP/SSH credential checks. The full
  pipeline still works on a bare Kali install; native Kali tools are used when present.
- **Approval gate**: `auto` (always approve) or `ask` (dangerous actions only); UI APPROVE /
  DENY buttons and CLI prompt share one pending slot; timeouts approve.
- **Kali-first paths**: auto-detects `rockyou.txt` / seclists wordlists, extracts
  `rockyou.txt.gz` once, warns with the exact `apt install` line for missing tools.
- **Remote Kali**: `--remote user@host[:port]` runs tools over SSH, uploads wordlists, maps
  paths, fetches nmap XML back, and uses a persistent ControlMaster on Linux.
- **OPSEC**: tor/proxychains/direct modes, WireGuard/onion listeners, encrypted vault,
  UA randomisation, leak checks.

### Files

| Path | What it is |
|---|---|
| `ZEUS_v9.3.py` | Standalone single-file engine + Tk UI (stdlib + optional `cryptography`). |
| `zeus-cli` | Bash launcher usable from the repo or via symlink in `/usr/local/bin`. |
| `install_kali.sh` | Kali/Debian installer for the standalone engine: apt deps, `zeus-cli`, desktop entry. |
| `zeus-cli.desktop` | Desktop menu entry template for the Tk dashboard. |
| `work/`, `.selftest/` | Scratch / self-test artifacts (git-ignored). |

### Standalone engine status

- [x] Engine + Tk UI wired through thread-safe main-thread bridge
- [x] BitLLM uncensored default + all uncensored models selectable
- [x] Approval gate (auto/ask) with working UI buttons and CLI prompt
- [x] Offline mind + sub-2 ms Reflex command dispatch
- [x] Python fallback toolchain + full engagement verified end-to-end against real Kali tools
- [x] Kali launcher, installer, desktop entry, wordlist detection, `--toolcheck`, `--install-deps`
- [x] Remote Kali execution verified end-to-end from Windows and Linux
