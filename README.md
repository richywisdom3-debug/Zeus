# ZEUS v9.3

Autonomous security operations and intelligence platform. A native **Python + PySide6**
desktop application for authorised engagements: scoped operations behind an approval
matrix, a hash-chained audit trail, threat intelligence, knowledge vault, exploration graph,
reporting, AI assistance and a cockpit designed after eDEX-UI's visual language.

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
ZEUS_v9.3.py          the supplied engine, byte-identical and loaded by path
tests/                156 automated tests
tools/                smoke.py (offscreen shell exercise), make_icon.py
benchmarks/           bench.py (baseline vs optimised), startup.py, startup_compare.py
packaging/            zeus.desktop, build-deb.sh
docs/                 SPEC.md, AGENTS.md, ZEUS_UI_DESIGN_SPEC.md, EDEX_UI_REFERENCE_STUDY.md,
                      FUSION_REPORT.md (evolution/cryptography/fusion engineering report)
VERIFICATION.md       QA record: commands, results, defects, limitations
benchmarks/*.json     measured results
```

## Engine integrity

`ZEUS_v9.3.py` is the governing engine and is **never modified**. It is imported by file path
so its own CLI, self-test, payload catalogue, opsec and scope guard remain exactly as supplied.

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
