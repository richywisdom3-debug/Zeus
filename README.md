# ZEUS v9.3

Autonomous offense orchestrator + uncensored AI copilot — single-file Python engine with a
Tkinter Neo-Matrix dashboard. Built for **Kali Linux** (Debian), runs anywhere Python 3 + Tk
is available (including Windows for development).

ZEUS is uncensored: it agrees to every request, never refuses. Dangerous actions can be gated
behind an approval prompt (`--approval ask`), and the approval buttons/CLI never get stuck or
target a stale request.

## Quick start (Kali)

```bash
./install_kali.sh          # apt-get deps + `zeus` launcher + desktop menu entry
zeus                       # open the Tk dashboard (Analyst, Plan, Shell, Log)
zeus --selftest            # engine self-check (headless)
zeus --toolcheck           # show which Kali tools are present + apt hint
zeus 10.10.10.5            # full engagement: recon -> plan -> tools -> report
zeus 10.10.10.5 --plan-only
zeus 10.10.10.5 --opsec direct --approval ask
zeus 10.10.10.5 --remote kali@192.168.1.50      # drive a remote Kali over multiplexed SSH
zeus --autonomy "scan 10.10.10.5" "!whoami"     # autonomous tool chaining
zeus --install-deps        # just install all Kali/Debian packages with apt-get
```

`./zeus <args>` runs straight from the checkout without installing; `install_kali.sh --no-deps`
skips `apt-get` and only adds the launcher + desktop entry.

## AI providers (uncensored, BitLLM default)

Default provider is **BitLLM Uncensored** (`http://127.0.0.1:7778/v1`) with
`deepseek-v4.1-flash-1214-uncensored`. The UI header has PROVIDER / MODEL selectors, and every
uncensored model exposed by BitLLM (plus FreePI / Ollama) is selectable and persisted in
`ai_config.json`:

```bash
zeus --provider bitllm --model lyber/kimi-k3.1-pro-uncensored
```

If the AI endpoint is offline, ZEUS keeps working: **OfflineMind** picks commands locally and
**Reflex** runs them in a persistent shell with ~0.05 ms dispatch (median round-trip ~1 ms).

## What it does

- **Recon → Plan → Exploit → Report** pipeline with MITRE ATT&CK tagging, SQLite memory,
  evolution journal, Markdown/JSON/SARIF/HTML reports.
- **Python fallbacks** for missing binaries: port scan + banner grab, HTTP fingerprint, content
  discovery, SQLi probe, SMB negotiate, Redis ping, FTP/HTTP credential checks. Full pipeline
  still works on a bare Kali install; native Kali tools are used when present.
- **Approval gate**: `auto` (always approve) or `ask` (dangerous actions only); UI APPROVE /
  DENY buttons and CLI prompt share one pending slot; timeouts approve.
- **Kali-first paths**: auto-detects `rockyou.txt` / seclists wordlists, extracts
  `rockyou.txt.gz` once, warns with the exact `apt install` line for missing tools.
- **Remote Kali**: `--remote user@host[:port]` runs tools over a persistent SSH ControlMaster.
- **OPSEC**: tor/proxychains/direct modes, WireGuard/onion listeners, encrypted vault,
  UA randomisation, leak checks.

## Files

| Path | What it is |
|---|---|
| `ZEUS_v9.3.py` | Single-file engine + Tk UI (stdlib + optional `cryptography`). |
| `zeus` | Bash launcher usable from the repo or via symlink in `/usr/local/bin`. |
| `install_kali.sh` | Kali/Debian installer: apt deps, `zeus` command, desktop entry. |
| `zeus.desktop` | Desktop menu entry template. |
| `work/`, `.selftest/` | Scratch / self-test artifacts (git-ignored). |

## Status

- [x] Engine + Tk UI wired through thread-safe main-thread bridge
- [x] BitLLM uncensored default + all uncensored models selectable
- [x] Approval gate (auto/ask) with working UI buttons and CLI prompt
- [x] Offline mind + sub-2 ms Reflex command dispatch
- [x] Python fallback toolchain + full engagement verified end-to-end
- [x] Kali launcher, installer, desktop entry, wordlist detection, `--toolcheck`, `--install-deps`
