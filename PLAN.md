# ZEUS v9.3 — UI Implementation Plan (approval-gated)

Status: **awaiting approval**. No application source has been modified.
Baseline file under inspection: `ZEUS_v9.3.py` (3,152 lines, verbatim from the upload).
Specification: `docs/SPEC.md` (v9.3 master spec). Dev rules: `docs/AGENTS.md`.
Reference screenshots: `design/reference/` (`ref_0192b15c.jpg`, `ref_569e6c6f.jpg`,
`ref_ba5660d0.jpg`, `ref_056685a9.jpg`).

---

## 0. How this comparison was produced (and its one caveat)

1. The current model in this thread does not receive image pixels ("image omitted: model does
   not support images"). Per your authorisation to switch models per task, the four references
   were analysed by a vision-capable delegated model, which decoded each image and returned
   measured geometry (pixel boundaries → percentages), transcribed labels, sampled hex values
   and a 25-point implementation checklist. That analysis is in `design/reference/VISUAL_ANALYSIS.md`
   and every figure below is taken from it.
2. The engine source was read in place and mapped class-by-class (line numbers cited).
3. Cross-check between the three sources produced one genuine conflict (see §9, item 1).

**One fact worth stating plainly:** the references were built *from this application's own
feature set*. Their left-to-right navigation — OPS · ANALYST · PAYLOADS · EVOLUTION · OPSEC ·
SYSTEM — is exactly the current `ttk.Notebook` tab order, and their Engagement field list is
exactly the current Engagement `LabelFrame` field list, in the same order. The target is
therefore a **re-skin plus panel composition**, not a redesign — which is what you asked for.

---

## 1. Reference inventory

| Image | Role | What it defines |
|---|---|---|
| `ref_569e6c6f.jpg` (1600×900) | **Canonical dashboard** | The layout to reproduce. Full 3-column composition incl. AI Assistant. |
| `ref_ba5660d0.jpg` (1600×900) | Dashboard variant | Same, minus the AI Assistant pane (centre-bottom is PLAN+EXECUTION only). Confirms the assistant is an *additive* pane. |
| `ref_0192b15c.jpg` | 3×3 mock contact sheet | Nine workspace screens (OPS, ANALYST, ASSESS, DEFENSE, REPORTS, EVOLUTION, OPSEC, SYSTEM, TASKS/Exploration Graph) with tab strips, tables, gauges, graphs. Direction for the non-dashboard workspaces. |
| `ref_056685a9.jpg` | Phone photo detail | Only confirms black background + neon-green mono type + green pill logo. No layout value. |

**Measured canonical geometry (percent of 1600×900):**

```
┌──────────────────────────────────────────────────────────────────────┐
│ HEADER                                  4.5% height  (0–68px)        │
├────────────┬──────────────────────────────────────┬──────────────────┤
│ LEFT 15%   │ CENTRE 66%                           │ RIGHT 16%        │
│  (10–250)  │  NAV row        80–135px             │  (1330–1590)     │
│            │  ENGAGEMENT     150–400  (35% body)  │  GLOBAL VIEW 30% │
│ SYSTEM     │  ┌──────────┬───────────┬──────────┐│  TARGET INTEL 20%│
│ FILESYSTEM │  │ PLAN 22% │ EXEC 30%  │ AI 25%   ││  OPERATIONS 25%  │
│            │  └──────────┴───────────┴──────────┘│  ACTIVITY 16%    │
├────────────┴──────────────────────────────────────┴──────────────────┤
│ STATUS BAR                              5% height  (800–900px)      │
└──────────────────────────────────────────────────────────────────────┘
gutters 12px · panels outlined not filled · chamfered 45° corners · eDEX L-brackets
```

---

## 2. Existing architecture (baseline map)

Single file, `tkinter`/`ttk`, no external UI toolkit.

**Engine (lines 43–2386) — reusable, UI-agnostic, to be preserved unchanged:**

| Line | Component | Role |
|---|---|---|
| 130 | `configure_paths` | rebinds all state paths |
| 176 | `ensure_wordlists` | seeds users/passes |
| 213–300 | `have`, `port_open`, `atomic_write`, `redact`, `local_ip`, `rand_port` | utilities |
| 308–395 | `tls13_context`, `cert_probe`, `fetch` | TLS/proxy-aware HTTP |
| 400 | `CryptoVault` | scrypt + AES-GCM, per-blob salt, AAD, rotation |
| 559 | `LeakGuard` | exit-IP / DNS-leak verdict |
| 602 | `WireGuard` | wg-quick up/down/status |
| 674 | `IdentityScrub` | UA/hostname scrubbing |
| 700 | `Listener` | direct/wg/onion staging |
| 792 | `ProxyPool` | encrypted pool, rotation, health |
| 896 | `HealthMonitor` | background proxy probing |
| 932 | `SecurityMonitor` | counters consumed by the UI tick |
| 968 | `Opsec` | transport wrap, proxychains, MAC/hostname, circuits |
| 1177 | `Genome` | evolvable parameter set |
| 1210 | `Technique` + `RULES` | technique catalogue |
| 1295 | `Store` | SQLite: techniques, creds (encrypted), journal, security log |
| 1388 | `Bus` | pub/sub — **the UI's only data source today** |
| 1403 | `RateLimiter` | Poisson jitter, RPS |
| 1438–1527 | `Target`, `normalize_target`, `ScopeGuard` | target model + scope check |
| 1528–1649 | `Task`, `TaskResult`, `Executor` | subprocess execution + verdict |
| 1650 | `Recon` | osint + nmap scan + parse |
| 1708 | `Planner` | builds tasks, renders plan text |
| 1835 | `PayloadFactory` | shell/payload generation |
| 1879 | `AI` | model list, `ask`, JSON repair, prompt variants |
| 1946 | `Evolution` | fitness, generations, AST audit, patch/verify/promote |
| 2096 | `SelfModel` | self profile |
| 2120 | `Reporter` | MD/JSON/SARIF/HTML output |
| 2229 | `Metrics` | fitness inputs |
| 2241 | `Orchestrator` | `engagement()` pipeline |
| 2387 | `selftest()` | 20+ assertions, no GUI |

**GUI (lines 2539–2984) — `ZeusApp(tk.Tk)`, to be replaced/re-skinned:**

- `_build()` (2569) — header row (`MODEL` combo + `MODELS` + status label), `ttk.Notebook`
  with six tabs, per-tab frames and `ScrolledText` panes.
- OPS tab (2588): Engagement `LabelFrame` → Target, PLAN/RUN/STOP, Listener combo, LHOST,
  LPORT, Scope allow, Scope deny, Wordlist + `...`, `plan only`, `auto-evolve`; then a
  horizontal `PanedWindow` with **Plan** (`#ffd166`) and **Execution** (`#00ffff`).
- ANALYST (2634): chat transcript (`#39ff9d`), multiline input, `Ctrl+Return` send, SEND/CLEAR.
- PAYLOADS (2644): payload text (`#ff9f1c`), GENERATE/WRITE/MSF LINUX/MSF WIN.
- EVOLUTION (2653): evolution text (`#c792ea`), SELF-AUDIT/PROPOSE PATCH/PROMOTE LAST/NEXT
  GEN/REFRESH.
- OPSEC (2661): transport combo, region, APPLY, 8 action buttons, log (`#7fd6ff`).
- SYSTEM (2677): dependency check view, reports `Listbox` (double-click to open), RE-CHECK/REFRESH.
- `_on_event()` (2690) — the single `Bus` → widget fan-out (`log`, `plan`, `recon`, `task`,
  `evolve`, `security`, `report`, `cred`).
- `_tick_security()` (2718) — 4 s poll of `opsec.monitor.snapshot()`.
- Handlers 2777–2984 — `plan`, `run`, `halt`, `send`, `clear`, `gen_payloads`, `write_payloads`,
  `msf`, `apply_opsec`, `leak_check`, `new_identity`, `rotate_mac`, `cert_probe`, `wg_*`,
  `pool_summary`, `audit`, `patch`, `promote`, `breed`, `evo_report`, `refresh_reports`,
  `open_report`, `_deps`, `_models`, `_cfg`, `_orchestrator`, `_thread`.
- **No on-screen keyboard exists** and no space is reserved for one; the reference screens
  likewise end in a status bar. Requirement 7 is therefore a *non-regression* to protect, not
  a deletion to perform (§5).

**Colours in use today:** window `#0b0d10`, panes `#0f1317`, terminal `#000000`,
accents `#39ff9d` (emerald), `#ffd166` (amber), `#00ffff` (cyan), `#ff9f1c` (orange),
`#c792ea` (violet), `#7fd6ff` (blue). Six different accent hues, no system colour, no icons,
no telemetry, no status bar.

---

## 3. Element-by-element comparison → action

| Reference element | Exists today | Action |
|---|---|---|
| Header `ZEUS v9.3 - AUTONOMOUS OFFENSE ORCHESTRATOR`, ● OPERATIONAL, MODEL, timestamp, window buttons | Title in OS bar only; MODEL combo in a plain header row; status text | **Modify** — custom header bar, mono, model combo + clock |
| Nav row: 6 boxed items, icons, active filled | `ttk.Notebook` tabs, no icons | **Modify** — chamfered nav buttons, icon + caps label, filled-active; same six entries, same handlers |
| ENGAGEMENT panel with the existing field order | Engagement `LabelFrame`, same fields | **Modify** — re-chrome only; bindings unchanged |
| Squid line-art in ENGAGEMENT | absent | **Add** — `QPainter` decoration, no function |
| `▶PLAN ▶RUN □STOP` | 3 `ttk.Button`s | **Modify** — styled primary/outline buttons |
| PLAN pane (`01 >` numbering, block cursor) | `ScrolledText` fed by `Planner.render` | **Modify** — mono view, line numbering overlay, same text source |
| EXECUTION pane (`[+]` lines, cursor) | `ScrolledText` fed by `Bus` `log` | **Modify** — same sink, terminal styling, ANSI-free |
| AI ASSISTANT pane (avatar, bubble, input + send) | ANALYST tab only (transcript + input) | **Add as pane** — plus keep ANALYST workspace |
| LEFT `SYSTEM` (HOST/USER/UPTIME + CPU/MEM/SWAP/DISK/NET with bars/sparklines) | absent; one text status label | **Add** — needs a real telemetry source (§9.4) |
| LEFT `FILESYSTEM` (folder rows, current path) | absent | **Add** — real `QFileSystemModel` |
| RIGHT `GLOBAL VIEW` dot-matrix map | absent | **Add** — static dot-matrix + asset markers from real scope/config data |
| RIGHT `TARGET INTEL` (IP/PORT/STATUS/RISK) | absent | **Add** — from `Target`/`Store` after PLAN |
| RIGHT `OPERATIONS` (Scans/Exploits/Payloads/Sessions/Reports) | absent | **Add** — counters from `Store`/`Executor` |
| RIGHT `ACTIVITY` histogram | absent | **Add** — from `Bus` event stream |
| BOTTOM STATUS BAR (logo, CPU/MEM/DISK/NET, ● READY, `n ACTIVE OPS`) | absent; status string inside header | **Modify+Add** — move status to a real status bar |
| Micro-caps labels, 1px emerald borders, chamfers, corner brackets, faint `0/1` texture | absent | **Add** — theme layer |
| Dashed/dotted separators, right-aligned values | absent | **Add** |
| On-screen keyboard | absent | **Preserve absence** (§5) |

---

## 4. Components to preserve

**Untouched (byte-identical):** all engine classes in §2 lines 43–2386 — vault/crypto, OPSEC,
proxies, WireGuard, listener, scope guard, executor, recon, planner, payloads, AI, evolution,
store, reporter, orchestrator, `selftest()`, plus the CLI (`2993`) and `main()` (`3029`) with
every flag.

**Preserved in behaviour, re-hosted in new widgets:** every `ZeusApp` handler and its exact
semantics (`plan`, `run`, `halt`, `send`, `clear`, payload/MSF, OPSEC actions, evolution
actions, dependency check, reports list + open, model discovery, config assembly, background
threading via `_thread`), the `Bus` subscription fan-out, and the 4-second security tick.

**Preserved user data:** `zeus_memory.db`, `vault/`, `proxy.json`, `classified_reports/`,
`payloads/`, `evolution_journal/`, `wireguard/`, `zeus_system.log` — same paths, same schema,
no migration.

---

## 5. Components requiring removal

| Item | Reason |
|---|---|
| **On-screen keyboard and any reserved strip for it** | Requirement 7. None exists in code; the plan explicitly allocates the bottom 5% to the status bar and adds no keyboard widget, no reserved QWidget, no `QVBoxLayout` spacer. Verified visually at the end. |
| Six-hue accent scheme (`#ffd166`, `#00ffff`, `#ff9f1c`, `#c792ea`, `#7fd6ff`) | Replaced by a tokenised palette (emerald primary, amber *only* for pending approval/warn, red *only* for critical, grey secondary). Pane text colour varies today purely decoratively. |
| `ttk.Notebook` as the primary navigation | Replaced by the reference nav row; the notebook may survive only as secondary sub-tabs inside a workspace (as in `ref_0192b15c.jpg`). |
| `ttk.LabelFrame` titled borders (`" Engagement "`) | Replaced by panel chrome (title row + rule + brackets). |
| Default `tk` grey theming / native `ScrolledText` scrollbars | Replaced by themed views. |
| Window default 1500×940 `geometry` string, `#0b0d10` background | Replaced by ≥1600×900, true `#000000`. |
| Decorative scroll-to-end behaviour on read-only panes (kept where it is a live log; disabled where a user is reading history) | Minor UX fix inside the approved scope. |

Nothing else is removed. No handler, capability, report format, CLI flag or data file is dropped.

---

## 6. Layout and styling changes

### 6.1 Two implementation options (pick one at approval)

**Option A — PySide6 shell over the untouched engine (spec-compliant, recommended).**
`ZEUS_v9.3.py` stays as-is and is imported for the engine; a new `app.py` builds the dashboard
and re-implements the 20 handlers against the same engine calls and the same `Bus`.
Best fidelity (chamfers, glow, QPainter map/sparklines, `QFileSystemModel`, animation).
Cost: PySide6 must be installed (§9.2); requires re-hosting handlers (~700 lines of GUI code).
The spec requires PySide6 (§1 of SPEC), so this is the compliant path.

**Option B — restyle in place with Tkinter/Canvas (zero new dependencies, lowest risk).**
Keep `ZeusApp`, replace `_build()` with a `Canvas`-backed frame grid: chamfers, brackets, bar
graphics and sparklines drawn on `Canvas`, mono fonts, tokenised colours, real header/status
bars, three columns. Achieves ~85–90% of the visual language, preserves 100% of wiring with
minimal risk, but is not spec-compliant on toolkit and cannot do smooth animations or the
filesystem view as cleanly.

Both options produce the same colours, geometry and pane order. A hybrid is possible: ship B
first (immediately usable), then A. **Recommendation: A**, with B as the fallback if the
PySide6 wheel cannot be installed on the target machine.

### 6.2 Geometry

- Minimum 1600×900; default 1600×900, maximised on launch; per-monitor DPI aware.
- Root `QGridLayout`: header (row 0), body (row 1, stretch), status bar (row 2).
- Body: three columns, stretch **15 / 66 / 16**, 12 px gutters, no more, no less.
- Left column: `SYSTEM` (55 %) over `FILESYSTEM` (45 %), 8 px gap.
- Centre: `NAV` (fixed ~55 px), `ENGAGEMENT` (35 % of remaining, min 240 px),
  bottom row split **22 / 30 / 25** with two 12 px gutters — the remaining 23 % is what the
  assistant pane occupies in the reference; when the assistant is collapsed the freed width
  goes to PLAN/EXECUTION exactly as in `ref_ba5660d0.jpg`.
- Right column: `GLOBAL VIEW` 30 %, `TARGET INTEL` 20 %, `OPERATIONS` 25 %, `ACTIVITY` 16 %,
  remainder 9 % as 8 px gaps.
- Status bar fixed 44 px. **No keyboard widget, no reserved space.**

### 6.3 Design tokens (single source: `theme.py` / `TOKENS` dict)

```
bg                #000000      panel fill        #020805
panel border      #0B5C3A      border active     #16A05F
primary emerald   #41CD91      primary bright    #00FF88  (hover/active/large readouts)
secondary teal    #00D9B0      glow              #3CFF9E  (low-alpha halo only)
text primary      #D2FFEA      text muted        #4F8F70
amber (PENDING APPROVAL / WARN)  #FFC857       red (CRITICAL only)  #FF4D4D
grid line         #0E2A1E (1px, 20% alpha)      page texture 0/1 glyphs, alpha 0.03
```

**Colour conflict to resolve — §9.1.**

### 6.4 Typography

- Discover installed fonts; preference chain for terminal/data:
  `JetBrains Mono → Cascadia Mono → Consolas → DejaVu Sans Mono → Courier New`.
- Interface sans: `Inter → Segoe UI → DejaVu Sans → system`. Display: same family, bold,
  letter-spacing +0.5 px.
- Sizes: micro-caps 9 px / +1 px tracking; labels 10 px caps; body 11–12 px; values 12 px
  `right`-aligned; panel titles 12–13 px bold caps; header brand 15 px italic-bold.
- All numeric/metric/hash/path text is monospaced and column-aligned; `QFontDatabase` verified
  at runtime, fallback chain applied — never assume a font exists (SPEC §4A-A).

### 6.5 Panel chrome (one `Panel` widget class, used everywhere)

1 px `#0B5C3A` border, fill `#020805`, radius 0, 14 px 45° chamfers on the specified corners,
2 px L-brackets at corners, title row (`[ MICRO-CAPS TITLE ]` left, caption slot right),
1 px rule beneath, optional glow when active, optional scroll body. Collapse animation 120 ms;
hover raises border to `#16A05F`. `reduced_motion` setting disables all animation.

### 6.6 Motion

120 ms panel reveal, 90 ms hover fade, animated bars/sparklines only on real samples,
pulsing dot for `● OPERATIONAL`, steady-state otherwise; nothing animates without data.

---

## 7. AI Assistant integration

**Data path (no new backend):** the existing `AI` class (line 1879: `models()`, `ask()`,
`ask_json()`) already talks to the configured OpenAI-compatible endpoint
(`FREEPI_BASE_URL`/`FREEPI_API_KEY`, 155–158). The assistant pane calls `AI.ask()` on a worker
thread (`_thread` pattern) and streams into the transcript.

**Context assembly (real objects only):** current target / scope / genome, last `Planner.render`
output, the tail of the execution log, `Store` findings and confirmed results, current
`opsec.monitor` counters, current model name, and — when the workspace is open — the selected
Function Explorer node's real source text and line numbers. Nothing is invented; if a section
has no data the prompt says so.

**Rules enforced:** the assistant never executes — any command or action it proposes is emitted
as a candidate into the EXECUTION pane (badged `AI PROPOSED`) and, where the action mutates
anything, becomes a pending approval item in the Approval Bar (§9.3). Answers are labelled
`CONFIRMED` (backed by tool output present in context) or `HYPOTHESIS`. Offensive analysis is
kept — this remains a defensive-and-offensive analysis surface, gated by approval.

**Layout:** third centre-bottom pane (25 %) with robot avatar, bubble history, multi-line input,
send; collapsible (`Ctrl+J`) and detachable into the ANALYST workspace. Same transcript store
feeds both surfaces, so nothing is lost by collapsing.

---

## 8. Function Explorer integration

**New, read-only, AST-based, real data.** A dependency-free module `function_explorer.py`:

- Parses the target file with `ast` (already imported at line 44) — **never executes it**.
- Left: tree `Module → Class → Function/Method` with real line numbers
  (`node.lineno`/`end_lineno`), filters (name substring, kind, `async`, decorator).
- Right: source excerpt via `ast.get_source_segment`, signature reconstruction
  (`args`, defaults, varargs, return annotation), docstring, decorators, imports the node
  touches, plus **references** (every `ast.Name`/`ast.Attribute` match in the file) and
  **call edges** (calls made *inside* the node), all with line numbers.
- Search: `Ctrl+F`; results list jumps to source line in the code view.
- Default target: `ZEUS_v9.3.py` itself (so the view is truthful on first open), plus any file
  chosen with the existing file dialog.
- Export: JSON/Markdown dump of the analysis; counts are computed from the tree, never hardcoded.
- Editing: opening a source file is read-only until the user presses EDIT; saving stages a
  unified-diff preview and requires approval (§9.3) before writing the file back. If approval
  is not yet wired, the default is diff-preview-only with an explicit SAVE button — no silent
  writes.

Reachable in two places: dockable panel in the dashboard (collapsed by default, so the
canonical composition is preserved) and a full workspace tab (`Ctrl+E`).

---

## 9. Potential compatibility issues (with the proposal for each)

**9.1 Colour conflict — reference vs spec.** The reference dashboard uses `#00FF88` as the
dominant emerald; SPEC §4 says primary must be `#41CD91` and "do not use lime green as the
primary colour". Proposal: `#41CD91` as the tokenised primary for all text/borders/controls,
`#00FF88` used only for high-emphasis readouts (logo, ● OPERATIONAL, active nav fill, sparkline
strokes) — the reference's *look* with the spec's *palette rule*. One-line change in `theme.py`
if you prefer either extreme.

**9.2 PySide6 availability.** Not verifiable yet in this environment (`python` alias is the
Windows Store stub; `py -3` works, Pillow absent, package installs are currently blocked
pending approval). Installing `PySide6` (~120 MB) is required for Option A. If unavailable,
Option B (Tkinter/Canvas) needs no installation. Decision point at approval.

**9.3 Approval engine does not exist yet.** `ScopeGuard` (1500–1527) only returns allow/deny;
there is no `PROMPT` tier, no auto-approve, no approval bar, no pending count. The dashboard
must therefore either (a) show the approval widgets as **designed but inert with a "GATE NOT
ARMED" state**, or (b) include a minimal real engine: `ApprovalEngine` with three outcomes
(`PERMIT`/`PROMPT`/`BLOCK`), denylist-wins, four auto-approve levels, pending queue, and the
inline Approval Bar in EXECUTION with APPROVE/REJECT/APPROVE & REMEMBER/DETAILS plus keyboard
(`Ctrl+Enter`, `Ctrl+Shift+Backspace`, `Ctrl+Shift+A`). **Recommendation: (b)**, because the
reference UI shows an auto-approve/pending surface and an inert control would be decoration.
This is the only functional addition proposed; `ScopeGuard` stays, and the engine wraps it.

**9.4 System telemetry source.** The engine has no `psutil`. Real values come from `psutil` when
importable, else Linux `/proc` (`stat`, `meminfo`, `loadavg`, `/proc/net/dev`, `disk_usage`),
else `N/A` — never a fabricated number. The reference's `MEM 5.8 / 15.0 GiB` format is preserved;
a missing sensor renders `N/A`, not `0`.

**9.5 Cross-platform paths.** References show Linux paths (`/usr/share/wordlists/rockyou.txt`,
`/home/bruce`). Current defaults are Linux-only (`DEFAULT_WORDLIST`, line 160) and
`configure_paths` is fine. On Windows the filesystem pane shows real drives and the wordlist
field shows the raw configured string. No path rewriting, no fakery.

**9.6 Global View data honesty.** No GeoIP source exists in the engine. The map renders a static
dot-matrix world plus markers **only** for assets that have user-supplied coordinates in config;
otherwise it shows the asset list with no coordinates rather than a fabricated position (SPEC
§4A-E: "do not fabricate connection locations").

**9.7 Threading/focus.** Tkinter's `after(0, ...)` cross-thread marshalling has no Qt equivalent.
Replacement: `Bus` events are marshalled through a `threading.Lock`-guarded queue polled by a
`QTimer` at 100 ms (safe, bounded, no `QMetaObject` gymnastics), unchanged `Bus` API, so the
engine needs no modification. Worker threads stay daemon threads.

**9.8 Mono log throughput.** High-rate `nmap`/`hydra` output can flood a rich-text view. Cap the
document at 5,000 blocks with FIFO trim, keep full text in the existing log file, and disable
auto-scroll while the user has scrolled up.

**9.9 Reports and image assets.** `Reporter._html` (2200) embeds inline CSS; new emerald tokens
must be applied there too or HTML reports will clash with the app. Out of the strict UI path but
in scope as a consistency fix.

**9.10 Registry of removed things.** No capability is deleted, so no CLI flag changes; `--ui`
still launches the GUI; `--selftest` still passes headless.

---

## 10. Testing and verification requirements

Per your instruction and `AGENTS.md`, tests run as part of the work (not "add a test suite and
stop"): a small `tests/` set with `pytest`, plus manual verification.

**A. Regression (engine unchanged)**
1. `py -3 ZEUS_v9.3.py --selftest` → identical pass count before and after (record the baseline
   first, on the untouched file).
2. `python -c "import ast; ast.parse(open('ZEUS_v9.3.py').read())"` and a `git diff` proving the
   engine file is byte-identical (hash before/after).
3. `--help`, `--pool`, `--leak-check`, `--cert-probe 1.1.1.1:443` still behave identically.

**B. Handler parity matrix** — every existing `ZeusApp` command exercised once in the new shell
and checked for the same observable result and the same `Bus` output:
PLAN, RUN, STOP, MODELS, dependency re-check, SEND/CLEAR, GENERATE/WRITE/MSF ×2, APPLY OPSEC,
LEAK CHECK, NEW IDENTITY, ROTATE MAC, CERT PROBE, WG up/down/status, POOL, SELF-AUDIT,
PROPOSE PATCH, PROMOTE LAST, NEXT GEN, REFRESH, report refresh, report open.
Each row: command → expected engine call → expected pane text → pass/fail recorded.

**C. Layout verification against the reference**
1. Launch at 1600×900 maximised; screenshot; overlay the reference and compare column
   boundaries within ±2 % and the panel order (header / nav / engagement / plan / execution /
   assistant / left stack / right stack / status bar) exactly.
2. Check 12 px gutters, 1 px borders, chamfers, brackets, micro-caps titles, right-aligned values,
   mono alignment of numeric columns.
3. **On-screen keyboard check:** assert no keyboard widget is in the layout and that the region
   the reference uses for the status bar is occupied by the status bar (no empty reserved strip).
   Verified by widget tree dump: `grep -c keyboard` in the layout code = 0, and the bottom
   region height == status bar height.
4. Keyboard-only pass: `Tab` order, `Ctrl+Enter`, `Ctrl+Shift+Backspace`, `Ctrl+Shift+A`,
   `Ctrl+J` (assistant), `Ctrl+E` (explorer), `Ctrl+F` (search), `Esc` (close overlay),
   `F11` (fullscreen) — all reachable without a mouse; physical typing into terminal/input
   unaffected.
5. Resize 1280×800 → 2560×1440 and 125 %/150 % DPI: no clipping, no overlap, no scrollbar
   inside the status bar, panes keep ratios.

**D. Assistant and Explorer correctness**
1. Assistant: model list populates; a question with a real execution log in context returns an
   answer tagged `CONFIRMED`/`HYPOTHESIS`; a proposed command appears as `AI PROPOSED` in
   EXECUTION and never runs by itself.
2. Explorer: class/function/line counts from the AST equal `py -3 -c` ground truth for
   `ZEUS_v9.3.py` (e.g. compare against `grep -c "^class "` / `^def`); selecting a node shows
   the exact source lines; a deliberately malformed file shows a parse error rather than a crash.

**E. Failure paths**
No `FREEPI_API_KEY` → assistant shows a clear unavailable state; no `cryptography` → vault/pool
degrade as today; no `psutil`/`/proc` → telemetry `N/A`; non-Linux → OPSEC notes degrade,
GUI still starts.

**F. Acceptance record** — a `VERIFICATION.md` table of every row above with pass/fail and the
exact command used, plus before/after screenshots. Nothing is claimed as complete without a row.

---

## 11. File plan (created only after approval)

```
ZEUS_v9.3.py            # engine, byte-identical (untouched)
app.py                  # entry point: QApplication, splash, main window, CLI passthrough
theme.py                # tokens, fonts, QSS, panel chrome painter  (Option A)
widgets/panel.py        # Panel: chamfer, brackets, title row, rule, glow
widgets/nav.py          # icon nav row, active fill, keyboard focus ring
widgets/plan_view.py    # numbered mono plan pane
widgets/exec_view.py    # terminal pane + inline Approval Bar stack
widgets/assistant.py    # AI Assistant pane (shares transcript with ANALYST)
widgets/sysmon.py       # SYSTEM telemetry (psutil → /proc → N/A) + sparklines/bars
widgets/fs.py           # FILESYSTEM view (QFileSystemModel)
widgets/worldmap.py     # dot-matrix global view, asset markers, activity histogram
widgets/statusbar.py    # logo, CPU/MEM/DISK/NET, ● READY, n ACTIVE OPS
workspaces/             # OPS, ANALYST, PAYLOADS, EVOLUTION, OPSEC, SYSTEM, +ASSESS/DEFENSE/REPORTS/TASKS panels
function_explorer.py    # AST model, no execution, diff-preview save
approval.py             # ApprovalEngine: PERMIT/PROMPT/BLOCK, levels, queue, denylist-wins
busbridge.py            # Bus → Qt queue marshalling (engine untouched)
tests/test_*.py         # selftest parity, AST explorer, approval matrix, layout invariants
VERIFICATION.md         # pass/fail record
```
(Option B collapses `theme.py`+`widgets/*` into `canvas_ui.py`; `app.py` disappears.)

**Phases, each independently verifiable:** P1 tokens+header+nav+status bar → P2 left column
(SYSTEM/FILESYSTEM) → P3 ENGAGEMENT re-chrome → P4 PLAN/EXECUTION → P5 right column →
P6 AI Assistant → P7 Function Explorer → P8 Approval engine + bar → P9 workspace tabs following
`ref_0192b15c.jpg` → P10 keyboard/DPI/motion polish → P11 verification record.

---

## 12. Decisions needed (all defaulted, so work can start immediately)

1. **Toolkit:** Option A (PySide6, spec-compliant, recommended) or Option B (Tkinter/Canvas, zero
   dependencies)? Default: **A**, fall back to B only if PySide6 cannot install.
2. **Emerald:** `#41CD91` primary with `#00FF88` accents (default), or make `#00FF88` primary to
   match the reference exactly?
3. **Approval engine:** minimal real engine (§9.3b, default) or inert UI (9.3a)?
4. **Local repo location:** the tool sandbox permits writes only inside the current working
   directory (`dnsrecon-0.10.1/tests`), so the GitHub repo is being staged here and pushed.
   Tell me if you want it under `~/Projects/Zeus` instead and I will move it.

Say "approved" (and answer 1–3 if you want different defaults) and I will execute P1–P11
without stopping, testing each phase, then push again.

---

## 13. Relation to `docs/ZEUS_UI_DESIGN_SPEC.md` (already in this repo)

The repository already contains a design-only document from an earlier session. It agrees with
this plan on the essentials — black `#000000` surface, emerald `#41CD91` primary, mono for
paths/logs/metrics, three-column 15/66/16 composition, SYSTEM+FILESYSTEM left, PLAN/REVIEW LOG/
AI ASSISTANT centre, GLOBAL VIEW/ASSET CONTEXT/OPERATIONS/ACTIVITY right, **no on-screen
keyboard**, real-data-or-`Unavailable` states, Function Explorer as a read-only AST view. Four
deltas where the two documents differ, with the default I will take unless you say otherwise:

1. **Navigation labels.** Committed doc: Overview · Analyst · Function Explorer · Reports ·
   System. The screenshots and the live code: OPS · ANALYST · PAYLOADS · EVOLUTION · OPSEC ·
   SYSTEM. Default: follow the screenshots (they are the stated visual direction, and they match
   the existing six handlers one-to-one, which is what keeps functionality intact). The seven
   additional workspaces (ASSESS, DEFENSE, REPORTS, TASKS, THREAT INTELLIGENCE, …) appear as a
   second nav row per `ref_0192b15c.jpg`.
2. **Framework.** Committed doc keeps Tkinter and defers any migration. Default: Option A
   (PySide6) because SPEC §1 makes PySide6 non-negotiable and the chamfers, glow, sparklines,
   `QFileSystemModel` and animation in the references are not reachable in Tkinter without
   re-implementing them on a Canvas. Option B remains available in one word.
3. **Colour detail values.** Committed doc: panel `#050907`, border `#1B6648`, text `#DCEEE7`,
   muted `#8DA79A`. Measured from the images: panel `#020805`, border `#0B5C3A`, text `#D2FFEA`,
   muted `#4F8F70`. Both are emerald-on-black; the measured set sits slightly darker and higher
   contrast. Default: use the measured set as tokens, with the committed doc's four values kept
   as a `CLASSIC` theme preset so neither reading is lost.
4. **Scope of behaviour.** Committed doc is visual-only and would leave the AUTO-APPROVE /
   pending-approval surfaces (screenshots + SPEC §6, §20.7) without a backing engine. Default: the
   minimal `ApprovalEngine` of §9.3b, which changes no existing decision (ScopeGuard keeps its
   semantics and is wrapped, not replaced) and is the only functional addition in this plan.

No other divergence: both documents agree that monitoring, filesystem, map and explorer panes are
new surface over real data sources, and that nothing may be displayed as a fact that the
application cannot support.
