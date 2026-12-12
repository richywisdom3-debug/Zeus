# VISUAL REFERENCE ANALYSIS — ZEUS v9.3

## A. ref_0192b15c.jpg — MOCK CONTACT SHEET (3×3 screens, white page)
**Role:** mock sheet, not the dashboard. Each cell = dark app shot + white caption bar.
**Composition:** 3×3 grid; every cell repeats header (`ZEUS v9.3 – Autonomous Security Operations Platform` ● OPERATIONAL, `Model: deepseek-v4.1-flash`, `2026-12-11 18:27:08`) and a left vertical nav rail (~13% width): ZEUS, OPS, ANALYST, ASSESS, DEFENSE, REPORTS, EVOLUTION, OPSEC, SYSTEM, TASKS (active = filled green pill). Captions: "OPS – Operations Interface", "ANALYST – Investigation Interface", "ASSESS – Assessment Interface", "DEFENSE – Protection Interface", "REPORTS – Reporting Interface", "EVOLUTION – Self-Improvement Interface", "OPSEC – Operational Security Interface", "SYSTEM – System Administration Interface", "TASKS / EXPLORATION GRAPH – Artex-style Interface".
**Cells (screen; tabs; panels; few values):**
1. *Operations Centre*; tabs New Operation/Saved Ops/Targets/Scopes/Automation; `Target & Scope` (Target 172.20.10.4, Listener direct, LHOST/LPORT, Scope (Allow)/(Deny), Wordlist rockyou.txt, ✓Pin only ✓Auto-evolve), `Operation Controls` (▶PLAN ▶RUN ■STOP), `Quick Actions` (Ajax·Scan·Enumerate, Audit·Exploit (All)·Report), `Active Operations (0)` (ID Target Type Status Progress Started), `System Status` (CPU/MEM/DISK/NET).
2. *Analyst Workspace*; tabs Investigation/Logs/Artifacts/Timeline/Threat Intel/Malware/IOC; `Case Navigator` (Case-001…Case-004, + New Case); `Case: Case-003 – Malware Analysis` sub-tabs Overview/Evidence/Analysis/Notes/AI (Status Open, Priority High, sample.exe); `Analyst Tools` (Static Analysis, Dynamic Analysis, Behavior Graph, IOC Extractor, YARA Scan, Threat Lookup); ▶ Run Analysis.
3. *Assessment Centre*; tabs Vulnerability Assessment/Compliance/Config Audit/Risk Scoring; `Assessment Mission` (Asset 172.20.10.4 (Web Server), Full Assessment, ✓CS ✓NIST ✓CISPAR ✓ISO 27001, Depth Comprehensive, ✓Service Enumeration ✓Vulnerability Scan ✓Configuration Review ✓Remediation Advice); `Asset Enumeration`; `Assessment Queue`; `Recent Assessments`; Start Assessment.
4. *Defense Operations*; tabs Monitoring/Detection/Response/Hardening/Containment; `Real-Time Defense` (IDS/IPS, Firewall, System Monitor, File Integrity (FIM), Process Monitor = ●Active); `Live Threat Feed` (Time/Event/Severity/Source; Suspicious outbound connection High, Privilege escalation attempt High, Multiple failed logins (SMB) Medium, New process (unsigned) Medium, Policy violation (file change) Low); `Active Protections`; `Defense Metrics` (Blocked 128, Alerts 37, Incidents 5, Uptime 99.9%).
5. *Reporting Centre*; tabs Generate/Templates/History/Schedule/Export; `Report Configuration` (Security Assessment Report, Scope 172.20.10.24, ✓Executive Summary ✓Findings & Evidence ✓Risk Analysis ✓Technical Diagrams ✓Appendix, Format PDF); Generate Report; `Report Preview` (Critical 3/High 5/Medium 12/Low 4); `Recent Reports` (Assessment_2026-12-11.pdf, WebAudit_2026-12-10.pdf, Compliance_NIST.pdf, Hardening_Report.pdf, Incident_Case003.pdf).
6. *Evolution Engine*; tabs Agentic Evolution/Code Review/Patches/Testing/Versions; `System Evolution` DNA helix gauge (v9.3, Evolution Score 87%); `Proposed Improvements (AI)` #E-112 Optimize scan engine −32% runtime [Performance][Review], #E-113 Improve report structuring (PDF/HTML) [Feature], #E-114 Add new detection rule (YARA) [Defer], #E-115 File memory leak in analyzer [Bug fix]; Propose→Review→Test→Approve→Deploy.
7. *OPSEC Fortress*; tabs Network/Identity/Proxy/VPN-Guard/TLS-Certs/Secrets; `Network Privacy` (Tor Connected, ProxyChain Active, DNS Leak None, IP Exposure Protected); `Connection Details` (185.220.101.14 Tor, Exit Node IDE — Berlin, Socks5, 183 ms); `OPSEC Tools`; `OPSEC Status` (Operational – No leaks detected).
8. *System Control*; tabs Overview/Models/Dependencies/Settings/Logs/Users/Backup; `System Health` (CPU 24%, Memory 39%, Swap 8%, Disk 4%, Uptime 02:14:36); `AI Models` (deepseek-v4.1-flash Active (default), ollama-mistral, ollama-llava, glm-5.3, claude-sonnet (API)); `Service Status` (ZEUS Core, AI Router, DB (SQLite), Proxy, Scheduler = Running); `System Tools`; Build: 2026.12.11.
9. *Tasks & Exploration Graph*; tabs Sessions/Overview/Exploration Graph/Broadcast/Findings/Refets/Test Assets/Credentials/Asset Coverage/Intel; legend Start, Goal, Intent, Fact, Vulnerability, Hint, Digest; chain Start→Goal→Intent→Fact Port 80 open 22.04→Vulnerability Outlook CVE-2023-21719→Hint Docker config→Fact TLS enabled→Digest DNS server Asia high risk.
**Palette:** page #FFF, chrome #050A07, borders #0B5C3A/#16A05F, accent #00FF88, red #FF4848, amber #E8A33D, grey #4A5A52. **Type:** mono, uppercase headings. **No keyboard.**

## B. ref_569e6c6f.jpg — FULL DASHBOARD (1600×900) ★ CANONICAL
**Role:** the layout to reproduce.
**Composition:** header 0–68px (4.5%); status bar 800–900 (5%); columns LEFT 10–250 (15%), CENTRE 262–1320 (66%), RIGHT 1330–1590 (16%); 12px gutters; all panels **outlined, unfilled** (interior #020805, 1px emerald border), **chamfered 45° corner cuts** + eDEX L-brackets. Centre rows: nav 80–135; ENGAGEMENT 150–400 (35% of body); bottom row 415–785 → PLAN (262–610, 22%), EXECUTION (630–975, 30%), AI ASSISTANT (995–1320, 25%).
**Header:** `⏚ ZEUS  v9.3 - AUTONOMOUS OFFENSE ORCHESTRATOR` ● OPERATIONAL, MODEL: deepseek-v4.1-flash, 2026-12-11 18:27:04, — □ ✕.
**Nav row (boxed; active = filled green):** `⚙ OPS` (active), `ANALYST` (bars), `PAYLOADS` (cube), `EVOLUTION` (helix), `OPSEC` (shield), `SYSTEM` (gear).
**ENGAGEMENT:** uppercase title + rule; right block `MODEL` + combo `deepseek-v4.1-flash`. Fields in order: `Target` (input), `Listener` (combo `direct`), `LHOST` + `172.20.10.4`, `Scope allow`, `Scope deny`, `Wordlist` = `\usr\share\wordlists\rockyou.txt` + folder-browse button, then ☐ `plan only`, ☑ `auto-evolve`. Buttons `▶ PLAN`, `▶ RUN`, `□ STOP` (STOP outlined only); beneath: `LPORT` + `47611` and a small `...` button. Far right: green squid line-art (11%×27% of panel).
**PLAN** (📄 PLAN): `01 > Who are you`, `02 ▌` cursor, `03`, `04`.
**EXECUTION** (> EXECUTION): `[+] ZEUS v9.3 executor initialized...`, `[+] Model: deepseek-v4.1-flash`, `[+] LHOST: 172.20.10.4`, `[+] LPORT: 47611`, `[+] Listener: direct`, `[+] Auto-evolve: enabled`, `[+] Ready. Awaiting plan...` + cursor.
**AI ASSISTANT** (🤖): robot avatar, bubble `ZEUS (AI):` "How can I assist you today?", input `Type a message...` + arrow send.
**LEFT:** `SYSTEM` panel rows `HOST: KALI`, `USER: bruce`, `UPTIME: 02:14:36`, separator, then label-left/value-right stats: `CPU 24%` (line sparkline), `MEM 5.8 / 15.0 GiB (39%)` (segmented bar), `SWAP 1.2 / 15.0 GiB (8%)` (bar), `DISK 44.0 / 922.0 GiB (4%)` (segmented bar), `NET ↓1.24 MB/s ↑324 KB/s` (sparkline). `FILESYSTEM` panel: `/` (selected, filled green) then /home/bruce, /opt/zeus, /data, /models, /payloads, /wordlists, /logs, each with folder glyph.
**RIGHT:** `GLOBAL VIEW` (green dot-matrix world map, nodes + attack arcs); `TARGET INTEL` (crosshair reticle) rows `IP: 172.20.10.4`, `PORT: 47611`, `STATUS: IDLE`, `RISK:` filled tag `LOW`; `OPERATIONS` icon rows right-aligned `Scans 0, Exploits 0, Payloads 0, Sessions 0, Reports 0`; `ACTIVITY` 28-bar histogram rising right.
**Status bar L→R:** `⏚ ZEUS`, grip `▮▮▮`, CPU 24% +bar, MEM 39% +bar, DISK 4% +bar, NET ↓1.24 MB/s ↑324 KB/s +bar, diagonal slash divider, ● READY, `0 ACTIVE OPS`.
**Palette (sampled):** window #000000, panel #020805, border #0B5C3A/#16A05F, **primary #00FF88** (dominant emerald; logo #00E87A), secondary teal #00D9B0, glow #3CFF9E, amber #FFC857, red #FF4D4D, text #D2FFEA, muted #4F8F70.
**Type:** 100% mono (JetBrains Mono/Consolas); headings 13–15px bold UPPERCASE, body 11–12px; values right-aligned; micro-caps labels; no bracket titles or dotted leaders in the live screens (only in A's tables).
**Keyboard:** absent — the bottom strip is the status bar.

## C. ref_ba5660d0.jpg — FULL DASHBOARD VARIANT (1600×900)
Identical header, nav (OPS active), left/right columns, engagement fields and status bar as B. Difference: the centre bottom row has **only PLAN and EXECUTION** (≈46% width each) — **no AI ASSISTANT**; ENGAGEMENT carries the MODEL combo top-right, PLAN/RUN/STOP inline mid-panel, `LPORT 47611` beneath, `...` button, squid art at right; PLAN `01 > Who are you`/`02 ▌`/`03`/`04`, EXECUTION same 7 `[+]` lines. Palette/type identical. **No keyboard.**

## D. ref_056685a9.jpg — DETAIL CROP (phone photo)
Accidental capture: iOS status bar (7:23, mute, signal, 5G, battery) above a black screen with a green rounded-pill logo and blurred green mono text "Make up, No…". Confirms only black bg + neon-green mono + green pill logo. **No keyboard.**

## CONSOLIDATED LAYOUT SPEC
Canonical = **B** (C = B minus AI ASSISTANT; A = a different nine-screen mock set; D unusable). Top bar 4.5%: ψ logo + "ZEUS v9.3 - AUTONOMOUS OFFENSE ORCHESTRATOR" left; right ● OPERATIONAL, MODEL, timestamp, window buttons. Body 90.5% in 15/66/16 columns, 12px gutters. LEFT: SYSTEM (HOST/USER/UPTIME + CPU/MEM/SWAP/DISK/NET rows with bars and sparklines) over FILESYSTEM (8 folder rows). CENTRE: nav row of 6 boxed items (OPS active) → ENGAGEMENT (Target, Listener, LHOST, Scope allow, Scope deny, Wordlist, plan only/auto-evolve; MODEL combo; PLAN/RUN/STOP + LPORT; squid art) → PLAN / EXECUTION / AI ASSISTANT row. RIGHT: GLOBAL VIEW 30% H, TARGET INTEL 20%, OPERATIONS 25%, ACTIVITY 16%. Status bar 5%. A adds tabbed workspaces, tables and gauges on white; C drops the third centre-bottom pane.

## CHECKLIST (PySide6)
1. Window ≥1920×1080, true-black #000000, no light theme.
2. Panels outlined only (1px #0B5C3A), radius 0, chamfered 45° corners, interior #020805, corner L-brackets.
3. 3-column QGridLayout, stretch 15/66/16, 12px gutters.
4. Left SYSTEM panel: HOST/USER/UPTIME rows, mono glyphs.
5. Stat rows uppercase, label-left/value-right ("5.8 / 15.0 GiB (39%)").
6. MEM/SWAP/DISK segmented bars; CPU/NET line sparklines.
7. FILESYSTEM rows with folder icon; "/" selected filled emerald.
8. Top bar: italic-bold "ZEUS" + "v9.3 - AUTONOMOUS OFFENSE ORCHESTRATOR"; right ● OPERATIONAL, MODEL: deepseek-v4.1-flash, timestamp, — □ ✕.
9. Nav = 6 boxed items (OPS, ANALYST, PAYLOADS, EVOLUTION, OPSEC, SYSTEM); active = filled emerald + dark icon.
10. ENGAGEMENT title uppercase bold emerald + 1px rule; MODEL combo right-aligned same line.
11. Field order: Target, Listener(combo), LHOST, Scope allow, Scope deny, Wordlist(+browse), plan only/auto-evolve.
12. ▶ PLAN / ▶ RUN emerald fill + dark triangle; □ STOP outline only.
13. LPORT input under buttons; small "..." button.
14. PLAN: numbered mono lines "01 > Who are you", block cursor on 02.
15. EXECUTION: seven "[+] " prefixed green lines + cursor.
16. AI ASSISTANT: robot avatar, bubble "ZEUS (AI): How can I assist you today?", "Type a message..." + arrow send.
17. Inputs: black fill, 1px emerald border, radius ~2, emerald label text.
18. Right column order GLOBAL VIEW, TARGET INTEL, OPERATIONS, ACTIVITY ≈ 30/20/25/16% height.
19. GLOBAL VIEW dot-matrix map + arcs; TARGET INTEL mono rows + crosshair + filled "LOW" tag.
20. OPERATIONS 5 icon rows, right-aligned 0; ACTIVITY 28-bar histogram.
21. Status bar: logo, grip, CPU 24%, MEM 39%, DISK 4% + bars, NET ↓/↑, slash divider, ● READY, "0 ACTIVE OPS".
22. 12–20px gutters between centre-bottom panes, aligned to panels above.
23. Faint binary 0/1 glyph texture in page background, very low alpha.
24. Emerald glow on active/hover elements.
25. Monospace throughout; uppercase headers/tabs; 11–13px body, 13–15px bold headings; no OSK — bottom strip is status bar only.
