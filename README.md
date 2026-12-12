# ZEUS v9.3

Autonomous Security Operations & Intelligence Platform — single-file Python engine with an
eDEX-UI-inspired, Neo-Matrix emerald dashboard.

This repository currently holds the **baseline engine** and the **approved-pending UI
implementation plan**. No application source has been modified yet.

## Contents

| Path | What it is |
|---|---|
| `ZEUS_v9.3.py` | The supplied engine, verbatim (3,152 lines). Tkinter UI at the bottom, everything else UI-agnostic. |
| `PLAN.md` | Implementation plan: reference comparison, preserve/modify/remove lists, layout, AI Assistant + Function Explorer integration, compatibility risks, verification matrix, phases. |
| `docs/SPEC.md` | ZEUS v9.3 master specification. |
| `docs/AGENTS.md` | Persistent development rules. |
| `design/reference/*.jpg` | The four design references (canonical dashboard, dashboard variant, 3×3 workspace mock sheet, detail photo). |
| `design/reference/VISUAL_ANALYSIS.md` | Measured breakdown of each reference: geometry in percentages, transcribed labels, sampled hex palette, 25-point implementation checklist. |
| `design/wireframe.html` | Interactive wireframe of the proposed opening dashboard (open in a browser). Verified: 15 / 66 / 16 columns, no clipped panes, zero on-screen-keyboard widgets, 45 px status bar. |

## Quick start

```bash
python ZEUS_v9.3.py --selftest     # engine self-check, headless
python ZEUS_v9.3.py --ui           # current Tkinter interface
python ZEUS_v9.3.py --help         # full CLI
```

## Design tokens

```
background #000000   panel #020805   border #0B5C3A   border-active #16A05F
primary    #41CD91   bright #00FF88  text  #D2FFEA   muted #4F8F70
pending/amber #FFC857   critical #FF4D4D
```

Monospace throughout; `JetBrains Mono → Cascadia Mono → Consolas → DejaVu Sans Mono` fallback
chain. No on-screen keyboard; the bottom strip is the status bar.

## Status

- [x] Engine inspected and mapped
- [x] Visual references analysed and measured
- [x] Implementation plan written
- [ ] Plan approved
- [ ] P1–P11 implemented and verified
