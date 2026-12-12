# ZEUS v9.3 UI Design Specification

**Status:** Design only. This document does not change the application or its behavior.

## Design intent

Use the supplied dashboard images as visual direction for a dense, native desktop interface: black surfaces, emerald accents, precise panel borders, compact monitoring, and a clear left-center-right hierarchy. Keep the Function Explorer and AI Assistant accessible without crowding the opening dashboard.

The design is for defensive review and local information display. It does not add, reposition, or connect security-operation controls. Any work that changes defensive or security behavior requires separate user approval.

## Visual system

| Role | Design value |
|---|---|
| Main background | `#000000` |
| Primary emerald | `#41CD91` |
| Panel background | `#050907` |
| Border / separator | `#1B6648` |
| Main text | `#DCEEE7` |
| Secondary text | `#8DA79A` |
| Warning / pending | Restrained amber, used only for a real warning or pending state |
| Critical | Red, used only for a verified critical state |

Use a readable technical sans-serif for navigation and panel labels, and a monospace face for paths, timestamps, logs, and measurements. Keep an 8 px spacing rhythm, thin borders, modest glow, and consistent line-icon strokes. Avoid continuous animation and decoration that implies activity.

## Opening dashboard layout

```text
┌──────────────────────────── ZEUS / STATUS / MODEL ─────────────────────────────┐
├───────────────┬──────────────────────────────────────┬─────────────────────────┤
│ SYSTEM        │ REVIEW CONTEXT                       │ GLOBAL VIEW             │
│ FILESYSTEM    │                                      │ ASSET CONTEXT           │
│               ├─────────────┬─────────────┬──────────┤ OPERATIONS              │
│               │ PLAN        │ REVIEW LOG  │ AI       │ ACTIVITY                │
│               │             │             │ ASSISTANT│                         │
├───────────────┴──────────────────────────────────────┴─────────────────────────┤
│ ZEUS   CPU   MEMORY   DISK   NETWORK   APPLICATION STATUS   DATA AVAILABILITY   │
└────────────────────────────────────────────────────────────────────────────────┘
```

### Header and navigation

- Show ZEUS branding, the current section, application status, and model status when a model is actually configured.
- Keep navigation compact and text-labeled: Overview, Analyst, Function Explorer, Reports, and System.
- Use a visible selected state and keyboard focus indicator.

### Left column

- **System:** show local CPU, memory, disk, network, and uptime only when an available source provides them. Include units and sampling time.
- **Filesystem:** present a read-only directory view with a visible current path. Selecting a file does not execute it.

### Center column

- **Review Context:** summarize the selected asset, authorization context, data source, and last verification time. Empty values remain explicitly empty.
- **Plan:** show a defensive review summary or an empty state.
- **Review Log:** show verified records from the application. This is not presented as a shell or a terminal.
- **AI Assistant:** keep the assistant accessible beside the review panels. Its display must distinguish observed records from analysis and hypotheses.

### Right column

- **Global View:** show only assets or relationships supported by stored, verified data. Do not infer locations.
- **Asset Context:** show available asset details and evidence references.
- **Operations and Activity:** show actual persisted records and event-bus messages. Use an empty state when none exist.

### Footer

Show ZEUS status and actual local metrics where available. If a data source or permission is missing, display “Unavailable” rather than zero or sample telemetry.

## Function Explorer view

Provide a separate, read-only view for inspecting Python source. Show the selected file, discovered classes and functions, source line numbers, signatures, and docstrings when present. Do not execute or edit source from this view. Do not invent symbol counts or relationships.

## Input and existing-interface mapping

| Existing visual element | Design destination |
|---|---|
| Model and status row | Header |
| Plan and Execution panes | Center Plan and Review Log panels |
| Analyst chat | Center AI Assistant panel |
| System and Filesystem references | Left column |
| Global View, Target Intel, Operations, Activity references | Right column, populated only from actual data |
| Function Explorer requirement | Separate navigation view |

This is a visual mapping only. It does not connect existing operational inputs or action handlers to the new layout.

## Keyboard, sizing, and states

- Do not add an on-screen keyboard or reserve space for one.
- Preserve physical keyboard input. Keep the existing `Ctrl+Enter` chat shortcut if the chat view is later integrated.
- At the current desktop size, maintain the three-column composition. At narrower sizes, panels may collapse into accessible sections while preserving their order.
- Provide distinct ready, unavailable, loading, warning, and error states. Color must not be the only state cue.
- Use reduced motion by default or provide a clear way to disable motion.

## Compatibility notes

The supplied Python source uses Tkinter. The attached project documents specify PySide6. A framework migration is outside this design-only document and requires explicit approval. The design must not be treated as evidence that the pictured monitoring, filesystem, map, or explorer features already exist in the application.
