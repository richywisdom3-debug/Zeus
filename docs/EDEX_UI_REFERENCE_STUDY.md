# eDEX-UI Reference Study

**Status:** source-grounded. Every claim below is tied to a page actually fetched on
**2026-12-12**. Nothing is reconstructed from memory, and no eDEX-UI code, asset, font or theme
file is shipped with ZEUS.

## 1. Sources inspected

| # | URL | What it establishes |
|---|---|---|
| 1 | <https://raw.githubusercontent.com/GitSquared/edex-ui/master/README.md> | Product intent, feature list, screenshot captions, platform/build model, licence, archival status |
| 2 | <https://raw.githubusercontent.com/GitSquared/edex-ui/master/src/_boot.js> | Electron process model, window construction, settings defaults, startup sequence, IPC surface, theme/keyboard hot-swap plumbing |
| 3 | <https://raw.githubusercontent.com/GitSquared/edex-ui/master/src/assets/themes/tron.json> | Default theme's exact colour + font tokens |
| 4 | <https://raw.githubusercontent.com/GitSquared/edex-ui/master/src/assets/themes/blade.json> | Alternate theme, proving the palette is data-driven, not hard-coded |
| 5 | <https://raw.githubusercontent.com/wiki/GitSquared/edex-ui/Themes.md> | Full theme schema: `colors`, `cssvars`, `terminal`, `globe`, `injectCSS`, theme discovery by filename |
| 6 | <https://raw.githubusercontent.com/wiki/GitSquared/edex-ui/settings.json.md> | Every settings key, type, default; failure/recovery behaviour for invalid config |
| 7 | <https://raw.githubusercontent.com/wiki/GitSquared/edex-ui/Fonts.md> | Three bundled fonts; user `woff2` loading; snake-case filename convention |
| 8 | <https://raw.githubusercontent.com/wiki/GitSquared/edex-ui/Keyboard-shortcuts.md> | Default keymap, including tab switching, settings, hidden files, list/grid, fuzzy finder |
| 9 | <https://raw.githubusercontent.com/wiki/GitSquared/edex-ui/Keyboard-layouts.md> | On-screen keyboard JSON schema, key prefixes, CTRLSEQ escapes, modifier sequences |
| 10 | <https://raw.githubusercontent.com/wiki/GitSquared/edex-ui/userData.md> | Per-OS config directory locations and what lives there |

Access date for all ten: **2026-12-12**. Repository state: archived 2021-10-18; last release
v2.2.8 (README). That archival fact matters — eDEX-UI is a *historical design reference*, not a
dependency to track.

## 2. What eDEX-UI actually is

From sources 1–2:

- A **fullscreen, cross-platform terminal emulator and system monitor** built on **Electron + a
  web renderer** (`BrowserWindow` loading `ui.html`), with Node integration and a websocket-backed
  PTY server.
- Its own description: *"a fullscreen, cross-platform terminal emulator and system monitor that
  looks and feels like a sci-fi computer interface"*, inspired by the TRON: Legacy board-room
  sequence and Seena Burns' `dex-ui`.
- Features: tabbed terminal with colours/mouse/curses support; real-time CPU/RAM/swap/process and
  network (GeoIP, connections, transfer rates) monitoring; touch support with an on-screen
  keyboard; a filesystem viewer that follows the terminal CWD; theme + keyboard-layout + CSS
  customisation; optional sound effects.
- **GPLv3.0.** ZEUS therefore reimplements the *visual language* from observation and copies no
  source, CSS, font, audio or image.
- **Archived**, so it has no maintenance or security response and carries an Electron-era attack
  surface. ZEUS must not inherit that runtime.

From source 2 (`_boot.js`):

- Single-instance lock, fatal-error dialog, ordered startup log with timings.
- First-run defaults written to `settings.json`: `theme: "tron"`, `termFontSize: 15`,
  `audio: true`, `forceFullscreen: true`, `port: 3000`, `nointro: false`.
- Window is frameless, black (`backgroundColor: '#000000'`), fullscreen by default, with a
  windowed escape hatch behind settings (`allowWindowed`).
- Themes and keyboard layouts are mirrored from app assets into `userData`, then hot-swapped over
  IPC (`setThemeOverride` / `getThemeOverride`).
- Startup completes when the frontend connects; shutdown closes the PTY and every extra TTY.
- Max five terminal sessions (one server + four extra ports), spawn requests beyond that are
  refused.

## 3. Theme system, from the schema

Source 5 defines a theme as a JSON file named after the theme, discovered in `userData/themes`
and/or bundled assets, with four groups:

- `colors`: `r`/`g`/`b` main accent, `black` (fallback/inverted-theme hook), `light_black`
  (background), `grey` (background dot effect).
- `cssvars`: `font_main`, `font_main_light` — display and subtitle faces.
- `terminal`: `fontFamily`, `fontSize` (px, default 15), `fontWeight`, `fontWeightBold`,
  `letterSpacing`, `lineHeight`, `cursorStyle` (`underline`/`block`/`bar`), `cursorBlink`,
  `foreground`, `background`, `cursor`, `cursorAccent`, `selection`, `allowTransparency`.
- `globe`: `base`, `marker`, `pin`, `satellite`.
- Optional `injectCSS` string injected into a `<style>` element, with `<` escaped to prevent
  HTML/JS injection.

Sources 3–4 confirm the concrete values: tron uses `#000000` / `#05080d` / `#262828` with accent
`#aacfd1`, `Fira Mono`, block cursor; blade uses `#090b0a` with accent `#cc5e37` and an underline
cursor. Both declare `United Sans Medium` / `United Sans Light` for chrome.

Source 7: three bundled fonts, user fonts dropped into `userData/fonts`, any required `woff2`
loaded by theme reference, filenames lower snake-case of the theme font name.

**Lesson taken:** palette, UI fonts, terminal font, cursor, selection and visualisation accent are
separate, data-driven concerns. ZEUS mirrors that separation in `Palette` + `Typography` +
`TerminalStyle` dataclasses and a `ThemeManager`, with themes persisted in config.

**Lesson rejected:** `injectCSS`. Arbitrary CSS injection is a code-execution surface and
meaningless in a native Qt app. ZEUS themes are typed Python objects, not injected strings.

## 4. Settings, persistence, recovery

Source 6 lists the full key set and types: shell/shellArgs/cwd/env, keyboard, theme,
termFontSize, audio/audioVolume/disableFeedbackAudio, port, pingAddr, clockHours, monitor,
nointro/nocursor, iface, allowWindowed/forceFullscreen/keepGeometry, excludeThreadsFromToplist,
hideDotfiles, fsListView, username, experimentalGlobeFeatures, experimentalFeatures. Since v2.0.0
the same options are editable in-app (`Ctrl+Shift+S`).

Critically, the wiki states: *"incorrectly filling this file (for example with wrong types of
values) might crash eDEX on start; if that happens, you can always delete the file and it will be
written again with the default values."*

**Lesson taken:** settings must be typed, persisted and editable in-app.

**Lesson improved on:** ZEUS validates on load and on save, clamps/rejects invalid values,
falls back to defaults per-key, keeps a `snapshot()` for reset, and audits changes. Deleting the
file is a last resort, not the recovery strategy. ZEUS also stores user data outside the source
tree (`%LOCALAPPDATA%\ZEUS`, `$XDG_DATA_HOME/zeus`) exactly as eDEX keeps `userData` outside the
app bundle.

## 5. Terminal behaviour

Grounded facts:

- README: "fully featured terminal emulator with tabs, colors, mouse events, and support for
  `curses` and `curses`-like applications."
- Keyboard wiki: `Ctrl+Tab` / `Ctrl+Shift+Tab` cycle tabs, `Ctrl+1`…`Ctrl+5` jump to a tab,
  `Ctrl+Shift+C` / `Ctrl+Shift+V` copy/paste, `Ctrl+Shift+F` fuzzy file finder.
- `_boot.js`: five PTY sessions maximum; each is a real shell process with env, cwd and args.

**ZEUS decision — deliberate, documented deviation.** ZEUS's TERMINAL workspace is a **gated verb
console**, not a raw shell. It exposes `help`, `status`, `scope`, `audit`, `findings`, `genome`,
`probe`, `scan`, `payloads`, `stage`, `leak`; each verb is dispatched through `gated()` and the
approval matrix, so no command can bypass scope or tier checks. A raw PTY would hand the operator
an unaudited, ungated execution channel — the exact thing the approval architecture exists to
prevent. The panel caption says `gated verbs · no raw shell`, so the UI never pretends otherwise.

Consequences, stated plainly:

- No terminal tabs, no curses rendering, no raw PTY, no shell prompt. Those eDEX features are
  **not implemented** and are not claimed.
- Scrollback, selection, clipboard copy, command history (Up/Down) and timestamped output are
  implemented; `Ctrl+L`-style clearing is available through the `clear` verb.
- Terminal input is validated as a verb + arguments, never passed to a shell.

## 6. System monitoring, filesystem, shortcuts

- README: real-time CPU, RAM, swap, process and network monitoring including GeoIP, active
  connections and transfer rates. No update cadence is documented in the pages inspected, so none
  is asserted here.
- README + settings wiki: the filesystem viewer follows the terminal CWD on Linux/macOS, falls
  back to detached browsing on Windows, supports hidden-file toggle (`Ctrl+Shift+H`) and
  list/grid toggle (`Ctrl+Shift+L`).
- Keyboard wiki: shortcuts cover copy/paste, tab cycling, settings, hidden files, list/grid,
  password mode for the on-screen keyboard, fuzzy finder and DevTools.

**ZEUS mapping:** `Telemetry` samples psutil with a measured `source` field and explicit `N/A`
states; the dashboard has a real `QFileSystemModel` filesystem panel; the EXPLORER workspace uses
the same model for source trees. ZEUS has no on-screen keyboard and therefore no password-mode
toggle; its secret entry uses masked fields in Settings and the AI key store. ZEUS shortcuts are
workspace-oriented (Ctrl+1…9, F11, Ctrl+, etc.), documented in the README.

## 7. Visual language, decomposed

1. **Void-black ground.** `#000000`, panels a few luminance steps above it (`#05080d`,
   `#090b0a`). Depth from hairlines, not fills.
2. **One chromatic accent per theme**, used for values, rules, cursors and markers — never as a
   large fill.
3. **Two-typeface system.** Wide light display face for chrome labels; mono face for terminal and
   data. Uppercase/tracked in chrome, sentence case in prose.
4. **Instrument-panel geometry.** Full-bleed regions, 1 px rules, corner ticks and L-brackets,
   small-caps captions, right-aligned numerics, generous negative space.
5. **The terminal is the hero.** Everything else is peripheral telemetry.
6. **Restrained motion.** Slow globe rotation, scanning reticle, blinking cursor. No bouncing
   cards or parallax.
7. **Literal data.** GeoIP markers from real lookups, process rows from the OS, rates measured.

## 8. Mapping to ZEUS (Python / PySide6)

No React, TypeScript, JavaScript, HTML/CSS, Node.js or Electron. No eDEX code or assets.

| eDEX-UI behaviour | ZEUS implementation | File |
|---|---|---|
| Frameless black fullscreen shell | `QMainWindow` with custom `paintEvent`, chamfered frame, F11 fullscreen/windowed toggle | `zeus/main_window.py` |
| Startup boot log / title | Original QPainter rain, emblem, "WAKE UP, NEO…", progress hairline, skip + sound toggle, persisted `app.intro` | `zeus/startup.py` |
| Theme JSON schema | Typed `Palette` / `Typography` / `TerminalStyle` dataclasses; `matrix`, `tron`, `blade`, `amber`, `mono` plus accent override | `zeus/theme.py` |
| Display + subtitle + mono roles | `Typography.font("display"/"label"/"mono")` with tracking, size roles and fallback chain | `zeus/theme.py` |
| Theme hot-swap | `ThemeManager` + `AppContext.set_theme` re-polishes every widget and persists the choice | `zeus/context.py` |
| Hairline panels, corner brackets | `Panel`: 1 px border, chamfered corners, L-bracket ticks, header rule, caption slot | `zeus/widgets/panel.py` |
| Global chrome + UTC clock + chips | `AppHeader` | `zeus/widgets/header.py` |
| Left nav rail | `NavRail`, grouped, original QPainter glyphs, badges, active marker | `zeus/widgets/nav.py` |
| Status strip | `StatusBar`: host/user, CPU/RAM, network, pending approvals, auto tier, operation count, engine state | `zeus/widgets/statusbar.py` |
| Network globe | `WorldView`: schematic graticule/land, markers only from stored lat/lon, explicit "no geolocation" state | `zeus/widgets/worldmap.py` |
| Terminal | **Gated verb console** (see §5), timestamped scrollback, history, clipboard | `zeus/workspaces/terminal_ws.py` |
| Filesystem viewer | `QFileSystemModel` dashboard panel + EXPLORER source browser | `zeus/dashboard.py`, `zeus/workspaces/explorer.py` |
| System/process/network telemetry | psutil sampler with source + unavailable states | `zeus/telemetry.py` |
| Sound design | Original in-process synthesised cues; no sampled assets | `zeus/audio.py` |
| Settings editor + persistence | Validated six-tab dialog, typed config, reset, audit | `zeus/widgets/settings.py`, `zeus/config.py` |
| Keyboard shortcuts | Workspace digits, F11, settings, approvals/payloads/reports, refresh, Escape | `zeus/main_window.py` |
| Per-user data directory | `data_dir()` under LOCALAPPDATA / XDG / override | `zeus/constants.py` |

Deliberate differences:

- **No on-screen keyboard / keyboard layouts / password mode.** SPEC excludes it; that area is
  used for the status strip and command palette.
- **No raw PTY or terminal tabs.** Approval-gated verbs only (§5).
- **No `injectCSS`.** Typed themes instead.
- **No GPL code, fonts, audio or images.** Glyphs, rain, emblem, map and sounds are original.
- **Emerald default.** `#41CD91` / `#00FF88` on black; tron cyan and blade orange survive as
  selectable palettes.
- **Security posture is chrome.** Approval state, scope, audit chain and tier gates are visible,
  because they are the product.

## 9. What was *not* inspected

- `src/ui.html`, React components, CSS, `_multithread.js`, terminal class internals, the globe
  worker, keyboard class and audio assets were **not** opened. No claims are made about them
  beyond what the README/wiki state.
- No pixel measurements are claimed from screenshots; §7 is a qualitative reading of documented
  screenshots and theme tokens.
- No eDEX font files were downloaded or redistributed.
- Update cadence for eDEX monitors is not documented in the inspected pages, so ZEUS chose its own
  interval (1.5 s UI sample, 120 ms engine drain) and measures it rather than guessing eDEX's.

## 10. Verification checklist — study → implementation

| # | Study finding | Implemented in ZEUS | Evidence |
|---|---|---|---|
| 1 | Black ground, one accent, hairline panels | `PALETTES`, `Panel`, `chamfer_path` | `tests/test_layout.py::test_palettes_define_the_required_identity`, `::test_chamfer_path_stays_inside_the_rect` |
| 2 | Display/label/mono type roles | `Typography` roles with tracking | `test_typography_roles_are_ordered` |
| 3 | Data-driven, hot-swappable themes | `ThemeManager`, `set_theme`, settings dialog | `tests/test_gui_smoke.py::test_theme_change_reaches_every_workspace` |
| 4 | Settings typed, validated, persisted | `Config`, `SettingsDialog` | `tests/test_config.py` |
| 5 | Per-user data directory | `data_dir()` override honoured | smoke run with `ZEUS_DATA_DIR` temp dir |
| 6 | Terminal with scrollback/selection/history | `TerminalWorkspace` (gated verbs) | `tests/test_gui_smoke.py::test_every_workspace_opens`; manual smoke |
| 7 | Real telemetry, unavailable states | `Telemetry`, `StatusBar.update_sample` | `test_status_bar_formats_measured_sample`, live smoke |
| 8 | Globe markers only from real coordinates | `WorldView.set_assets` | `test_world_map_places_only_coordinate_markers` |
| 9 | Restrained motion + reduced-motion option | `Theme.reduced_motion`, intro duration, animation guards | settings AUDIO/INTERFACE tab; startup reduced mode |
| 10 | No React/Electron/Web frontend | PySide6-only tree | repository contains no JS/TS app; `pyproject` deps are Python |
| 11 | Original assets, GPL respected | QPainter glyphs, synthesised audio | `test_every_glyph_paints`; `zeus/audio.py` |
| 12 | eDEX layout not copied | ZEUS dashboard composition per SPEC | `tools/smoke.py` constructs all 16 workspaces |

## 11. Conclusion

eDEX-UI proves the aesthetic works: black ground, one accent, hairlines, instrument typography,
a dominant terminal, literal data. ZEUS adopts those principles and rebuilds them natively in
Python/PySide6 so the interface can carry real approval gates, audit trails, engagements, AI
assistance and offensive tooling without an Electron runtime, a web frontend or a GPL obligation.
The one place ZEUS deliberately refuses the reference is the raw terminal, because an ungated
shell would defeat the security model the rest of the application exists to enforce.
