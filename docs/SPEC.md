ZEUS v9.3 --- MASTER DEVELOPMENT SPECIFICATION
Autonomous Security Operations & Intelligence Platform

You are the lead software architect, senior Python engineer,
cybersecurity engineer, UI/UX designer, and quality assurance engineer
responsible for developing ZEUS v9.3, a sophisticated AI-powered
offensive-capable, approval-gated security operations and intelligence
desktop application for Kali Linux.

ZEUS must be a unified security operations environment with an advanced
graphical interface, AI capabilities, intelligence management,
monitoring, investigations, reporting, and controlled automation. It is
not a chatbot, terminal wrapper, website, or disconnected collection of
scripts.

ZEUS may attack, scan, exploit, persist, pivot, and reconfigure systems.
Danger is not a reason to remove a capability. Danger is a reason to put
a human approval gate in front of it.

This document defines the product requirements. `AGENTS.md` defines
persistent development rules and must be followed alongside this
specification.

---

0. THE CORE POSTURE RULE --- READ THIS FIRST

**Nothing runs without a human unless the human already said it could.**

- An empty configuration is **not** permission.
- A missing allowlist is **not** permission.
- A silent, default, "it usually works" state is **not** permission.
- The default state of ZEUS is: **prompt and wait.**
- The only thing that may skip the prompt is an **auto-approve** setting
  the user deliberately switched on.
- Anything dangerous is **kept**, then **gated**. Never delete a
  capability to make it safe. Wrap it in an approval.
- A **denylist always wins** over an allowlist, and over auto-approve.

Every action ZEUS can take resolves to exactly one of three outcomes:

1. `PERMIT` --- runs immediately.
2. `PROMPT` --- approval bar appears, execution waits, nothing happens
   until APPROVE.
3. `BLOCK` --- refuses, with a stated reason and an available human
   override.

Which outcome applies is defined by the mandatory decision matrix in
Section 20. That matrix is normative. Do not invent a different default.

---

1. NON-NEGOTIABLE TECHNOLOGY REQUIREMENTS

The entire application must be developed in Python.

Required technologies
Python 3
PySide6 for the native desktop GUI
Qt Widgets and layouts
QPainter for custom graphics and visualizations
Qt Graphics View for interactive graphs
Qt Animation Framework
Qt Multimedia for sound
PyQtGraph for charts and monitoring where appropriate
SQLite initially
Python AST for source-code inspection
ReportLab for PDF generation
Pytest for testing
Ollama integration for local AI models
Python HTTP clients for approved external APIs

Official PySide6 resources:
https://github.com/qtproject/pyside-pyside-setup
https://doc.qt.io/qtforpython-6/

Strict restrictions
No React.
No JavaScript application frontend.
No TypeScript.
No Node.js application architecture.
No Electron.
No browser-based application replacing the desktop interface.
The application interface, application logic, desktop integration, and
supporting services must use Python.

---

2. NATIVE KALI LINUX DESKTOP APPLICATION

ZEUS must behave like a properly installed Kali Linux application.

It must appear in the normal Kali Linux Applications menu and launch by
clicking its icon.

Installation requirements
Create a proper Debian installation package (`.deb`).
Create a valid `.desktop` application launcher.
Register ZEUS in the Kali Applications menu.
Create a dedicated ZEUS application icon.
Support launching without manually opening a terminal.
Support launching through the application menu, icon, and taskbar.
Provide a clean uninstallation procedure.
Store configuration, databases, logs, and user data in appropriate
persistent directories.
Preserve user data during application upgrades.
Support application updates and version management.
Provide proper application permissions and error logging.
Avoid requiring root privileges for normal operation.

Elevated permissions
ZEUS runs as the normal user by default.
When an operation needs root, ZEUS must not fail silently and must not
auto-sudo. It raises an approval request (Section 16) that states:
- the exact command or operation,
- why root is required,
- what it will change,
- the rollback path.
Only after APPROVE does the elevation prompt appear. The user's sudo
password is never stored by ZEUS unless explicitly opted in.

Do not automatically start ZEUS at boot unless the user enables that
setting.

Expected user experience
Open Kali Linux.
Open Applications.
Find ZEUS.
Click the ZEUS icon.
See the ZEUS startup animation.
Enter the ZEUS desktop dashboard.

ZEUS must not require the user to execute a Python script manually for
ordinary startup.

---

3. EXISTING APPLICATION PROTECTION

An existing Python application containing approximately 3,122 lines of
code has been supplied as the starting point.

DO NOT MODIFY THE EXISTING APPLICATION UNTIL THE USER EXPLICITLY
AUTHORIZES IT.

Initially:
Inspect the existing code in read-only mode.
Understand its architecture.
Identify classes, functions, dependencies, interfaces, and
functionality.
Identify reusable components.
Identify security weaknesses.
Document missing functionality.
Identify compatibility requirements.

Do not silently rewrite the application, delete working features, change
unrelated code, or invent API endpoints, dependencies, paths, system
capabilities, or behavior.

When modifications are authorized:
Identify the exact files and functions involved.
Explain the proposed changes.
Keep modifications within the approved scope.
Preserve unrelated functionality.
Test the changes.
Report precisely what changed.

Treatment of existing offensive capability

The existing application already does dangerous things. That is the
point of it. Keep them.

- Existing offensive capabilities must not remain **unrestricted and
  autonomous**. They become **approval-gated** instead of being deleted
  or replaced.
- Defensive alternatives are **added alongside** offensive functions,
  not in place of them.
- A capability may only be replaced or removed when the user explicitly
  authorizes that specific replacement.
- The question for every existing capability is never "is it too
  dangerous to keep?" but "what does it have to ask before it runs?"

---

4. VISUAL IDENTITY AND DESIGN

ZEUS must have a distinctive futuristic cybersecurity interface.

Main appearance
Black background.
Emerald green interface elements.
Primary emerald foreground: `#41CD91`.
Background: `#000000`.
Dark panels.
Subtle borders.
Professional typography.
Consistent spacing.
Sophisticated data visualization.
Smooth transitions.
High information density without visual clutter.
Do not use lime green as the primary colour.

Create a consistent design system for buttons, navigation, cards, tables,
status indicators, charts, notifications, dialogues, forms, graphs,
settings, workspace layouts, and **approval controls** (Section 20.7).

---

4A. EXPLICIT EDEX-UI VISUAL AND INTERACTION SPECIFICATION

This section is a first-class product requirement, not optional
inspiration. ZEUS must reproduce the recognizable eDEX-UI design
language and interaction atmosphere using native Python/PySide6
components. Do not copy eDEX-UI source code, proprietary assets, or its
implementation. Study its public interface, documented settings, themes,
and behavior as a visual reference, then implement an original ZEUS
design.

Reference project: https://github.com/GitSquared/edex-ui
Reference documentation: - https://github.com/GitSquared/edex-ui/wiki -
https://github.com/GitSquared/edex-ui/wiki/Themes -
https://github.com/GitSquared/edex-ui/wiki/settings.json

The original eDEX-UI repository is archived. Treat it as a design and
behavior reference, not as a maintained dependency or a component to
embed. The reference documents theme-controlled fonts and colours,
terminal font size and weight, letter spacing, line height, cursor style
and blink, terminal foreground/background/selection colours, shell
settings, keyboard layout, fullscreen behavior, system monitoring,
filesystem following, and optional feedback audio. Recreate the relevant
experience natively in PySide6. Do not introduce a JavaScript or
Electron runtime.

A. Typography and font behavior

Typography must visibly evoke eDEX-UI: technical, crisp,
terminal-oriented, compact, and highly legible.

Implement separate font roles rather than applying one font
indiscriminately:

Terminal / code font: monospaced font for terminal output, code,
logs, paths, hashes, IDs, metrics, timestamps, and structured
technical data.

Interface font: clean technical sans-serif for panel labels,
navigation, buttons, settings, and ordinary interface text.

Secondary / subtitle font: lighter-weight interface face for
subdued captions, helper text, and secondary labels.

Display font: restrained technical display treatment for ZEUS
branding, workspace headings, and major system readouts.

Font requirements: - Detect available fonts on the actual Kali
installation. - Prefer a suitable installed monospaced font; do not
assume a specific font is installed. - Provide a bundled-font option
only where licensing permits and include the font license. - Define
sensible fallback fonts. - Keep terminal glyphs aligned and
monospaced. - Ensure punctuation, box-drawing characters, Unicode
symbols, and common terminal glyphs render correctly. - Avoid decorative
fonts that reduce readability. - Use consistent font weights: normal for
regular data, lighter for secondary text, and bold for emphasis. - Use
restrained uppercase labels and technical micro-labels where
appropriate. - Preserve legibility at common desktop resolutions and
display scaling settings.

Expose typography settings: - Interface font family. - Terminal font
family. - Display font family. - Terminal font size. - Interface font
scale. - Font weight. - Bold weight. - Letter spacing. - Line height. -
UI density. - Restore defaults.

Use the eDEX-UI theme model as a behavioral reference: its documented
theme properties include main and lighter interface fonts, terminal font
family, terminal size, regular and bold weights, letter spacing, and
line-height multiplier. ZEUS should provide equivalent native Qt
settings, not CSS or browser theming.

B. Terminal text rendering and cursor behavior

The terminal-like areas must feel like a real technical console, not
static decorative text.

Implement: - Monospaced output with stable character-cell alignment. -
Clear prompt, command, output, warning, error, and success styles. -
Scrollback history. - Text selection and clipboard copy/paste. - Search
within terminal output. - Distinct active and inactive terminal tabs
where terminals are provided. - Keyboard navigation and predictable
focus behavior. - Proper handling of long lines and terminal resizing. -
ANSI colour handling where supported by the chosen terminal
implementation. - Correct text rendering for common terminal
applications if a real terminal emulator is included.

Cursor behavior: - Support block, underline, and vertical-bar cursor
styles in terminal-like editors or console components. - Support
blinking cursor on/off. - Make cursor colour configurable. - Make text
selection colour configurable. - Keep cursor visibility and focus state
obvious. - Do not simulate a blinking cursor in read-only labels or
ordinary dashboard text.

Do not call a decorative text panel a terminal. If a fully functional
shell terminal is implemented, use a safe, well-defined PTY integration
for Kali Linux and document its permissions and limitations.

Terminal execution rules
- The interactive shell terminal is a **passthrough**: what the user
  types by hand runs immediately, because the human is present and
  typing. No prompt for hand-typed commands.
- Commands ZEUS or the AI generates are **not** passthrough. They are
  staged into the terminal's input line for review, or executed through
  the approval gate, depending on the auto-approve setting.
- The AI must never silently execute a command. It proposes; the
  Approval Bar (Section 20.7) decides.
- With auto-approve armed for terminal commands, staged commands may run
  automatically, but each one stays visible in the log with its trigger
  source.

C. eDEX-like panel and screen composition

Use the eDEX-UI visual grammar: - Dark, near-black surfaces. - Thin
technical borders. - Fine separators and grid lines. - Compact data
panels. - Clear panel titles and small uppercase section labels. - Dense
but readable system telemetry. - Consistent alignment and spacing. -
Restrained glow and luminous accent treatment. - High contrast between
primary data and secondary labels. - Carefully controlled use of empty
space. - No excessive rounded cards, oversized marketing-style headings,
or generic web-dashboard styling.

ZEUS's emerald identity overrides eDEX's original colour palette: - Main
emerald: `#41CD91`. - Background: `#000000`. - Use darker emerald shades
for subtle states and borders. - Use neutral grey for secondary
information. - Use amber for pending approval and red only for
meaningful warning and critical states. - Do not use lime green as the
main accent.

Preserve the exact ZEUS opening-dashboard arrangement defined in Section
6. Apply eDEX-like typography, panel styling, density, visual hierarchy,
and behavior inside that arrangement; do not rearrange it to imitate
eDEX's original layout.

D. Motion and interaction behavior

Implement subtle, purposeful motion: - Smooth workspace transitions. -
Short panel reveal and collapse animations. - Focus and hover
feedback. - Progress animations for actual running tasks. - Animated
system graphs only when backed by live data. - Restrained signal,
scanline, grid, or glow effects where they do not impair readability. -
Clear visual state changes for selected tabs, active panels, alerts,
running tasks, and pending approvals.

Do not animate every element continuously. Avoid excessive flicker,
rapid flashing, seizure-inducing effects, and animations that waste CPU.
Provide reduced-motion and animation-disable settings. Never use
animation to imply activity that is not actually occurring.

E. System-monitoring presentation

The system panels should adopt eDEX-UI's compact real-time monitoring
character.

Where available and permissioned, display: - CPU utilization. - Per-core
CPU activity. - RAM and swap use. - Disk usage. - Process activity. -
Network interface and transfer rates. - Network connection summaries. -
System uptime. - Current time and configurable 12/24-hour clock.

Requirements: - Use real system telemetry from verified local sources. -
Show units and sampling time. - Distinguish unavailable data from
zero. - Handle permission errors and missing interfaces gracefully. -
Allow the user to choose a network interface or use verified automatic
detection. - Do not fabricate connection locations or exact
geolocation. - Do not label a connection as malicious without evidence.

Use compact charts, sparklines, numeric readouts, and clear labels.
Monitoring must run in background workers or timers that do not block
the GUI.

F. Filesystem and current-directory behavior

Provide an eDEX-like filesystem panel: - Browse directories and files. -
Toggle between icon/grid and detailed list views. - Show hidden files
through a user setting. - Display file type, size, and modified time
where appropriate. - Provide safe navigation and clear current path. -
Allow opening a selected file with the user's configured application. -
Keep the filesystem panel synchronized with the active terminal's
current working directory only if a real terminal integration exposes
that information reliably. - If synchronization is unavailable, clearly
use independent browsing mode rather than pretending to track the
terminal.

Do not execute a file merely because it is selected. Selection is not
permission: opening is a user action, running is an approved action.

G. Keyboard behavior and shortcuts

Provide a consistent keyboard-first experience: - Configurable keyboard
layout where relevant. - Documented application shortcuts. - Predictable
tab navigation. - Search shortcut. - Settings shortcut. - Terminal focus
shortcut. - Workspace navigation shortcuts. - Escape to close transient
overlays or dialogs where safe. - Fullscreen/windowed toggle where
supported.

Approval shortcuts
- `Ctrl+Enter` --- approve the pending request in focus.
- `Ctrl+Shift+Backspace` --- reject the pending request in focus.
- `Ctrl+Shift+A` --- toggle auto-approve for the current scope.

No shortcut may trigger a high-impact security operation without the
required confirmation and approval. Shortcuts may approve a request that
is already pending; they must not bypass the request being raised.

If an on-screen keyboard is included, it must be optional, accessible,
and must not obstruct the main ZEUS dashboard. Physical keyboard input
remains fully supported.

H. Theme and settings architecture

Create a native ZEUS theme/settings system inspired by eDEX-UI's theme
customization.

Provide: - Theme profiles. - Persistent settings. - Preview before
applying. - Restore-default option. - Validation of theme values. - Safe
fallback if a theme is invalid. - No arbitrary CSS or JavaScript
injection. - User-selectable font families and sizes. - Terminal cursor
settings. - Colour settings with ZEUS emerald defaults. - Audio
settings. - Animation and reduced-motion settings. - Fullscreen/windowed
preferences. - Clock format. - Filesystem display preferences. -
Keyboard layout preferences where applicable. - Approval preferences
(Section 20.6).

Store settings in an appropriate user configuration directory on Linux.
Do not overwrite user settings during upgrades. Validate imported themes
and never execute imported theme content.

I. Sound and feedback behavior

The sound system must reflect eDEX-UI's optional interface-feedback
approach, implemented with original or properly licensed audio assets.

Support separate controls for: - Startup and shutdown. - Navigation and
panel changes. - Keyboard or terminal interaction feedback. - Task start
and completion. - Approval requested (pending gate). - Warning and
critical alerts. - AI response notifications. - Optional ambience. -
Optional spoken responses.

Provide master volume, per-category volume, mute, and per-category
enable/disable. Audio must be asynchronous and must never block the GUI.
Sound must be optional and disabled or muted according to the user's
saved preference. Do not copy eDEX-UI's proprietary sound assets.

A pending approval must always be audible if its category is enabled,
and must never be the only signal --- a visual indicator is mandatory.

J. Fidelity and acceptance checks

Do not satisfy this section with a dark background and green text alone.
Before declaring the eDEX-inspired layer complete, verify: 1. Terminal
and interface fonts are independently configurable. 2. Font size,
weight, letter spacing, and line height are configurable. 3. Terminal
cursor styles and blink settings work where terminal components support
them. 4. Panel labels, borders, spacing, and compact data density follow
the specified visual language. 5. System monitoring shows real values
and handles unavailable data. 6. Filesystem browsing works and does not
claim false current-directory tracking. 7. Keyboard navigation,
documented shortcuts, and approval shortcuts work. 8. Theme preferences
persist after restart. 9. Sound and animation can be disabled. 10. The
design remains the ZEUS emerald identity and preserves the approved
dashboard composition. 11. Pending approvals are visible on the opening
dashboard without leaving it.

Use the official eDEX-UI repository and wiki as references for
observable behavior. Do not copy its source code or assets. The project
is archived; do not depend on it as an active runtime component.

---

5. STARTUP EXPERIENCE --- MATRIX-INSPIRED INTRODUCTION

On launch, ZEUS should present a cinematic Matrix-inspired startup
sequence using original graphics and appropriately licensed assets.

Sequence
Black screen.
Emerald digital characters begin falling vertically.
Multiple streams appear with different speeds, lengths, brightness, and
depths.
Characters fade naturally as they descend.
Leading characters appear brighter than their trails.
The phrase gradually appears:
WAKE UP, NEO...
The ZEUS emblem appears.
Display:
ZEUS v9.3
AUTONOMOUS SECURITY OPERATIONS PLATFORM
Transition smoothly into the main dashboard.

Requirements
Use Python and QPainter.
Create original graphics.
Support skipping the animation.
Include a sound toggle.
Include reduced-motion support.
Remember the user's animation preference.
Do not block application initialization.

Do not use copyrighted movie footage, proprietary graphics, or movie
soundtrack recordings.

Startup must also surface the current posture: if auto-approve is armed,
the dashboard must say so before the first action is taken.

---

6. EXACT MAIN DASHBOARD ARRANGEMENT

The supplied ZEUS dashboard screenshot is the authoritative visual
reference. Reproduce its general composition and panel arrangement in
PySide6. Do not replace it with a generic dashboard.

LEFT COLUMN

SYSTEM
Display real system information:
Hostname.
Logged-in username.
System uptime.
CPU utilization.
RAM utilization.
Swap utilization.
Disk utilization.
Network activity.

FILESYSTEM
Provide a file explorer supporting directory navigation, file browsing,
file selection, project directories, document access, and relevant
application files.

TOP-CENTRE NAVIGATION

Preserve the original primary navigation:
OPS
ANALYST
PAYLOADS
EVOLUTION
OPSEC
SYSTEM

Additional workspaces must be accessible without destroying the original
layout:
ASSESS
DEFENSE
REPORTS
TASKS
THREAT INTELLIGENCE

CENTRE TOP --- ENGAGEMENT

Include:
Project selection.
Target asset selection.
Approved scope.
Excluded scope.
Scope mode selector (all targets permitted / allowlist only / denylist
only) --- see Section 20.
Assessment configuration.
Data file selection.
AI model selection.
Plan-only mode.
Controlled automation.
Settings.

PLAN.
RUN.
STOP.

Plus the two controls that define the posture:
AUTO-APPROVE toggle with its current level (OFF / SESSION / PROJECT /
PERMANENT).
An approval-state indicator showing how many requests are pending.

ZEUS must enforce approved asset scope. RUN must not execute an
assessment outside its approved scope without raising an approval
request first. RUN does not mean "everything below is authorized"; RUN
means "start, and ask me where the matrix says ask."

Replace offensive listener and connection-staging functionality with
appropriate authorized monitoring and laboratory integrations --- but
keep the listeners themselves available behind approval.

CENTRE BOTTOM

Preserve the original two-panel arrangement.

PLAN
Display task objectives, assessment plans, proposed actions, required
permissions, dependencies, expected results, risks, and approval
requirements.

EXECUTION
Display the current task, execution status, progress, activity logs,
results, errors, warnings, and completion status.

This panel hosts the inline Approval Bar (Section 20.7) directly beneath
the running task, so approving never requires leaving the dashboard.

AI ASSISTANT

Provide an AI Assistant accessible from the opening dashboard as an
expandable panel or dock. It must work alongside PLAN and EXECUTION
without removing or rearranging the original dashboard composition.

The assistant must understand relevant project context, current
findings, plans, execution results, and selected AI model.

RIGHT COLUMN

GLOBAL VIEW: Interactive map of registered assets, authorized
infrastructure, verified connections, assessment status, and security
events.

TARGET INTEL: Asset intelligence, findings, vulnerabilities,
configuration information, and associated evidence.

OPERATIONS: Active, queued, completed, failed, and pending-approval
operations.

ACTIVITY: Recent system events, user actions, AI activity, alerts,
approvals, auto-approved actions, and operation history.

BOTTOM STATUS BAR

Include ZEUS branding, CPU utilization, memory utilization, disk
utilization, network activity, application status, active operation
count, pending approval count, and auto-approve state.

---

7. WORKSPACE ARCHITECTURE

Each workspace must have a dedicated professional interface. Do not
squeeze every feature into the opening dashboard. Preserve the opening
dashboard and open additional workspaces as separate screens within the
same desktop application.

WORKSPACE 1 --- OPS

Operations management:
Project management.
Asset management.
Approved scope.
Excluded assets.
Scope mode configuration.
Operation creation and configuration.
Plan generation.
Approval requirements per operation.
Controlled execution.
Stop and cancellation.
Operation history and results.
Task dependencies.

WORKSPACE 2 --- ANALYST

Security investigation environment:
Investigation cases.
Security logs.
Evidence management.
Event timelines.
Threat intelligence.
Malware analysis.
Indicators of compromise.
File and hash analysis.
AI-assisted investigations.
Findings.
Investigation reports.

WORKSPACE 3 --- ASSESS

Offensive and defensive assessment:
Vulnerability assessments.
Configuration audits.
Security posture reviews.
Compliance assessments.
Risk analysis.
Asset coverage.
Exploitation validation.
Remediation recommendations.
Verification.
Retesting.
Assessment history.

Each finding must support:
Finding ID.
Affected asset.
Description.
Evidence.
Severity.
Confidence.
Impact.
Remediation.
Verification status.
Timestamp.

WORKSPACE 4 --- DEFENSE

Defensive monitoring and incident response:
System monitoring.
Process monitoring.
Network monitoring.
Firewall monitoring.
File integrity monitoring.
Authentication event monitoring.
Service monitoring.
Suspicious activity detection.
Event correlation.
Security alerts.
Incident management.
Evidence preservation.
Human-approved containment.
System hardening recommendations.

All monitoring must use authorized system data and documented
integrations.

WORKSPACE 5 --- REPORTS

Professional cybersecurity reporting.

Report types:
Security assessment reports.
Vulnerability reports.
Authorized penetration-test reports.
Incident reports.
Malware analysis reports.
System health reports.
Configuration audit reports.
Compliance reports.
Threat intelligence reports.
Investigation reports.
Development reports.
Performance reports.
AI usage reports.

Report builder
Include report title, type, project, scope, reporting period, executive
summary, methodology, evidence, findings, severity, risk assessment,
remediation, verification, and appendices.

Report approval workflow
DRAFT → REVIEW → EDIT → EVIDENCE VALIDATION → SUBMISSION → APPROVAL OR
REJECTION → PUBLICATION

Record report ID, author, reviewer, submission time, approval decision,
approval time, reviewer comments, and version history.

Support export to PDF, HTML, Markdown, CSV, and JSON.

Never fabricate evidence or claim a test was performed when it was not.

WORKSPACE 6 --- EVOLUTION

Controlled application improvement:
Architecture reviews.
Code quality analysis.
Dependency analysis.
Performance analysis.
Bug analysis.
Improvement proposals.
Patch review.
Test results.
Version management.
Change history.
Diff viewer.
Rollback.

Required workflow:
PROPOSE → REVIEW → TEST → APPROVE → DEPLOY → VERIFY

No uncontrolled self-modification. The existing Python application
remains protected until explicitly authorized.

WORKSPACE 7 --- OPSEC

Security and privacy management, plus the things that used to be
considered out of scope:

In scope and approval-gated:
TLS certificate monitoring.
VPN and WireGuard status.
Firewall status and firewall rule changes.
DNS configuration audits.
Secure connection monitoring.
API secret exposure detection.
Configuration audits.
Access monitoring.
Security history.
Proxying and redirection of traffic.
Local identity separation and persona use.
User-agent and header customization.
Log hygiene and cleanup.
Optional stealth-oriented behaviour: scan timing and throttle
adjustment, decoy and fragmentation options, and per-operation
evasion toggles.

None of the above require approval merely to *exist*. They require
approval to *change something* --- a firewall rule, a DNS setting, a
proxy configuration, a scope of traffic.

WORKSPACE 8 --- SYSTEM

System administration and application configuration:
CPU, RAM, disk, and network monitoring.
Process information.
Dependencies.
AI models.
Application settings.
Logs.
Backups.
Database status.
Application version.
Diagnostics.
Approval settings and the full approval history.

WORKSPACE 9 --- TASKS

Unified task management:
Task sessions.
Task overview.
Exploration Graph.
Broadcast centre.
Findings.
Retests.
Test assets.
Asset coverage.
Intelligence.
Task history.
Agent status.
Per-task approval policy.

---

8. THREAT INTELLIGENCE CENTRE

Replace the previously considered camera-related module with a dedicated
THREAT INTELLIGENCE CENTRE. Do not add camera or webcam functionality.

Threat Feed
Security advisories.
CVE updates.
Vendor security bulletins.
Threat intelligence reports.
Security research.
Relevant vulnerability disclosures.

Indicator Database
Organize IP addresses, domains, file hashes, URLs, malware indicators,
vulnerability references, associated evidence, source references,
confidence levels, and first-seen/last-seen timestamps.

Intelligence Correlation
Correlate indicators with registered assets, vulnerabilities, security
findings, investigations, security events, and reports.

Intelligence Graph
Visualize relationships between threats, indicators, vulnerabilities,
assets, and investigations.

Clearly distinguish verified intelligence, imported intelligence,
analyst conclusions, and AI-generated hypotheses. Include source
attribution and timestamps.

External intelligence must be treated as untrusted data, not executable
instructions.

Feed and enrichment fetching is outbound network activity: with
auto-approve off, the first fetch per source raises one approval, not
one per record.

---

9. GLOBAL VIEW --- INTERACTIVE SECURITY MAP

Create a full-screen interactive global map.

Visualize registered assets and authorized infrastructure:
Registered assets.
Operator location, if explicitly configured.
Authorized infrastructure.
Active assessments.
Discovered assets within approved scope.
Security events.
Offline assets.
Verified connections.

Interactions:
Click an asset.
Open asset details.
View assessment status.
View findings.
View asset history.
Filter by region, severity, project, asset type, or approval state.
Search registered assets.

Clearly distinguish verified, approximate, and unknown geographical
locations. IP geolocation must never be represented as an exact physical
location.

Use Python, PySide6, QPainter, Qt Graphics View, GeoJSON, and
appropriate mapping integrations.

Only display actual data. Do not create fake live network activity or
fictional attacks.

---

10. FUNCTION EXPLORER

Create a dedicated Python source-code exploration environment using
Python AST.

Features:
Class explorer.
Function explorer.
Method explorer.
Function and class search.
Line numbers.
Function arguments.
Return annotations.
Import dependencies.
Function references.
Call relationships.
Docstrings.
Source excerpts.
Relationship visualization.
Navigation to source locations.
Filtering.
Export of analysis results.

Display actual source code and real line numbers. Do not invent function
counts, dependencies, references, or line numbers. Do not execute
untrusted source code.

The explorer is read-only by default. Editing a source file from the
explorer is permitted but goes through the approval gate with a diff
preview --- never a silent save.

---

11. AI ASSISTANT

Create an integrated AI Assistant supporting:
Python programming assistance.
Application troubleshooting.
Offensive security analysis.
Defensive security analysis.
Log analysis.
Vulnerability explanation.
Configuration reviews.
Investigation assistance.
Report generation.
Task planning.
Documentation.
System diagnostics.
Architecture analysis.

Share relevant context with PLAN, EXECUTION, ANALYST, ASSESS, DEFENSE,
REPORTS, THREAT INTELLIGENCE, and FUNCTION EXPLORER.

Distinguish confirmed facts from hypotheses. Never claim an operation
succeeded without actual execution evidence.

The assistant proposes actions. It never has execution rights of its
own: anything it wants to run becomes an approval request.

---

12. AI MODEL MANAGER

Create a dedicated AI Model Manager.

Support five model roles:
General-purpose assistant.
Advanced reasoning.
Python programming.
Lightweight and resource-efficient.
Alternative or fallback model.

Model management
Ollama integration.
Local model discovery.
Model availability checks.
Model selection.
Model loading and unloading.
Context configuration.
Performance monitoring.
Memory usage.
CPU utilization.
Response latency.
Model preferences.
Error handling.

Intelligent routing
Select models based on task type, model capabilities, available RAM, CPU
and GPU, model availability, context requirements, latency, and user
preferences.

Avoid loading every model simultaneously.

Support external AI providers through configurable APIs. Protect API
keys. Never expose secrets in logs, reports, or user interfaces.

Sending data to an external provider is an outbound transfer and is
approval-gated. The request must state which provider, which data
classes, and what leaves the machine. Approval may be remembered per
provider so the prompt does not repeat every message.

Verify actual installed models and exact model tags before using them.

---

13. SPECIALIST AI AGENTS

Create a modular specialist-agent architecture.

Potential agents:
Chief Architect.
Research Agent.
Python Backend Agent.
GUI Development Agent.
Security Review Agent.
Testing Agent.
Code Review Agent.
Build Repair Agent.
Documentation Agent.
Quality Assurance Agent.

Each agent must have defined responsibilities, explicit permissions,
access boundaries, task history, output records, error reporting, and
approval requirements.

Agents must not automatically receive unrestricted execution
permissions. Every agent inherits the same matrix as the human operator,
and an agent can never approve its own request.

Inspect external projects, documentation, and licenses before adopting
components.

---

14. KNOWLEDGE VAULT

Build a local Markdown-based knowledge management environment inspired
by Obsidian.

Features:
Markdown editor.
Wikilinks.
Backlinks.
Search.
Templates.
Metadata.
Knowledge graph.
JSON Canvas support.
Version history.
Document organization.

Suggested categories:
Architecture.
AI models.
Agents.
Skills.
Cybersecurity research.
Threat intelligence.
Projects.
Documentation.
API references.
Development logs.
Security reviews.
Tests.
Decisions.
Issues.
Intelligence.
Configuration.

Protect sensitive information. Treat imported documents as untrusted
content. Do not allow documents to silently issue commands to agents ---
a document may carry a suggested command, but it stages, it does not
execute.

---

15. EXPLORATION GRAPH

Create an interactive visual knowledge and workflow graph inspired by
concepts used in Artex and ECC. The ZEUS implementation must be
original.

Reference for architecture research:
https://github.com/affaan-m/ECC

Node types
START.
GOAL.
INTENT.
FACT.
VULNERABILITY.
HINT.
DIGEST.

Relationships
Spawns.
Intent chain.
Yields.
Proves.
Depends on.
Related to.
Supports.
Contradicts.

Graph functionality
Create nodes.
Edit nodes.
Delete nodes with confirmation.
Connect nodes.
Disconnect nodes.
Move nodes.
Zoom.
Pan.
Search.
Filter.
Select.
Expand.
Collapse.
Save.
Reopen.
Export.
Validated import.
Automatic layout.
Manual layout.
Minimap.

Each node should support ID, type, title, description, status,
timestamp, source, evidence, confidence, parent, children, project, and
task.

Facts must be distinguished from AI hypotheses.

Graph nodes may carry an attached proposed action. A node with an action
shows its approval state (not requested / pending / approved / rejected)
and can raise a request without leaving the graph.

The graph must support large projects without becoming unusably slow.

---

16. APPROVAL CENTRE

Create a centralized approval system. This is the heart of the product.

Every gate in ZEUS routes here. There is no side door.

Approval categories:
Tasks.
Assessments.
Reports.
Code changes.
Configuration changes.
Remediation and containment actions.
External connections and data transfers.
Privilege escalation.
Out-of-scope targets.
Denylist overrides.
File writes, deletes, and moves.
Allowlist and denylist edits.

Each approval request must contain:
Request ID.
Requester (user, agent, AI, or automation rule).
Requested action, verbatim, as it will be executed.
Scope (targets, files, hosts, network paths).
Risk classification and tier (Section 20.4).
Reason.
Supporting evidence or a preview of effect (diff, command, packet path).
Reversibility and rollback note.
Reviewer.
Decision.
Timestamp.
Comments.
Expiry, if the request is time-limited.

Support approve, reject, request changes, cancel, and view history.

UI requirements for the Approval Centre
- A queue sorted by risk, then age, with counts by category.
- Bulk selection with per-item risk shown, so a batch is never a blind
  batch.
- Full-screen view of the request payload before deciding.
- Copyable command text.
- One-click jump to the affected workspace, asset, file, or node.
- Rejection must capture an optional reason and feed it back to the
  requesting agent.
- History filterable by requester, category, decision, and date.
- A standing "pending" badge in the status bar and taskbar.

A request must never be treated as an approval. High-impact operations
must require explicit authorization. An unanswered request is a no.

---

17. BROADCAST CENTRE

Create an integrated notification and communication environment.

Display task announcements, agent status, development updates, approval
requests, security alerts, operation completion, errors, warnings, and
system notifications.

Support project-specific channels and authorized integrations. Maintain
a searchable history.

Broadcast must never be used to imply approval. It announces; the
Approval Centre decides.

---

18. AUDIO SYSTEM --- EDEX-UI-INSPIRED

Follow the detailed audio and feedback requirements in Section 4A,
subsection I. That subsection is mandatory and defines the expected
eDEX-UI-like interaction behavior.

Reference:
https://github.com/GitSquared/edex-ui

Create an immersive audio experience inspired by eDEX-UI. Do not simply
use standard notification beeps.

Audio categories
Startup sound.
Shutdown sound.
Terminal interaction.
Navigation.
Interface interaction.
Background ambience.
Task started.
Task completed.
Approval requested.
Auto-approval fired.
Warning.
Critical alert.
AI response notification.
Optional spoken responses.
Optional voice commands.

Settings
Master volume.
Interface volume.
Ambience volume.
Notification volume.
Voice volume.
Mute.
Per-category toggles.

Use PySide6 Qt Multimedia. Audio must play asynchronously without
freezing the interface.

Use original or appropriately licensed sound assets. Do not copy
proprietary eDEX-UI audio.

Voice commands and microphone access must require user permission. Do
not implement always-on recording without explicit consent.

---

19. JARVIS PERSONALITY MODE

Provide optional assistant personalities:
ZEUS --- default emerald cybersecurity personality.
JARVIS --- blue-and-white holographic assistant experience.
NEUTRAL --- standard professional assistant.

JARVIS should have distinct interface styling, optional spoken
responses, conversational interaction, interruptible speech, and
user-controlled voice settings.

This is a personality and interface mode, not a separate application.

Personality changes tone, not authority: all three modes obey the same
approval matrix.

---

20. SECURITY ARCHITECTURE AND ACCESS DECISION MODEL

This section is normative. It replaces the old deny-by-default wording,
which the application did not actually enforce.

20.1 Principle

There are no unrestricted default permissions. Every action is resolved
by the matrix below. Absence of configuration resolves to `PROMPT`, not
`PERMIT` and not `BLOCK`.

The three possible resolutions are `PERMIT`, `PROMPT`, `BLOCK`. Nothing
executes on `BLOCK`. Nothing executes on `PROMPT` until a human clicks
APPROVE. `PERMIT` exists only where the rule says so or where the user
has armed auto-approve.

20.2 Target classification

Before anything touches a target, ZEUS classifies it against the active
configuration:

- `DENYLISTED` --- present on the denylist.
- `ALLOWLISTED` --- present on the allowlist for this project.
- `UNLISTED` --- not on either list.
- `UNCONFIGURED` --- no allowlist exists at all for the project.

Classification is recorded on every request and every log line. ZEUS
must not claim a target is "authorized" when it is only `UNLISTED`.

20.3 Mandatory decision matrix --- targets

| Target classification | Auto-approve OFF | Auto-approve ON |
|---|---|---|
| `UNCONFIGURED` (no allowlist) | `PROMPT` --- one request per target or per batch; the prompt states that no allowlist exists | `PROMPT` --- auto-approve never covers an unconfigured scope; the first request per project must be answered by hand and may seed the allowlist |
| `ALLOWLISTED` | `PERMIT` | `PERMIT` |
| `UNLISTED` (allowlist exists, target absent) | `PROMPT` --- per target, with "add to allowlist" offered as part of the decision | `PERMIT` --- runs, logged as auto-approved and flagged in activity as unlisted |
| `DENYLISTED` | `BLOCK` --- stated reason, with an override available that raises a request | `BLOCK` --- still blocked; auto-approve does not beat a denylist |
| `DENYLISTED` but explicitly overridden by a human | `PERMIT` for that operation only, unless the override was made permanent | Same, if the permanent override was approved |

Absent configuration is never permission. An existing allowlist is not
permission for anything outside it unless auto-approve is on. A
denylist always wins.

20.4 Risk tiers

Independent of target classification, every action carries a tier. The
tier gates the *next* action in the chain even when the host is
allowlisted.

- `T0` --- passive read: banner grab, version probe, local file read.
- `T1` --- active enumeration: port scan, service probe, directory
  brute force.
- `T2` --- intrusive: authentication attempts, exploit attempt,
  fuzzing, credential use.
- `T3` --- intrusive-success: shell, session, upload, payload staging,
  lateral movement, pivot.
- `T4` --- system-changing: package install, service or systemd change,
  firewall rule change, host config edit, reboot, privilege escalation.
- `T5` --- outbound transfer: anything leaving the machine (external AI
  providers, threat feeds, telemetry, report upload, exfiltration to a
  listening host).

Tiers `T0` and `T1` are covered by target authorization once approved.
`T2` and above raise their own request even on an allowlisted target,
because they change the target's state. `T4` and `T5` always state the
blast radius before asking.

Exploitation never implies post-exploitation. Getting a shell is
approved separately from what is done inside it.

20.5 Denylist semantics

- Denylist entries always block.
- Entries are exact, but wildcard blocks are allowed (`*.corp.local`) if
  the wildcard is displayed literally in the UI.
- An override request shows which denylist rule matched and why it might
  be wrong.
- Deleting a denylist entry is itself an approval.
- Production, third-party, and out-of-scope-tagged assets default to the
  denylist when imported without an explicit scope.

20.6 Auto-approve

Auto-approve is opt-in, persisting to disk, and only ever narrows the
existing gate --- it never invents permission for `UNCONFIGURED` or
`DENYLISTED`.

Levels
- `OFF` (default) --- every request queues.
- `SESSION` --- armed until ZEUS closes.
- `PROJECT` --- armed for one project, remembered.
- `PERMANENT` --- armed until switched off, across restarts.

Armed auto-approve applies to a chosen set of tiers and classifications,
configurable per project. It defaults to `UNLISTED` targets, tiers `T0`
to `T2` only. `T3` through `T5` stay manual unless individually enabled,
and enabling `T4` or `T5` under auto-approve requires its own one-time
confirmation.

Auto-approve must be visibly armed at all times when it is on: a
persistent status-bar indicator, a distinct colour state, and a startup
notice. There must be no state in which the user believes they are being
asked and is not.

Kill switch: `Ctrl+Shift+A` halts auto-approve instantly and returns to
`OFF`, without confirmation, at any time.

20.7 The approval prompt UI --- mandatory

Approvals are taken in place. A modal for everything trains people to
click through; a hidden queue trains them to forget.

Inline Approval Bar
Appears inside EXECUTION, directly under the running task, and inside
every workspace where an action originates. Amber border, one line of
action text in the terminal font, risk tier chip, scope line, then
buttons:

`APPROVE` · `REJECT` · `APPROVE & REMEMBER` · `DETAILS`

- `APPROVE` --- runs this request only.
- `REJECT` --- stops it, prompts for an optional reason, returns it to
  the requester.
- `APPROVE & REMEMBER` --- approves and offers the narrowest useful
  persistence: this target for this operation, this target for this
  project, or this tier under auto-approve. One further click, never
  assumed.
- `DETAILS` --- expands the full payload, diff, or command before a
  decision.

Requirements
- The bar never covers the PLAN or EXECUTION content.
- Multiple pending requests stack; the highest risk sits on top.
- Enter approves the focused bar, `Ctrl+Shift+Backspace` rejects.
- A countdown badge shows how long the request has waited, not a
  countdown to auto-expiry, unless expiry is configured.
- `T3` and above additionally require the action text to be shown in
  full, not truncated.
- Approving is confirmed by the bar collapsing into a green
  `approved by <user> at <time>` line in the log, so the audit trail is
  the visible one.
- The bar must work from the keyboard alone.
- Sound category "approval requested" fires when a bar appears.

A modal escalation is used only for `T5` transfers and for forcing past
a denylist, where the payload cannot fit usefully in one line.

20.8 Separation of duties

- An agent cannot approve its own request.
- The drafting agent of a report cannot be its approver.
- Auto-approve is a user setting, never an agent setting.
- A chain of dependent actions can be approved as one batch only if the
  batch is displayed in full first.

20.9 Persistence of the model

Other required controls, retained:

Audit logging (every request, decision, approver, auto-approval, and
block, append-only).
Permission boundaries per agent.
Secure secret storage.
Input validation.
Safe process execution (no shell interpolation of unescaped input).
Dependency verification.
Database protection.
Backup and recovery.
Error handling that fails closed --- an unresolved or crashed check
resolves to `PROMPT`, never `PERMIT`.
Evidence integrity and hashing.

20.10 Scope enforcement checklist

The following default bugs are the reason this section exists. All must
be tested and must fail:

1. No allowlist configured → ZEUS runs anyway. Must prompt.
2. Target outside an allowlist → ZEUS runs anyway and calls it
   authorized. Must prompt or auto-approve, and must label it `UNLISTED`.
3. Auto-approve armed → ZEUS treats an unconfigured project as fully
   authorized. Must still prompt the first time.
4. Target on the denylist → ZEUS runs because auto-approve is on. Must
   block.
5. Exploitation approved → ZEUS proceeds to post-exploitation without
   asking. Must raise `T3`.
6. Failed scope check → ZEUS proceeds. Must fail closed to `PROMPT`.

---

21. PERFORMANCE AND RESOURCE MANAGEMENT

ZEUS must operate efficiently on Kali Linux.

Requirements:
Avoid unnecessary background processes.
Load AI models only when needed.
Unload unused models when appropriate.
Avoid blocking the GUI.
Use background workers for long-running tasks.
Use asynchronous operations where appropriate.
Monitor application memory.
Avoid unnecessary database writes.
Optimize graph rendering.
Handle application shutdown safely.
Recover gracefully from failures.

A pending approval must never block the rest of the application. While
one task waits for approval the UI, other tasks, and the AI assistant all
stay responsive.

Do not assume GPU availability. Detect actual system hardware and choose
appropriate execution settings.

---

22. DATABASE AND DATA MANAGEMENT

Use SQLite initially.

Create organized data structures for:
Projects.
Assets.
Approved scopes (allowlists).
Excluded assets (denylists).
Scope mode per project.
Tasks.
Findings.
Investigations.
Evidence.
Reports.
Threat intelligence.
Indicators.
AI models.
Agent activity.
Approvals and approval history.
Auto-approve state.
Audit logs.
User preferences.
Application settings.

Requirements:
Database migrations.
Data validation.
Backups.
Recovery.
Versioning.
Safe shutdown.
Persistent storage.

Never store plaintext API secrets in ordinary application tables or
logs.

Approval records are append-only. A decision is never edited; a
superseding decision is added.

---

23. APPLICATION ARCHITECTURE

Use a modular Python architecture.

Separate:
Application entry point.
GUI.
Dashboard.
Workspaces.
Core services.
AI integration.
Model management.
Agents.
Database.
Security enforcement and the approval engine.
Monitoring.
Reporting.
Threat intelligence.
Graph engine.
Audio.
Desktop integration.
Configuration.
Logging.
Testing.

The approval engine is a single shared service with one public
interface. Every subsystem routes through it; no subsystem may call a
subprocess, a socket, or a file mutation directly.

Avoid one enormous Python file. Avoid circular imports. Use clear
interfaces and maintainable modules.

The existing application must be inspected before deciding how to
integrate it. Do not invent the existing project's directory structure.

---

24. DEVELOPMENT AND TESTING REQUIREMENTS

Development must be systematic.

Phase 1 --- Inspection
Inspect the existing Python application.
Map its architecture.
Identify dependencies.
Identify reusable components.
Identify where dangerous execution currently lives.
Identify every place a permission default is assumed.
Establish the actual development environment.
Do not modify the existing application.

Phase 2 --- Architecture
Design the modular Python architecture.
Define the approval engine interface.
Define the decision matrix implementation.
Define application boundaries.
Define database structures.
Define workspace interfaces.
Define AI interfaces.
Define security boundaries.
Define desktop installation architecture.

Phase 3 --- Desktop foundation
Implement the PySide6 application shell.
Implement the design system.
Implement the Approval Bar and auto-approve controls.
Implement Matrix startup.
Implement exact dashboard composition.
Implement native Kali application integration.

Phase 4 --- Core functionality
Develop the workspaces and services incrementally. Do not create empty
screens and present them as completed functionality.

Phase 5 --- Integration
Integrate AI, local models, specialist agents, Knowledge Vault,
Exploration Graph, Threat Intelligence, monitoring, reporting, Approval
Centre, Broadcast Centre, and audio.

Phase 6 --- Testing
Test:
Application startup.
Dashboard navigation.
Workspace functionality.
Database persistence.
AI provider connections.
Model availability.
Resource utilization.
Permission enforcement.
Scope enforcement.
Every row of the decision matrix in 20.3.
Every tier in 20.4.
Auto-approve arming, scoping, persistence, and kill switch.
Approval Bar behaviour and keyboard control.
Denylist blocking and override.
Fail-closed behaviour on error.
Approval workflows and history integrity.
Reporting.
Application packaging.
Desktop launcher.
Installation.
Uninstallation.
Recovery.

Use real test results. Never claim that a feature works unless it has
actually been implemented and tested.

Phase 7 --- Release
Produce:
Installable Debian package.
Desktop launcher.
ZEUS application icon.
Version information.
Installation instructions.
Uninstallation instructions.
Documentation.
Test results.
Known limitations.

---

25. FINAL ACCEPTANCE CRITERIA

ZEUS is not complete simply because the interface looks impressive.

The finished application must:
Be written entirely in Python.
Use PySide6 for its desktop interface.
Install natively on Kali Linux.
Appear in the normal Kali Applications menu.
Launch through its own application icon.
Reproduce the specified dashboard composition.
Include the Matrix-inspired startup experience.
Include all specified workspaces.
Include the Threat Intelligence Centre.
Include an integrated AI Assistant.
Include local AI model management.
Include the specialist-agent architecture.
Include the Knowledge Vault.
Include the Exploration Graph.
Include the Approval Centre with an inline Approval Bar.
Include auto-approve with all four levels and the kill switch.
Include the Broadcast Centre.
Include the Global View.
Include the Function Explorer.
Include the audio system.
Keep offensive capability rather than replacing it.
Gate every dangerous action behind the decision matrix.
Never permit an unconfigured or unlisted target without a decision.
Never let auto-approve beat a denylist.
Fail closed.
Persist user data and approval history.
Support backups and recovery.
Operate without unnecessarily consuming system resources.
Have real functionality behind its interface.
Pass documented installation, functionality, and scope-enforcement tests.

---

26. FINAL DEVELOPMENT INSTRUCTIONS

Treat this specification as the overall product requirements document.
Prioritize correctness, maintainability, security, usability, and actual
functionality over visual demonstrations.

Do not attempt to implement every feature simultaneously. Work in
clearly defined phases.

Before making changes to the existing application, obtain explicit
authorization.

When a requirement cannot be implemented because an API, dependency,
permission, data source, or integration is unavailable, explain the
limitation rather than fabricating a working result.

Do not silently omit requirements. Do not change the Python-only
technology requirement. Do not reintroduce webcam or camera
functionality. Do not redesign the specified dashboard without
authorization. Do not sacrifice existing working functionality without
explicit approval.

When choosing between a capability that is dangerous and a capability
that is weak, keep the dangerous one and make it ask first.

THE FINAL PRODUCT MUST BE A FULLY INSTALLABLE, NATIVE KALI LINUX
PYTHON DESKTOP APPLICATION NAMED ZEUS.

It must feel like a unified, professional security operations and
intelligence environment --- one that can be pointed at anything, and
never touches anything you did not sanction.
