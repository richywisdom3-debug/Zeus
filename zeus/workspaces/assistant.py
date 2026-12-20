"""AI ASSISTANT: the landing screen. A full-window conversation surface.

This is the first screen the operator sees. It talks to the same assistant code
the OPS dashboard uses, so every guarantee still holds: it sees only recorded
operational context, never invents facts, and an external model transfer still
waits for an approval decision before any prompt leaves the host.

The assistant cannot execute anything by itself. Its only outputs are text and
a recorded suggestion; actions still run through the approved controller.
"""
from __future__ import annotations

import re
import threading
from urllib.parse import urlsplit

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox, QFrame, QHBoxLayout, QLabel, QPushButton, QSizePolicy,
    QVBoxLayout, QWidget,
)

from ..ai_client import is_uncensored_model
from ..theme import SPACE, Theme
from ..widgets.panel import Panel
from ..widgets.terminal import EditorView, LogView

INTRO = (
    "ZEUS assistant online. Tell me what to do in plain language: I will turn it "
    "into a concrete proposal, and nothing runs until you click approve. I can "
    "read the recorded plan, findings and command output for this engagement, "
    "and I cannot invent facts or bypass the approval gate."
)

EXAMPLES = [
    "plan a scan of 10.0.0.0/24",
    "summarise recorded findings by severity",
    "what does the recorded plan do first?",
]

PROPOSAL_MODES = [
    ("plan only", "plan", "plan a scan of"),
    ("run", "run", "run a scan of"),
]

# key keywords that mean "act on this target", and which mode they imply.
PLAN_WORDS = ("plan", "dry run", "dry-run", "recon", "scout", "propose", "search",
              "enumerate", "scan")
RUN_WORDS = ("run", "execute", "launch", "start", "attack", "go", "fire", "do it")

STOP_WORDS = ("stop", "halt", "abort", "cancel", "kill")

# Mission-driving messages: "start hackerone", "continue", "find vulnerabilities"
# etc. Classification lives in zeus.mission so the assistant and the API agree.
from .. import mission as _mission_module  # noqa: E402
from ..mission import DEFAULT_MISSION_GOAL  # noqa: E402

# Words that mean the operator is talking to a specialised agent.
_AGENT_WORDS = frozenset({
    "agent", "agents", "recon", "reconnaissance", "scout", "vuln", "cve",
    "exploit", "crypto", "cryptography", "code", "explorer", "forensics",
    "cloud", "network", "web", "malware", "osint", "intel", "report",
})


def _extract_target(text: str) -> str:
    """Pull the first address/host token out of a sentence.

    Accepts bare hosts, IPs, ``host:port`` and full URLs (``https://h:8443/x``),
    because that is what people type. Words that only look numeric are skipped.
    """
    for token in text.replace(",", " ").split():
        cleaned = token.strip(" \t\n'\"()[]<>")
        if not cleaned or cleaned.lower() in ("the", "a", "an", "of", "on", "at"):
            continue
        lowered = cleaned.lower()
        if lowered.startswith(("http://", "https://")):
            host = urlsplit(cleaned).netloc or ""
            return host or cleaned
        if "." in cleaned or ":" in cleaned or lowered == "localhost":
            if any(ch.isalnum() for ch in cleaned) and not cleaned.endswith("."):
                return cleaned
    return ""


def _host_of(target: str) -> str:
    """Host part of a target, without scheme, path or port."""
    value = (target or "").strip()
    if not value:
        return ""
    if "://" in value:
        host = urlsplit(value).hostname or ""
    else:
        host = value.split("/", 1)[0]
        if host.count(":") == 1:
            host = host.split(":", 1)[0]
    return host.strip().strip(".").lower()


from ..mission import extract_hosts as _mission_hosts  # noqa: E402


def hosts_named(text: str) -> bool:
    """True when the operator actually named a host in this message."""
    try:
        return bool(_mission_hosts(text or ""))
    except Exception:
        return False

_LOCAL_WORDS = frozenset({"open", "start", "launch", "run"})
_TYPE_WORDS = frozenset({"type", "type:", "write", "paste", "enter", "send", "put"})


def _local_app(text: str) -> str:
    """An allowlisted desktop app named after a local verb, e.g. ``open vlc``.

    Local app launches reach no network target, so they must never be dressed up
    as a scoped campaign - that is what used to turn "open vlc" into a request
    for a host.
    """
    from ..launcher import ALIASES, APPS
    words = [w.strip(" ,.!?") for w in (text or "").lower().split()]
    if not words or words[0] not in _LOCAL_WORDS:
        return ""
    for word in words[1:]:
        if word in APPS or word in ALIASES:
            return word
    return ""


#: Verbs that introduce the text to type for a window.
_TYPING_VERBS = ("type", "write", "paste", "enter", "send", "put")


def _typing_plan(text: str) -> dict | None:
    """Work out "type X into WINDOW" / "open APP and type X" from one sentence.

    Returns ``{"app": ..., "window": ..., "text": ...}`` when the message is a
    typing instruction, else ``None``. The text is taken **verbatim** from the
    operator's message (quoted if quoted), and the destination is either an app
    to open first or a window to target. No destination means no plan: ZEUS never
    types into whatever happens to be focused.
    """
    raw = str(text or "").strip()
    if not raw:
        return None
    # "open notepad and type X": the destination is the program to start first.
    and_match = re.match(
        r"^(?:open|start|launch)\s+(?P<app>.+?)\s+(?:and|then)\s+(?:type|write|paste)"
        r"\s*:?\s*(?P<text>.+)$", raw, flags=re.IGNORECASE | re.DOTALL)
    if and_match:
        return {"app": and_match.group("app").strip().strip('"\''),
                "window": "", "text": and_match.group("text").strip()}
    lowered = raw.lower()
    verb = ""
    for candidate in _TYPING_VERBS:
        for prefix in (f"{candidate} ", f"{candidate}: "):
            if lowered.startswith(prefix):
                verb = candidate
                break
        if verb:
            break
    if not verb:
        return None
    body = raw[len(verb):].lstrip(": ").strip()
    if not body:
        return None
    plan = {"app": "", "window": "", "text": body}
    # "type X into notepad" / "type X in the notepad window". rpartition takes
    # the LAST " into ", so text that itself says "into" survives intact.
    match = re.search(r"\s+(?:into|in|to)\s+(?:the\s+)?(.+)$", body, flags=re.IGNORECASE)
    if match:
        plan["text"] = body[: match.start()].strip()
        plan["window"] = match.group(1).strip()
    # "open notepad and type X"
    # "open notepad and type X" is handled above, before the verb is required.
    window = plan["window"].strip().strip('" \'')
    if window.lower().startswith("the "):
        window = window[4:]
    if window.lower().endswith(" window"):
        window = window[: -len(" window")]
    plan["window"] = window.strip()
    if not plan["window"]:
        return None
    return plan


#: Separators between steps of a desktop combo. " and " only splits when the
#: next word is an action verb, so "type rock and roll" stays one text step.
_COMBO_SPLIT = re.compile(
    r"\s*(?:;|\n|\r\n)\s*|\s+then\s+|,\s*(?=(?:open|launch|start|"
    r"type|write|paste|press|hit|click|hotkey|wait|sleep|screenshot|focus|"
    r"go\s+to|navigate|visit|list\s+windows|switch\s+to|close|minimize|"
    r"maximize|minimise|maximise)\b)|"
    r"\s+and\s+(?=(?:open|launch|start|type|write|paste|press|hit|click|"
    r"hotkey|wait|sleep|screenshot|focus|go\s+to|navigate|visit|list\s+windows|"
    r"switch\s+to|close|minimize|maximize|minimise|maximise)\b)",
    re.IGNORECASE)
_DESKTOP_VERBS = ("open", "launch", "start", "type", "write", "paste", "press",
                  "hit", "click", "hotkey", "wait", "sleep", "screenshot",
                  "focus", "go to", "navigate", "visit", "list windows",
                  "switch to", "close", "minimize", "maximize")


def _combo_navigate_steps(url: str) -> list[dict] | None:
    url = (url or "").strip().strip('"\'')
    if not url or " " in url:
        return None
    # Focus the browser address bar, type the URL, then Enter.
    return [{"action": "hotkey", "keys": ["ctrl", "l"], "title": ""},
            {"action": "text", "text": url, "title": ""},
            {"action": "key", "name": "enter", "title": ""}]


def _parse_combo_action(segment: str) -> list[dict] | None:
    """Parse one step of a desktop combo into API-boundary actions.

    Returns ``None`` when the segment is not a recognised desktop instruction,
    so the caller falls back to the normal assistant flow untouched.
    """
    raw = (segment or "").strip()
    if not raw:
        return None
    low = raw.lower()
    # go to / navigate / visit URL: type it, then Enter.
    match = re.match(r"^(?:go\s+to|navigate\s+(?:to\s+)?|visit)\s+(.+)$", raw,
                     flags=re.IGNORECASE)
    if match:
        return _combo_navigate_steps(match.group(1))
    # open / launch / start: an app from the allowlist, or a URL to navigate.
    match = re.match(r"^(?:open|launch|start)\s+(.+)$", raw, flags=re.IGNORECASE)
    if match:
        rest = match.group(1).strip().strip('"\'')
        if rest.startswith(("http://", "https://")) or (
                " " not in rest and "." in rest and rest.count(".") >= 1
                and rest.split(".")[-1].isalpha()):
            steps = _combo_navigate_steps(rest)
            if steps:
                return steps
        app = _local_app("open " + rest)
        if app:
            return [{"action": "open", "app": app}]
        # "open editor and type X" is already covered by _typing_plan, but a
        # combo segment after another step can still say "open <app>".
        return None
    # type / write / paste / enter: text, optionally into a named window.
    match = re.match(r"^(?:type|write|paste|enter)\s*:?\s*(.+)$", raw,
                     flags=re.IGNORECASE | re.DOTALL)
    if match:
        body = match.group(1).strip()
        title = ""
        target = re.search(r"\s+(?:into|in|to)\s+(?:the\s+)?(.+)$", body,
                           flags=re.IGNORECASE)
        if target:
            text = body[: target.start()].strip()
            title = target.group(1).strip().strip('"\'')
            if title.lower().startswith("the "):
                title = title[4:]
            if title.lower().endswith(" window"):
                title = title[: -len(" window")]
        else:
            text = body
        if not text:
            return None
        return [{"action": "text", "text": text, "title": title.strip()}]
    # press / hit KEY
    match = re.match(r"^(?:press|hit)\s+(?:the\s+)?([A-Za-z0-9]+)\s+key$", raw,
                     flags=re.IGNORECASE)
    if not match:
        match = re.match(r"^(?:press|hit)\s+(?:the\s+)?([A-Za-z0-9]+)$", raw,
                         flags=re.IGNORECASE)
    if match:
        return [{"action": "key", "name": match.group(1).lower(), "title": ""}]
    # hotkey ctrl+l / ctrl + l
    match = re.match(r"^hotkey\s+(.+)$", raw, flags=re.IGNORECASE)
    if match:
        keys = [part.strip().lower() for part in match.group(1).split("+")
                if part.strip()]
        if len(keys) >= 2:
            return [{"action": "hotkey", "keys": keys, "title": ""}]
        return None
    # click [at] X Y
    match = re.match(r"^click\s+(?:at\s+)?(-?\d+)\s+(-?\d+)$", raw,
                     flags=re.IGNORECASE)
    if match:
        return [{"action": "mouse_click", "x": int(match.group(1)),
                 "y": int(match.group(2)), "title": ""}]
    # wait N / sleep N
    match = re.match(r"^(?:wait|sleep)\s+(\d+(?:\.\d+)?)\s*(?:s|sec|seconds?)?$",
                     raw, flags=re.IGNORECASE)
    if match:
        return [{"action": "wait", "seconds": min(30.0, float(match.group(1)))}]
    # screenshot
    if re.match(r"^screenshot(?:\s+to\s+(.+))?$", raw, flags=re.IGNORECASE):
        match = re.match(r"^screenshot(?:\s+to\s+(.+))?$", raw,
                         flags=re.IGNORECASE)
        return [{"action": "screenshot", "path": (match.group(1) or "").strip()}]
    # focus WINDOW / switch to WINDOW
    match = re.match(r"^(?:focus|switch\s+to)\s+(?:the\s+)?(.+)$", raw,
                     flags=re.IGNORECASE)
    if match:
        title = match.group(1).strip().strip('"\'')
        if title.lower().endswith(" window"):
            title = title[: -len(" window")]
        return [{"action": "window_focus", "title": title}]
    # close / minimize / maximize WINDOW
    match = re.match(r"^(close|minimize|maximize|minimise|maximise)\s+(?:the\s+)?(.+)$",
                     raw, flags=re.IGNORECASE)
    if match:
        verb = {"minimise": "minimize", "maximise": "maximize"}.get(
            match.group(1).lower(), match.group(1).lower())
        title = match.group(2).strip().strip('"\'')
        if title.lower().endswith(" window"):
            title = title[: -len(" window")]
        return [{"action": f"window_{verb}", "title": title}]
    # list windows
    if re.match(r"^(?:list|show)\s+windows$", raw, flags=re.IGNORECASE):
        return [{"action": "windows"}]
    return None


def _desktop_sequence(text: str) -> list[dict] | None:
    """Parse a multi-step desktop instruction, or ``None``.

    A combo is two or more recognised actions joined by "then", "and", ";" or
    a newline: "open browser and go to example.com then screenshot". Each
    action runs through its own API capability, so every action that touches
    the machine still appears as its own human approval.
    """
    raw = (text or "").strip()
    if not raw:
        return None
    first = raw.split(None, 1)[0].lower() if raw.split() else ""
    if first not in {"open", "launch", "start", "type", "write", "paste",
                     "press", "hit", "click", "hotkey", "wait", "sleep",
                     "screenshot", "focus", "go", "navigate", "visit", "list",
                     "show", "switch", "close", "minimize", "maximize",
                     "minimise", "maximise"}:
        return None
    parts = [part.strip() for part in _COMBO_SPLIT.split(raw) if part.strip()]
    if len(parts) < 2:
        return None
    steps: list[dict] = []
    for part in parts:
        parsed = _parse_combo_action(part)
        if not parsed:
            return None
        for step in parsed:
            # "go to X ... then press enter": the navigation already sends
            # Enter, so a directly repeated Enter is collapsed into one.
            if (step.get("action") == "key" and step.get("name") == "enter"
                    and steps and steps[-1].get("action") == "key"
                    and steps[-1].get("name") == "enter"):
                continue
            steps.append(step)
    return steps


class AssistantWorkspace(QWidget):
    """Conversation-first landing view with propose-and-approve control."""

    key = "chat"
    label = "AI ASSISTANT"
    stream_token = Signal(int, str)

    def __init__(self, ctx, parent: QWidget | None = None):
        super().__init__(parent)
        self.ctx = ctx
        self.theme: Theme = ctx.theme
        self._cancel: threading.Event | None = None
        self._busy = False
        self._proposal: dict | None = None
        self._hint_before = ""
        self._request_seq = 0
        self._streaming = False
        self.build()
        self._seed()

    # ------------------------------------------------------------------ layout
    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["lg"], SPACE["md"], SPACE["lg"], SPACE["md"])
        root.setSpacing(SPACE["md"])

        # --- title row ---
        head = QHBoxLayout()
        head.setSpacing(SPACE["sm"])
        title = QLabel("AI ASSISTANT")
        title.setObjectName("PageTitle")
        title.setFont(self.theme.typography.font("title", bold=True, spacing=1.6))
        title.setStyleSheet(
            f"color: {self.theme.palette.primary_bright}; letter-spacing: 2px;")
        subtitle = QLabel("GROUNDED IN RECORDED CONTEXT · PROPOSES, NEVER EXECUTES")
        subtitle.setFont(self.theme.typography.font("micro", bold=True, spacing=1.2))
        subtitle.setStyleSheet(f"color: {self.theme.palette.muted};")

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title_col.addWidget(title)
        title_col.addWidget(subtitle)
        head.addLayout(title_col, 1)

        self.model_box = QComboBox()
        self.model_box.setEditable(False)
        self.model_box.setMinimumWidth(280)
        self.model_box.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.model_box.setMinimumContentsLength(18)
        self.model_box.setSizePolicy(QSizePolicy.Policy.Expanding,
                                     QSizePolicy.Policy.Fixed)
        self._refresh_models()
        self.refresh_button = QPushButton("LIST MODELS")
        self.refresh_button.setProperty("role", "ghost")
        head.addWidget(self.model_box, 0, Qt.AlignmentFlag.AlignVCenter)
        head.addWidget(self.refresh_button, 0, Qt.AlignmentFlag.AlignVCenter)
        root.addLayout(head)

        # --- conversation ---
        conversation = Panel("Conversation", self.theme, caption="recorded on this host")
        self.view = LogView(self.theme, max_blocks=6000, read_only=True,
                            timestamp=False, wrap=True)
        self.view.setViewportMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        conversation.add(self.view, 1)
        root.addWidget(conversation, 1)

        # --- suggestions ---
        chips = QHBoxLayout()
        chips.setSpacing(SPACE["xs"])
        for prompt in EXAMPLES:
            chip = QPushButton(prompt)
            chip.setProperty("role", "ghost")
            chip.setToolTip("Insert this question")
            chip.clicked.connect(lambda _=False, text=prompt: self._insert(text))
            chips.addWidget(chip)
        chips.addStretch(1)
        root.addLayout(chips)

        # --- composer ---
        composer = QFrame()
        composer.setObjectName("Composer")
        box = QVBoxLayout(composer)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(SPACE["xs"])

        self.input = EditorView(self.theme, placeholder="Ask ZEUS AI…  (Ctrl+Enter sends)")
        self.input.setFixedHeight(96)
        box.addWidget(self.input)

        actions = QHBoxLayout()
        actions.setSpacing(SPACE["xs"])
        self.hint = QLabel("Ctrl+Enter sends · Esc returns to this screen")
        self.hint.setFont(self.theme.typography.font("micro"))
        self.hint.setStyleSheet(f"color: {self.theme.palette.muted};")
        self.stop_button = QPushButton("STOP")
        self.stop_button.setProperty("role", "ghost")
        self.stop_button.setEnabled(False)
        self.clear_button = QPushButton("CLEAR")
        self.clear_button.setProperty("role", "ghost")
        self.send_button = QPushButton("SEND")
        self.send_button.setProperty("role", "primary")
        actions.addWidget(self.hint, 1)
        actions.addWidget(self.stop_button)
        actions.addWidget(self.clear_button)
        actions.addWidget(self.send_button)
        box.addLayout(actions)
        root.addWidget(composer)

        # --- wiring ---
        self.send_button.clicked.connect(self.send)
        self.clear_button.clicked.connect(self.view.clear_log)
        self.stop_button.clicked.connect(self._on_stop_clicked)
        self.refresh_button.clicked.connect(self._refresh_models)
        self.stream_token.connect(self._on_stream_token)
        self.input.submitted.connect(self.send)
        self.ctx.theme_changed.connect(self.set_theme)

    def _on_stop_clicked(self) -> None:
        """STOP/REJECT is one button: it decides a pending proposal, else halts."""
        if getattr(self, "_proposal", None) is not None:
            self._decide(False)
        else:
            self._stop()

    # ------------------------------------------------------------------ helpers
    def _seed(self) -> None:
        self.view.append_line("ZEUS AI", "accent", timestamp=False)
        self.view.append_line(INTRO, "text", timestamp=False)
        describe = self._describe_context()
        if describe:
            self.view.append_line("", "dim", timestamp=False)
            self.view.append_line(describe, "dim", timestamp=False)
        # Resume the durable mission across conversations: the operator should
        # see where research stopped without having to ask for it again.
        progress = self._mission_progress()
        if progress:
            self.view.append_line("", "dim", timestamp=False)
            self.view.append_line(progress, "text", timestamp=False)

    def _describe_context(self) -> str:
        try:
            project = self.ctx.project()
        except Exception:
            return ""
        parts = [f"engagement · {project.get('name', '—')}"]
        parts.append(f"scope mode · {project.get('scope_mode', 'allowlist')}")
        try:
            findings = self.ctx.findings(limit=200)
        except Exception:
            findings = []
        if findings:
            counts: dict[str, int] = {}
            for finding in findings:
                severity = finding.get("severity", "info")
                counts[severity] = counts.get(severity, 0) + 1
            summary = " · ".join(f"{k} {v}" for k, v in
                                 sorted(counts.items(), key=lambda kv: -kv[1]))
            parts.append(f"findings · {summary}")
        else:
            parts.append("findings · none recorded")
        try:
            pending = len(self.ctx.pending())
        except Exception:
            pending = 0
        parts.append(f"approvals · {pending} pending")
        return "CONTEXT  " + "   |   ".join(parts)

    def _insert(self, text: str) -> None:
        current = self.input.toPlainText().strip()
        self.input.setPlainText((current + "\n" if current else "") + text)
        self.input.setFocus()

    def _refresh_models(self) -> None:
        """Show the default uncensored model, then list what the node has live."""
        self._populate_models([])
        try:
            provider = self.ctx.ai.provider
        except Exception:
            return
        if provider == "disabled":
            return
        button = getattr(self, "refresh_button", None)
        if button is not None:
            button.setEnabled(False)
            button.setText("LISTING…")

        def done(models) -> None:
            if button is not None:
                button.setEnabled(True)
                button.setText("LIST MODELS")
            try:
                self._populate_models([m.name for m in models])
            except Exception:
                pass

        def failed(_message: str) -> None:
            if button is not None:
                button.setEnabled(True)
                button.setText("LIST MODELS")

        from ..widgets.tasks import run_async
        run_async(self, lambda: self.ctx.ai.list_models(timeout=6),
                  done, failed, name="zeus-chat-models")

    def _populate_models(self, live_names: list[str]) -> None:
        default_model = ""
        provider = ""
        try:
            default_model = self.ctx.ai.default_model()
            provider = self.ctx.ai.provider
        except Exception:
            pass
        current = self.model_box.currentData() or ""
        names: list[str] = []
        for name in [default_model, *live_names]:
            if name and name not in names and is_uncensored_model(name):
                names.append(name)
        self.model_box.blockSignals(True)
        self.model_box.clear()
        if not names:
            self.model_box.addItem("model — (offline fallback)", "")
        else:
            for name in names:
                self.model_box.addItem(f"{name} · {provider}".strip(" ·"), name)
            index = self.model_box.findData(current) if current else -1
            if index < 0:
                index = self.model_box.findData(default_model)
            if index >= 0:
                self.model_box.setCurrentIndex(index)
        self.model_box.blockSignals(False)

    def _selected_model(self) -> str:
        model = self.model_box.currentData() or ""
        if not model:
            try:
                model = self.ctx.ai.default_model()
            except Exception:
                model = ""
        return model or ""

    def _assistant_context(self) -> str:
        from ..ai_client import build_context
        from ..cache import key_for

        plan = ""
        execution_tail = ""
        dashboard = self.window()._workspaces.get("ops") if self.window() else None
        if dashboard is not None:
            try:
                plan = dashboard.plan_view.toPlainText()[-4000:]
                execution_tail = dashboard.exec_view.toPlainText()[-4000:]
            except Exception:
                plan, execution_tail = "", ""
        extra = ("Scope classification and approvals are enforced by ZEUS, not by you. "
                 "You can act: when the operator names a host, ZEUS proposes a campaign; "
                 "approving it records the host in the project allowlist and runs the "
                 "scoped plan, so an empty 'Allowlist' or 'Active target' line does not "
                 "mean the operator is stuck.")
        mission_text = ""
        mission = self._mission_engine()
        if mission is not None:
            try:
                mission_text = mission.progress_text()
            except Exception:
                mission_text = ""
        project = self.ctx.project()
        target = self._active_target()
        findings = self.ctx.findings(limit=20)
        try:
            budget = int(self.ctx.config.get("ai.context_budget", 12000) or 12000)
        except Exception:
            budget = 12000
        context_key = key_for(
            "assistant-context-v2", project, target, list(findings), plan,
            execution_tail, extra, mission_text, int(budget))
        assemble = lambda: build_context(
            project=project, target=target, findings=findings, plan=plan,
            execution_tail=execution_tail, model=self._selected_model(),
            extra=extra, budget=int(budget), mission_text=mission_text)
        ai = getattr(self.ctx, "ai", None)
        cached_context = getattr(ai, "cached_context", None)
        if callable(cached_context):
            try:
                return cached_context(context_key, assemble)
            except Exception:
                pass
        return assemble()

    # ------------------------------------------------------------------ mission
    def _mission_engine(self):
        """The durable mission engine, or ``None`` when this host has none."""
        engine = getattr(self.ctx, "mission", None)
        return engine

    def _mission_progress(self) -> str:
        engine = self._mission_engine()
        if engine is None:
            return ""
        try:
            engine.reconcile()
            return engine.progress_text()
        except Exception:
            return ""

    def _handle_mission_message(self, text: str) -> bool:
        """Drive the mission from a conversational message.

        Returns ``True`` when the message was handled here. The handler never
        makes a network request and never grants scope: hosts named by the
        operator are classified against the project allowlist, allowlisted
        hosts are recorded as in scope, and anything else is raised as one
        scope decision for the human in APPROVALS.
        """
        engine = self._mission_engine()
        if engine is None:
            return False
        trigger, goal = _mission_module.mission_trigger(text)
        if not trigger:
            return False
        self.view.append_line("", "dim", timestamp=False)
        if trigger == "continue":
            try:
                snap = engine.snapshot()
                if not snap.get("active"):
                    engine.start()
                elif snap.get("status") == "paused":
                    # "continue" resumes a paused mission, matching the
                    # MISSION workspace CONTINUE button.
                    engine.set_status("active")
                # Arrange itself before answering: recorded assets, findings
                # and the allowlist join the mission without being named.
                engine.arrange()
                engine.reconcile()
                progress = engine.progress_text()
                snap = engine.snapshot()
            except Exception as exc:
                self.view.append_line(
                    f"Mission unavailable: {type(exc).__name__}: {exc}", "warn",
                    timestamp=False)
                return True
            self.view.append_line("MISSION · continued", "accent", timestamp=False)
            arranged = [row for row in (snap.get("assets") or [])
                        if row.get("status") == "in_scope"]
            if arranged and not hosts_named(text):
                self.view.append_line(
                    f"Arranged {len(arranged)} recorded host(s) into scope on my "
                    f"own — no request was sent.", "dim", timestamp=False)
            self.view.append_line(progress, "text", timestamp=False)
            self._finish_mission_turn(engine)
            return True

        # trigger == "start": open or redirect the mission from the message.
        hosts = _mission_hosts(text)
        lowered = (text or "").lower()
        try:
            existing = engine.snapshot()
            if not existing.get("active"):
                programme = "HackerOne" if "hackerone" in lowered else ""
                engine.start(goal=goal or "", programme=programme,
                             platform="hackerone" if programme else "")
            elif hosts and "hackerone" not in lowered:
                # Name-only target: keep the mission (and its goal/programme).
                pass
            elif "hackerone" in lowered and (existing.get("programme") != "HackerOne"
                                             or existing.get("goal") == "HackerOne"):
                engine.start(goal=DEFAULT_MISSION_GOAL, programme="HackerOne",
                             platform="hackerone")
            elif goal and goal != "HackerOne" and goal not in (existing.get("goal") or ""):
                engine.start(goal=goal)
            if hosts:
                result = engine.propose(hosts)
            else:
                # Nothing was named: arrange every recorded host myself.
                result = engine.arrange()
            engine.reconcile()
            progress = engine.progress_text()
        except Exception as exc:
            self.view.append_line(
                f"Mission could not start: {type(exc).__name__}: {exc}", "warn",
                timestamp=False)
            return True
        self.view.append_line("MISSION · active", "accent", timestamp=False)
        if hosts:
            self.view.append_line(
                f"Classified {len(hosts)} host(s) against the project allowlist — "
                f"no request was sent.", "dim", timestamp=False)
            for row in result.get("results", []):
                self.view.append_line(
                    f"  {row['host']} · {row['status']} · {row.get('reason', '')}",
                    {"in_scope": "accent", "pending_approval": "warn",
                     "blocked": "danger"}.get(row.get("status"), "text"),
                    timestamp=False)
        self.view.append_line(progress, "text", timestamp=False)
        self._finish_mission_turn(engine)
        return True

    def _finish_mission_turn(self, engine) -> None:
        """Surface the exact next step; approvals stay the operator's call."""
        try:
            snap = engine.snapshot()
        except Exception:
            return
        pending = [a for a in snap.get("assets", [])
                   if a.get("status") == "pending_approval"]
        if pending:
            ids = {a.get("approval_id") for a in pending if a.get("approval_id")}
            self.view.append_line(
                f"APPROVALS · {len(pending)} host(s) need your scope decision "
                f"(request {', '.join(sorted(ids)) or 'pending'}). Until then no "
                f"request is sent to them.", "warn", timestamp=False)
            self.ctx.play("submit")
            return
        in_scope = [a["host"] for a in snap.get("assets", [])
                    if a.get("status") == "in_scope"]
        if in_scope:
            self.view.append_line(
                f"NEXT · say 'run <host>' to start a scoped campaign on "
                f"{in_scope[0]}, or 'search <host>' to plan it first.",
                "dim", timestamp=False)
        self.ctx.play("submit")

    # ------------------------------------------------------------------ proposals
    def _active_target(self) -> str:
        """The target the conversation is currently about."""
        remembered = getattr(self, "_last_target", "") or ""
        if remembered:
            return remembered
        try:
            return str(self.ctx.project().get("target", "") or "")
        except Exception:
            return ""

    def _ensure_scope(self, target: str) -> str:
        """Record an approved target in the project allowlist.

        The operator already answered the proposal with APPROVE for this exact
        target, so that decision is what authorises the scope entry; the change
        itself is written to the same database and shows up in the audit chain
        like any other scope edit.
        """
        host = _host_of(target)
        if not host:
            return ""
        try:
            project = self.ctx.project()
            allow = [str(item) for item in (project.get("allow", []) or [])]
            deny = [str(item) for item in (project.get("deny", []) or [])]
            if host in deny:
                return ""          # a denylisted host stays refused
            if host in {_host_of(item) or item for item in allow}:
                return ""
            allow.append(host)
            self.ctx.db.update_scope(self.ctx.project_id, allow, deny)
            return host
        except Exception:
            return ""

    def _proposal_for(self, text: str) -> dict | None:
        """Decide whether this message is an instruction to act.

        Only unambiguous instructions become proposals: a target plus a plan/run
        verb. Everything else is answered as a question, so the assistant never
        turns a harmless question into a real action.
        """
        lowered = text.lower().strip()
        if any(word in lowered.split() for word in STOP_WORDS):
            if self._controller_busy():
                return {"mode": "stop", "target": "", "verb": "stop"}
            return None
        target = _extract_target(lowered) or getattr(self, "_last_target", "")
        if not target:
            return None
        words = set(lowered.replace(",", " ").split())
        if words & set(RUN_WORDS):
            mode = "run"
        elif words & set(PLAN_WORDS):
            mode = "plan"
        else:
            return None
        return {"mode": mode, "target": target,
                "verb": "run" if mode == "run" else "plan"}

    # ------------------------------------------------------------- combos
    def _requires_window(self, step: dict) -> bool:
        if step.get("action") == "window_focus":
            return False
        return step.get("action") in ("text", "key", "hotkey", "mouse_click",
                                      "window_close", "window_minimize",
                                      "window_maximize")

    def _run_desktop_sequence(self, steps: list[dict], index: int = 0,
                              window: dict | None = None) -> None:
        """Execute a parsed desktop combo, one gated capability per step."""
        if index >= len(steps):
            self._set_busy(False)
            self.ctx.play("complete")
            return
        client = getattr(self.ctx, "api", None)
        if client is None:
            self.view.append_line("The ability boundary is unavailable; the combo "
                                  "was not run.", "warn", timestamp=False)
            self._set_busy(False)
            return
        step = steps[index]
        total = len(steps)
        action = step["action"]
        if action == "wait":
            seconds = float(step.get("seconds", 1.0))
            self.view.append_line(
                f"STEP {index + 1}/{total} · wait {seconds:g}s", "dim",
                timestamp=False)
            from PySide6.QtCore import QTimer
            QTimer.singleShot(int(seconds * 1000),
                              lambda: self._run_desktop_sequence(steps, index + 1,
                                                                 window))
            return

        calls: list[tuple[str, str, dict]] = []
        title = str(step.get("title") or (window or {}).get("title") or "")
        pid = int((window or {}).get("pid") or 0)
        if self._requires_window(step) and not title:
            self.view.append_line(
                f"STEP {index + 1}/{total} · {action} needs a target window. "
                "Open an app first, or say 'type ... into WINDOW'.", "warn",
                timestamp=False)
            self._set_busy(False)
            return
        if action == "open":
            calls.append(("desktop.system", "open_app", {"app": step["app"]}))
            label = f"open {step['app']}"
        elif action == "text":
            calls.append(("desktop.control", "text",
                          {"value": step["text"], "title": title, "pid": pid}))
            sample = str(step["text"])
            label = (f"type {sample[:40]!r}" + ("…" if len(sample) > 40 else "")
                     + f" into {title}")
        elif action == "key":
            calls.append(("desktop.control", "key",
                          {"name": step["name"], "title": title, "pid": pid}))
            label = f"press {step['name']} in {title}"
        elif action == "hotkey":
            calls.append(("desktop.control", "hotkey",
                          {"keys": step["keys"], "title": title, "pid": pid}))
            label = f"hotkey {'+'.join(step['keys'])} in {title}"
        elif action == "mouse_click":
            calls.append(("desktop.control", "mouse_click",
                          {"x": step["x"], "y": step["y"], "title": title,
                           "pid": pid}))
            label = f"click {step['x']},{step['y']} in {title}"
        elif action in ("window_focus", "window_close", "window_minimize",
                        "window_maximize"):
            method = {"window_focus": "window_focus",
                      "window_close": "window_close",
                      "window_minimize": "window_minimize",
                      "window_maximize": "window_maximize"}[action]
            calls.append(("desktop.control", method,
                          {"title": step["title"]}))
            label = f"{action.replace('window_', '')} {step['title']}"
        elif action == "windows":
            calls.append(("desktop.control", "windows", {}))
            label = "list windows"
        elif action == "screenshot":
            calls.append(("desktop.control", "screenshot",
                          {"path": step.get("path", "")}))
            label = "screenshot"
        else:
            self.view.append_line(f"Unknown desktop step: {action}", "warn",
                                  timestamp=False)
            self._set_busy(False)
            return

        self._set_busy(True)
        self.view.append_line(
            f"STEP {index + 1}/{total} · {label} · approval needed", "dim",
            timestamp=False)
        self.ctx.play("submit")

        def work() -> dict:
            value = client.call(calls[0][0], calls[0][1], **calls[0][2])
            return {"step": step, "value": value}

        def done(payload: dict) -> None:
            step_done = payload.get("step") or step
            value = payload.get("value")
            result_window = window
            if step_done.get("action") == "open" and isinstance(value, dict):
                self.view.append_line(
                    f"OPENED · {value.get('label', step_done.get('app'))} "
                    f"(pid {value.get('pid', '?')})", "accent", timestamp=False)
                if value.get("window_warning"):
                    self.view.append_line(str(value["window_warning"]), "warn",
                                          timestamp=False)
                if isinstance(value.get("window"), dict) and value["window"].get("title"):
                    result_window = value["window"]
                    self.view.append_line(
                        f"WINDOW · {result_window.get('title')}", "dim",
                        timestamp=False)
            elif step_done.get("action") == "windows" and isinstance(value, list):
                titles = [str(row.get("title", "")) for row in value
                          if row.get("title")]
                self.view.append_line(
                    "WINDOWS · " + (" · ".join(titles[:10]) if titles else "(none)"),
                    "text", timestamp=False)
            elif step_done.get("action") == "screenshot":
                path = value.get("path") if isinstance(value, dict) else ""
                self.view.append_line(f"SCREENSHOT · {path or value}", "accent",
                                      timestamp=False)
            elif step_done.get("action") in ("text", "key", "hotkey", "mouse_click"):
                self.view.append_line(
                    f"DONE · {step_done.get('action')} in "
                    f"{step_done.get('title') or (result_window or {}).get('title') or title}",
                    "accent", timestamp=False)
            self._run_desktop_sequence(steps, index + 1, result_window)

        def failed(message: str) -> None:
            self.view.append_line(f"Combo stopped at step {index + 1}/{total}: "
                                  f"{message}", "danger", timestamp=False)
            self.ctx.notify(f"desktop combo refused: {message}", "warn")
            self._set_busy(False)

        from ..widgets.tasks import run_async
        run_async(self, work, done, failed, name="zeus-chat-combo")

    def _open_app(self, app: str, *, then_type: str = "") -> None:
        """Open a program through the boundary, then (optionally) type into it."""
        client = getattr(self.ctx, "api", None)
        try:
            if client is not None:
                result = client.call("desktop.system", "open_app", app=app)
            else:
                from ..launcher import Launcher
                result = Launcher(getattr(self.ctx, "db", None),
                                  getattr(self.ctx, "project_id", "")).open(app)
        except Exception as exc:
            self.view.append_line(f"Could not open {app}: {exc}", "warn", timestamp=False)
            self._set_busy(False)
            return
        self.view.append_line(f"OPENED · {result.get('label', app)} "
                              f"(pid {result.get('pid', '?')})", "accent", timestamp=False)
        if result.get("window_warning"):
            self.view.append_line(f"{result['window_warning']}", "warn", timestamp=False)
        self.ctx.play("submit")
        window = result.get("window") or {}
        if then_type and window.get("title"):
            self.view.append_line(
                f"TYPING INTO · {window.get('title')} - approval needed", "dim",
                timestamp=False)
            self._type_into(window, then_type)
            return
        self._set_busy(False)

    def _type_into(self, window: dict, text: str) -> None:
        """Type ``text`` into an exact window, through the approval gate."""
        client = getattr(self.ctx, "api", None)
        if client is None:
            self.view.append_line("Type it by hand: the ability boundary is "
                                  "unavailable.", "warn", timestamp=False)
            self._set_busy(False)
            return
        title = str(window.get("title", ""))
        pid = int(window.get("pid") or 0)

        def work():
            return client.call("desktop.control", "text", value=text,
                               title=title, pid=pid)

        def done(value: dict):
            chars = int(value.get("chars", 0)) if isinstance(value, dict) else 0
            typed_into = value.get("window") if isinstance(value, dict) else title
            self.view.append_line(
                f"TYPED · {chars} characters into {typed_into or title}",
                "accent", timestamp=False)
            self.ctx.play("complete")
            self._set_busy(False)

        def failed(message: str):
            self.view.append_line(f"Not typed: {message}", "danger", timestamp=False)
            self.ctx.notify(f"typing refused: {message}", "warn")
            self._set_busy(False)

        from ..widgets.tasks import run_async
        self._set_busy(True)
        run_async(self, work, done, failed, name="zeus-chat-type")

    def _type_plan(self, plan: dict) -> None:
        """Act on "type X into WINDOW": the window is focused and verified first."""
        client = getattr(self.ctx, "api", None)
        window_name = str(plan.get("window") or "").strip()
        text = str(plan.get("text") or "")
        if client is None:
            self.view.append_line("The ability boundary is unavailable; nothing was "
                                  "typed.", "warn", timestamp=False)
            self._set_busy(False)
            return
        self.view.append_line(f"TYPING INTO · {window_name} - approval needed",
                              "dim", timestamp=False)

        def work():
            return client.call("desktop.control", "text", value=text,
                               title=window_name)

        def done(value: dict):
            chars = int(value.get("chars", 0)) if isinstance(value, dict) else 0
            typed_into = value.get("window") if isinstance(value, dict) else window_name
            self.view.append_line(
                f"TYPED · {chars} characters into {typed_into or window_name}",
                "accent", timestamp=False)
            self.ctx.play("complete")
            self._set_busy(False)

        def failed(message: str):
            self.view.append_line(f"Not typed: {message}", "danger", timestamp=False)
            self.ctx.notify(f"typing refused: {message}", "warn")
            self._set_busy(False)

        from ..widgets.tasks import run_async
        self._set_busy(True)
        run_async(self, work, done, failed, name="zeus-chat-type")
    def _agent_route(self, text: str) -> dict | None:
        """Ask the agent registry who owns this task (read-only, no execution).

        Routing goes through the same API boundary the rest of the app uses, so
        chat sees exactly the registry the UI and the network API see.
        """
        client = getattr(self.ctx, "api", None)
        if client is None:
            return None
        words = set((text or "").lower().replace(",", " ").split())
        if not (words & _AGENT_WORDS):
            return None
        try:
            result = client.call("agent.specialized", "route", task=text)
        except Exception:
            return None
        return result if isinstance(result, dict) else None

    def _is_action_request(self, text: str) -> bool:
        """True when the message asks ZEUS to do something, not to explain."""
        lowered = (text or "").lower().strip()
        if "?" in lowered or lowered.startswith(("how ", "what ", "why ", "when ",
                                                 "where ", "who ", "can you explain",
                                                 "explain", "tell me")):
            return False
        words = set(lowered.replace(",", " ").split())
        return bool(words & (set(RUN_WORDS) | set(PLAN_WORDS)))

    def _controller_busy(self) -> bool:
        window = self.window()
        controller = getattr(window, "controller", None)
        try:
            return bool(controller.busy()) if controller else False
        except Exception:
            return False

    def _show_proposal(self, proposal: dict) -> None:
        mode = proposal["mode"]
        target = proposal["target"]
        if mode == "stop":
            detail = "Stop the running operation and cancel pending approvals."
        else:
            detail = (f"Action · {mode.upper()}   Target · {target}\n"
                      "This goes through the scope check and the approval gate. "
                      "Nothing runs until you approve.")
        self.view.append_line("", "dim", timestamp=False)
        self.view.append_line("PROPOSED ACTION", "accent", timestamp=False)
        self.view.append_line(detail, "text", timestamp=False)
        self._attach_decider(proposal)

    def _attach_decider(self, proposal: dict) -> None:
        """Turn the composer into an approve/reject control for this proposal.

        The conversation is a read-only record, so the decision surface is the
        composer: SEND becomes APPROVE and a REJECT button appears. Both are
        restored as soon as a decision is made, so a pending proposal can never
        be left half-applied.
        """
        self._proposal = proposal
        self._hint_before = self.hint.text()
        action = proposal["mode"].upper()
        self.hint.setText(f"Pending proposal: {action} "
                          f"{proposal['target'] or 'running operation'} — "
                          "APPROVE to run, REJECT to discard")
        self.hint.setStyleSheet(f"color: {self.theme.palette.amber};")
        self.send_button.setText("APPROVE")
        self.send_button.setProperty("role", "danger")
        self.stop_button.setVisible(True)
        self.stop_button.setText("REJECT")
        self.stop_button.setEnabled(True)
        self.stop_button.setVisible(True)
        self._restyle(self.send_button)
        self._restyle(self.stop_button)

    def _clear_decider(self) -> None:
        self._proposal = None
        self.hint.setText(self._hint_before or
                          "Ctrl+Enter sends · Esc returns to this screen")
        self.hint.setStyleSheet(f"color: {self.theme.palette.muted};")
        self.send_button.setText("SEND")
        self.send_button.setProperty("role", "primary")
        self.stop_button.setText("STOP")
        self.stop_button.setVisible(False)
        self.stop_button.setEnabled(False)
        self._busy = False
        self.send_button.setEnabled(True)
        self._restyle(self.send_button)

    def _restyle(self, widget: QWidget) -> None:
        """Re-apply the property-driven stylesheet after a role change."""
        widget.style().unpolish(widget)
        widget.style().polish(widget)
        widget.update()

    def _decide(self, approved: bool) -> None:
        proposal = getattr(self, "_proposal", None)
        if proposal is None:
            return
        self._clear_decider()
        if not approved:
            self.view.append_line("REJECTED — nothing was started.", "warn",
                                  timestamp=False)
            self.ctx.play("nav")
            return
        self._execute(proposal)

    def _execute(self, proposal: dict) -> None:
        window = self.window()
        controller = getattr(window, "controller", None)
        if controller is None:
            self.view.append_line("Controller unavailable — proposal discarded.",
                                  "danger", timestamp=False)
            return
        mode = proposal["mode"]
        try:
            if mode == "stop":
                controller.stop()
                self.view.append_line("STOP issued — operation halting.", "warn",
                                      timestamp=False)
                return
            self._last_target = proposal["target"]
            added = self._ensure_scope(proposal["target"])
            if added:
                self.view.append_line(f"Scope updated · {added} allowlisted for this "
                                      f"engagement (you approved it above).", "dim",
                                      timestamp=False)
            message = controller.plan(self.ctx.project_id, proposal["target"])
            self.view.append_line(f"APPROVED · planning {proposal['target']} — "
                                  f"{message}", "accent", timestamp=False)
            self.ctx.play("submit")
            self.ctx.set_status(f"plan {proposal['target']}", "busy")
        except Exception as exc:
            self.view.append_line(f"Could not start: {type(exc).__name__}: {exc}",
                                  "danger", timestamp=False)

    # ------------------------------------------------------------------ actions
    def send(self) -> None:
        if self._busy:
            return
        if getattr(self, "_proposal", None) is not None:
            self._decide(True)          # SEND became APPROVE
            return
        text = self.input.toPlainText().strip()
        if not text:
            return
        model = self._selected_model()
        self.input.clear()
        self.view.append_line("", "dim", timestamp=False)
        self.view.append_line(f"YOU   {text}", "accent", timestamp=False)

        # A desktop combo ("open browser and go to example.com then screenshot")
        # is parsed into ordered actions; each one still goes through its own
        # gated capability and appears in APPROVALS.
        combo = _desktop_sequence(text)
        if combo:
            self._run_desktop_sequence(combo)
            return

        # "open notepad and type X" / "type X into Notepad": the destination is
        # named, so the input is aimed, never typed into whatever is focused.
        typing_plan = _typing_plan(text)
        if typing_plan is not None:
            app = _local_app("open " + typing_plan["app"]) if typing_plan["app"] else ""
            if typing_plan["app"] and not app:
                self.view.append_line(
                    f"I could not match {typing_plan['app']!r} to an installed "
                    "program, so nothing was typed. Say the program name exactly "
                    "as it appears in the Start Menu.", "warn", timestamp=False)
                self._set_busy(False)
                return
            self._set_busy(True)
            if app:
                self._open_app(app, then_type=typing_plan["text"])
            else:
                self._type_plan(typing_plan)
            return

        app = _local_app(text)
        if app:
            self._set_busy(True)
            self._open_app(app)
            return

        if self._handle_mission_message(text):
            return

        proposal = self._proposal_for(text)
        if proposal is not None:
            self._show_proposal(proposal)
            return

        if self._is_action_request(text) and not _extract_target(text):
            # Do not hand this to the model: it used to answer with a wall of
            # "Active target: none / Allowlist: none configured" instead of the
            # one thing the operator needs to supply.
            self.view.append_line(
                "Which host? Give me the address (https://host/ or host:port) and I "
                "will plan it, allowlist it and run it — no forms to fill in.",
                "warn", timestamp=False)
            self._busy = False
            self.send_button.setEnabled(True)
            return

        routed = self._agent_route(text)
        if routed:
            agent = str(routed.get("agent") or routed.get("key") or routed.get("name") or "?")
            why = str(routed.get("reason") or routed.get("matched") or routed.get("task") or "")
            self.view.append_line(f"ROUTED · {agent}" + (f" · {why}" if why else ""),
                                  "dim", timestamp=False)

        context = self._assistant_context()
        from ..ai_client import SYSTEM_PROMPT, local_response
        messages = [
            {"role": "system", "content":
                SYSTEM_PROMPT + " Answer using only the supplied operational context. "
                "If the context lacks the answer, say what is missing instead of "
                "guessing. Be concise and technical."},
            {"role": "user", "content": f"{context}\n\nQUESTION\n{text}"},
        ]

        provider = ""
        try:
            provider = self.ctx.config.get("ai.provider", "bitllm")
        except Exception:
            provider = ""

        if provider == "openai":
            self.ctx.notify("External provider transfer requires approval", "warn")
            request = self.ctx.approvals.submit(
                project_id=self.ctx.project_id, requester="operator", category="ai",
                action=f"Send operational context to external model {model}",
                target=self.ctx.config.get("ai.external_base_url", ""), tier="T2",
                reason="Prompts leave the host only with an explicit decision.",
                evidence=f"{len(context)} characters of operational context.",
                rollback="No remote state is modified by a completion request.")
            if request.status == "PENDING":
                self.view.append_line(
                    "External transfer awaits approval — open APPROVALS from the sidebar.",
                    "warn", timestamp=False)
                return
            if request.status != "APPROVED":
                self.view.append_line(
                    f"External transfer refused ({request.status.lower()}) — "
                    f"nothing was sent.", "danger", timestamp=False)
                return

        if not model:
            self.view.append_line(
                "[no model configured — answering from local context only]", "warn",
                timestamp=False)
            self.view.append_line(local_response(text, context), "text", timestamp=False)
            return

        cancel = threading.Event()
        self._cancel = cancel
        self._request_seq += 1
        request_id = self._request_seq
        try:
            stream_enabled = bool(self.ctx.config.get("ai.stream", True))
        except Exception:
            stream_enabled = True
        self._streaming = stream_enabled
        if stream_enabled:
            self.view.begin_stream()
        else:
            self.view.append_line("…", "dim", timestamp=False)
        self._set_busy(True)

        def work():
            if stream_enabled:
                return self.ctx.ai.chat(
                    messages, model, cancel=cancel,
                    on_token=lambda piece: self.stream_token.emit(
                        request_id, piece))
            return self.ctx.ai.chat(messages, model, cancel=cancel)

        def done(answer: str) -> None:
            if request_id != self._request_seq:
                return
            self._streaming = False
            self._set_busy(False)
            reply = answer.strip() or "(empty response)"
            if stream_enabled:
                self.view.finish_stream(reply, "text")
            else:
                self.view.append_line(reply, "text", timestamp=False)
            self.ctx.play("complete")

        def failed(message: str) -> None:
            if request_id != self._request_seq:
                return
            self._streaming = False
            self._set_busy(False)
            fallback = local_response(text, context)
            notice = f"[model unavailable · {message}]\n{fallback}"
            if stream_enabled:
                self.view.finish_stream(notice, "warn")
            else:
                self.view.append_line(notice, "warn", timestamp=False)

        from ..widgets.tasks import run_async
        run_async(self, work, done, failed, name="zeus-chat")

    def _on_stream_token(self, request_id: int, piece: str) -> None:
        if request_id == self._request_seq and self._streaming:
            self.view.stream_chunk(piece)

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        self.send_button.setEnabled(not busy)
        self.send_button.setText("WAITING…" if busy else "SEND")
        self.stop_button.setEnabled(busy)

    def _stop(self) -> None:
        if self._cancel is not None:
            self._cancel.set()
        self._request_seq += 1
        if self._streaming:
            self._streaming = False
            self.view.finish_stream("[request cancelled]", "warn")
        else:
            self.view.append_line("[request cancelled]", "warn", timestamp=False)
        self._set_busy(False)

    # ------------------------------------------------------------------ lifecycle
    def on_show(self) -> None:
        self.input.setFocus()

    def refresh(self) -> None:
        pass

    def set_theme(self, theme: Theme) -> None:
        self.theme = theme
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        self.view.set_theme(theme)
        self.input.set_theme(theme)
