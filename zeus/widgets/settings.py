"""Settings: every control writes a real configuration key.

The dialog never invents state: it reads ``Config``, validates typed values
through ``Config.validate`` and applies the theme immediately on save.
"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QDialogButtonBox, QDoubleSpinBox, QFormLayout,
    QHBoxLayout, QLabel, QLineEdit, QPushButton, QSlider, QSpinBox, QTabWidget,
    QVBoxLayout, QWidget,
)

from ..theme import Theme
from ..ai_client import (
    DEFAULT_BITLLM_MODEL, DEFAULT_BITLLM_URL, DEFAULT_FREEPI_MODEL,
    DEFAULT_FREEPI_URL, is_uncensored_model, provider_models,
)
from .dialogs import _Framed


def _hint(text: str, theme: Theme) -> QLabel:
    label = QLabel(text)
    label.setWordWrap(True)
    label.setStyleSheet(
        f"color: {theme.palette.muted}; font-size:"
        f" {theme.typography.micro_size}pt;")
    return label


class SettingsDialog(_Framed):
    def __init__(self, ctx, theme: Theme, parent: QWidget | None = None):
        super().__init__(theme, "Settings", parent)
        self.ctx = ctx
        self.theme_obj = theme
        self.setMinimumSize(720, 620)
        self.config = ctx.config

        self.tabs = QTabWidget(self)
        self.tabs.addTab(self._interface_tab(), "INTERFACE")
        self.tabs.addTab(self._audio_tab(), "AUDIO")
        self.tabs.addTab(self._security_tab(), "SECURITY")
        self.tabs.addTab(self._network_tab(), "NETWORK")
        self.tabs.addTab(self._ai_tab(), "ASSISTANT")
        self.tabs.addTab(self._paths_tab(), "PATHS")
        self.outer.addWidget(self.tabs, 1)

        footer = QHBoxLayout()
        self.status = _hint("", theme)
        footer.addWidget(self.status, 1)
        reset = QPushButton("REVERT")
        reset.setProperty("role", "ghost")
        save = QPushButton("SAVE & APPLY")
        save.setProperty("role", "primary")
        footer.addWidget(reset)
        footer.addWidget(save)
        self.outer.addLayout(footer)
        reset.clicked.connect(self._load)
        save.clicked.connect(self._save)

    # ---- tabs ----
    def _interface_tab(self) -> QWidget:
        page = QWidget()
        form = QFormLayout(page)
        form.setSpacing(10)
        self.theme_box = QComboBox()
        for name, label in self.ctx.theme_manager.available():
            self.theme_box.addItem(label, name)
        self.accent = QLineEdit()
        self.accent.setPlaceholderText("#41CD91")
        self.font_size = QSpinBox()
        self.font_size.setRange(8, 22)
        self.animations = QCheckBox("Enable interface animation")
        self.reduced = QCheckBox("Reduced motion (also reports OS preference)")
        self.density = QComboBox()
        self.density.addItems(["compact", "comfortable", "spacious"])
        form.addRow("Theme", self.theme_box)
        form.addRow("Accent override", self.accent)
        form.addRow("Base font size", self.font_size)
        form.addRow("Density", self.density)
        form.addRow("", self.animations)
        form.addRow("", self.reduced)
        form.addRow(_hint("Accent is validated as a hex colour; an invalid value is "
                          "reset to the palette default on save.", self.theme_obj))
        return page

    def _audio_tab(self) -> QWidget:
        page = QWidget()
        form = QFormLayout(page)
        form.setSpacing(10)
        self.muted = QCheckBox("Mute all interface sound")
        self.master = self._slider()
        self.interface_gain = self._slider()
        self.notifications = self._slider()
        form.addRow("", self.muted)
        form.addRow("Master", self.master)
        form.addRow("Interface", self.interface_gain)
        form.addRow("Notifications", self.notifications)
        form.addRow(_hint("Tones are synthesised locally into a cache; no audio "
                          "asset is downloaded.", self.theme_obj))
        return page

    def _security_tab(self) -> QWidget:
        page = QWidget()
        form = QFormLayout(page)
        form.setSpacing(10)
        self.timeout = QSpinBox()
        self.timeout.setRange(5, 3600)
        self.timeout.setSuffix(" s")
        self.dangerous = QCheckBox(
            "Allow an armed session to auto-confirm T4/T5 (requires explicit confirm)")
        self.verify_audit = QLabel("")
        form.addRow("Approval timeout", self.timeout)
        form.addRow("", self.dangerous)
        form.addRow("Audit chain", self.verify_audit)
        form.addRow(_hint("Auto-approval levels and tier arming live in the "
                          "APPROVALS workspace; this page only changes the timeout.",
                          self.theme_obj))
        return page

    def _network_tab(self) -> QWidget:
        page = QWidget()
        form = QFormLayout(page)
        form.setSpacing(10)
        self.request_timeout = QSpinBox()
        self.request_timeout.setRange(3, 180)
        self.request_timeout.setSuffix(" s")
        self.verify_tls = QCheckBox("Verify TLS certificates for assistant calls")
        self.scan_timeout = QDoubleSpinBox()
        self.scan_timeout.setRange(0.1, 5.0)
        self.scan_timeout.setSingleStep(0.05)
        self.scan_timeout.setSuffix(" s")
        form.addRow("HTTP timeout", self.request_timeout)
        form.addRow("", self.verify_tls)
        form.addRow("Connect-scan timeout", self.scan_timeout)
        form.addRow(_hint("The scan timeout is the per-port ceiling. Concurrency is "
                          "derived from measured CPU pressure at run time.",
                          self.theme_obj))
        return page

    def _ai_tab(self) -> QWidget:
        page = QWidget()
        form = QFormLayout(page)
        form.setSpacing(10)
        self.provider = QComboBox()
        self.provider.addItem("BitLLM Uncensored (default)", "bitllm")
        self.provider.addItem("FreePi", "freepi")
        self.provider.addItem("Ollama", "ollama")
        self.provider.addItem("External OpenAI-compatible", "openai")
        self.provider.addItem("Disabled", "disabled")
        self.bitllm_url = QLineEdit()
        self.bitllm_url.setPlaceholderText(DEFAULT_BITLLM_URL)
        self.bitllm_model = QComboBox()
        self.bitllm_model.setEditable(False)
        self.bitllm_model.addItems(provider_models("bitllm"))
        self.freepi_url = QLineEdit()
        self.freepi_url.setPlaceholderText(DEFAULT_FREEPI_URL)
        self.freepi_model = QComboBox()
        self.freepi_model.setEditable(False)
        self.freepi_model.addItems(provider_models("freepi"))
        self.ollama_url = QLineEdit()
        self.ollama_model = QLineEdit()
        self.external_url = QLineEdit()
        self.external_model = QLineEdit()
        self.role_general = QLineEdit()
        self.personality = QComboBox()
        self.personality.addItems(["ZEUS", "JARVIS", "NEUTRAL"])
        self.stream = QCheckBox("Stream tokens into the assistant panel")
        form.addRow("Provider", self.provider)
        form.addRow("BitLLM URL", self.bitllm_url)
        form.addRow("BitLLM model (uncensored only)", self.bitllm_model)
        form.addRow("FreePi URL", self.freepi_url)
        form.addRow("FreePi model (uncensored only)", self.freepi_model)
        form.addRow("Ollama URL", self.ollama_url)
        form.addRow("Ollama model", self.ollama_model)
        form.addRow("External base URL", self.external_url)
        form.addRow("External model", self.external_model)
        form.addRow("Default role override", self.role_general)
        form.addRow("Personality", self.personality)
        form.addRow("", self.stream)
        self.api_state = _hint("", self.theme_obj)
        form.addRow("External key", self.api_state)
        form.addRow(_hint("BitLLM is the local uncensored default and needs no key. "
                          "FreePi reads FREEPI_API_KEY; external calls are gated at T2. "
                          "The external API key lives in the encrypted secret store, "
                          "never in this file.",
                          self.theme_obj))
        return page

    def _paths_tab(self) -> QWidget:
        page = QWidget()
        form = QFormLayout(page)
        form.setSpacing(10)
        self.wordlist = QLineEdit()
        self.vault = QLineEdit()
        self.wordlists_dir = QLineEdit()
        form.addRow("Custom wordlist", self.wordlist)
        form.addRow("Obsidian vault", self.vault)
        form.addRow("Wordlists directory", self.wordlists_dir)
        form.addRow(_hint("Blank values keep the managed defaults under the ZEUS "
                          "data directory.", self.theme_obj))
        return page

    # ---- helpers ----
    def _slider(self) -> QSlider:
        slider = QSlider(Qt.Orientation.Horizontal)
        slider.setRange(0, 100)
        return slider

    def _load(self) -> None:
        get = self.config.get
        index = self.theme_box.findData(get("ui.theme", "matrix"))
        self.theme_box.setCurrentIndex(max(0, index))
        self.accent.setText(get("ui.accent", "") or "")
        self.font_size.setValue(int(get("ui.font_size", 10)))
        self.density.setCurrentText(get("ui.density", "comfortable"))
        self.animations.setChecked(bool(get("ui.animations", True)))
        self.reduced.setChecked(bool(get("app.reduced_motion", False)))
        self.muted.setChecked(bool(get("audio.muted", False)))
        self.master.setValue(round(float(get("audio.master", 0.6)) * 100))
        self.interface_gain.setValue(round(float(get("audio.interface", 0.5)) * 100))
        self.notifications.setValue(round(float(get("audio.notifications", 0.5)) * 100))
        self.timeout.setValue(int(get("security.approval_timeout_seconds", 900)))
        self.dangerous.setChecked(
            bool(get("security.dangerous_auto_confirmed", False)))
        try:
            ok, length = self.ctx.db.verify_audit()
            self.verify_audit.setText(
                f"{'intact' if ok else 'BROKEN'} · {length} records")
        except Exception as exc:
            self.verify_audit.setText(str(exc))
        self.request_timeout.setValue(int(get("network.request_timeout", 20)))
        self.verify_tls.setChecked(bool(get("network.verify_tls", True)))
        self.scan_timeout.setValue(float(get("network.scan_timeout", 0.55)))
        provider_index = self.provider.findData(get("ai.provider", "bitllm"))
        self.provider.setCurrentIndex(max(0, provider_index))
        self.bitllm_url.setText(get("ai.bitllm_url", "") or "")
        bitllm_model = get("ai.bitllm_model", "") or self.bitllm_model.itemText(0)
        if not is_uncensored_model(bitllm_model):
            bitllm_model = DEFAULT_BITLLM_MODEL
        if bitllm_model and self.bitllm_model.findText(bitllm_model) < 0:
            self.bitllm_model.addItem(bitllm_model)
        self.bitllm_model.setCurrentText(bitllm_model)
        self.freepi_url.setText(get("ai.freepi_url", "") or "")
        freepi_model = get("ai.freepi_model", "") or self.freepi_model.itemText(0)
        if not is_uncensored_model(freepi_model):
            freepi_model = DEFAULT_FREEPI_MODEL
        if freepi_model and self.freepi_model.findText(freepi_model) < 0:
            self.freepi_model.addItem(freepi_model)
        self.freepi_model.setCurrentText(freepi_model)
        self.ollama_url.setText(get("ai.ollama_url", ""))
        self.ollama_model.setText(get("ai.ollama_model", ""))
        self.external_url.setText(get("ai.external_base_url", ""))
        self.external_model.setText(get("ai.external_model", ""))
        self.role_general.setText(get("ai.roles.general", ""))
        self.personality.setCurrentText(get("ai.personality", "ZEUS"))
        self.stream.setChecked(bool(get("ai.stream", True)))
        try:
            available = self.ctx.secrets.available()
            self.api_state.setText("stored in the encrypted vault" if available
                                   else "secret store unavailable")
        except Exception:
            self.api_state.setText("secret store unavailable")
        self.api_state.setStyleSheet(
            f"color: {self.theme_obj.palette.text_dim}; font-size:"
            f" {self.theme_obj.typography.micro_size}pt;")
        self.wordlist.setText(get("paths.wordlist", ""))
        self.vault.setText(get("paths.obsidian_vault", ""))
        self.wordlists_dir.setText(get("paths.wordlists_dir", ""))

    def _save(self) -> None:
        values = {
            "ui.theme": self.theme_box.currentData(),
            "ui.accent": self.accent.text().strip(),
            "ui.font_size": self.font_size.value(),
            "ui.density": self.density.currentText(),
            "ui.animations": self.animations.isChecked(),
            "app.reduced_motion": self.reduced.isChecked(),
            "audio.muted": self.muted.isChecked(),
            "audio.master": self.master.value() / 100,
            "audio.interface": self.interface_gain.value() / 100,
            "audio.notifications": self.notifications.value() / 100,
            "security.approval_timeout_seconds": self.timeout.value(),
            "security.dangerous_auto_confirmed": self.dangerous.isChecked(),
            "network.request_timeout": self.request_timeout.value(),
            "network.verify_tls": self.verify_tls.isChecked(),
            "network.scan_timeout": self.scan_timeout.value(),
            "ai.provider": self.provider.currentData() or self.provider.currentText(),
            "ai.bitllm_url": self.bitllm_url.text().strip(),
            "ai.bitllm_model": self.bitllm_model.currentText().strip(),
            "ai.freepi_url": self.freepi_url.text().strip(),
            "ai.freepi_model": self.freepi_model.currentText().strip(),
            "ai.ollama_url": self.ollama_url.text().strip(),
            "ai.ollama_model": self.ollama_model.text().strip(),
            "ai.external_base_url": self.external_url.text().strip(),
            "ai.external_model": self.external_model.text().strip(),
            "ai.roles.general": self.role_general.text().strip(),
            "ai.personality": self.personality.currentText(),
            "ai.stream": self.stream.isChecked(),
            "paths.wordlist": self.wordlist.text().strip(),
            "paths.obsidian_vault": self.vault.text().strip(),
            "paths.wordlists_dir": self.wordlists_dir.text().strip(),
        }
        self.config.update(values)
        issues = self.config.validate()
        self.config.save()
        self.ctx.db.audit("operator", "settings.saved",
                          {"keys": sorted(values), "issues": issues})
        theme = self.ctx.theme_manager.apply()
        self.ctx.theme = theme
        self.status.setText(" · ".join(issues) if issues
                            else "Saved. Interface theme re-applied.")
        self.ctx.notify("Settings saved", "warn" if issues else "ok")
        self._load()
        self.set_theme(theme)

    def set_theme(self, theme: Theme) -> None:
        self.theme_obj = theme
        self.update()
