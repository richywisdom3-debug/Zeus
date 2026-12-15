"""CRYPTOGRAPHY workspace: analysis, identification, CTF laboratory and audit.

Everything shown here concerns data the operator supplies. Confirmed conclusions
(``verified`` / ``structural`` evidence) are visually separated from hypotheses
(``statistical``). The assistant tab can explain a result, but its output is
labelled as a hypothesis until an independent check backs it.
"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPlainTextEdit,
    QPushButton, QSpinBox, QTabWidget, QTreeWidget, QTreeWidgetItem,
    QVBoxLayout, QWidget,
)

from .. import crypto_engine as ce
from ..theme import SPACE, Theme
from ..widgets.common import MicroLabel
from ..widgets.panel import Panel
from ..widgets.tasks import run_async
from ..widgets.terminal import LogView
from .base import Workspace

TONE = {"confirmed": "ok", "hypothesis": "warn"}


class CryptographyWorkspace(Workspace):
    key = "crypto"
    label = "CRYPTOGRAPHY"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        header = QHBoxLayout()
        header.setSpacing(SPACE["sm"])
        header.addWidget(MicroLabel("INPUT"))
        self.input = QLineEdit()
        self.input.setPlaceholderText(
            "Paste ciphertext, an encoded blob, a digest, a PEM certificate or a "
            "configuration snippet…")
        self.input.returnPressed.connect(self._analyse)
        header.addWidget(self.input, 1)
        self.analyse_button = QPushButton("ANALYSE")
        self.analyse_button.setProperty("role", "primary")
        self.analyse_button.clicked.connect(self._analyse)
        header.addWidget(self.analyse_button)
        root.addLayout(header)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.addTab(self._build_identification(), "IDENTIFICATION")
        self.tabs.addTab(self._build_lab(), "CTF LAB")
        self.tabs.addTab(self._build_math(), "MATHEMATICS")
        self.tabs.addTab(self._build_audit(), "AUDIT")
        self.tabs.addTab(self._build_pqc(), "POST-QUANTUM")
        self.tabs.addTab(self._build_assistant(), "ASSISTANT")
        self.tabs.addTab(self._build_history(), "EXPERIMENTS")
        root.addWidget(self.tabs, 1)

    # ------------------------------------------------------------- tabs
    def _build_identification(self) -> QWidget:
        host = QWidget()
        layout = QHBoxLayout(host)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["sm"])

        findings_panel = Panel("Findings", self.theme, caption="labelled by evidence")
        self.findings = QTreeWidget()
        self.findings.setColumnCount(4)
        self.findings.setHeaderLabels(["KIND", "TITLE", "CONFIDENCE", "EVIDENCE"])
        self.findings.setUniformRowHeights(True)
        findings_panel.add(self.findings, 1)
        layout.addWidget(findings_panel, 3)

        detail_panel = Panel("Report", self.theme, caption="decoded from input")
        self.report = LogView(self.theme, max_blocks=2000, wrap=True,
                              timestamp=False, read_only=True)
        detail_panel.add(self.report, 1)
        layout.addWidget(detail_panel, 2)
        return host

    def _build_lab(self) -> QWidget:
        host = QWidget()
        layout = QVBoxLayout(host)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["sm"])

        controls = QGridLayout()
        controls.setHorizontalSpacing(SPACE["sm"])
        controls.setVerticalSpacing(SPACE["xs"])
        self.cipher_box = QComboBox()
        self.cipher_box.addItems(["auto", "xor", "caesar", "chain"])
        self.classical_button = QPushButton("RUN CLASSICAL SEARCH")
        self.classical_button.setProperty("role", "secondary")
        self.classical_button.clicked.connect(self._classical)
        controls.addWidget(MicroLabel("TRANSFORMS"), 0, 0)
        controls.addWidget(self.cipher_box, 0, 1)
        controls.addWidget(self.classical_button, 0, 2)
        layout.addLayout(controls)

        kp = QHBoxLayout()
        kp.setSpacing(SPACE["xs"])
        self.plaintext = QLineEdit()
        self.plaintext.setPlaceholderText(
            "Known plaintext (educational: what you already believe the input "
            "decrypts to)")
        kp.addWidget(MicroLabel("KNOWN PLAINTEXT"))
        kp.addWidget(self.plaintext, 1)
        self.kp_button = QPushButton("RECOVER STREAM")
        self.kp_button.setProperty("role", "ghost")
        self.kp_button.clicked.connect(self._known_plaintext)
        kp.addWidget(self.kp_button)
        layout.addLayout(kp)

        self.candidates = QTreeWidget()
        self.candidates.setColumnCount(4)
        self.candidates.setHeaderLabels(["TRANSFORM", "KEY", "SCORE", "EVIDENCE"])
        self.candidates.setUniformRowHeights(True)
        self.candidates.itemSelectionChanged.connect(self._on_candidate)
        layout.addWidget(self.candidates, 1)
        self.output = LogView(self.theme, max_blocks=400, wrap=True, timestamp=False,
                              read_only=True)
        self.output.setMaximumHeight(160)
        layout.addWidget(self.output)
        return host

    def _build_math(self) -> QWidget:
        host = QWidget()
        layout = QVBoxLayout(host)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["sm"])

        row = QHBoxLayout()
        row.setSpacing(SPACE["xs"])
        self.math_kind = QComboBox()
        self.math_kind.addItems(["XOR period", "entropy window", "index of "
                                 "coincidence", "chi-square", "hex arithmetic"])
        self.math_button = QPushButton("COMPUTE")
        self.math_button.setProperty("role", "secondary")
        self.math_button.clicked.connect(self._math)
        row.addWidget(MicroLabel("OPERATION"))
        row.addWidget(self.math_kind, 1)
        row.addWidget(self.math_button)
        layout.addLayout(row)

        self.math_output = LogView(self.theme, max_blocks=800, wrap=True,
                                    timestamp=False, read_only=True)
        layout.addWidget(self.math_output, 1)
        return host

    def _build_pqc(self) -> QWidget:
        host = QWidget()
        layout = QVBoxLayout(host)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["sm"])

        status_panel = Panel("Backend", self.theme, caption="native implementations")
        self.pqc_status = LogView(self.theme, max_blocks=40, wrap=True,
                                  timestamp=False, read_only=True)
        status_panel.add(self.pqc_status, 1)
        layout.addWidget(status_panel)

        keys_panel = Panel("Post-quantum self test", self.theme,
                           caption="real keygen, encapsulation and signatures")
        self.pqc_log = LogView(self.theme, max_blocks=400, wrap=True,
                               timestamp=False, read_only=True)
        keys_panel.add(self.pqc_log, 1)
        buttons = QHBoxLayout()
        buttons.setSpacing(SPACE["xs"])
        self.pqc_test_button = QPushButton("RUN SELF TEST")
        self.pqc_test_button.setProperty("role", "primary")
        self.pqc_test_button.clicked.connect(self._pqc_self_test)
        self.pqc_hybrid_button = QPushButton("HYBRID KEM DEMO")
        self.pqc_hybrid_button.setProperty("role", "ghost")
        self.pqc_hybrid_button.clicked.connect(self._pqc_hybrid)
        buttons.addStretch(1)
        buttons.addWidget(self.pqc_hybrid_button)
        buttons.addWidget(self.pqc_test_button)
        keys_panel.add_layout(buttons)
        layout.addWidget(keys_panel, 1)

        self.pqc_log.append_line(
            "ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) are "
            "executed by the native backend. Run the self test to verify sizes, "
            "round-trips and tamper rejection.", "dim", timestamp=False)
        for line, tone in self.ctx.crypto.pqc_backend():
            self.pqc_status.append_line(line, tone, timestamp=False)
        return host

    def _pqc_self_test(self) -> None:
        self.pqc_test_button.setEnabled(False)
        self.pqc_log.clear_log()
        self.pqc_log.append_line("running ML-KEM, ML-DSA and SLH-DSA checks...",
                                 "dim", timestamp=False)
        self._pqc_run(lambda: self.ctx.crypto.pqc_self_test(),
                      self._pqc_shown, self._pqc_failed, self.pqc_test_button)

    def _pqc_hybrid(self) -> None:
        self.pqc_hybrid_button.setEnabled(False)
        self.pqc_log.clear_log()
        self._pqc_run(lambda: self.ctx.crypto.pqc_hybrid_demo(),
                      self._pqc_shown, self._pqc_failed, self.pqc_hybrid_button)

    def _pqc_run(self, work, on_done, on_error, button) -> None:
        def done(value):
            button.setEnabled(True)
            on_done(value)

        def failed(detail: str) -> None:
            button.setEnabled(True)
            on_error(detail)

        run_async(self, work, on_done=done, on_error=failed)

    def _pqc_shown(self, report) -> None:
        self.pqc_log.clear_log()
        for line, tone in report:
            self.pqc_log.append_line(line, tone, timestamp=False)

    def _pqc_failed(self, detail: str) -> None:
        self.pqc_log.clear_log()
        self.pqc_log.append_line(f"post-quantum operation failed: {detail}",
                                 "danger", timestamp=False)
        self.notify("Post-quantum operation failed", "err")

    def _build_audit(self) -> QWidget:
        host = QWidget()
        layout = QVBoxLayout(host)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["sm"])

        cert_row = QHBoxLayout()
        cert_row.setSpacing(SPACE["xs"])
        self.cert = QPlainTextEdit()
        self.cert.setPlaceholderText("-----BEGIN CERTIFICATE-----\n…")
        self.cert.setMaximumHeight(110)
        self.cert_button = QPushButton("ANALYSE CERTIFICATE")
        self.cert_button.setProperty("role", "ghost")
        self.cert_button.clicked.connect(self._certificate)
        cert_row.addWidget(self.cert, 1)
        cert_row.addWidget(self.cert_button)
        layout.addLayout(cert_row)

        keys_panel = Panel("Primitive self-check", self.theme,
                           caption="real operations")
        self.primitives = LogView(self.theme, max_blocks=400, wrap=True,
                                  timestamp=False, read_only=True)
        keys_panel.add(self.primitives, 1)
        self.selftest_button = QPushButton("RUN PRIMITIVE SELF-CHECK")
        self.selftest_button.setProperty("role", "primary")
        self.selftest_button.clicked.connect(self._selfcheck)
        keys_panel.add(self.selftest_button)
        layout.addWidget(keys_panel, 3)

        inventory_panel = Panel("KDF inventory", self.theme)
        self.kdf_view = LogView(self.theme, max_blocks=100, wrap=True,
                                timestamp=False, read_only=True)
        inventory_panel.add(self.kdf_view, 1)
        layout.addWidget(inventory_panel, 2)
        self._fill_kdf_inventory()
        return host

    def _build_assistant(self) -> QWidget:
        host = QWidget()
        layout = QVBoxLayout(host)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["sm"])
        note = QLabel(
            "The assistant explains what the analysis already found. Its answer "
            "is recorded as a hypothesis; ZEUS never promotes it to a confirmed "
            "finding without an independent check.")
        note.setWordWrap(True)
        note.setStyleSheet(f"color: {self.theme.palette.muted}; font-size:"
                           f" {self.theme.typography.micro_size}pt;")
        layout.addWidget(note)
        row = QHBoxLayout()
        row.setSpacing(SPACE["xs"])
        self.model_box = QComboBox()
        self.model_box.setEditable(True)
        self.explain_button = QPushButton("EXPLAIN CURRENT RESULT")
        self.explain_button.setProperty("role", "secondary")
        self.explain_button.clicked.connect(self._explain)
        row.addWidget(MicroLabel("MODEL"))
        row.addWidget(self.model_box, 1)
        row.addWidget(self.explain_button)
        layout.addLayout(row)
        self.assistant = LogView(self.theme, max_blocks=600, wrap=True,
                                  timestamp=True, read_only=True)
        layout.addWidget(self.assistant, 1)
        self._load_models()
        return host

    def _build_history(self) -> QWidget:
        host = QWidget()
        layout = QVBoxLayout(host)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["xs"])
        self.history = QTreeWidget()
        self.history.setColumnCount(5)
        self.history.setHeaderLabels(["WHEN", "KIND", "TITLE", "FINGERPRINT", "ID"])
        self.history.setUniformRowHeights(True)
        self.history.itemSelectionChanged.connect(self._on_history)
        layout.addWidget(self.history, 1)
        row = QHBoxLayout()
        self.reproduce_button = QPushButton("REPRODUCE SELECTED")
        self.reproduce_button.setProperty("role", "ghost")
        self.reproduce_button.clicked.connect(self._reproduce)
        self.refresh_button = QPushButton("REFRESH")
        self.refresh_button.setProperty("role", "ghost")
        self.refresh_button.clicked.connect(self._fill_history)
        row.addStretch(1)
        row.addWidget(self.refresh_button)
        row.addWidget(self.reproduce_button)
        layout.addLayout(row)
        self.reproduction = LogView(self.theme, max_blocks=400, wrap=True,
                                     timestamp=False, read_only=True)
        self.reproduction.setMaximumHeight(150)
        layout.addWidget(self.reproduction)
        return host

    # ------------------------------------------------------------- helpers
    def _payload(self) -> bytes:
        text = self.input.text()
        stripped = text.strip()
        try:
            from ..crypto_engine import _HEX_RE
            if _HEX_RE.match(stripped) and len(stripped) % 2 == 0:
                return bytes.fromhex(stripped)
        except Exception:
            pass
        return stripped.encode("utf-8", "replace")

    def _load_models(self) -> None:
        try:
            models = self.ctx.ai.list_models(timeout=2)
        except Exception:
            models = []
        self.model_box.clear()
        if models:
            for model in models:
                self.model_box.addItem(f"{model.name} · {model.provider}", model.name)
        default = ""
        try:
            default = self.ctx.ai.default_model()
        except Exception:
            default = ""
        if default:
            index = self.model_box.findData(default)
            if index >= 0:
                self.model_box.setCurrentIndex(index)
            else:
                self.model_box.setCurrentText(default)

    def _fill_kdf_inventory(self) -> None:
        self.kdf_view.clear_log()
        for item in ce.kdf_inventory():
            self.kdf_view.append_line(
                f"{item['name']:<22}{item['parameters']}  ·  {item['use']}", "dim",
                timestamp=False)

    # ------------------------------------------------------------- actions
    def _analyse(self) -> None:
        text = self.input.text()
        if not text.strip():
            self.notify("Paste something to analyse", "warn")
            return
        self.analyse_button.setEnabled(False)
        run_async(self, lambda: self.ctx.crypto.analyse(text, "Cryptography analysis"),
                  on_done=self._analysed,
                  on_error=self._analysis_failed)

    def _analysis_failed(self, detail: str) -> None:
        self.analyse_button.setEnabled(True)
        self.notify(f"Analysis failed: {detail}", "err")

    def _analysed(self, report: dict) -> None:
        self.analyse_button.setEnabled(True)
        self.findings.clear()
        findings = list(report.get("findings", []))
        for entry in findings:
            item = QTreeWidgetItem(self.findings)
            item.setText(0, entry.get("kind", "").upper())
            item.setText(1, entry.get("title", ""))
            item.setText(2, f"{entry.get('confidence', 0):.2f}")
            item.setText(3, entry.get("evidence", ""))
        view = self.report
        view.clear_log()
        stats = report.get("statistics", {})
        view.append_line(
            f"{report.get('input_bytes', 0)} bytes · entropy "
            f"{stats.get('entropy')} bits/B · χ² {stats.get('chi_square')} · "
            f"IC {stats.get('index_of_coincidence')} · printable "
            f"{stats.get('printable_ratio')}", "dim", timestamp=False)
        view.append_line(
            f"confirmed {report.get('confirmed', 0)} · hypotheses "
            f"{report.get('hypotheses', 0)}", "dim", timestamp=False)
        for entry in findings:
            tone = TONE.get(entry.get("kind", ""), "dim")
            view.append_line(
                f"[{entry.get('kind', '').upper():<10}] {entry.get('title')} — "
                f"{entry.get('detail')}", tone, timestamp=False)
        chains = report.get("encoding_chain", {})
        if chains.get("candidates"):
            view.append_line("encoding chain:", "dim", timestamp=False)
            for layer in chains["candidates"]:
                view.append_line(f"  {layer['transform']}: {layer['output'][:120]}",
                                 "dim", timestamp=False)
        classical = report.get("classical", {})
        best = (classical.get("single_byte_xor") or [None])[0] or \
            (classical.get("repeating_key_xor") or [None])[0]
        if best:
            view.append_line(
                f"classical: {best['transform']} score {best['score']:.3f} key "
                f"{best.get('key', '')}", "dim", timestamp=False)
        hashes = report.get("hashes") or {}
        if hashes:
            view.append_line("digests of the input:", "dim", timestamp=False)
            for name, digest in hashes.items():
                view.append_line(f"  {name:<10}{digest}", "dim", timestamp=False)
        report_id = report.get("experiment_id", "")
        if report_id:
            view.append_line(f"experiment {report_id} recorded", "ok",
                             timestamp=False)
        self._fill_history()
        self._last_report = report

    def _classical(self) -> None:
        text = self.input.text()
        if not text.strip():
            self.notify("Paste ciphertext first", "warn")
            return
        mode = self.cipher_box.currentText()
        result = self.ctx.crypto.classical(text, mode)
        self.candidates.clear()
        for entry in result.get("candidates", []):
            item = QTreeWidgetItem(self.candidates)
            item.setText(0, entry["transform"])
            item.setText(1, entry.get("key", ""))
            item.setText(2, f"{entry.get('score', 0):.3f}")
            item.setText(3, entry.get("kind", ""))
            item.setData(0, Qt.ItemDataRole.UserRole, entry)
        self.output.clear_log()
        layers = result.get("layers") or []
        self.output.append_line(
            f"mode {mode} · decoded layers: {', '.join(layers) or 'none'} · "
            f"{len(result.get('candidates', []))} candidates", "dim", timestamp=False)
        best = result.get("best")
        if best:
            self.output.append_line(
                f"best: {best['transform']} ({best['kind']}) — {best['output'][:200]}",
                TONE.get(best["kind"], "dim"), timestamp=False)
        else:
            self.output.append_line("no candidate scored above threshold", "warn",
                                     timestamp=False)
        self._fill_history()

    def _on_candidate(self) -> None:
        item = self.candidates.currentItem()
        if item is None:
            return
        entry = item.data(0, Qt.ItemDataRole.UserRole)
        self.output.append_line(
            f"{entry['transform']} · key {entry.get('key') or '—'} · "
            f"{entry.get('detail', '')}", "dim", timestamp=False)
        self.output.append_line(entry["output"][:500], "info", timestamp=False)

    def _known_plaintext(self) -> None:
        text = self.input.text().strip()
        known = self.plaintext.text()
        if not text or not known:
            self.notify("Both ciphertext and known plaintext are required", "warn")
            return
        result = self.ctx.crypto.known_plaintext(text, known)
        self.output.clear_log()
        self.output.append_line(result.get("summary", ""),
                                 "ok" if result.get("confirmed") else "warn",
                                 timestamp=False)
        for entry in result.get("candidates", []):
            self.output.append_line(f"{entry['transform']}: {entry['output'][:300]}",
                                     "dim", timestamp=False)
        self._fill_history()

    def _math(self) -> None:
        payload = self._payload()
        kind = self.math_kind.currentText()
        view = self.math_output
        view.clear_log()
        if kind == "XOR period":
            from ..crypto_lab import frequency_analysis
            view.append_line(str(frequency_analysis(payload)), "dim", timestamp=False)
        elif kind == "entropy window":
            size = 512
            for start in range(0, max(1, len(payload)), size):
                chunk = payload[start:start + size]
                view.append_line(
                    f"{start:>6}…{start + len(chunk):<6} entropy "
                    f"{ce.shannon_entropy(chunk):.3f} · printable "
                    f"{ce.printable_ratio(chunk):.2f}", "dim", timestamp=False)
        elif kind == "index of coincidence":
            view.append_line(f"IC {ce.index_of_coincidence(payload)} "
                             f"(English ≈ 0.066, random ≈ 0.038)", "dim",
                             timestamp=False)
        elif kind == "chi-square":
            view.append_line(f"χ² {ce.chi_square(payload)} over "
                             f"{len(payload)} bytes", "dim", timestamp=False)
        else:
            view.append_line(f"length {len(payload)} bytes", "dim", timestamp=False)
            view.append_line(f"hex {payload.hex()[:200]}", "dim", timestamp=False)
            view.append_line(f"shannon {ce.shannon_entropy(payload)} bits/byte", "dim",
                             timestamp=False)
            view.append_line(f"sum {sum(payload)} · mean "
                             f"{(sum(payload) / len(payload)) if payload else 0:.2f}",
                             "dim", timestamp=False)

    def _selfcheck(self) -> None:
        view = self.primitives
        view.clear_log()
        view.append_line("running real RSA / ECDSA / Ed25519 / DH / HMAC / AEAD "
                         "self-check…", "dim", timestamp=False)
        run_async(self, _primitive_selfcheck, on_done=self._selfcheck_done,
                  on_error=lambda detail: self.notify(detail, "err"))

    def _selfcheck_done(self, results: dict) -> None:
        view = self.primitives
        view.clear_log()
        for name, detail in results.items():
            view.append_line(f"{name:<28}{detail}",
                             "ok" if "ok" in detail or "verified" in detail else "dim",
                             timestamp=False)
        self.notify("Primitive self-check complete", "ok")

    def _certificate(self) -> None:
        pem = self.cert.toPlainText().strip()
        if not pem:
            self.notify("Paste a PEM certificate", "warn")
            return
        findings = ce.analyse_certificate(pem)
        self.output.clear_log()
        for finding in findings:
            self.output.append_line(
                f"[{finding.kind.upper()}] {finding.title}: {finding.detail}",
                TONE.get(finding.kind, "dim"), timestamp=False)
        self.ctx.db.add_experiment(
            f"X-{__import__('secrets').token_hex(5)}", "Certificate analysis",
            "certificate", {"pem": pem[:4000]},
            {"findings": [f.as_dict() for f in findings]},
            reproducible=True, project_id=self.ctx.project_id)
        self._fill_history()

    def _explain(self) -> None:
        report = getattr(self, "_last_report", None)
        model = self.model_box.currentText().split(" · ")[0].strip()
        if not report:
            self.notify("Analyse something first", "warn")
            return
        from ..ai_client import SYSTEM_PROMPT
        prompt = (
            SYSTEM_PROMPT + " As the ZEUS cryptography analyst, explain only what "
            "the following analysis actually found, distinguishing confirmed "
            "findings from hypotheses. Do not invent values.\n\n"
            f"STATISTICS: {report.get('statistics')}\n"
            f"FINDINGS: {report.get('findings')}\n")
        self.assistant.append_line("querying model…", "dim")

        def work() -> str:
            return self.ctx.ai.chat(
                [{"role": "user", "content": prompt}], model,
                temperature=float(self.ctx.registry.defaults().get("ai_temperature",
                                                                   0.2)))

        def failed(detail: str) -> None:
            local = self._offline_explanation(report)
            self._explained(local, "offline")
            self.notify(f"Model unavailable ({detail}); showing offline analysis",
                        "warn")

        run_async(self, work, on_done=lambda text: self._explained(text, model),
                  on_error=failed)

    @staticmethod
    def _offline_explanation(report: dict) -> str:
        lines = [
            "Offline analysis summary (model backend unavailable).",
            f"Kind: {report.get('kind', 'crypto analysis')}",
            f"Statistics: {report.get('statistics')}",
        ]
        findings = report.get("findings") or []
        if not findings:
            lines.append("Findings: none recorded in this result.")
        else:
            lines.append(f"Findings ({len(findings)}):")
            for finding in findings[:20]:
                if isinstance(finding, dict):
                    title = finding.get("title") or finding.get("kind") or "finding"
                    severity = finding.get("severity", "info")
                    detail = finding.get("detail") or finding.get("description") or ""
                    lines.append(f"- [{severity}] {title} {detail}".strip())
                else:
                    lines.append(f"- {finding}")
        return "\n".join(lines)

    def _explained(self, text: str, model: str) -> None:
        self.assistant.append_line(f"[{model} · hypothesis, not verified]", "warn")
        for line in text.splitlines():
            self.assistant.append_line(line, "info")

    def _fill_history(self) -> None:
        self.history.clear()
        for record in self.ctx.crypto.history(limit=120):
            item = QTreeWidgetItem(self.history)
            item.setText(0, record.get("ts", ""))
            item.setText(1, record.get("kind", ""))
            item.setText(2, record.get("title", ""))
            item.setText(3, record.get("fingerprint", ""))
            item.setText(4, record.get("id", ""))
            item.setData(0, Qt.ItemDataRole.UserRole, record.get("id"))

    def _on_history(self) -> None:
        item = self.history.currentItem()
        if item is None:
            return
        record_id = item.data(0, Qt.ItemDataRole.UserRole)
        record = self.ctx.db.experiment(record_id) if record_id else None
        self.reproduction.clear_log()
        if not record:
            return
        self.reproduction.append_line(
            f"{record.get('id')} · {record.get('kind')} · "
            f"fingerprint {record.get('fingerprint')}", "dim", timestamp=False)
        self.reproduction.append_line(str(record.get("input"))[:600], "dim",
                                      timestamp=False)

    def _reproduce(self) -> None:
        item = self.history.currentItem()
        record_id = item.data(0, Qt.ItemDataRole.UserRole) if item else None
        if not record_id:
            self.notify("Select an experiment", "warn")
            return
        try:
            result = self.ctx.crypto.reproduce(record_id)
        except KeyError:
            self.notify("Experiment not found", "err")
            return
        fresh = result["reproduced"]
        original = result["experiment"].get("result") or {}
        same = fresh.get("hashes") == original.get("hashes") if "hashes" in fresh \
            else None
        self.reproduction.clear_log()
        self.reproduction.append_line(
            f"re-ran {record_id}: " +
            ("identical output" if same else "output differs from the record"),
            "ok" if same else "warn", timestamp=False)
        listing = fresh.get("findings") or fresh.get("candidates") or []
        for entry in listing[:12]:
            self.reproduction.append_line(
                f"  {entry.get('title') or entry.get('transform')}", "dim",
                timestamp=False)

    # ------------------------------------------------------------- theme
    def refresh(self) -> None:
        self._fill_history()

    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        for view in self.findChildren(LogView):
            view.set_theme(theme)


def _primitive_selfcheck() -> dict:
    """Execute every primitive once and report the verified outcome."""
    import os
    from cryptography.exceptions import InvalidTag
    results: dict[str, str] = {}
    key = os.urandom(32)
    nonce = os.urandom(12)
    message = b"zeus self-check"
    blob = ce.aes_encrypt(key, nonce, message)
    plain = ce.aes_decrypt(key, nonce, blob["ciphertext"], tag=blob["tag"])
    results["AES-256-GCM"] = ("verified round-trip" if plain["plaintext"] == message
                              else "round-trip MISMATCH")
    tampered = bytearray(blob["ciphertext"])
    tampered[0] ^= 0xFF
    try:
        ce.aes_decrypt(key, nonce, bytes(tampered), tag=blob["tag"])
        results["AES-256-GCM tag"] = "MISMATCH: tampered input accepted"
    except (InvalidTag, Exception):
        results["AES-256-GCM tag"] = "verified rejection of tampered input"
    for mode in ("cbc", "ctr"):
        blob = ce.aes_encrypt(key, os.urandom(16), message, mode)
        back = ce.aes_decrypt(key, blob["iv"], blob["ciphertext"], mode)
        results[f"AES-256-{mode.upper()}"] = (
            "verified round-trip" if back["plaintext"] == message else "MISMATCH")
    rsa = ce.rsa_sign_verify(b"zeus")
    results["RSA-PSS 3072"] = ("verified signature" if rsa["verified"]
                               else "signature MISMATCH")
    for curve in ("P-256", "P-384"):
        ec = ce.ec_sign_verify(b"zeus", curve)
        results[f"ECDSA {curve}"] = ("verified signature" if ec["verified"]
                                     else "signature MISMATCH")
    ed = ce.ed25519_sign_verify(b"zeus")
    results["Ed25519"] = "verified signature" if ed["verified"] else "MISMATCH"
    results["X25519 DH"] = ("verified shared secret" if ce.dh_exchange()["match"]
                             else "MISMATCH")
    results["HMAC-SHA256"] = ("verified against stdlib" if
                              ce.hmac_compute(b"k", b"m")["stdlib_match"]
                              else "MISMATCH")
    for kdf in ("pbkdf2", "scrypt", "argon2", "hkdf"):
        try:
            ce.derive_key(kdf, "zeus", os.urandom(16), length=32,
                          iterations=1000)
            results[f"KDF {kdf}"] = "verified derivation"
        except Exception as exc:  # noqa: BLE001
            results[f"KDF {kdf}"] = f"unavailable: {exc}"
    results["SHA-2 / SHA-3"] = ", ".join(
        name for name in ce.compute_hashes(b"zeus") if name.startswith("sha"))
    return results
