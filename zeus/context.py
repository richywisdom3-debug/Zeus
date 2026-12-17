"""Shared application context: services plus the signals that keep views honest."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QObject, Signal

from .audio import AudioEngine
from .config import Config
from .constants import data_dir
from .database import Database
from .engine_service import EngineService
from .knowledge import KnowledgeVault
from .secrets import SecretStore, SecretError
from .security import ApprovalEngine
from .telemetry import Telemetry


class AppContext(QObject):
    theme_changed = Signal(object)
    project_changed = Signal(dict)
    findings_changed = Signal()
    approvals_changed = Signal()
    operations_changed = Signal()
    status = Signal(str, str)
    toast = Signal(str, str)
    log = Signal(str, str)

    def __init__(self, *, config: Config, database: Database, engine: EngineService,
                 approvals: ApprovalEngine, telemetry: Telemetry, audio: AudioEngine,
                 secrets: SecretStore, ai, theme_manager, parent: QObject | None = None):
        super().__init__(parent)
        self.config = config
        self.db = database
        self.engine = engine
        self.approvals = approvals
        self.telemetry = telemetry
        self.audio = audio
        self.secrets = secrets
        self.ai = ai
        self.theme_manager = theme_manager
        self.theme = theme_manager.theme
        self.project_id = self._bootstrap_project()
        self.vault = self._bootstrap_vault()
        self.registry, self.evolution, self.crypto = self._bootstrap_labs()
        self._bootstrap_intelligence()
        self.specialized = self._bootstrap_specialized()
        self.specialized_agents = self.specialized
        self.vpn = self._bootstrap_vpn()
        self.scope = self._bootstrap_scope()
        self.approval_channel = self._bootstrap_approval_channel()
        self.artex = self._bootstrap_artex()
        self.api = self._bootstrap_api()

        theme_manager.subscribe(self._on_theme)

    def _bootstrap_approval_channel(self):
        """Bridge synchronise-the-callback gating to the human decision queue.

        ``ApiServer`` asks a callback whether a ``requires_human`` call may run.
        This channel turns that question into a real request in the APPROVALS
        queue and parks the caller until the human decides.
        """
        try:
            from .approval_channel import ApprovalChannel
            # The publisher is a lambda on purpose: it resolves the signal from
            # the live context at emit time, so the notification fires even if
            # the context swaps or re-creates its signal object later.
            channel = ApprovalChannel(self.approvals,
                                      project_id=lambda: self.project_id)
            channel.set_on_change(lambda: self.approvals_changed.emit())
            return channel
        except Exception as exc:  # pragma: no cover - surfaced in the UI
            self.approval_channel_error = f"{type(exc).__name__}: {exc}"
            return None

    def _bootstrap_api(self):
        """The interface's only handle on the back end (see zeus.api_boundary).

        Built after the labs so every engine is present; a failure here is
        reported rather than hidden, and leaves ``self.api`` as ``None`` so the
        interface can say so instead of silently bypassing the boundary.
        """
        try:
            from .api_backend import build_backend
            return build_backend(self, approvals=self.approval_channel)
        except Exception as exc:  # pragma: no cover - surfaced in the UI
            self.api_error = f"{type(exc).__name__}: {exc}"
            return None

    def _bootstrap_intelligence(self):
        """Crypto intelligence, evolution partials and health services."""
        from .capabilities import CapabilityMappingEngine
        from .crypto_integrity import CryptoIntegrityMonitor
        from .crypto_report import CryptoReportEngine
        from .crypto_research import CryptoResearchAgent
        from .health import SystemHealthMonitor
        from .key_intel import KeyIntelligenceManager
        from .module_genome import ModuleGenomeManager
        from .optimizer import AdaptiveOptimizationEngine
        from .regression import RegressionTestingEngine
        from .version_genome import VersionGenomeManager

        root = Path(__file__).resolve().parents[1]
        audit = lambda event, detail: self.db.audit(  # noqa: E731
            self.operator(), event, detail)
        try:
            self.key_intel = KeyIntelligenceManager(self.db, self.secrets,
                                                    audit=audit)
            self.crypto_integrity = CryptoIntegrityMonitor(self.db, root,
                                                           audit=audit)
            self.crypto_research = CryptoResearchAgent(self.db, self.crypto,
                                                       audit=audit)
            self.crypto_report = CryptoReportEngine(
                self.db, root, key_manager=self.key_intel,
                integrity=self.crypto_integrity, audit=audit)
            self.module_genome = ModuleGenomeManager(self.db, root, audit=audit)
            self.capabilities = CapabilityMappingEngine(self.db, root,
                                                        audit=audit)
            if self.capabilities.status().get("capabilities", 0) == 0:
                self.capabilities.seed_defaults()
            self.optimizer = AdaptiveOptimizationEngine(self.db, audit=audit)
            self.regression = RegressionTestingEngine(self.db, audit=audit)
            self.version_genome = VersionGenomeManager(
                self.db, root, module_manager=self.module_genome,
                capability_engine=self.capabilities, audit=audit)
            self.health = SystemHealthMonitor(self.db, root, audit=audit)
            self.intelligence_error = ""
        except Exception as exc:  # pragma: no cover - surfaced in the UI
            self.intelligence_error = f"{type(exc).__name__}: {exc}"
            for attribute in ("key_intel", "crypto_integrity",
                              "crypto_research", "crypto_report",
                              "module_genome", "capabilities", "optimizer",
                              "regression", "version_genome", "health"):
                if not hasattr(self, attribute):
                    setattr(self, attribute, None)

    def _bootstrap_specialized(self):
        """Registry of the fourteen specialized agents over the real engines."""
        try:
            from .specialized_agents import build_manager
            return build_manager(self)
        except Exception as exc:  # pragma: no cover - surfaced in the UI
            self.specialized_error = f"{type(exc).__name__}: {exc}"
            return None

    def _bootstrap_vpn(self):
        """Generic OpenVPN/WireGuard tunnel manager (no provider-specific code)."""
        from .vpn import VpnManager

        root = Path(self.config.root) / "vpn"
        audit = lambda event, detail: self.db.audit(  # noqa: E731
            self.operator(), event, detail)
        return VpnManager(root, audit=audit)

    def _bootstrap_artex(self):
        """Optional ARTEX client, ``None`` unless the operator enabled it.

        Returning ``None`` is the normal case: ZEUS is a complete application on
        its own. A configured but unreachable ARTEX is not an error at startup
        either; the client reports it when first used.
        """
        try:
            from .artex import TOKEN_SECRET, ArtexClient
            if not self.config.get("artex.enabled", False):
                return None
            url = str(self.config.get("artex.base_url", "") or "")
            token = ""
            try:
                token = self.secrets.get(TOKEN_SECRET, "")
            except Exception:
                token = ""
            if not url:
                return None
            return ArtexClient(base_url=url, token=token,
                               verify_tls=bool(self.config.get("artex.verify_tls", True)),
                               timeout=float(self.config.get("artex.timeout_s", 15)))
        except Exception as exc:  # pragma: no cover - surfaced in the UI
            self.artex_error = f"{type(exc).__name__}: {exc}"
            return None

    def _bootstrap_scope(self):
        """Fail-closed execution guard, installed on the engine service.

        Every path that touches a target consults this object: inside the
        allowlist runs as before, a denylisted target is refused, and anything
        else needs an explicit human approval for that exact target.
        """
        from .security import ExecutionScope

        scope = ExecutionScope(self.db, self.approvals)
        try:
            self.engine.set_scope(scope)
        except AttributeError:
            pass
        return scope

    def _bootstrap_labs(self):
        """Gene registry, evolutionary lab and cryptanalysis lab.

        Both labs write through the database's audit chain, so every promotion,
        rollback and experiment is attributable. They never touch the vault.
        """
        from .crypto_lab import CryptoLab
        from .evolution_lab import EvolutionLab
        from .genome import GeneRegistry

        engine_module = getattr(self.engine, "engine", None)
        schema = dict(getattr(engine_module, "GENOME_SCHEMA", {}) or {})
        defaults = dict(getattr(engine_module, "DEFAULT_GENOME", {}) or {})
        registry = GeneRegistry(schema, defaults)
        audit = lambda event, detail: self.db.audit(  # noqa: E731 - tiny adapter
            self.operator(), f"evolution.{event}" if not event.startswith("evolution.")
            else event, detail)
        evolution = EvolutionLab(registry, self.db, audit=audit, ai=self.ai)
        champion = self.db.current_champion()
        if champion:
            record = self.db.genome(champion["genome_uid"])
            if record:
                evolution.live = dict(record.get("genes") or evolution.live)
        crypto_audit = lambda event, detail: self.db.audit(  # noqa: E731
            self.operator(), event, detail)
        crypto = CryptoLab(self.db, audit=crypto_audit)
        return registry, evolution, crypto

    # ---- bootstrap ----
    def _bootstrap_project(self) -> str:
        existing = self.db.projects()
        if existing:
            return existing[0]["id"]
        name = self.config.get("project.name", "Default Engagement") or "Default Engagement"
        project = self.db.create_project(name)
        return project["id"]

    def _bootstrap_vault(self) -> KnowledgeVault:
        configured = self.config.get("paths.obsidian_vault", "") or ""
        root = Path(configured) if configured else data_dir() / "vault"
        try:
            return KnowledgeVault(root)
        except Exception:
            return KnowledgeVault(data_dir() / "vault")

    # ---- basics ----
    @staticmethod
    def operator() -> str:
        from .telemetry import Telemetry as _T
        return _T._user()

    def _on_theme(self, theme) -> None:
        self.theme = theme
        self.theme_changed.emit(theme)

    def set_theme(self, name: str) -> None:
        self.theme_manager.set_theme(name)
        self.config.set("ui.theme", name)

    def project(self) -> dict:
        return self.db.project(self.project_id)

    def projects(self) -> list[dict]:
        return self.db.projects()

    def select_project(self, project_id: str) -> None:
        if project_id == self.project_id:
            return
        self.project_id = project_id
        self.project_changed.emit(self.project())
        self.findings_changed.emit()

    def update_scope(self, scope_mode: str, allow: list[str], deny: list[str]) -> None:
        """Persist the allowlist. Only ``allowlist`` mode exists by design."""
        mode = (scope_mode or "allowlist").strip().lower()
        if mode != "allowlist":
            raise ValueError(
                f"scope mode {scope_mode!r} is not supported: ZEUS is allowlist-only, and "
                f"out-of-scope targets always require explicit human approval")
        self.db.update_scope(self.project_id, allow, deny, mode)
        self.project_changed.emit(self.project())

    def rename_project(self, name: str) -> None:
        name = name.strip()
        if not name:
            raise ValueError("project name is required")
        with self.db.transaction() as conn:
            conn.execute("UPDATE projects SET name=?, updated=datetime('now') WHERE id=?",
                         (name, self.project_id))
        self.db.audit("operator", "project.renamed",
                      {"id": self.project_id, "name": name})
        self.config.set("project.name", name)
        self.project_changed.emit(self.project())

    # ---- feedback ----
    def notify(self, message: str, tone: str = "info") -> None:
        self.toast.emit(message, tone)
        self.log.emit(message, {"danger": "danger", "warn": "warn",
                                "ok": "ok"}.get(tone, "info"))

    def set_status(self, text: str, tone: str = "ok") -> None:
        self.status.emit(text, tone)

    def play(self, name: str) -> None:
        try:
            self.audio.play(name)
        except Exception:
            pass

    # ---- derived ----
    def findings(self, limit: int = 200) -> list[dict]:
        rows = self.db.findings(limit=limit * 4)
        scoped = [row for row in rows
                  if not row.get("project_id") or row["project_id"] == self.project_id]
        return scoped[:limit]

    def operations(self, limit: int = 100) -> list[dict]:
        rows = self.db.operations(limit=limit * 4)
        scoped = [row for row in rows
                  if not row.get("project_id") or row["project_id"] == self.project_id]
        return scoped[:limit]

    def pending(self) -> list:
        return self.approvals.pending()

    def secret(self, key: str) -> str:
        try:
            return self.secrets.get(key)
        except SecretError:
            return ""

    def set_artex(self, *, base_url: str, token: str, verify_tls: bool = True) -> Any:
        """Configure the optional ARTEX service, or switch it off.

        An empty URL disables the integration and forgets the stored token. The
        token is written to the encrypted secret store, never to ``config.json``,
        and is never written to the log. Returns the new client (or ``None``).
        """
        from .artex import TOKEN_SECRET, ArtexClient, normalise_base_url

        cleaned = normalise_base_url(base_url)
        if not cleaned:
            self.config.set("artex.enabled", False, save=False)
            self.config.set("artex.base_url", "", save=False)
            self.config.save()
            try:
                self.secrets.delete(TOKEN_SECRET)
            except Exception as exc:  # noqa: BLE001 - the token stays, ARTEX is off
                self.artex_error = (f"the stored ARTEX token could not be deleted "
                                    f"({type(exc).__name__}); it is unused while "
                                    "ARTEX is disabled")
            self.artex = None
            self.db.audit(self.operator(), "artex.disabled", {})
            return None
        if token:
            try:
                self.secrets.set(TOKEN_SECRET, token)
            except Exception as exc:
                raise ValueError(f"the token could not be stored securely: {exc}") from None
        self.config.set("artex.base_url", cleaned, save=False)
        self.config.set("artex.verify_tls", bool(verify_tls), save=False)
        self.config.set("artex.enabled", True, save=True)
        self.artex = ArtexClient(base_url=cleaned,
                                 token=token or self.secrets.get(TOKEN_SECRET, ""),
                                 verify_tls=bool(verify_tls),
                                 timeout=float(self.config.get("artex.timeout_s", 15)))
        self.db.audit(self.operator(), "artex.configured",
                      {"base_url": cleaned, "verify_tls": bool(verify_tls)})
        return self.artex

    def scope_summary(self) -> tuple[str, str]:
        project = self.project()
        allow = project.get("allow", [])
        mode = project.get("scope_mode", "allowlist")
        if mode == "allowlist":
            return (f"{len(allow)} in scope" if allow else "allowlist empty", "warn")
        return ("open scope", "danger")
