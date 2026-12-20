"""Workspace registry: navigation keys resolved to concrete widget classes."""
from __future__ import annotations

from PySide6.QtWidgets import QWidget

from .analyst import AnalystWorkspace
from .approvals import ApprovalsWorkspace
from .assess import AssessWorkspace
from .assistant import AssistantWorkspace
from .base import Page, Workspace
from .control import ControlWorkspace
from .crypto_ws import CryptographyWorkspace
from .defense import DefenseWorkspace
from .evolution import EvolutionWorkspace
from .explorer import ExplorerWorkspace
from .graph import GraphWorkspace
from .intel import IntelWorkspace
from .knowledge_ws import KnowledgeWorkspace
from .mission_ws import MissionWorkspace
from .opsec import OpsecWorkspace
from .payloads import PayloadsWorkspace
from .reports import ReportsWorkspace
from .system_ws import SystemWorkspace
from .tasks import TasksWorkspace
from .terminal_ws import TerminalWorkspace
from .validation import ValidationWorkspace

# nav key -> workspace class. The OPS key is served by the dashboard, which is
# built directly by MainWindow because it merges live telemetry and engine state.
WORKSPACES: dict[str, type[Workspace]] = {
    "chat": AssistantWorkspace,
    "analyst": AnalystWorkspace,
    "payloads": PayloadsWorkspace,
    "evolution": EvolutionWorkspace,
    "crypto": CryptographyWorkspace,
    "opsec": OpsecWorkspace,
    "system": SystemWorkspace,
    "assess": AssessWorkspace,
    "defense": DefenseWorkspace,
    "reports": ReportsWorkspace,
    "tasks": TasksWorkspace,
    "intel": IntelWorkspace,
    "knowledge": KnowledgeWorkspace,
    "graph": GraphWorkspace,
    "explorer": ExplorerWorkspace,
    "approvals": ApprovalsWorkspace,
    "control": ControlWorkspace,
    "terminal": TerminalWorkspace,
    "validation": ValidationWorkspace,
    "mission": MissionWorkspace,
}

LABELS = {key: cls.label for key, cls in WORKSPACES.items()}


def create(key: str, ctx, parent: QWidget | None = None) -> Workspace:
    """Instantiate the workspace registered for ``key``."""
    try:
        cls = WORKSPACES[key]
    except KeyError as exc:
        raise KeyError(f"unknown workspace {key!r}") from exc
    return cls(ctx, parent)


__all__ = ["WORKSPACES", "LABELS", "create", "Page", "Workspace"]
