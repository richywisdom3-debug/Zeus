"""Shared constants and paths for ZEUS."""
from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "ZEUS"
VERSION = "9.3.0"
RELEASE = "v9.3"

TIERS = {
    "T0": ("Passive read", 0),
    "T1": ("Active enumeration", 1),
    "T2": ("Intrusive", 2),
    "T3": ("Intrusive success", 3),
    "T4": ("System change", 4),
    "T5": ("Outbound transfer", 5),
}
TIER_ORDER = {key: value[1] for key, value in TIERS.items()}
AUTO_TIERS_DEFAULT = ["T0", "T1"]
DANGEROUS_AUTO_TIERS = ["T2", "T3", "T4", "T5"]

CLASSIFICATIONS = ("DENYLISTED", "ALLOWLISTED", "UNLISTED", "UNCONFIGURED")
DECISIONS = ("PERMIT", "PROMPT", "BLOCK")
AUTO_LEVELS = ("OFF", "SESSION", "PROJECT", "PERMANENT")

NODE_TYPES = ("START", "GOAL", "INTENT", "FACT", "VULNERABILITY", "HINT", "DIGEST")
EDGE_TYPES = (
    "Spawns", "Intent chain", "Yields", "Proves", "Depends on",
    "Related to", "Supports", "Contradicts",
)
SEVERITIES = ("critical", "high", "medium", "low", "info")
REPORT_TYPES = (
    "Security assessment", "Vulnerability", "Penetration test", "Incident",
    "Malware analysis", "System health", "Configuration audit", "Compliance",
    "Threat intelligence", "Investigation", "Development", "Performance", "AI usage",
)
REPORT_STATES = (
    "DRAFT", "IN REVIEW", "REVIEW", "EDIT", "EVIDENCE VALIDATION", "SUBMISSION",
    "APPROVED", "REJECTED", "PUBLISHED",
)


def data_dir() -> Path:
    """Return the writable user-data directory, never the source tree."""
    override = os.environ.get("ZEUS_DATA_DIR")
    if override:
        return Path(override).expanduser().resolve()
    if sys.platform.startswith("win"):
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        return base / "ZEUS"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "ZEUS"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "zeus"


def app_root() -> Path:
    """Source directory containing the supplied engine and assets."""
    return Path(__file__).resolve().parent.parent


def engine_path() -> Path:
    return app_root() / "ZEUS_v9.3.py"
