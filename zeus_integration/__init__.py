"""OpenComputer integration layer for the existing ZEUS v9.3 platform.

This is an external, non-invasive adapter. It does not replace or simplify the
PySide6 application or its engines: it boots the real application context
headlessly, discovers the live capability boundary, specialized agents and
modules, and exposes them through an authenticated local API and an MCP server.
"""
from __future__ import annotations

__version__ = "1.0.0"
OPENCOMPUTER_TESTED = False

__all__ = ["__version__", "OPENCOMPUTER_TESTED"]
