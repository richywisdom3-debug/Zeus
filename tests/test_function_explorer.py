"""Read-only source analysis through the AST explorer."""
from __future__ import annotations

import json

from zeus.function_explorer import analyse, call_edges, export, find_references

SAMPLE = '''
"""Sample module."""
import os
from pathlib import Path


class Widget:
    """A widget."""

    def render(self, depth=1):
        if depth > 2:
            for _ in range(depth):
                os.getcwd()
        return helper(depth)

    def helper(self):
        return Path(".")


def helper(value):
    if value and value > 0:
        return value * 2
    return 0


async def fetch(url):
    return helper(1)
'''


def _write(tmp_path):
    target = tmp_path / "sample.py"
    target.write_text(SAMPLE, encoding="utf-8")
    return target


def test_analyse_symbols_and_imports(tmp_path):
    analysis = analyse(_write(tmp_path))
    names = {symbol.name for symbol in analysis.symbols}
    assert {"Widget", "render", "helper", "fetch"} <= names
    assert any(symbol.name == "render" and symbol.parent == "Widget"
               for symbol in analysis.symbols)
    assert any(symbol.name == "helper" and symbol.parent == "Widget"
               for symbol in analysis.symbols)
    assert "os" in analysis.imports
    functions = {s.name: s for s in analysis.symbols if s.kind == "function"}
    assert functions["helper"].complexity >= 2
    assert functions["helper"].signature.endswith("helper(value)")
    assert any(symbol.name == "fetch" and symbol.kind == "async"
               for symbol in analysis.symbols)


def test_analysis_serialises(tmp_path):
    analysis = analyse(_write(tmp_path))
    payload = analysis.as_dict()
    assert payload["path"].endswith("sample.py")
    assert payload["symbols"]
    json.dumps(payload)


def test_export_formats(tmp_path):
    analysis = analyse(_write(tmp_path))
    json_text = export(analysis, "json")
    markdown = export(analysis, "md")
    csv_text = export(analysis, "csv")
    assert json.loads(json_text)["symbols"]
    assert "#" in markdown and "helper" in markdown
    assert csv_text.splitlines()[0].lower().startswith("line")
    assert "helper" in csv_text


def test_call_edges_and_references(tmp_path):
    target = _write(tmp_path)
    analysis = analyse(target)
    edges = dict(call_edges(analysis))
    assert "helper" in edges.get("Widget.render", "") or any(
        "helper" in edge[1] for edge in call_edges(analysis))
    references = find_references(tmp_path, "helper")
    assert references
    assert all({"file", "line"} <= set(ref) for ref in references)
