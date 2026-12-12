"""Read-only structural analysis of Python sources (AST based).

The explorer never imports, executes or rewrites the code it inspects. Every
figure in the UI comes from a parse of the file on disk.
"""
from __future__ import annotations

import ast
import csv
import io
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

MAX_BYTES = 4 * 1024 * 1024


@dataclass
class Symbol:
    name: str
    kind: str
    line: int
    end_line: int
    signature: str = ""
    doc: str = ""
    complexity: int = 1
    parent: str = ""
    calls: list[str] = field(default_factory=list)
    decorators: list[str] = field(default_factory=list)
    lineno_start: int = 0

    @property
    def span(self) -> int:
        return max(1, self.end_line - self.line + 1)


@dataclass
class Analysis:
    path: str
    ok: bool
    error: str = ""
    lines: int = 0
    source: str = ""
    symbols: list[Symbol] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    classes: int = 0
    functions: int = 0
    max_complexity: int = 0
    elapsed_ms: float = 0.0

    def as_dict(self) -> dict:
        data = asdict(self)
        return data


def _complexity(node: ast.AST) -> int:
    score = 1
    for child in ast.walk(node):
        if isinstance(child, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.IfExp,
                              ast.ExceptHandler, ast.With, ast.AsyncWith,
                              ast.Assert, ast.BoolOp, ast.Match)):
            score += 1
        elif isinstance(child, ast.comprehension):
            score += 1
    return score


def _signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    args = node.args
    parts: list[str] = []
    positional = args.posonlyargs + args.args
    defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
    for index, (arg, default) in enumerate(zip(positional, defaults)):
        if index == len(args.posonlyargs) and args.posonlyargs:
            parts.append("/")
        piece = arg.arg
        if arg.annotation is not None:
            piece += f": {ast.unparse(arg.annotation)}"
        if default is not None:
            piece += f" = {ast.unparse(default)}"
        parts.append(piece)
    if args.vararg:
        parts.append(f"*{args.vararg.arg}")
    elif args.kwonlyargs:
        parts.append("*")
    for arg, default in zip(args.kwonlyargs, args.kw_defaults):
        piece = arg.arg
        if arg.annotation is not None:
            piece += f": {ast.unparse(arg.annotation)}"
        if default is not None:
            piece += f" = {ast.unparse(default)}"
        parts.append(piece)
    if args.kwarg:
        parts.append(f"**{args.kwarg.arg}")
    returns = f" -> {ast.unparse(node.returns)}" if node.returns else ""
    prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
    return f"{prefix} {node.name}({', '.join(parts)}){returns}"


def _calls(node: ast.AST) -> list[str]:
    names: list[str] = []
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            target = child.func
            if isinstance(target, ast.Name):
                names.append(target.id)
            elif isinstance(target, ast.Attribute):
                names.append(target.attr)
    return sorted(set(names))


def analyse(path: str | Path) -> Analysis:
    import time
    started = time.perf_counter()
    file = Path(path)
    result = Analysis(path=str(file), ok=False)
    try:
        if not file.is_file():
            raise FileNotFoundError(str(file))
        size = file.stat().st_size
        if size > MAX_BYTES:
            raise ValueError(f"file exceeds {MAX_BYTES // 1024 // 1024} MiB analysis limit")
        source = file.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError) as exc:
        result.error = str(exc)
        result.elapsed_ms = (time.perf_counter() - started) * 1000
        return result

    result.source = source
    result.lines = source.count("\n") + (0 if source.endswith("\n") else 1)
    try:
        tree = ast.parse(source, filename=str(file))
    except SyntaxError as exc:
        result.error = f"{exc.msg} (line {exc.lineno})"
        result.elapsed_ms = (time.perf_counter() - started) * 1000
        return result

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            result.imports.append(module or ".")

    def visit(node: ast.AST, parent_class: str = "") -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                result.classes += 1
                result.symbols.append(Symbol(
                    name=child.name, kind="class", line=child.lineno,
                    end_line=getattr(child, "end_lineno", child.lineno),
                    doc=ast.get_docstring(child) or "",
                    complexity=_complexity(child),
                    parent=parent_class,
                    decorators=[ast.unparse(d) for d in child.decorator_list]))
                visit(child, child.name)
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                result.functions += 1
                kind = "method" if parent_class else (
                    "async" if isinstance(child, ast.AsyncFunctionDef) else "function")
                result.symbols.append(Symbol(
                    name=child.name, kind=kind, line=child.lineno,
                    end_line=getattr(child, "end_lineno", child.lineno),
                    signature=_signature(child),
                    doc=ast.get_docstring(child) or "",
                    complexity=_complexity(child), parent=parent_class,
                    calls=_calls(child),
                    decorators=[ast.unparse(d) for d in child.decorator_list]))
                visit(child, parent_class)
            else:
                visit(child, parent_class)

    visit(tree)
    result.symbols.sort(key=lambda s: (s.line, s.name))
    result.max_complexity = max((s.complexity for s in result.symbols), default=0)
    result.ok = True
    result.elapsed_ms = (time.perf_counter() - started) * 1000
    return result


def find_references(root: str | Path, symbol: str, limit: int = 400) -> list[dict]:
    """Locate textual references to a symbol across Python files under root."""
    root = Path(root)
    if not symbol.isidentifier():
        return []
    hits: list[dict] = []
    for path in sorted(root.rglob("*.py")):
        if any(part in {".git", "__pycache__", "venv", ".venv", "node_modules"}
               for part in path.parts):
            continue
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if symbol not in source:
            continue
        try:
            tree = ast.parse(source)
        except SyntaxError:
            tree = None
        lines = source.splitlines()
        if tree is not None:
            for node in ast.walk(tree):
                if isinstance(node, ast.Name) and node.id == symbol:
                    snippet = lines[node.lineno - 1].strip() if node.lineno <= len(lines) else ""
                    hits.append({"file": str(path), "line": node.lineno,
                                 "kind": "name", "text": snippet})
                elif isinstance(node, ast.Attribute) and node.attr == symbol:
                    snippet = lines[node.lineno - 1].strip() if node.lineno <= len(lines) else ""
                    hits.append({"file": str(path), "line": node.lineno,
                                 "kind": "attribute", "text": snippet})
        else:
            for number, line in enumerate(lines, start=1):
                if symbol in line:
                    hits.append({"file": str(path), "line": number,
                                 "kind": "text", "text": line.strip()})
        if len(hits) >= limit:
            break
    return hits[:limit]


def call_edges(analysis: Analysis) -> list[tuple[str, str]]:
    """Edges between symbols defined in the analysed file."""
    defined = {symbol.name for symbol in analysis.symbols}
    edges: list[tuple[str, str]] = []
    for symbol in analysis.symbols:
        for target in symbol.calls:
            if target in defined and target != symbol.name:
                edges.append((symbol.name, target))
    return edges


def export(analysis: Analysis, fmt: str = "json") -> str:
    fmt = fmt.lower()
    if fmt == "json":
        return json.dumps(analysis.as_dict(), indent=2)
    if fmt == "md":
        lines = [f"# {Path(analysis.path).name}", "",
                 f"- Lines: {analysis.lines}",
                 f"- Classes: {analysis.classes}",
                 f"- Functions: {analysis.functions}",
                 f"- Peak cyclomatic complexity: {analysis.max_complexity}",
                 f"- Imports: {', '.join(sorted(set(analysis.imports))) or 'none'}", "",
                 "| Line | Kind | Symbol | Complexity |", "| --- | --- | --- | --- |"]
        for symbol in analysis.symbols:
            label = f"{symbol.parent}.{symbol.name}" if symbol.parent else symbol.name
            lines.append(f"| {symbol.line} | {symbol.kind} | `{label}` | {symbol.complexity} |")
        return "\n".join(lines) + "\n"
    if fmt == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["line", "end_line", "kind", "parent", "name", "complexity",
                         "signature", "calls"])
        for symbol in analysis.symbols:
            writer.writerow([symbol.line, symbol.end_line, symbol.kind, symbol.parent,
                             symbol.name, symbol.complexity, symbol.signature,
                             ";".join(symbol.calls)])
        return buffer.getvalue()
    raise ValueError(f"unsupported export format: {fmt}")
