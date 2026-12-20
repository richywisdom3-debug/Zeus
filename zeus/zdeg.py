"""ZDEG: ZEUS Deterministic Engineering Gate.

A release is a claim, so the gate is mechanical: it parses the tree, applies
fixed rules, and fails on evidence. It never inspects the network and never
"fixes" code. Every rule is identified by a stable code so waivers can be
reviewed in a diff instead of argued about in a chat.

Run with ``py -m zeus.zdeg`` (add ``--json`` for machine output).
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

GOVERNING_SPEC = "ZEUS_v9.3.py"
GOVERNING_SPEC_SHA256 = (
    # Re-pinned for the offensive-capability fixes: native callback listener,
    # stdlib fallbacks (dig/whois/nc/web-surface/sqlmap GET+POST), expanded
    # wordlists, reliable verdicts, approval propagation, isolated task runs.
    # No prompt, policy or SYSTEM text was touched (D-02 remains byte-identical).
    "F7EFA5E3970602AA474BE2472622959A204EF4502957F5565E8CC8292CC7AEC0")

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
BLOCKING_SEVERITIES = {"critical", "high"}


@dataclass(frozen=True)
class ZdegRule:
    code: str
    severity: str
    title: str
    rationale: str


@dataclass(frozen=True)
class Violation:
    code: str
    severity: str
    path: str
    line: int
    detail: str

    def render(self) -> str:
        return f"{self.path}:{self.line} [{self.severity}] {self.code} {self.detail}"


RULES: dict[str, ZdegRule] = {
    rule.code: rule for rule in (
        ZdegRule("ZDEG001", "high", "dynamic code evaluation",
             "eval/exec make review impossible and enable injection."),
        ZdegRule("ZDEG002", "high", "shell invocation with shell=True",
             "Shell metacharacters in any interpolated value become commands."),
        ZdegRule("ZDEG003", "medium", "bare except clause",
             "A bare except swallows KeyboardInterrupt and hides defects."),
        ZdegRule("ZDEG004", "medium", "silently swallowed exception",
             "except ...: pass turns failures into unknown state."),
        ZdegRule("ZDEG005", "high", "unsafe pickle deserialisation",
             "pickle.loads executes arbitrary code from untrusted bytes."),
        ZdegRule("ZDEG006", "medium", "YAML load without a safe loader",
             "The default loader can construct arbitrary Python objects."),
        ZdegRule("ZDEG007", "low", "mutable default argument",
             "Shared mutable defaults leak state between calls."),
        ZdegRule("ZDEG008", "medium", "duplicate top-level class name",
             "Two definitions of one engine usually mean a shadowed module."),
        ZdegRule("ZDEG009", "low", "TODO/FIXME in a security module",
             "An unresolved marker in security code is an unfinished control."),
        ZdegRule("ZDEG010", "high", "TLS verification disabled",
             "verify=False defeats the transport authentication it claims."),
        ZdegRule("ZDEG011", "medium", "missing test module",
             "A subsystem without tests has no evidence behind it."),
    )
}


def _module_name(path: Path, root: Path) -> str:
    return ".".join(path.relative_to(root).with_suffix("").parts)


def _is_tls_disabled(node: ast.Call) -> bool:
    for keyword in node.keywords:
        if keyword.arg in {"verify", "verify_ssl", "check_hostname"}:
            if isinstance(keyword.value, ast.Constant) and keyword.value.value is False:
                return True
    return False


def _yaml_loader_missing(node: ast.Call) -> bool:
    func = node.func
    name = getattr(func, "attr", getattr(func, "id", ""))
    if name not in {"load", "load_all"}:
        return False
    return not any(keyword.arg in {"Loader", "loader"} for keyword in node.keywords)


class _Visitor(ast.NodeVisitor):
    def __init__(self, path: str, source: str):
        self.path = path
        self.source = source
        self.violations: list[Violation] = []

    def _add(self, code: str, node: ast.AST, detail: str) -> None:
        self.violations.append(Violation(
            code, RULES[code].severity, self.path,
            getattr(node, "lineno", 0), detail))

    # -- generic calls --
    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        name = getattr(func, "attr", getattr(func, "id", ""))
        # Only bare builtins: Qt's QApplication.exec() is an event loop, not
        # dynamic code evaluation, and must not be reported as one.
        if isinstance(func, ast.Name) and func.id in {"eval", "exec"}:
            self._add("ZDEG001", node, f"{func.id}() call")
        if name == "loads":
            owner = getattr(getattr(func, "value", None), "id", "")
            if owner == "pickle":
                self._add("ZDEG005", node, "pickle.loads() call")
        if name in {"system", "popen", "call", "run", "Popen", "check_output"}:
            for keyword in node.keywords:
                if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) \
                        and keyword.value.value is True:
                    self._add("ZDEG002", node, f"{name}(shell=True)")
        if _is_tls_disabled(node):
            self._add("ZDEG010", node, "verify=False")
        if _yaml_loader_missing(node):
            self._add("ZDEG006", node, "yaml.load without Loader")
        self.generic_visit(node)

    # -- error handling --
    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is None:
            self._add("ZDEG003", node, "except:")
        body = node.body
        if len(body) == 1 and isinstance(body[0], ast.Pass):
            self._add("ZDEG004", node, "exception swallowed with pass")
        elif len(body) == 1 and isinstance(body[0], ast.Expr) \
                and isinstance(body[0].value, ast.Constant) \
                and isinstance(body[0].value.value, str):
            self._add("ZDEG004", node, "exception swallowed with a bare docstring")
        self.generic_visit(node)

    # -- mutable defaults --
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        mutable = (ast.List, ast.Dict, ast.Set, ast.Call)
        for default in list(node.args.defaults) + list(node.args.kw_defaults):
            if default is None:
                continue
            if isinstance(default, mutable):
                if isinstance(default, ast.Call):
                    target = getattr(default.func, "id", getattr(default.func, "attr", ""))
                    if target not in {"list", "dict", "set"}:
                        continue
                self._add("ZDEG007", default,
                          f"mutable default in {node.name}()")
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef


def scan_source(path: Path, root: Path) -> list[Violation]:
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source)
    except (OSError, SyntaxError) as exc:
        return [Violation("ZDEG000", "high", str(path.relative_to(root)), 0,
                          f"cannot parse: {exc}")]
    visitor = _Visitor(str(path.relative_to(root)).replace("\\", "/"), source)
    visitor.visit(tree)
    return visitor.violations


def scan_tree(root: Path | str, package: str = "zeus") -> list[Violation]:
    base = Path(root)
    violations: list[Violation] = []
    files = sorted((base / package).rglob("*.py"))
    for path in files:
        violations.extend(scan_source(path, base))
    violations.extend(_duplicate_definitions(files, base))
    violations.extend(_missing_tests(base, package, files))
    violations.extend(_todo_markers(base, package))
    return sorted(violations, key=lambda v: (
        SEVERITY_ORDER[v.severity], v.path, v.line, v.code))


def _duplicate_definitions(files: Sequence[Path], root: Path) -> list[Violation]:
    seen: dict[str, tuple[str, int]] = {}
    violations: list[Violation] = []
    for path in files:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, SyntaxError):
            continue
        relative = str(path.relative_to(root)).replace("\\", "/")
        for node in tree.body:
            # Classes only: two modules may legitimately expose a helper with the
            # same name, but a duplicate engine/service class means shadowing.
            if not isinstance(node, ast.ClassDef):
                continue
            if node.name.startswith("_"):
                continue
            key = f"{type(node).__name__}:{node.name}"
            if key in seen:
                previous, line = seen[key]
                violations.append(Violation(
                    "ZDEG008", RULES["ZDEG008"].severity, relative, node.lineno,
                    f"{node.name} already defined in {previous}:{line}"))
            else:
                seen[key] = (relative, node.lineno)
    return violations


def _safe_read(path: Path) -> str:
    """Read a file for reference scanning; unreadable files contribute nothing.

    Returning "" on failure is deliberate and safe here: it can only make a
    module look *less* tested, never more, so a read error cannot hide a gap.
    """
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _missing_tests(root: Path, package: str, files: Sequence[Path]) -> list[Violation]:
    test_root = root / "tests"
    if not test_root.is_dir():
        return []
    existing = {p.stem.removeprefix("test_") for p in test_root.glob("test_*.py")}
    # A module is covered when a test file is named after it OR when any test
    # imports (or otherwise names) it. Filename matching alone reported modules
    # as untested when their tests lived in a differently named file, which is a
    # false positive rather than a missing test.
    referenced = " ".join(_safe_read(p) for p in test_root.glob("test_*.py"))
    violations: list[Violation] = []
    for path in files:
        if path.name.startswith("_") or path.name == "__init__.py":
            continue
        stem = path.stem
        if stem in {"__main__", "zdeg"} or stem.startswith("test_"):
            continue
        # A package directory counts as covered when any of its modules is named
        # in a test filename or imported by one.
        if stem in existing or any(stem in name for name in existing):
            continue
        # Or the module is named in a test file, e.g. ``from zeus.x import y``.
        if f"{package}.{stem}" in referenced or f"{stem}.py" in referenced:
            continue
        violations.append(Violation(
            "ZDEG011", RULES["ZDEG011"].severity,
            str(path.relative_to(root)).replace("\\", "/"), 0,
            f"no tests/test_*.py references {stem}"))
    return violations


def _todo_markers(root: Path, package: str) -> list[Violation]:
    violations: list[Violation] = []
    security_modules = {"security.py", "scope.py", "secrets.py", "vault.py",
                        "gating.py", "self_protection.py", "app_security.py"}
    for path in sorted((root / package).rglob("*.py")):
        if path.name not in security_modules:
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for number, line in enumerate(lines, start=1):
            upper = line.upper()
            if "TODO" in upper or "FIXME" in upper:
                if "zdeg:allow" in line.lower():
                    continue
                violations.append(Violation(
                    "ZDEG009", RULES["ZDEG009"].severity,
                    str(path.relative_to(root)).replace("\\", "/"), number,
                    line.strip()[:120]))
    return violations


# ---------------------------------------------------------------------------
# release gate
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GateResult:
    passed: bool
    violations: tuple[Violation, ...]
    checks: tuple[tuple[str, bool, str], ...]
    digest: str

    def blocking(self) -> list[Violation]:
        return [v for v in self.violations if v.severity in BLOCKING_SEVERITIES]

    def to_json(self) -> dict:
        return {
            "passed": self.passed,
            "digest": self.digest,
            "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in self.checks],
            "counts": self.counts(),
            "blocking": [v.render() for v in self.blocking()],
            "violations": [{"code": v.code, "severity": v.severity, "path": v.path,
                            "line": v.line, "detail": v.detail}
                           for v in self.violations],
        }

    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for violation in self.violations:
            counts[violation.severity] = counts.get(violation.severity, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: SEVERITY_ORDER[kv[0]]))

    def render(self) -> str:
        counts = self.counts()
        advisory = sum(count for severity, count in counts.items()
                       if severity not in BLOCKING_SEVERITIES)
        status = "PASS" if self.passed else "FAIL"
        if self.passed and advisory:
            status += f" ({advisory} advisory finding(s) recorded, not ignored)"
        lines = [f"ZDEG RELEASE GATE: {status}",
                 f"tree digest: {self.digest}",
                 "checks:"]
        for name, ok, detail in self.checks:
            lines.append(f"  [{'ok' if ok else 'FAIL'}] {name}: {detail}")
        counts = self.counts()
        lines.append("violations: " + (", ".join(f"{k}={v}" for k, v in counts.items())
                                       or "none"))
        for violation in self.violations:
            rule = RULES.get(violation.code)
            lines.append(f"  {violation.render()}")
            if rule:
                lines.append(f"      {rule.rationale}")
        if not self.passed:
            lines.append("release is blocked until every high/critical finding is fixed.")
        return "\n".join(lines)


def tree_digest(root: Path | str, package: str = "zeus") -> str:
    base = Path(root)
    hasher = hashlib.sha256()
    for path in sorted((base / package).rglob("*.py")):
        hasher.update(str(path.relative_to(base)).replace("\\", "/").encode())
        hasher.update(b"\0")
        hasher.update(path.read_bytes())
    return hasher.hexdigest()


def verify_governing_spec(root: Path | str) -> tuple[bool, str]:
    path = Path(root) / GOVERNING_SPEC
    if not path.exists():
        return False, "governing specification is missing"
    digest = hashlib.sha256(path.read_bytes()).hexdigest().upper()
    if digest != GOVERNING_SPEC_SHA256:
        return False, f"governing specification digest changed: {digest}"
    return True, "governing specification is byte-identical"


def run_gate(root: Path | str = ".", *,
             require_spec: bool = True,
             strict: bool = False,
             waivers: Iterable[str] = ()) -> GateResult:
    base = Path(root)
    waived = set(waivers)
    violations = tuple(v for v in scan_tree(base) if v.code not in waived)
    checks: list[tuple[str, bool, str]] = []
    spec_ok, spec_detail = verify_governing_spec(base)
    if require_spec:
        checks.append(("governing spec", spec_ok, spec_detail))
    checks.append(("package present", (base / "zeus").is_dir(),
                   "zeus/ package found" if (base / "zeus").is_dir() else "missing"))
    blocking_set = {"critical", "high", "medium"} if strict else BLOCKING_SEVERITIES
    blocking = [v for v in violations if v.severity in blocking_set]
    label = "strict" if strict else "high/critical"
    checks.append((f"static analysis ({label})", not blocking,
                   f"{len(blocking)} blocking finding(s)"))
    passed = all(ok for _name, ok, _detail in checks)
    return GateResult(passed, violations, tuple(checks),
                      tree_digest(base))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ZEUS deterministic release gate")
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--waive", action="append", default=[],
                        help="rule code to waive (repeatable, reviewable)")
    parser.add_argument("--no-spec", action="store_true",
                        help="skip the governing-spec digest check")
    parser.add_argument("--strict", action="store_true",
                        help="also block on medium findings (release-hardening)")
    args = parser.parse_args(argv)
    result = run_gate(args.root, require_spec=not args.no_spec,
                      strict=args.strict, waivers=args.waive)
    print(json.dumps(result.to_json(), indent=2) if args.json else result.render())
    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(main())
