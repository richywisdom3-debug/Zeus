"""A small Solidity source indexer.

This is not a compiler. It turns Solidity text into the structural facts the
audit engines need: contracts/libraries/interfaces, their inheritance, state
variables (with visibility and mutability), functions and modifiers (with
parameters, visibility, modifiers and body bounds), events, structs, enums,
errors and ``using`` directives. Line numbers are 1-based.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_ELEMENTARY = (
    "address|bool|string|bytes|byte|uint|int|uint8|uint16|uint24|uint32|uint40|"
    "uint48|uint56|uint64|uint72|uint80|uint88|uint96|uint104|uint112|uint120|"
    "uint128|uint136|uint144|uint152|uint160|uint168|uint176|uint184|uint192|"
    "uint200|uint208|uint216|uint224|uint232|uint240|uint248|uint256|"
    "int8|int16|int24|int32|int40|int48|int56|int64|int72|int80|int88|int96|"
    "int104|int112|int120|int128|int136|int144|int152|int160|int168|int176|"
    "int184|int192|int200|int208|int216|int224|int232|int240|int248|int256|"
    "bytes1|bytes2|bytes3|bytes4|bytes5|bytes6|bytes7|bytes8|bytes9|bytes10|"
    "bytes11|bytes12|bytes13|bytes14|bytes15|bytes16|bytes17|bytes18|bytes19|"
    "bytes20|bytes21|bytes22|bytes23|bytes24|bytes25|bytes26|bytes27|bytes28|"
    "bytes29|bytes30|bytes31|bytes32"
)
_TYPE = re.compile(r"^\s*(?:payable\s+)?(?:address|bool|string|bytes\d*|u?int\d*|"
                   r"[A-Za-z_]\w*)(?:\s*\.\s*[A-Za-z_]\w*)*"
                   r"(?:\s*\[\s*[^\]]*\s*\])*")
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_CONTRACT = re.compile(
    r"\b(abstract\s+)?(contract|library|interface)\s+([A-Za-z_$][\w$]*)"
    r"((?:\s+is\s+[^{]+)?)\s*\{")


@dataclass
class Param:
    type: str
    name: str = ""
    indexed: bool = False
    location: str = ""


@dataclass
class ParamDecl:
    """A top-level parameter declaration (always two slots: type then name)."""

    type: str
    name: str = ""
    indexed: bool = False
    location: str = ""


@dataclass
class FunctionInfo:
    name: str
    kind: str                      # function | constructor | receive | fallback | modifier
    contract: str
    visibility: str = "public"     # solidity default for functions is public
    mutability: str = ""           # pure | view | payable
    virtual: bool = False
    override: bool = False
    params: list[Param] = field(default_factory=list)
    returns: list[Param] = field(default_factory=list)
    modifiers: list[str] = field(default_factory=list)
    body: str = ""
    body_start: int = 0            # 1-based line of '{'
    body_end: int = 0              # 1-based line of '}'
    doc: str = ""
    calls: list[str] = field(default_factory=list)       # internal functions called
    external_calls: list[str] = field(default_factory=list)  # low-level calls

    @property
    def signature(self) -> str:
        args = ",".join(p.type for p in self.params)
        return f"{self.name}({args})"

    @property
    def qualified(self) -> str:
        return f"{self.contract}.{self.name}" if self.contract else self.name

    @property
    def is_external_visible(self) -> bool:
        return self.visibility in ("external", "public")

    @property
    def state_changing(self) -> bool:
        return self.mutability not in ("view", "pure")


@dataclass
class StateVar:
    name: str
    type: str
    visibility: str = "internal"
    constant: bool = False
    immutable: bool = False
    contract: str = ""


@dataclass
class ModifierInfo:
    name: str
    params: list[Param] = field(default_factory=list)
    body: str = ""
    contract: str = ""


@dataclass
class ContractInfo:
    name: str
    kind: str
    abstract: bool = False
    bases: list[str] = field(default_factory=list)
    functions: list[FunctionInfo] = field(default_factory=list)
    modifiers: list[ModifierInfo] = field(default_factory=list)
    state_vars: list[StateVar] = field(default_factory=list)
    events: list[str] = field(default_factory=list)
    structs: dict[str, list[Param]] = field(default_factory=dict)
    enums: dict[str, list[str]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    using: list[str] = field(default_factory=list)
    file: str = ""
    line: int = 0
    end_line: int = 0

    def functions_named(self, name: str) -> list[FunctionInfo]:
        return [f for f in self.functions if f.name == name]


@dataclass
class SourceFile:
    path: str
    text: str
    contracts: list[ContractInfo] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    pragma: list[str] = field(default_factory=list)
    functions: list[FunctionInfo] = field(default_factory=list)
    free_constants: list[StateVar] = field(default_factory=list)

    def contract(self, name: str) -> ContractInfo | None:
        for c in self.contracts:
            if c.name == name:
                return c
        return None

    def lines(self) -> list[str]:
        return self.text.splitlines()


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    out, depth, current = [], 0, []
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        if ch == sep and depth == 0:
            out.append("".join(current))
            current = []
        else:
            current.append(ch)
    if "".join(current).strip():
        out.append("".join(current))
    return [p.strip() for p in out if p.strip()]


def parse_params(text: str, *, allow_named: bool = True) -> list[Param]:
    """Parse a comma-separated Solidity parameter list.

    ``allow_named`` keeps only declarations that have a type (values passed at a
    call site are skipped).
    """
    params: list[Param] = []
    for raw in _split_top_level(text or ""):
        if not raw:
            continue
        if raw.startswith(("mapping", "function")):
            # mapping types contain commas inside (...) - handled by depth split
            pass
        if not allow_named:
            # call argument: keep as-is, no type/name split
            if raw.startswith(("memory", "calldata", "storage")):
                raw = raw.split(None, 1)[-1]
            params.append(Param(type=raw, name=""))
            continue
        m = _TYPE.match(raw)
        if not m:
            continue
        type_name = m.group(0).strip()
        rest = raw[m.end():].strip()
        # remove location keywords
        location = ""
        indexed = False
        tokens = rest.split()
        while tokens and tokens[0] in ("memory", "calldata", "storage", "payable"):
            if tokens[0] != "payable":
                location = tokens[0]
            tokens.pop(0)
        if tokens and tokens[0] == "indexed":
            indexed = True
            tokens.pop(0)
        name = tokens[0] if tokens else ""
        if name and not _IDENT.fullmatch(name):
            name = ""
        params.append(Param(type=type_name, name=name, indexed=indexed, location=location))
    return params


def _find_matching(text: str, start: int, open_ch: str = "{", close_ch: str = "}") -> int:
    """Index of the matching close character for the opener at ``start``."""
    depth = 0
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if ch in "'\"":
            q = ch
            i += 1
            while i < n and text[i] != q:
                if text[i] == "\\":
                    i += 1
                i += 1
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _strip_comments(text: str) -> str:
    """Replace comments and strings with spaces, keeping length and newlines."""
    out = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            seg = text[i:j]
            out.append("".join("\n" if c == "\n" else " " for c in seg))
            i = j
        elif ch in "'\"":
            q = ch
            j = i + 1
            while j < n and text[j] != q:
                if text[j] == "\\":
                    j += 1
                j += 1
            j = min(n, j + 1)
            out.append(text[i:j])
            i = j
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _parse_function(head: str, contract: str, *, kind: str = "") -> tuple[FunctionInfo | None, str]:
    """Parse a function/modifier header (everything before its body or ';')."""
    head = " ".join(head.split())
    m = re.match(r"^(function|modifier|constructor|receive|fallback)\b\s*(.*)$", head)
    if not m:
        return None, ""
    keyword, rest = m.group(1), m.group(2)
    name = ""
    if keyword in ("function", "modifier"):
        nm = _IDENT.match(rest.strip())
        if not nm:
            return None, ""
        name = nm.group(0)
        rest = rest.strip()[len(name):]
    rest = rest.strip()
    info = FunctionInfo(name=name, kind=kind or keyword, contract=contract)
    if rest.startswith("("):
        close = _find_matching(rest, 0, "(", ")")
        if close < 0:
            return None, rest
        info.params = parse_params(rest[1:close])
        rest = rest[close + 1:]
    # visibility, mutability, returns, modifiers
    rest = rest.strip()
    ret_match = re.search(r"\breturns\s*\(", rest)
    returns_text = ""
    if ret_match:
        idx = rest.find("(", ret_match.end() - 1)
        close = _find_matching(rest, idx, "(", ")")
        if close > 0:
            returns_text = rest[idx + 1:close]
            rest = rest[:ret_match.start()] + rest[close + 1:]
    info.returns = parse_params(returns_text)
    tokens = rest.split()
    # modifier tokens may be "onlyOwner" or "onlyRole(ADMIN)"
    i = 0
    pending = []
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        if low in ("external", "public", "internal", "private"):
            info.visibility = low
        elif low in ("view", "pure", "payable"):
            info.mutability = low
        elif low == "virtual":
            info.virtual = True
        elif low == "override" or low.startswith("override("):
            info.override = True
            if tok.count("(") > tok.count(")"):
                while i + 1 < len(tokens) and tok.count("(") > tok.count(")"):
                    i += 1
                    tok += " " + tokens[i]
        elif low.startswith("returns"):
            pass
        else:
            # modifier invocation possibly with arguments
            text = tok
            while text.count("(") > text.count(")") and i + 1 < len(tokens):
                i += 1
                text += tokens[i]
            pending.append(text)
        i += 1
    info.modifiers = pending
    if info.kind in ("constructor", "receive", "fallback"):
        info.name = info.name or info.kind
    return info, ""


def parse_source(text: str, path: str = "<memory>") -> SourceFile:
    """Parse Solidity text into a :class:`SourceFile`."""
    src = SourceFile(path=path, text=text)
    clean = _strip_comments(text)
    for m in re.finditer(r"\bpragma\s+(solidity|abicoder)\s+[^;]+;", clean):
        src.pragma.append(" ".join(m.group(0).split()))
    for m in re.finditer(r"\bimport\s+(?:[^;]*?\bfrom\s+)?[\"']([^\"']+)[\"']", clean):
        src.imports.append(m.group(1))
    pos = 0
    while True:
        m = _CONTRACT.search(clean, pos)
        if not m:
            break
        open_idx = m.end() - 1
        close_idx = _find_matching(clean, open_idx)
        if close_idx < 0:
            close_idx = len(clean) - 1
        contract = ContractInfo(
            name=m.group(3), kind=m.group(2), abstract=bool(m.group(1)),
            file=path, line=_line_of(clean, m.start()), end_line=_line_of(clean, close_idx))
        bases_text = m.group(4)
        bases_text = bases_text[len(" is "):] if "is" in bases_text else ""
        for base in _split_top_level(bases_text):
            base_name = _IDENT.match(base.strip().lstrip("("))
            if base_name:
                contract.bases.append(base_name.group(0))
        _parse_members(clean, text, open_idx + 1, close_idx, contract)
        src.contracts.append(contract)
        pos = close_idx + 1
    # file-level functions (free functions)
    for m in re.finditer(r"^\s*function\s+[A-Za-z_]\w*\s*\(", clean, re.M):
        if any(c.line <= _line_of(clean, m.start()) <= c.end_line for c in src.contracts):
            continue
        end = _statement_end(clean, m.start())
        head = clean[m.start():end]
        fn, _ = _parse_function(head, "")
        if fn is not None:
            fn.body_start, fn.body_end = _line_of(clean, m.start()), _line_of(clean, end)
            fn.body = text[m.start():end]
            src.functions.append(fn)
    return src


def _statement_end(clean: str, start: int) -> int:
    """End offset of the member starting at ``start``: body brace or ';'."""
    i = start
    n = len(clean)
    paren = 0
    while i < n:
        ch = clean[i]
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "{" and paren == 0:
            prev = clean[i - 1] if i > 0 else " "
            if not prev.isspace() and (prev.isalnum() or prev in "_$)"):
                # call options ({value: x}) or CREATE2 salt ({salt: x}) inside a body:
                # skip the brace group and keep scanning for the statement terminator.
                close = _find_matching(clean, i)
                if close < 0:
                    return n
                i = close + 1
                continue
            close = _find_matching(clean, i)
            return close if close >= 0 else n
        elif ch == ";" and paren == 0:
            return i
        i += 1
    return n


def _parse_members(clean: str, text: str, start: int, end: int, contract: ContractInfo) -> None:
    i = start
    while i < end:
        while i < end and clean[i] in " \t\r\n;":
            i += 1
        if i >= end:
            break
        stop = _statement_end(clean, i)
        segment = clean[i:stop + 1] if stop < len(clean) else clean[i:stop]
        stmt = segment.strip()
        line = _line_of(clean, i)
        if not stmt:
            i = stop + 1
            continue
        if re.match(r"^(function|modifier|constructor|receive|fallback)\b", stmt):
            head = segment[:segment.find("{")] if "{" in segment else segment
            fn, _ = _parse_function(head, contract.name)
            if fn is not None:
                fn.body_start = line
                fn.body_end = _line_of(clean, stop) if stop < len(clean) else line
                fn.body = text[i:stop + 1] if stop < len(clean) else text[i:stop]
                if fn.kind == "modifier":
                    contract.modifiers.append(ModifierInfo(
                        name=fn.name, params=fn.params, body=fn.body, contract=contract.name))
                else:
                    contract.functions.append(fn)
        elif stmt.startswith("struct") or stmt.startswith("enum"):
            kind, name = stmt.split(None, 2)[:2]
            brace = segment.find("{")
            inner = segment[brace + 1:segment.rfind("}")] if brace >= 0 and "}" in segment else ""
            if kind == "struct":
                names = []
                for raw in _split_top_level(inner, ";"):
                    raw = raw.strip()
                    if not raw:
                        continue
                    names.extend(parse_params(raw))
                contract.structs[name] = names
            else:
                contract.enums[name] = [x.strip() for x in inner.split(",") if x.strip()]
        elif stmt.startswith("event"):
            m = re.match(r"event\s+([A-Za-z_]\w*)\s*\(", stmt)
            if m:
                contract.events.append(m.group(1))
        elif stmt.startswith("error"):
            m = re.match(r"error\s+([A-Za-z_]\w*)\s*\(", stmt)
            if m:
                contract.errors.append(m.group(1))
        elif stmt.startswith("using"):
            contract.using.append(" ".join(stmt.rstrip(";").split()))
        else:
            var = _parse_state_var(stmt, contract.name)
            if var is not None and var.type and var.name:
                contract.state_vars.append(var)
        i = stop + 1


_STATE_VAR = re.compile(
    r"^(?P<type>(?:mapping\s*\([^)]*\)|[A-Za-z_][\w$.]*(?:\s*\[[^\]]*\])*))"
    r"(?=\s)"
    r"(?:\s+(?:(?P<vis>public|private|internal|external)(?=\s))?"
    r"(?:(?P<mut>constant|immutable)(?=\s))?)?"
    r"\s*(?P<name>[A-Za-z_$][\w$]*)\s*(?:=[^;]*)?\s*;$")

_RESERVED = {"function", "event", "modifier", "struct", "enum", "error", "using", "import",
             "constructor", "receive", "fallback"}


def _parse_state_var(stmt: str, contract: str) -> StateVar | None:
    """Parse ``Type [visibility] [constant|immutable] name [= value];``."""
    normal = " ".join(stmt.split()).strip().rstrip(";").strip()
    m = _STATE_VAR.match(normal + ";")
    if not m:
        return None
    if m.group("name") in _RESERVED or m.group("type") in _RESERVED:
        return None
    return StateVar(name=m.group("name"), type=m.group("type"),
                    visibility=m.group("vis") or "internal",
                    constant=bool(m.group("mut") == "constant"),
                    immutable=bool(m.group("mut") == "immutable"),
                    contract=contract)
