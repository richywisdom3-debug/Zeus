"""Technology stack and contract feature detection (directive Parts 1-3).

Reads a project directory and reports the languages, compiler versions,
build frameworks, token/proxy standards, access-control patterns, oracles,
bridge hooks, assembly use and external-call surface. The exploit planner uses
the profile to know which engines and exploit classes are relevant.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

__all__ = ["TechProfile", "detect", "detect_source", "project_sources", "relevant_classes"]

_STANDARD_PATTERNS = {
    "ERC20": r"\b(?:function\s+(?:totalSupply|transferFrom|approve)\s*\(|contract\s+\w*ERC20|IERC20)",
    "ERC721": r"\bERC721\b|function\s+ownerOf\s*\(|function\s+safeTransferFrom\s*\(",
    "ERC1155": r"\bERC1155\b",
    "ERC4626": r"\bERC4626\b|function\s+(?:asset|totalAssets|convertToShares)\s*\(",
    "ERC2612": r"\bpermit\s*\([^)]*uint8\s+v",
    "ERC1967": r"\b1967\b|implementation\(\)",
    "UUPS": r"\bUUPSUpgradeable\b|_authorizeUpgrade",
    "TransparentProxy": r"\bTransparentUpgradeableProxy\b",
}

_FEATURE_PATTERNS = {
    "oracle": r"\b(?:latestRoundData|getReserves|getAmountOut|observe\s*\(|slot0\s*\()",
    "flashloan": r"\b(?:flashLoan|flash\s*\(|onFlashLoan|makeFlashLoan|IFlashLoanReceiver|ERC3156)",
    "bridge": r"\b(?:endpoint|messenger|LayerZero|lzReceive|ccipReceive|relayMessage|bridge)",
    "access_control": r"\b(?:onlyOwner|onlyAdmin|onlyRole|onlyMinter|onlyOperator|Ownable|AccessControl|hasRole\s*\()",
    "unprotected_init": r"\b(?:initialize|init|setup)\s*\([^)]*\)\s*(?:external|public)",
    "assembly": r"\bassembly\s*\{",
    "delegatecall": r"\bdelegatecall\s*\(",
    "external_call": r"\.(?:call|send|transfer)\s*(?:\{|\()",
    "signature": r"\becrecover\s*\(|ECDSA",
    "randomness": r"\b(?:block\.timestamp|blockhash|block\.difficulty|block\.prevrandao|keccak256\s*\([^)]*block)",
    "upgradeable": r"\b(?:upgradeTo|upgradeToAndCall|_upgradeTo)\b",
    "payable": r"\bpayable\b",
    "selfdestruct": r"\bselfdestruct\s*\(|\bsuicide\s*\(",
    "math_rounding": r"\b(?:mulDiv|round|precision|feeless|fee\s*/\s*)",
}

_FRAMEWORK_FILES = {
    "foundry": ("foundry.toml",),
    "hardhat": ("hardhat.config.js", "hardhat.config.ts", "hardhat.config.cjs"),
    "truffle": ("truffle-config.js", "truffle.js"),
    "brownie": ("brownie-config.yaml", "brownie-config.yml"),
    "ape": ("ape-config.yaml", "ape-config.yml"),
}


@dataclass
class TechProfile:
    root: str = ""
    languages: list[str] = field(default_factory=list)
    compiler_versions: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    standards: list[str] = field(default_factory=list)
    features: list[str] = field(default_factory=list)
    files: list[dict[str, Any]] = field(default_factory=list)
    access_control: list[str] = field(default_factory=list)
    external_call_sites: int = 0
    assembly_blocks: int = 0
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def project_sources(root: str | Path) -> list[Path]:
    base = Path(root).expanduser()
    if base.is_file():
        return [base]
    out: list[Path] = []
    for pattern in ("**/*.sol", "**/*.vy"):
        for path in sorted(base.glob(pattern)):
            if any(part in (".git", "node_modules", "lib", "out", "cache", "build")
                   for part in path.parts):
                continue
            out.append(path)
    return out


def detect_source(source: str, *, name: str = "") -> dict[str, Any]:
    """Per-source features used both by :func:`detect` and by the engines."""
    text = source
    compiler: list[str] = []
    for match in re.finditer(r"pragma\s+solidity\s+([^;]+);", text):
        compiler.append(match.group(1).strip())
    for match in re.finditer(r"#\s*@version\s+([^\s]+)", text):
        compiler.append(match.group(1).strip())
    standards = sorted(name_ for name_, rx in _STANDARD_PATTERNS.items() if re.search(rx, text))
    features = sorted(name_ for name_, rx in _FEATURE_PATTERNS.items() if re.search(rx, text))
    access = sorted(set(re.findall(
        r"\b(onlyOwner|onlyAdmin|onlyRole|onlyMinter|onlyOperator|onlyKeeper|onlyGovernance)\b", text)))
    return {
        "name": name,
        "language": "vyper" if name.endswith(".vy") else ("solidity" if name.endswith(".sol") else "unknown"),
        "compiler_versions": compiler,
        "standards": standards,
        "features": features,
        "access_control": access,
        "external_call_sites": len(re.findall(r"\.(?:call|send|transfer)\s*(?:\{|\()", text)),
        "assembly_blocks": len(re.findall(r"\bassembly\s*\{", text)),
    }


def detect(root: str | Path) -> TechProfile:
    base = Path(root).expanduser()
    profile = TechProfile(root=str(base))
    search_root = base.parent if base.is_file() else base
    for framework, names in _FRAMEWORK_FILES.items():
        if any((search_root / name).is_file() for name in names):
            profile.frameworks.append(framework)
    for manifest in ("package.json", "pyproject.toml", "requirements.txt"):
        path = search_root / manifest
        if path.is_file():
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for framework in ("hardhat", "truffle", "brownie", "eth-brownie", "ape", "web3"):
                if framework in text and framework not in profile.frameworks:
                    profile.frameworks.append(framework)
    languages: set[str] = set()
    compilers: set[str] = set()
    standards: set[str] = set()
    features: set[str] = set()
    access: set[str] = set()
    for path in project_sources(base):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            profile.notes.append(f"unreadable: {path}")
            continue
        info = detect_source(text, name=str(path))
        languages.add(info["language"])
        compilers.update(info["compiler_versions"])
        standards.update(info["standards"])
        features.update(info["features"])
        access.update(info["access_control"])
        profile.external_call_sites += info["external_call_sites"]
        profile.assembly_blocks += info["assembly_blocks"]
        profile.files.append({"path": str(path), **{k: v for k, v in info.items() if k != "name"}})
    profile.languages = sorted(languages)
    profile.compiler_versions = sorted(compilers)
    profile.standards = sorted(standards)
    profile.features = sorted(features)
    profile.access_control = sorted(access)
    if not profile.files:
        profile.notes.append("no Solidity/Vyper sources found")
    return profile


_RULE_CLASS_HINTS = {
    "reentrancy": "reentrancy", "external_call": "reentrancy",
    "access_control": "access_control", "unprotected_init": "init_unprotected",
    "randomness": "predictable_randomness", "flashloan": "flashloan",
    "delegatecall": "proxy_hijack", "upgradeable": "proxy_hijack",
    "bridge": "crosschain_replay", "math_rounding": "fee_rounding",
}


def relevant_classes(profile: TechProfile) -> list[str]:
    """Exploit classes that the detected features make testable."""
    from .exploit import catalogue
    picked: set[str] = set()
    for feature in profile.features:
        if feature in _RULE_CLASS_HINTS:
            picked.add(_RULE_CLASS_HINTS[feature])
    if "oracle" in profile.features:
        picked.update({"price_manipulation", "oracle_staleness"})
    if "signature" in profile.features:
        picked.update({"signature_replay", "signature_malleability"})
    if "ERC4626" in profile.standards or "payable" in profile.features:
        picked.update({"share_inflation", "drain"})
    return sorted(c for c in picked if catalogue.get(c) is not None)
