"""Generate a CycloneDX SBOM for ZEUS from the declared dependency manifest.

The component list is the intersection of what ``requirements.txt`` declares and
what is actually installed in the running interpreter. A declared package that is
not installed is reported with ``MISSING`` in its version so the gap is visible
rather than silently dropped. Hashes are taken over the manifests that were read;
the packages themselves are not hashed because no wheels are vendored here.

Usage::

    python tools/make_sbom.py [--out docs/SBOM.cdx.json]
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata as metadata
import json
import platform
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = ("requirements.txt", "pyproject.toml")


def _declared_packages() -> list[str]:
    text = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    names: list[str] = []
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if not line or line.startswith("-"):
            continue
        name = re.split(r"[<>=!~\[; ]", line)[0].strip()
        if name and name.lower() not in {item.lower() for item in names}:
            names.append(name)
    return sorted(names, key=str.lower)


def _digest(relative: str) -> str:
    return hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()


def build() -> dict:
    components = []
    for name in _declared_packages():
        try:
            version = metadata.version(name)
            missing = False
        except metadata.PackageNotFoundError:
            version = "MISSING"
            missing = True
        component = {
            "type": "library",
            "name": name,
            "version": version,
            "purl": f"pkg:pypi/{name.lower()}@{version}" if not missing else f"pkg:pypi/{name.lower()}",
            "scope": "required",
            "properties": [
                {"name": "zeus:installed", "value": "false" if missing else "true"},
            ],
        }
        components.append(component)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:"
        + hashlib.sha256(
            json.dumps([c["name"] + c["version"] for c in components]).encode()
        ).hexdigest()[:32],
        "version": 1,
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tools": {"components": [{"type": "application", "name": "zeus-make-sbom",
                                      "version": "1.0"}]},
            "component": {
                "type": "application",
                "name": "zeus-ops",
                "version": "9.3.0",
                "description": "ZEUS security operations and intelligence platform (PySide6)",
                "licenses": [{"license": {"name": "Proprietary"}}],
            },
            "properties": [
                {"name": "zeus:python", "value": sys.version.split()[0]},
                {"name": "zeus:platform", "value": platform.platform()},
                *[
                    {"name": f"zeus:manifest-sha256:{name}", "value": _digest(name)}
                    for name in MANIFESTS
                ],
            ],
        },
        "components": components,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="docs/SBOM.cdx.json")
    args = parser.parse_args()
    target = (ROOT / args.out).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = build()
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    missing = [c["name"] for c in payload["components"] if c["version"] == "MISSING"]
    print(f"wrote {target.relative_to(ROOT).as_posix()} "
          f"({len(payload['components'])} components, {len(missing)} missing)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
