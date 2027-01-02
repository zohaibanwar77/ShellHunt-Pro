#!/usr/bin/env python3
"""Generate a CycloneDX SBOM (docs/sbom.cdx.json) for supply-chain trust.

Lists the application, its (zero) runtime dependencies and the optional
GUI dependency, with hashes of the bundled detection data files so a
reviewer can verify exactly what shipped. Regenerate each release.
"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_sbom() -> dict:
    import sys
    sys.path.insert(0, str(ROOT))
    from shellhunt._version import __version__
    components = [{
        "type": "library", "name": "PySide6",
        "version": ">=6.7,<7", "scope": "optional",
        "description": "Desktop GUI only; CLI/core has zero runtime "
                       "dependencies (Python standard library).",
        "licenses": [{"license": {"id": "LGPL-3.0-only"}}],
    }]
    for name, rel in (("signatures.json", "shellhunt/signatures.json"),
                      ("rules.json", "rules.json"),
                      ("wp-vuln-db.json", "docs/wp-vuln-db.json"),
                      ("rules-feed.json", "docs/rules-feed.json")):
        path = ROOT / rel
        if path.is_file():
            components.append({
                "type": "data", "name": name,
                "hashes": [{"alg": "SHA-256", "content": _sha(path)}],
                "description": "Detection data, SHA-256 pinned in the "
                               "signed rules feed manifest."})
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {
            "component": {
                "type": "application", "name": "ShellHunt-Pro",
                "version": __version__,
                "licenses": [{"license": {"id": "MIT"}}],
                "author": "Zohaib Anwar",
                "externalReferences": [{
                    "type": "website",
                    "url": "https://zohaibanwar77.github.io/ShellHunt-Pro/"}],
            },
            "tools": [{"vendor": "ShellHunt-Pro",
                       "name": "scripts/make_sbom.py"}],
        },
        "components": components,
    }


def main() -> int:
    out = ROOT / "docs" / "sbom.cdx.json"
    out.write_text(json.dumps(build_sbom(), indent=2) + "\n",
                   encoding="utf-8")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
