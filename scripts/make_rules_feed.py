#!/usr/bin/env python3
"""Regenerate docs/rules-feed.json from the bundled data files.

Run after changing shellhunt/signatures.json or rules.json (and bumping
their "version" fields). The manifest pins each file's SHA-256 so the
in-app auto-update only applies byte-identical, verified data.
"""
import hashlib
import json
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = "https://raw.githubusercontent.com/zohaibanwar77/ShellHunt-Pro/main"
SOURCES = [
    ("signatures.json", ROOT / "shellhunt" / "signatures.json",
     f"{RAW}/shellhunt/signatures.json"),
    ("rules.json", ROOT / "rules.json", f"{RAW}/rules.json"),
]


def main() -> int:
    files = []
    for name, path, url in SOURCES:
        data = path.read_bytes()
        version = str(json.loads(data).get("version", ""))
        if not version:
            raise SystemExit(f"{path} has no \"version\" field — add one first")
        files.append({"name": name, "version": version, "url": url,
                      "sha256": hashlib.sha256(data).hexdigest(),
                      "size": len(data)})
    manifest = {"feed_version": date.today().isoformat(),
                "generated": date.today().isoformat(), "files": files}
    out = ROOT / "docs" / "rules-feed.json"
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    for entry in files:
        print(f"  {entry['name']} v{entry['version']} {entry['sha256'][:16]}…")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
