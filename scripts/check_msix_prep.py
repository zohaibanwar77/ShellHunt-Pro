#!/usr/bin/env python3
"""Validate MSIX/Microsoft Store prep files before packaging.

Checks the manifest is well-formed XML, its version matches
shellhunt/_version.py, the listing JSON parses, and reports any
Partner Center placeholders still to replace.  Exit 0 = prep files
healthy (placeholders are reported, not fatal, until submission);
exit 1 = a real inconsistency.  See docs/MSIX_MICROSOFT_STORE.md.
"""
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NS = {"m": "http://schemas.microsoft.com/appx/manifest/foundation/windows10"}


def main() -> int:
    problems, notes = [], []
    manifest_path = ROOT / "packaging" / "msix" / "AppxManifest.xml"
    try:
        manifest = ET.parse(manifest_path).getroot()
    except (OSError, ET.ParseError) as exc:
        print(f"FAIL: cannot parse {manifest_path}: {exc}")
        return 1
    identity = manifest.find("m:Identity", NS)
    version_py = (ROOT / "shellhunt" / "_version.py").read_text(
        encoding="utf-8")
    match = re.search(r'__version__\s*=\s*"([^"]+)"', version_py)
    app_version = match.group(1) if match else "?"
    manifest_version = identity.get("Version", "") if identity is not None \
        else ""
    if manifest_version != f"{app_version}.0":
        problems.append(
            f"manifest Version {manifest_version!r} != app version "
            f"{app_version}.0 (shellhunt/_version.py)")
    for attr in ("Name", "Publisher"):
        value = identity.get(attr, "") if identity is not None else ""
        if "REPLACE_WITH_PARTNER_CENTER" in value:
            notes.append(f"Identity/@{attr} still a Partner Center "
                         "placeholder (replace before submission)")
    app = manifest.find(".//m:Application", NS)
    if app is None or app.get("Executable") != "ShellHunt.exe":
        problems.append("Application Executable must be ShellHunt.exe")
    try:
        listing = json.loads((ROOT / "packaging" / "msix" /
                              "store-listing.json").read_text(
                                  encoding="utf-8"))
        if listing.get("app_name") != "ShellHunt-Pro":
            problems.append("store-listing.json app_name must be ShellHunt-Pro")
    except (OSError, json.JSONDecodeError) as exc:
        problems.append(f"store-listing.json unreadable: {exc}")
    for note in notes:
        print(f"NOTE: {note}")
    for problem in problems:
        print(f"FAIL: {problem}")
    if problems:
        return 1
    print(f"MSIX prep OK (app v{app_version}, manifest "
          f"{manifest_version}, listing parsed).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
