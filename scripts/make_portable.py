"""Build the portable ShellHunt zip (no install needed).

Usage: python scripts/make_portable.py [dist/ShellHunt] [out.zip]
Zips the PyInstaller output folder plus README/USER_GUIDE/LICENSE into
ShellHunt-Portable-<version>-Windows-x64.zip. The release workflow
attaches it next to the installer so users can choose either.
"""
from __future__ import annotations

import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from shellhunt import __version__  # noqa: E402

DOCS = ("README.md", "USER_GUIDE.md", "LICENSE", "THIRD_PARTY_NOTICES.md")


def make_portable(app_dir: Path, out_zip: Path) -> Path:
    app_dir = Path(app_dir)
    if not app_dir.is_dir():
        raise FileNotFoundError(f"app folder not found: {app_dir}")
    out_zip = Path(out_zip)
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    prefix = f"ShellHunt-Portable-{__version__}"
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(app_dir.rglob("*")):
            if path.is_file():
                archive.write(path, f"{prefix}/{path.relative_to(app_dir)}")
        for name in DOCS:
            doc = ROOT / name
            if doc.is_file():
                archive.write(doc, f"{prefix}/Documentation/{name}")
        archive.writestr(
            f"{prefix}/PORTABLE-README.txt",
            f"ShellHunt-Pro v{__version__} portable — no installation.\n"
            "Run ShellHunt.exe. Settings/recents are kept in "
            "%USERPROFILE%\\.shellhunt\\settings.json, same as the "
            "installed version, so both stay in sync.\n")
    return out_zip


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    app_dir = Path(args[0]) if args else ROOT / "dist" / "ShellHunt"
    out_zip = (Path(args[1]) if len(args) > 1 else
               ROOT / "dist" / f"ShellHunt-Portable-{__version__}-Windows-x64.zip")
    print(make_portable(app_dir, out_zip))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
