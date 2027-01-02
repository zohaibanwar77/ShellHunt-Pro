#!/usr/bin/env python3
"""Write/verify SHA256SUMS.txt for release artifacts.

Usage:
  python scripts/make_sha256sums.py dist/ShellHunt-Setup-*.exe dist/*.zip
  python scripts/make_sha256sums.py --verify dist/SHA256SUMS.txt
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from shellhunt.checksums import make_sums, verify_sums  # noqa: E402


def main(argv) -> int:
    if argv[:1] == ["--verify"] and len(argv) == 2:
        sums = Path(argv[1])
        result = verify_sums(sums.parent, sums.read_text(encoding="utf-8"))
        for name, status in sorted(result["files"].items()):
            print(f"{status:9} {name}")
        print("OK — all files match" if result["ok"] else "FAILED")
        return 0 if result["ok"] else 1
    if not argv:
        print(__doc__)
        return 2
    paths = [Path(p) for p in argv]
    out = paths[0].parent / "SHA256SUMS.txt"
    out.write_text(make_sums(paths), encoding="utf-8")
    print(out.read_text(encoding="utf-8"), end="")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
