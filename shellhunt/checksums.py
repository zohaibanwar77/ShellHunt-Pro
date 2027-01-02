"""SHA256SUMS generation + verification for release artifacts.

Until code signing is approved, every release ships a ``SHA256SUMS.txt``
so users can verify the installer/portable they downloaded is byte-for-byte
the file built by GitHub Actions. Pure stdlib, offline, never raises on
bad input lines (they are reported, not trusted).
"""
from __future__ import annotations

import hashlib
from pathlib import Path

CHUNK = 256 * 1024


def sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            hasher.update(block)
    return hasher.hexdigest()


def make_sums(paths) -> str:
    """Render SHA256SUMS text (``<hex>  <name>`` lines, name-sorted)."""
    lines = []
    for path in sorted((Path(p) for p in paths), key=lambda p: p.name):
        lines.append(f"{sha256_file(path)}  {path.name}")
    return "\n".join(lines) + ("\n" if lines else "")


def parse_sums(text: str) -> dict:
    """Parse SHA256SUMS text into {filename: hex}; malformed lines skipped."""
    out = {}
    for line in str(text or "").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        digest, name = parts[0].lower(), parts[1].strip().lstrip("*")
        name = Path(name).name
        if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
            out[name] = digest
    return out


def verify_sums(directory, sums_text: str) -> dict:
    """Verify every listed file in ``directory`` against the sums text."""
    directory = Path(directory)
    expected = parse_sums(sums_text)
    results = {}
    for name, digest in expected.items():
        target = directory / name
        if not target.is_file():
            results[name] = "missing"
        elif sha256_file(target) == digest:
            results[name] = "ok"
        else:
            results[name] = "mismatch"
    ok = bool(results) and all(v == "ok" for v in results.values())
    return {"ok": ok, "files": results}
