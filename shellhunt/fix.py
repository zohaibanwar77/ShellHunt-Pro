"""Read+write remediation inside the tool (v6.0).

Cleaning is opt-in and permission-gated: the caller must pass
``confirmed=True`` (the GUI asks the user first).  Every fix writes a
verified backup copy + manifest entry before touching the original,
and can be undone with :func:`undo_fix`.  Only clearly injected lines
(eval/base64 payloads, external script tags) are removed; legitimate
code is never rewritten.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

_INJECTED_LINE = re.compile(
    r"(eval\s*\(\s*(base64_decode|gzinflate|str_rot13)|"
    r"<script[^>]+src=[\"']https?://|"
    r"@include\s*\(\s*['\"]https?://|"
    r"assert\s*\(\s*\$_(GET|POST|REQUEST))", re.IGNORECASE)


def plan_fix(path: Path) -> dict:
    """Dry-run: which lines would be removed.  Never modifies."""
    path = Path(path)
    try:
        lines = path.read_text(encoding="utf-8",
                               errors="replace").splitlines()
    except OSError as exc:
        return {"status": "unavailable", "reason": str(exc), "lines": []}
    bad = [{"line": i + 1, "preview": line.strip()[:160]}
           for i, line in enumerate(lines) if _INJECTED_LINE.search(line)]
    return {"status": "ok", "path": str(path), "lines": bad,
            "fixable": bool(bad)}


def apply_fix(path: Path, backup_dir: Path, confirmed: bool = False) -> dict:
    if not confirmed:
        return {"status": "needs_permission",
                "reason": "User permission required before modifying "
                          "any file."}
    path, backup_dir = Path(path), Path(backup_dir)
    plan = plan_fix(path)
    if not plan.get("fixable"):
        return {"status": "nothing_to_fix", "path": str(path)}
    backup_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    backup = backup_dir / (digest[:12] + "_" + path.name + ".backup")
    shutil.copy2(path, backup)
    if hashlib.sha256(backup.read_bytes()).hexdigest() != digest:
        return {"status": "failed",
                "reason": "Backup verify failed; original untouched."}
    lines = path.read_text(encoding="utf-8",
                           errors="replace").splitlines()
    kept = [l for l in lines if not _INJECTED_LINE.search(l)]
    path.write_text("\n".join(kept) + "\n", encoding="utf-8")
    manifest_path = backup_dir / "fix-manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception:
        manifest = {"items": []}
    item = {"original": str(path), "backup": str(backup),
            "sha256_before": digest,
            "removed_lines": [b["line"] for b in plan["lines"]],
            "time": datetime.now(timezone.utc).isoformat()}
    manifest["items"].append(item)
    manifest_path.write_text(json.dumps(manifest, indent=2),
                             encoding="utf-8")
    return {"status": "fixed", **item}


def undo_fix(backup_dir: Path, original: str) -> dict:
    manifest = json.loads(
        (Path(backup_dir) / "fix-manifest.json").read_text(
            encoding="utf-8"))
    for item in reversed(manifest["items"]):
        if item["original"] == original:
            shutil.copy2(item["backup"], original)
            ok = hashlib.sha256(
                Path(original).read_bytes()).hexdigest() == \
                item["sha256_before"]
            return {"status": "restored", "sha256_ok": ok}
    return {"status": "not_found"}
