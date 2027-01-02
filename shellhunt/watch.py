"""Real-time on-write watch (v6.3.0).

Polling watcher (no third-party dependency, works on Windows/Linux):
snapshots file size+mtime+SHA-256 for script-like files, and the moment
a file is created/modified it is re-scanned immediately and an alert
event is emitted — instead of waiting for the next scheduled scan.
Read-only: watched files are never modified or executed.
English by default; Roman Urdu only when language="ur".
"""
from __future__ import annotations

import hashlib
import time
from pathlib import Path

WATCH_EXTS = {".php", ".phtml", ".asp", ".aspx", ".jsp", ".jspx", ".js",
              ".jsx", ".ts", ".tsx", ".py", ".rb", ".go", ".ps1", ".html",
              ".htm", ".htaccess"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "vendor"}


def snapshot(root) -> dict:
    root = Path(root)
    state = {}
    for path in root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() not in WATCH_EXTS and path.name != ".htaccess":
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        state[str(path.relative_to(root))] = {
            "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return state


def diff_snapshots(old: dict, new: dict) -> list:
    events = []
    for rel in sorted(new):
        if rel not in old:
            events.append({"path": rel, "change": "created"})
        elif old[rel]["sha256"] != new[rel]["sha256"]:
            events.append({"path": rel, "change": "modified"})
    for rel in sorted(old):
        if rel not in new:
            events.append({"path": rel, "change": "deleted"})
    return events


def scan_event(root, event: dict) -> dict:
    """Immediately scan a created/modified file; deleted files score 0."""
    if event["change"] == "deleted":
        return {**event, "score": 0, "risk": "Low", "alert": False}
    from .scanner import analyze_content, calculate_score, risk_label
    path = Path(root) / event["path"]
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    score = calculate_score(analyze_content(text, filename=event["path"]))
    return {**event, "score": score, "risk": risk_label(score),
            "alert": score >= 30}


def watch_realtime(root, seconds: float = 60, interval: float = 1.0,
                   on_event=None, max_cycles: int | None = None,
                   _sleep=time.sleep, _now=time.time) -> list:
    """Watch ``root``; emit (and return) an event per on-write change.

    Each created/modified script file is scanned at once; ``alert`` is
    True at Suspicious score (>=30) so callers can notify immediately.
    """
    prev = snapshot(root)
    events, cycles, start = [], 0, _now()
    while _now() - start < seconds:
        _sleep(interval)
        cycles += 1
        cur = snapshot(root)
        for event in diff_snapshots(prev, cur):
            scanned = scan_event(root, event)
            events.append(scanned)
            if on_event:
                on_event(scanned)
        prev = cur
        if max_cycles and cycles >= max_cycles:
            break
    return events


def format_watch_text(events: list, language: str = "en") -> str:
    ur = language == "ur"
    if not events:
        return ("Koi tabdeeli nahi mili — folder saaf raha." if ur else
                "No changes detected — the watched folder stayed clean.")
    lines = [("Real-time watch alerts:" if not ur else
              "Real-time watch alerts (foran khabar):")]
    for e in events:
        mark = "🚨" if e.get("alert") else "•"
        lines.append(f"{mark} {e['change']}: {e['path']} — "
                     f"score {e.get('score', 0)}/100 ({e.get('risk', 'Low')})")
    return "\n".join(lines)
