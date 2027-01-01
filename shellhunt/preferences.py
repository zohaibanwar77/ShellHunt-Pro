"""User preferences, recents, update check and GUI helper logic (v5.5).

Pure-stdlib helpers so the desktop GUI features (command palette, recent
folders/scans, themes, live progress, code preview, auto-update check)
stay unit-testable without Qt. Settings live in ``~/.shellhunt/settings.json``
so the Windows installer can back them up on uninstall and restore them on
reinstall.
"""
from __future__ import annotations

import json
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

SETTINGS_DIR = Path.home() / ".shellhunt"
LOG_FILE = SETTINGS_DIR / "shellhunt.log"
SETTINGS_FILE = SETTINGS_DIR / "settings.json"
BACKUP_FILE = Path.home() / "Documents" / "ShellHunt-Settings-Backup.json"
RELEASES_API = ("https://api.github.com/repos/zohaibanwar77/ShellHunt-Pro"
                "/releases/latest")
MAX_RECENT = 8

DEFAULTS = {
    "theme": "dark",               # "dark" | "light"
    "accent": "#20c8ff",
    "language": "en",
    "motion": True,
    "check_updates": True,
    "first_run_done": False,
    "recent_folders": [],
    "recent_scans": [],            # [{folder, when, files, flagged, high}]
    "ai_api_key": "",              # optional, local only, never required
}


def ensure_settings_dir(path: Path | None = None) -> Path:
    """Create ~/.shellhunt safely on first run (paths may contain spaces).

    Never raises: if the folder cannot be created the app must still open
    with in-memory defaults instead of dying silently.
    """
    target = Path(path or SETTINGS_DIR)
    try:
        target.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    return target


def write_crash_log(message: str, path: Path | None = None) -> Path | None:
    """Append a timestamped line to ~/.shellhunt/shellhunt.log.

    Best-effort only; logging must never crash the app it is diagnosing.
    """
    target = Path(path or LOG_FILE)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with target.open("a", encoding="utf-8") as handle:
            handle.write(f"{stamp} {message}\n")
        return target
    except Exception:
        return None


def load_settings(path: Path | None = None) -> dict:
    """Load settings merged over defaults; never raises on bad files."""
    ensure_settings_dir(Path(path).parent if path else None)
    settings = dict(DEFAULTS)
    settings["recent_folders"] = []
    settings["recent_scans"] = []
    try:
        data = json.loads(Path(path or SETTINGS_FILE).read_text(encoding="utf-8"))
        if isinstance(data, dict):
            settings.update({k: v for k, v in data.items() if k in DEFAULTS})
    except Exception:
        pass
    if settings["theme"] not in ("dark", "light"):
        settings["theme"] = "dark"
    return settings


def save_settings(settings: dict, path: Path | None = None) -> Path:
    target = Path(path or SETTINGS_FILE)
    target.parent.mkdir(parents=True, exist_ok=True)
    clean = {k: settings.get(k, DEFAULTS[k]) for k in DEFAULTS}
    target.write_text(json.dumps(clean, indent=2), encoding="utf-8")
    try:  # settings may hold the optional AI key: owner-only where possible
        target.chmod(0o600)
    except OSError:
        pass
    return target


def backup_settings(settings_path: Path | None = None,
                    backup_path: Path | None = None) -> Path | None:
    """Copy settings to the backup location (installer uninstall parity)."""
    source = Path(settings_path or SETTINGS_FILE)
    if not source.is_file():
        return None
    dest = Path(backup_path or BACKUP_FILE)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(source.read_bytes())
    return dest


def restore_settings(settings_path: Path | None = None,
                     backup_path: Path | None = None) -> bool:
    """Restore a previous backup when no settings exist yet."""
    target = Path(settings_path or SETTINGS_FILE)
    backup = Path(backup_path or BACKUP_FILE)
    if target.is_file() or not backup.is_file():
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(backup.read_bytes())
    return True


def add_recent_folder(settings: dict, folder: str) -> list[str]:
    recent = [f for f in settings.get("recent_folders", []) if f != folder]
    recent.insert(0, folder)
    settings["recent_folders"] = recent[:MAX_RECENT]
    return settings["recent_folders"]


def add_recent_scan(settings: dict, folder: str, files: int,
                    flagged: int, high: int) -> list[dict]:
    entry = {
        "folder": folder,
        "when": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "files": int(files), "flagged": int(flagged), "high": int(high),
    }
    scans = [s for s in settings.get("recent_scans", [])
             if s.get("folder") != folder]
    scans.insert(0, entry)
    settings["recent_scans"] = scans[:MAX_RECENT]
    return settings["recent_scans"]


def parse_version(text: str) -> tuple[int, ...]:
    parts = []
    for chunk in str(text).strip().lstrip("vV").split("."):
        digits = "".join(c for c in chunk if c.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts) or (0,)


def is_newer_version(latest: str, current: str) -> bool:
    a, b = parse_version(latest), parse_version(current)
    width = max(len(a), len(b))
    return a + (0,) * (width - len(a)) > b + (0,) * (width - len(b))


def check_for_update(current_version: str, opener=None,
                     timeout: float = 6.0) -> dict:
    """Ask GitHub for the latest release. Offline-safe, never raises."""
    try:
        request = urllib.request.Request(
            RELEASES_API,
            headers={"Accept": "application/vnd.github+json",
                     "User-Agent": "ShellHunt-Pro"})
        open_fn = opener or urllib.request.urlopen
        with open_fn(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
        latest = str(data.get("tag_name", "")).lstrip("vV")
        from shellhunt.updater import release_highlights, select_assets
        assets = select_assets(data)
        return {
            "status": "ok",
            "latest": latest,
            "update_available": bool(latest) and
                is_newer_version(latest, current_version),
            "url": data.get("html_url", ""),
            "name": data.get("name", ""),
            "installer": assets["installer"],
            "portable": assets["portable"],
            "highlights": release_highlights(data.get("body", "")),
        }
    except Exception as exc:  # offline, rate-limited, bad payload...
        return {"status": "unavailable", "latest": "",
                "update_available": False, "url": "", "reason": str(exc),
                "installer": None, "portable": None, "highlights": []}


def progress_stats(done: int, total: int, elapsed_s: float) -> dict:
    """Live scan speed / ETA for the progress label."""
    speed = done / elapsed_s if elapsed_s > 0 and done > 0 else 0.0
    remaining = max(0, total - done)
    eta = remaining / speed if speed > 0 else None
    return {"speed": speed, "eta_s": eta,
            "percent": (100.0 * done / total) if total else 0.0}


def format_eta(seconds: float | None) -> str:
    if seconds is None:
        return "ETA —"
    seconds = int(round(seconds))
    if seconds < 60:
        return f"ETA {seconds}s"
    return f"ETA {seconds // 60}m {seconds % 60:02d}s"


def code_preview(path: Path, center_line: int | None,
                 radius: int = 6, max_bytes: int = 512_000) -> dict:
    """Lines around *center_line* for the finding preview (read-only)."""
    try:
        raw = Path(path).read_bytes()[:max_bytes]
    except OSError as exc:
        return {"lines": [], "highlight": 0, "error": str(exc)}
    text = raw.decode("utf-8", errors="replace")
    all_lines = text.splitlines()
    if not all_lines:
        return {"lines": [], "highlight": 0, "error": "empty file"}
    center = min(max(center_line or 1, 1), len(all_lines))
    start = max(1, center - radius)
    end = min(len(all_lines), center + radius)
    lines = [(number, all_lines[number - 1][:300])
             for number in range(start, end + 1)]
    return {"lines": lines, "highlight": center - start, "error": ""}


def filter_commands(commands: list[dict], query: str) -> list[dict]:
    """Command-palette filtering: every query word must match."""
    words = query.casefold().split()
    if not words:
        return list(commands)
    matched = []
    for command in commands:
        haystack = (command.get("title", "") + " " +
                    command.get("hint", "")).casefold()
        if all(word in haystack for word in words):
            matched.append(command)
    return matched


def dropped_scan_target(paths: list[str]) -> Path | None:
    """Folder to scan from a drag-and-drop / CLI path argument."""
    for raw in paths:
        candidate = Path(raw)
        if candidate.is_dir():
            return candidate
        if candidate.is_file():
            return candidate.parent
    return None
