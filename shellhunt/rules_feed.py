"""Versioned signature/rule feed with SHA-256 verification (auto-update).

The feed manifest (docs/rules-feed.json in the repo, served from GitHub)
lists each data file with its version, URL and SHA-256. A file is only
applied when the downloaded bytes hash to the manifest value; writes are
atomic (``.part`` then rename) so a failed download can never corrupt the
working database. Nothing downloaded here is ever executed — JSON data only.

Background behaviour: the GUI checks at most once per
``DEFAULT_INTERVAL_HOURS`` (state kept in ``~/.shellhunt/rules-feed-state.json``)
and only when the user leaves auto-check enabled. Everything is offline-safe:
any network failure returns a status dict, never raises.
"""
from __future__ import annotations

import hashlib
import json
import time
import urllib.request
from pathlib import Path

FEED_URL = ("https://raw.githubusercontent.com/zohaibanwar77/"
            "ShellHunt-Pro/main/docs/rules-feed.json")
DEFAULT_INTERVAL_HOURS = 24
# Only these basenames may ever be written by the feed (path-traversal guard).
ALLOWED_FILES = {"signatures.json", "rules.json", "wp-vuln-db.json"}


def state_dir() -> Path:
    return Path.home() / ".shellhunt"


def _state_path(base: Path | None = None) -> Path:
    return (base or state_dir()) / "rules-feed-state.json"


def load_state(base: Path | None = None) -> dict:
    try:
        data = json.loads(_state_path(base).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_state(state: dict, base: Path | None = None) -> None:
    path = _state_path(base)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except OSError:
        pass  # state is best-effort; never break the app over it


def check_due(state: dict, now: float | None = None,
              interval_hours: float = DEFAULT_INTERVAL_HOURS) -> bool:
    """True when the last successful/attempted check is older than interval."""
    last = float(state.get("last_check") or 0)
    return (now or time.time()) - last >= interval_hours * 3600


def local_versions(base: Path | None = None) -> dict:
    """Versions of the currently installed data files (user copy or bundled)."""
    base = base or state_dir()
    versions = {}
    sig_candidates = [base / "signatures.json",
                      Path(__file__).with_name("signatures.json")]
    for candidate in sig_candidates:
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
            versions["signatures.json"] = str(data.get("version", "0"))
            break
        except Exception:
            continue
    wp_file = base / "wp-vuln-db.json"
    try:
        data = json.loads(wp_file.read_text(encoding="utf-8"))
        versions["wp-vuln-db.json"] = str(data.get("version", "bundled"))
    except Exception:
        try:
            from .wp_vuln_db import DB_VERSION
            versions["wp-vuln-db.json"] = DB_VERSION
        except Exception:
            versions["wp-vuln-db.json"] = "bundled"
    rules_file = base / "rules.json"
    try:
        data = json.loads(rules_file.read_text(encoding="utf-8"))
        versions["rules.json"] = str(data.get("version", "bundled"))
    except Exception:
        versions["rules.json"] = "bundled"
    return versions


def parse_manifest(raw: bytes) -> dict:
    """Validate a feed manifest; raise ValueError on anything unexpected."""
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("files"), list):
        raise ValueError("invalid feed manifest")
    files = []
    for entry in data["files"]:
        if not isinstance(entry, dict):
            raise ValueError("invalid feed entry")
        name = Path(str(entry.get("name", ""))).name
        sha = str(entry.get("sha256", "")).strip().lower()
        url = str(entry.get("url", ""))
        if name not in ALLOWED_FILES:
            raise ValueError(f"feed file not allowed: {name}")
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            raise ValueError(f"bad sha256 for {name}")
        if not url.startswith("https://"):
            raise ValueError(f"feed url must be https for {name}")
        files.append({"name": name, "version": str(entry.get("version", "")),
                      "url": url, "sha256": sha,
                      "size": int(entry.get("size") or 0)})
    digest = str(data.get("manifest_sha256", "")).strip().lower()
    if digest:
        canonical = json.dumps(files, sort_keys=True,
                               separators=(",", ":")).encode()
        if hashlib.sha256(canonical).hexdigest() != digest:
            raise ValueError("feed manifest integrity digest mismatch")
    return {"feed_version": str(data.get("feed_version", "")),
            "generated": str(data.get("generated", "")), "files": files,
            "manifest_sha256": digest}


def _fetch(url: str, timeout: float, opener) -> bytes:
    if opener is not None:
        return opener(url)
    req = urllib.request.Request(
        url, headers={"User-Agent": "ShellHunt-Pro rules-feed"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def apply_entry(entry: dict, base: Path, timeout: float, opener) -> dict:
    """Download one feed file, verify SHA-256, atomically install it."""
    data = _fetch(entry["url"], timeout, opener)
    if entry["size"] and len(data) != entry["size"]:
        return {"name": entry["name"], "status": "rejected",
                "reason": "size mismatch"}
    actual = hashlib.sha256(data).hexdigest()
    if actual != entry["sha256"]:
        return {"name": entry["name"], "status": "rejected",
                "reason": "sha256 mismatch", "actual": actual}
    parsed = json.loads(data.decode("utf-8"))  # must be valid JSON data
    if not isinstance(parsed, dict):
        return {"name": entry["name"], "status": "rejected",
                "reason": "not a JSON object"}
    base.mkdir(parents=True, exist_ok=True)
    dest = base / entry["name"]
    part = base / (entry["name"] + ".part")
    part.write_bytes(data)
    part.replace(dest)
    return {"name": entry["name"], "status": "updated",
            "version": entry["version"], "sha256": actual,
            "path": str(dest)}


def check_and_update(feed_url: str = FEED_URL, base: Path | None = None,
                     timeout: float = 15.0, opener=None,
                     force: bool = False,
                     interval_hours: float = DEFAULT_INTERVAL_HOURS,
                     now: float | None = None) -> dict:
    """Check the feed (respecting the interval unless forced) and apply
    newer files. Returns a status dict; never raises."""
    base = base or state_dir()
    state = load_state(base)
    now = now or time.time()
    if not force and not check_due(state, now, interval_hours):
        return {"status": "not_due", "last_check": state.get("last_check"),
                "versions": local_versions(base)}
    try:
        manifest = parse_manifest(_fetch(feed_url, timeout, opener))
    except Exception as exc:  # offline / bad feed: keep working database
        state["last_check"] = now
        state["last_result"] = f"unavailable: {exc}"
        save_state(state, base)
        return {"status": "unavailable", "reason": str(exc),
                "versions": local_versions(base)}
    current = local_versions(base)
    results = []
    for entry in manifest["files"]:
        if current.get(entry["name"]) == entry["version"] and not force:
            results.append({"name": entry["name"], "status": "current",
                            "version": entry["version"]})
            continue
        try:
            results.append(apply_entry(entry, base, timeout, opener))
        except Exception as exc:
            results.append({"name": entry["name"], "status": "unavailable",
                            "reason": str(exc)})
    updated = [r["name"] for r in results if r["status"] == "updated"]
    rejected = [r["name"] for r in results if r["status"] == "rejected"]
    status = "updated" if updated else ("rejected" if rejected else "current")
    state.update({"last_check": now, "last_result": status,
                  "feed_version": manifest["feed_version"],
                  "versions": local_versions(base)})
    save_state(state, base)
    return {"status": status, "feed_version": manifest["feed_version"],
            "files": results, "versions": local_versions(base)}


def user_rules_path(base: Path | None = None) -> Path | None:
    """Auto-updated rules.json in ~/.shellhunt, if one was installed."""
    candidate = (base or state_dir()) / "rules.json"
    return candidate if candidate.is_file() else None


def status_text(result: dict) -> str:
    """Short, honest, user-facing line for GUI/CLI (English default)."""
    versions = result.get("versions") or {}
    sig = versions.get("signatures.json", "?")
    rules = versions.get("rules.json", "?")
    head = (f"Signatures {sig} • Rules {rules} • "
            f"WP vuln DB {versions.get('wp-vuln-db.json', '?')}")
    status = result.get("status")
    if status == "updated":
        names = ", ".join(r["name"] for r in result.get("files", [])
                          if r["status"] == "updated")
        return f"{head} — updated ({names}), SHA-256 verified."
    if status == "current":
        return f"{head} — already up to date (SHA-256 verified feed)."
    if status == "not_due":
        return f"{head} — auto-check runs once a day; already checked."
    if status == "rejected":
        return (f"{head} — update REJECTED (integrity check failed); "
                "keeping the current database.")
    return f"{head} — update check unavailable (offline?); database unchanged."
