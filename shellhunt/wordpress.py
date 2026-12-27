"""WordPress core checksum comparison (v5.1).

Compares a scanned WordPress install against the official checksums
published by wordpress.org, so tampered core files (a classic backdoor
hiding place) are flagged even when their code looks clean.

Offline-safe by design: any network/parse failure returns
``status: "unavailable"`` with a reason instead of raising, and the
scan itself never depends on this check.  Files are only read and
hashed; nothing is executed or modified.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.request
from pathlib import Path
from typing import Callable

CHECKSUMS_API = (
    "https://api.wordpress.org/core/checksums/1.0/"
    "?version={version}&locale=en_US"
)
_VERSION_RE = re.compile(r"\$wp_version\s*=\s*['\"]([0-9][0-9A-Za-z.\-]*)['\"]")
_SCRIPT_SUFFIXES = {".php", ".phtml", ".js"}


def detect_wordpress_version(root: Path) -> str | None:
    """Return the installed WP version, or None if *root* is not WP."""
    version_file = root / "wp-includes" / "version.php"
    try:
        text = version_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = _VERSION_RE.search(text)
    return match.group(1) if match else None


def _fetch_checksums(version: str, timeout: float = 6.0) -> dict[str, str]:
    request = urllib.request.Request(
        CHECKSUMS_API.format(version=version),
        headers={"User-Agent": "ShellHunt-Pro defensive scanner"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))
    checksums = payload.get("checksums")
    if not isinstance(checksums, dict) or not checksums:
        raise ValueError("wordpress.org returned no checksums")
    return {str(k): str(v).lower() for k, v in checksums.items()}


def check_wordpress(
    root: Path,
    fetcher: Callable[[str], dict[str, str]] | None = None,
) -> dict:
    """Compare core files under *root* with official WP checksums.

    Returns a JSON-serializable dict.  ``status`` is one of
    ``not_wordpress``, ``unavailable`` (offline/API error — graceful),
    or ``ok`` with ``modified`` / ``missing`` / ``extra_scripts`` lists.
    """
    root = Path(root)
    version = detect_wordpress_version(root)
    if version is None:
        return {"status": "not_wordpress", "version": None,
                "modified": [], "missing": [], "extra_scripts": []}
    try:
        checksums = (fetcher or _fetch_checksums)(version)
    except Exception as exc:  # offline, DNS, HTTP, bad JSON — never crash
        return {"status": "unavailable", "version": version,
                "reason": f"{type(exc).__name__}: {exc}",
                "modified": [], "missing": [], "extra_scripts": []}

    modified: list[str] = []
    missing: list[str] = []
    for relative, expected_md5 in sorted(checksums.items()):
        path = root / relative
        if not path.is_file():
            missing.append(relative)
            continue
        try:
            actual = hashlib.md5(path.read_bytes()).hexdigest()
        except OSError:
            missing.append(relative)
            continue
        if actual != expected_md5:
            modified.append(relative)

    # Script files inside core dirs that upstream does not ship are a
    # strong backdoor signal (e.g. wp-includes/shell.php).
    extra: list[str] = []
    for core_dir in ("wp-admin", "wp-includes"):
        base = root / core_dir
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if path.is_file() and path.suffix.lower() in _SCRIPT_SUFFIXES:
                relative = path.relative_to(root).as_posix()
                if relative not in checksums:
                    extra.append(relative)

    return {"status": "ok", "version": version,
            "checked": len(checksums), "modified": modified,
            "missing": missing, "extra_scripts": extra}
