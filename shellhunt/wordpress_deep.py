"""WordPress deep scan (v6.0): plugins, themes and database dump.

Offline-first and read-only.  Inventories installed plugins/themes from
their file headers, flags script files where WordPress should never have
them (uploads, cache), flags recently modified plugin/theme files, and
scans a SQL dump (exported by the user) for classic database backdoor
signs: injected scripts in options/posts, suspicious cron hooks, and
administrator accounts created outside wp-admin patterns.

Database credentials are never read into reports: ``wp-config.php`` is
only checked for hardening constants, values are never returned.
Nothing is executed or modified.
"""
from __future__ import annotations

import re
import time
from pathlib import Path

_PLUGIN_HEADER = re.compile(
    r"Plugin Name:\s*(.+?)\s*\n(?:.*\n)*?\s*\*?\s*Version:\s*([0-9][\w.\-]*)",
    re.IGNORECASE)
_THEME_HEADER = re.compile(
    r"Theme Name:\s*(.+?)\s*\n(?:.*\n)*?\s*\*?\s*Version:\s*([0-9][\w.\-]*)",
    re.IGNORECASE)
_SCRIPT_SUFFIXES = {".php", ".phtml", ".php5", ".php7", ".phar"}
_DB_PATTERNS = [
    ("db_injected_script", re.compile(
        r"<script[^>]+src=[\"']https?://(?!www\.google|www\.gstatic)", re.I),
     "External script tag stored in the database",
     "Visitors load attacker JavaScript on every page (skimmer/redirect).",
     "Remove the injected row, rotate admin passwords, scan files."),
    ("db_eval_payload", re.compile(
        r"(eval\s*\(|base64_decode\s*\(|gzinflate\s*\(|create_function\s*\()", re.I),
     "Code-execution payload stored in the database",
     "A plugin/theme that evaluates options would run attacker code.",
     "Delete the payload row and find how it was written (logs, users)."),
    ("db_suspicious_cron", re.compile(
        r"wp-cron|_transient_timeout|a:\d+:\{[^}]*s:\d+:\"[a-z0-9_]{20,}\"", re.I),
     "Suspicious scheduled-task entry in the database",
     "Hidden cron hooks re-infect the site after cleanup.",
     "List cron events (WP Crontrol) and delete unknown hooks."),
    ("db_hidden_admin_hint", re.compile(
        r"wp_capabilities[^;]*administrator", re.I),
     "Administrator capability grant in the database dump",
     "A rogue admin account gives full site takeover.",
     "Verify every administrator in wp-admin > Users; remove unknown ones."),
    ("db_spam_links", re.compile(
        r"(casino|viagra|payday.?loan|essay.?writing).{0,80}https?://", re.I),
     "SEO spam links stored in the database",
     "Search engines penalise the site; visitors see spam.",
     "Clean injected posts/options and request a Google review."),
]


def _inventory(base: Path, header: re.Pattern, main_names: tuple[str, ...]):
    items = []
    if not base.is_dir():
        return items
    for child in sorted(base.iterdir()):
        if not child.is_dir():
            continue
        name, version = child.name, None
        candidates = [child / n for n in main_names] or \
            sorted(child.glob("*.php"))[:40]
        for candidate in candidates:
            if not candidate.is_file():
                continue
            try:
                head = candidate.read_text(encoding="utf-8",
                                           errors="replace")[:8192]
            except OSError:
                continue
            match = header.search(head)
            if match:
                name, version = match.group(1).strip(), match.group(2)
                break
        items.append({"slug": child.name, "name": name, "version": version,
                      "path": child.as_posix()})
    return items


def scan_wordpress_deep(root: Path, recent_days: int = 7,
                        now: float | None = None) -> dict:
    """Inventory plugins/themes and flag deep-scan risks under *root*."""
    root = Path(root)
    content = root / "wp-content"
    if not content.is_dir():
        return {"status": "not_wordpress", "plugins": [], "themes": [],
                "findings": []}
    now = time.time() if now is None else now
    findings = []

    def add(kind, severity, path, title, damage, defend):
        findings.append({"kind": kind, "severity": severity, "path": path,
                         "title": title, "damage": damage,
                         "attacks": "Backdoor persistence, defacement, "
                                    "data theft and SEO spam.",
                         "defend": defend,
                         "benefit": "Removes a hiding place attackers "
                                    "reuse after cleanup."})

    # Scripts in uploads/cache: WordPress never needs executable code there.
    for area in ("uploads", "cache", "upgrade"):
        base = content / area
        if base.is_dir():
            for path in sorted(base.rglob("*")):
                if path.is_file() and path.suffix.lower() in _SCRIPT_SUFFIXES:
                    add("script_in_uploads", "high",
                        path.relative_to(root).as_posix(),
                        f"Executable script inside wp-content/{area}",
                        "A shell in uploads survives plugin/theme updates "
                        "and gives remote control.",
                        "Delete it, block PHP execution in uploads via "
                        "server rules, find the upload hole.")
    # Recently modified plugin/theme code (possible tampering).
    cutoff = now - recent_days * 86400
    for area in ("plugins", "themes"):
        base = content / area
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.php")):
            try:
                if path.stat().st_mtime >= cutoff:
                    add("recently_modified", "medium",
                        path.relative_to(root).as_posix(),
                        f"Recently modified {area[:-1]} file",
                        "Fresh edits in plugin/theme code are how "
                        "backdoors hide inside legitimate extensions.",
                        "Compare with the official release; reinstall "
                        "the extension from wordpress.org if unsure.")
            except OSError:
                continue
    # wp-config hardening (values never returned).
    config = root / "wp-config.php"
    if config.is_file():
        try:
            text = config.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        if "DISALLOW_FILE_EDIT" not in text:
            add("config_file_edit_enabled", "medium", "wp-config.php",
                "Theme/plugin file editor still enabled",
                "A stolen admin session can edit code directly.",
                "Add define('DISALLOW_FILE_EDIT', true); to wp-config.php.")
        if re.search(r"define\(\s*['\"]WP_DEBUG['\"]\s*,\s*true", text):
            add("config_debug_on", "low", "wp-config.php",
                "WP_DEBUG is on in production",
                "Error output leaks paths and helps attackers.",
                "Set WP_DEBUG to false on the live site.")
    plugins = _inventory(content / "plugins", _PLUGIN_HEADER, ())
    themes = _inventory(content / "themes", _THEME_HEADER, ("style.css",))
    # v6.2.0: known-vulnerable version matching (curated offline DB,
    # no network/API).  A match is an update-and-check signal.
    try:
        from .wp_vulns import scan_wordpress_vulns
        vulns = scan_wordpress_vulns(root)
        findings = vulns["findings"] + findings
    except Exception:
        vulns = {"core_version": None, "findings": []}
    return {"status": "ok", "core_version": vulns.get("core_version"),
            "plugins": plugins, "themes": themes,
            "vuln_findings": vulns["findings"],
            "findings": findings}


def scan_database_dump(dump_path: Path) -> dict:
    """Scan a user-exported SQL dump for database backdoor signs."""
    dump_path = Path(dump_path)
    try:
        text = dump_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return {"status": "unavailable", "reason": str(exc), "findings": []}
    findings = []
    for kind, pattern, title, damage, defend in _DB_PATTERNS:
        hits = pattern.findall(text)
        if hits:
            findings.append({
                "kind": kind, "severity": "high" if kind != "db_spam_links"
                else "medium", "path": dump_path.name, "title": title,
                "count": len(hits), "damage": damage,
                "attacks": "Persistence after file cleanup, visitor "
                           "infection, account takeover.",
                "defend": defend,
                "benefit": "A clean database stops re-infection."})
    return {"status": "ok", "findings": findings,
            "bytes_scanned": len(text.encode("utf-8", "replace"))}
