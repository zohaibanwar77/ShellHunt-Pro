"""WordPress vulnerability matching (v6.2.0) — curated, offline.

Inventories the WordPress core/plugin/theme versions already on disk
(reusing the v6.0 deep-scan inventory) and matches them against the
hand-curated offline database in :mod:`shellhunt.wp_vuln_db`.  No
network call is made and no commercial vulnerability API (WPScan or
otherwise) is used; every entry carries its public advisory source.

A match means "this installed version is in a known-vulnerable
range — update now and check for compromise".  It is not proof the
site was exploited, and no match is not a guarantee of safety: the
curated set is deliberately small.  Read-only; nothing is executed
or modified.  English by default; Roman Urdu only when the caller
passes ``language="ur"`` (the Settings choice).
"""
from __future__ import annotations

import re
from pathlib import Path

from .wp_vuln_db import DB_CURATED, DB_VERSION, ENTRIES


def load_db(base=None):
    """Return (version, curated, entries, source).

    Prefers the SHA-256-verified auto-updated copy installed by the
    rules feed (~/.shellhunt/wp-vuln-db.json) so the vulnerability
    database stays fresh without a full app update; falls back to the
    bundled curated DB on any problem. Data only, never executed.
    """
    import json as _json
    from pathlib import Path as _Path
    candidate = (_Path(base) if base else _Path.home() / ".shellhunt") / "wp-vuln-db.json"
    try:
        data = _json.loads(candidate.read_text(encoding="utf-8"))
        entries = data["entries"]
        if not isinstance(entries, list) or not entries:
            raise ValueError("empty db")
        for entry in entries:
            if not all(k in entry for k in
                       ("kind", "slug", "cve", "severity", "fixed_in",
                        "source")):
                raise ValueError("bad entry")
        return (str(data.get("version", DB_VERSION)),
                str(data.get("curated", DB_CURATED)), entries,
                "auto-updated feed")
    except Exception:
        return DB_VERSION, DB_CURATED, ENTRIES, "bundled"

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_PRERELEASE = {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2,
               "rc": 3, "pre": 3, "preview": 3}


def parse_version(version) -> tuple | None:
    """Parse a WordPress-style version into a comparable tuple.

    Handles 1.9.6.1 / 6.3.0.1 style four-part versions and simple
    prerelease suffixes (``2.0-beta1`` sorts before ``2.0``).
    Returns ``None`` for anything unparseable so callers can skip it
    instead of guessing.
    """
    if version is None:
        return None
    text = str(version).strip().lower().lstrip("v")
    if not text or not text[0].isdigit():
        return None
    match = re.match(r"^(\d+(?:\.\d+)*)(?:[-._+]?([a-z]+)?(\d+)?)?$", text)
    if not match:
        return None
    numbers = tuple(int(part) for part in match.group(1).split("."))
    label = match.group(2)
    if label and label not in _PRERELEASE:
        # Unknown suffix (e.g. a distro tag): compare the numbers only.
        label = None
    stage = _PRERELEASE[label] if label else 4  # release sorts last
    stage_num = int(match.group(3) or 0) if label else 0
    return (numbers, stage, stage_num)


def compare_versions(left, right) -> int | None:
    """Return -1/0/1 comparing two versions, or None if unparseable."""
    a, b = parse_version(left), parse_version(right)
    if a is None or b is None:
        return None
    width = max(len(a[0]), len(b[0]))
    a_nums = a[0] + (0,) * (width - len(a[0]))
    b_nums = b[0] + (0,) * (width - len(b[0]))
    a_key = (a_nums, a[1], a[2])
    b_key = (b_nums, b[1], b[2])
    return (a_key > b_key) - (a_key < b_key)


def version_in_range(version, affected_from, fixed_in) -> bool:
    """True when *version* is >= affected_from (if set) and < fixed_in."""
    below_fix = compare_versions(version, fixed_in)
    if below_fix is None or below_fix >= 0:
        return False
    if affected_from:
        at_or_after = compare_versions(version, affected_from)
        if at_or_after is None or at_or_after < 0:
            return False
    return True


def validate_db(entries=None) -> list[str]:
    """Return curation problems in the DB (empty list = healthy)."""
    problems = []
    seen = set()
    for entry in (ENTRIES if entries is None else entries):
        tag = entry.get("cve", "?")
        for field in ("kind", "slug", "name", "cve", "severity", "title",
                      "fixed_in", "damage", "attacks", "source"):
            if not entry.get(field):
                problems.append(f"{tag}: missing {field}")
        if entry.get("kind") not in ("core", "plugin", "theme"):
            problems.append(f"{tag}: bad kind {entry.get('kind')!r}")
        if entry.get("severity") not in _SEVERITY_RANK:
            problems.append(f"{tag}: bad severity {entry.get('severity')!r}")
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", entry.get("cve", "")):
            problems.append(f"{tag}: malformed CVE id")
        if not str(entry.get("source", "")).startswith("https://"):
            problems.append(f"{tag}: source must be an https URL")
        if parse_version(entry.get("fixed_in")) is None:
            problems.append(f"{tag}: unparseable fixed_in")
        if entry.get("affected_from") and \
                compare_versions(entry["affected_from"],
                                 entry["fixed_in"]) not in (-1,):
            problems.append(f"{tag}: affected_from must be < fixed_in")
        key = (entry.get("kind"), entry.get("slug"), entry.get("cve"))
        if key in seen:
            problems.append(f"{tag}: duplicate entry")
        seen.add(key)
    return problems


def match_component(kind: str, slug: str, version, name: str = "",
                    path: str = "", entries=None) -> list[dict]:
    """Match one installed component against the curated DB."""
    findings = []
    if not version or parse_version(version) is None:
        return findings
    for entry in (ENTRIES if entries is None else entries):
        if entry["kind"] != kind or entry["slug"] != slug:
            continue
        if not version_in_range(version, entry["affected_from"],
                                entry["fixed_in"]):
            continue
        findings.append({
            "kind": "wp_vuln",
            "severity": entry["severity"],
            "path": path or slug,
            "title": (f"{entry['name']} {version} — {entry['title']} "
                      f"({entry['cve']})"),
            "damage": entry["damage"],
            "attacks": entry["attacks"],
            "defend": (f"Update {entry['name']} to {entry['fixed_in']} or "
                       f"later (latest release is best), then check admin "
                       f"users, recently modified files and logs for "
                       f"signs this was already exploited."
                       + (f" Note: {entry['caveat']}" if entry["caveat"]
                          else "")),
            "benefit": "Updating closes a known, publicly documented "
                       "attack path that automated scanners probe for "
                       "every day.",
            "cve": entry["cve"], "cvss": entry["cvss"],
            "component": kind, "slug": slug,
            "component_name": name or entry["name"],
            "installed_version": str(version),
            "fixed_version": entry["fixed_in"],
            "affected_from": entry["affected_from"],
            "source": entry["source"],
        })
    return findings


def scan_wordpress_vulns(root, base=None) -> dict:
    """Inventory *root* and match core/plugins/themes against the DB."""
    from .wordpress import detect_wordpress_version
    from .wordpress_deep import _PLUGIN_HEADER, _THEME_HEADER, _inventory

    db_version, db_curated, entries, db_source = load_db(base)
    root = Path(root)
    content = root / "wp-content"
    core_version = detect_wordpress_version(root)
    if core_version is None and not content.is_dir():
        return {"status": "not_wordpress", "core_version": None,
                "plugins": [], "themes": [], "findings": [],
                "db_version": db_version, "db_curated": db_curated,
                "db_source": db_source, "entries_checked": len(entries)}
    plugins = _inventory(content / "plugins", _PLUGIN_HEADER, ())
    themes = _inventory(content / "themes", _THEME_HEADER, ("style.css",))
    findings = []
    if core_version:
        findings += match_component("core", "wordpress", core_version,
                                    "WordPress core",
                                    "wp-includes/version.php", entries)
    for item in plugins:
        findings += match_component("plugin", item["slug"], item["version"],
                                    item["name"],
                                    f"wp-content/plugins/{item['slug']}", entries)
    for item in themes:
        findings += match_component("theme", item["slug"], item["version"],
                                    item["name"],
                                    f"wp-content/themes/{item['slug']}", entries)
    findings.sort(key=lambda f: (_SEVERITY_RANK.get(f["severity"], 9),
                                 f["slug"], f["cve"]))
    unknown = [i["slug"] for i in plugins + themes if not i["version"]]
    return {"status": "ok", "core_version": core_version,
            "plugins": plugins, "themes": themes, "findings": findings,
            "unknown_version": unknown,
            "db_version": db_version, "db_curated": db_curated,
            "db_source": db_source, "entries_checked": len(entries)}


def format_wp_vuln_text(result: dict, language: str = "en") -> str:
    """Plain-language report; English default, Roman Urdu on request."""
    ur = language == "ur"
    if result["status"] != "ok":
        return ("Ye folder WordPress site nahi lagta (wp-content / "
                "wp-includes/version.php nahi mila)." if ur else
                "This folder does not look like a WordPress site "
                "(no wp-content / wp-includes/version.php found).")
    lines = []
    if ur:
        lines.append(f"WordPress vuln check — core {result['core_version'] or '?'}, "
                     f"{len(result['plugins'])} plugins, "
                     f"{len(result['themes'])} themes "
                     f"(offline curated DB {result['db_version']}, "
                     f"{result['entries_checked']} entries)")
    else:
        lines.append(f"WordPress vulnerability check — core "
                     f"{result['core_version'] or 'unknown'}, "
                     f"{len(result['plugins'])} plugins, "
                     f"{len(result['themes'])} themes "
                     f"(offline curated DB {result['db_version']}, "
                     f"{result['entries_checked']} entries)")
    findings = result["findings"]
    if not findings:
        lines.append(
            "✅ Koi known-vulnerable version match nahi hua. Ye guarantee "
            "nahi hai — curated DB chhota hai, sab kuch latest version par "
            "update rakho." if ur else
            "✅ No known-vulnerable version matched. This is not a "
            "guarantee — the curated DB is a small starter set, so keep "
            "core, plugins and themes on the latest release.")
    for finding in findings:
        lines.append(
            f"\n[{finding['severity'].upper()}] {finding['title']}\n"
            f"  Installed: {finding['installed_version']}  "
            f"Fixed in: {finding['fixed_version']}+  "
            f"CVSS: {finding['cvss']}\n"
            f"  🔥 {'Nuqsan' if ur else 'Damage'}: {finding['damage']}\n"
            f"  🎯 {'Hamlay' if ur else 'Possible attacks'}: "
            f"{finding['attacks']}\n"
            f"  🛡️ {'Bachao' if ur else 'How to defend'}: "
            f"{finding['defend']}\n"
            f"  ✅ {'Faida' if ur else 'Benefit'}: {finding['benefit']}\n"
            f"  Source: {finding['source']}")
    if result.get("unknown_version"):
        lines.append(
            ("\nVersion parh nahi saka (manually check karo): " if ur else
             "\nVersion could not be read (check manually): ")
            + ", ".join(result["unknown_version"]))
    lines.append(
        "\nNote: version match = update + compromise check ka signal hai, "
        "exploit honay ka saboot nahi." if ur else
        "\nNote: a version match is a signal to update and check for "
        "compromise — not proof the site was exploited.")
    return "\n".join(lines)
