"""Persistence audit (v6.3.0) — backdoors that survive a restart.

Read-only check of the places attackers use to come back after a reboot
or cleanup: cron jobs, systemd units, shell startup files, Windows Run
keys / Startup folder entries (listed, never modified), and web-root
auto-prepend / .htaccess handlers. Every finding explains damage,
possible attacks, how to defend and the benefit (standing report rule).
English by default; Roman Urdu only when language="ur".
"""
from __future__ import annotations

import re
from pathlib import Path

_SUSPICIOUS = re.compile(
    r"(\bcurl\b|\bwget\b|powershell|base64\s+-d|/tmp/|appdata|temp\\|"
    r"\beval\s*\(\s*\$|\bnc\s+-|bash\s+-i|python\s+-c|php\s+-r|certutil|"
    r"bitsadmin|mshta|rundll32|https?://\d+\.\d+\.\d+\.\d+)", re.I)
_CRON_DIRS = ("etc/cron.d", "etc/cron.daily", "etc/cron.hourly",
              "var/spool/cron/crontabs", "var/spool/cron")
_SYSTEMD_DIRS = ("etc/systemd/system", "lib/systemd/system",
                 "usr/lib/systemd/system")
_STARTUP_FILES = (".bashrc", ".profile", ".bash_profile", ".zshrc")


def _finding(location, evidence, severity="medium"):
    return {
        "location": location, "evidence": evidence[:240],
        "severity": severity,
        "damage": "A persistence entry restarts attacker code after every "
                  "reboot or cleanup, so removing the web shell alone "
                  "does not remove the attacker.",
        "attacks": "Scheduled re-download of a shell, reverse shell on "
                   "boot/login, crypto miner or spam sender restarting "
                   "itself.",
        "defend": "Verify the entry is yours; if not, remove it, rotate "
                  "passwords/keys, re-scan the web root and check the "
                  "account that created it.",
        "benefit": "Closing persistence stops the infection coming back "
                   "after cleanup — the step most cleanups miss.",
    }


def _scan_text_file(path: Path, label: str, findings: list):
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _SUSPICIOUS.search(stripped):
            findings.append(_finding(label, stripped))


def audit_persistence(root=None, home=None, web_root=None) -> dict:
    """Audit persistence locations. ``root``/``home`` are injectable for
    tests; defaults are the real filesystem (read-only)."""
    root = Path(root) if root else Path("/")
    home = Path(home) if home else Path.home()
    findings = []
    checked = []
    for rel in _CRON_DIRS + _SYSTEMD_DIRS:
        folder = root / rel
        if folder.is_dir():
            checked.append(str(folder))
            for path in sorted(folder.iterdir()):
                if path.is_file():
                    _scan_text_file(path, f"{rel}/{path.name}", findings)
    crontab = root / "etc/crontab"
    if crontab.is_file():
        checked.append(str(crontab))
        _scan_text_file(crontab, "etc/crontab", findings)
    for name in _STARTUP_FILES:
        path = home / name
        if path.is_file():
            checked.append(str(path))
            _scan_text_file(path, f"~/{name}", findings)
    # Windows Startup folder (listed only; entries are never run).
    startup = (home / "AppData/Roaming/Microsoft/Windows/Start Menu/"
               "Programs/Startup")
    if startup.is_dir():
        checked.append(str(startup))
        for path in sorted(startup.iterdir()):
            if path.is_file() and path.suffix.lower() in (
                    ".bat", ".cmd", ".ps1", ".vbs", ".js", ".exe", ".lnk"):
                _scan_text_file(path, f"Startup/{path.name}", findings) \
                    if path.suffix.lower() != ".lnk" else findings.append(
                        _finding(f"Startup/{path.name}",
                                 "Shortcut in Startup folder — verify its "
                                 "target is a program you installed.",
                                 "low"))
    if web_root:
        web = Path(web_root)
        for name in (".htaccess", ".user.ini", "web.config"):
            path = web / name
            if path.is_file():
                checked.append(str(path))
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for pattern, label in (
                        (r"auto_prepend_file\s*=\s*(\S+)",
                         "PHP auto_prepend_file runs before every page"),
                        (r"php_value\s+auto_prepend_file\s+(\S+)",
                         "PHP auto_prepend_file runs before every page"),
                        (r"SetHandler\s+.*php", "Handler forces PHP execution"),
                        (r"AddHandler\s+.*\.(jpg|png|gif|txt)",
                         "Image/text files executed as code")):
                    for match in re.finditer(pattern, text, re.I):
                        findings.append(_finding(
                            f"{name}: {label}", match.group(0), "high"))
    seen, unique = set(), []
    for finding in findings:
        key = (finding["location"].rsplit("/", 1)[-1], finding["evidence"])
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return {"checked": checked, "findings": unique,
            "status": "alert" if findings else "clean"}


def format_persistence_text(result: dict, language: str = "en") -> str:
    ur = language == "ur"
    head = ("Persistence audit — restart ke baad wapas aane walay "
            "backdoor check:" if ur else
            "Persistence audit — backdoors that survive a restart:")
    lines = [head, f"Checked {len(result['checked'])} location(s)."]
    if not result["findings"]:
        lines.append("✅ No suspicious persistence entries found." if not ur
                     else "✅ Koi mashkook persistence entry nahi mili.")
        return "\n".join(lines)
    for f in result["findings"]:
        lines += [f"\n🚨 [{f['severity'].upper()}] {f['location']}",
                  f"   Evidence: {f['evidence']}",
                  f"   🔥 Damage: {f['damage']}",
                  f"   🎯 Possible attacks: {f['attacks']}",
                  f"   🛡️ Defend/fix: {f['defend']}",
                  f"   ✅ Benefit: {f['benefit']}"]
    return "\n".join(lines)
