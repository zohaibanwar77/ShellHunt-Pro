"""Remediation & prevention guide generation.

When a scan finds malicious-looking code, telling the owner *what* was
found is only half the job.  This module builds a plain-English,
step-by-step incident-response playbook matched to the worst severity in
the scan, so a non-expert website owner knows how to clean up, recover,
and prevent the same attack from happening again.

The guide is pure data (dict of strings/lists) so every surface — GUI,
JSON, TXT, HTML and SARIF reports — can render the same content.
"""

from __future__ import annotations

# Full playbook shown when High-risk findings exist.  Order matters:
# contain first, preserve evidence, clean, rotate secrets, close the
# entry point, verify, then harden.
HIGH_STEPS = [
    (
        "Isolate the website",
        "Put the site into maintenance mode or take it offline right away. "
        "This stops the attacker from using the backdoor and protects your "
        "visitors while you clean up.",
    ),
    (
        "Back up evidence before deleting anything",
        "Copy the flagged files and your server access logs to a safe place "
        "outside the website. You may need them to find how the attacker "
        "got in. Do not edit or run the suspicious files.",
    ),
    (
        "Remove or replace infected files from a clean source",
        "Delete the flagged files, or replace them with fresh copies from "
        "the original CMS/plugin/theme download or your last clean backup. "
        "Never 'clean' a web shell by editing it — replace the whole file.",
    ),
    (
        "Rotate every password and secret",
        "Change ALL of these: hosting account, FTP/SFTP, database, CMS "
        "admin users, API keys, and the security salts/keys in your config "
        "file (for example wp-config.php). Assume anything stored on the "
        "site is known to the attacker.",
    ),
    (
        "Update everything and remove what you do not use",
        "Update the CMS core, every plugin and theme to the latest version. "
        "Delete unused plugins, themes and old backup/zip files from the "
        "server — outdated add-ons are the most common entry point.",
    ),
    (
        "Check for hidden persistence",
        "Review admin user accounts (remove any you do not recognize), "
        "scheduled cron jobs, .htaccess / web.config rules, and uploads "
        "folders for script files that should not be there.",
    ),
    (
        "Review access logs for the entry point",
        "Look at web server logs around the time the flagged files were "
        "modified. Find which page, upload form or plugin was abused so "
        "you can close that hole, not just remove the shell.",
    ),
    (
        "Rescan until clean",
        "Run ShellHunt-Pro again over the whole website folder. Repeat the "
        "cleanup until no High or Medium findings remain, then bring the "
        "site back online and watch it closely for a few days.",
    ),
]

MEDIUM_STEPS = [
    (
        "Review each flagged file",
        "Open the finding details and check the 'Why it matters' note. "
        "Confirm whether the file belongs to your website or was added by "
        "someone else. If you do not recognize it, treat it as hostile.",
    ),
    (
        "Replace anything you cannot verify",
        "Re-download the CMS/plugin/theme package from the official source "
        "and replace the flagged files with clean copies.",
    ),
    (
        "Update and remove unused add-ons",
        "Bring the CMS, plugins and themes up to date and delete anything "
        "you no longer use.",
    ),
    (
        "Change passwords as a precaution",
        "Rotate CMS admin, FTP/SFTP and database passwords, and enable "
        "two-factor authentication (2FA) for admin accounts.",
    ),
    (
        "Check users, cron jobs and uploads",
        "Remove unknown admin users, review scheduled tasks and .htaccess / "
        "web.config, and make sure uploads folders contain no script files.",
    ),
    (
        "Rescan to confirm",
        "Run ShellHunt-Pro again. If findings remain or new files appear, "
        "escalate to the full High-risk playbook and consider professional "
        "incident-response help.",
    ),
]

# Hardening checklist: shown in full after High/Medium, and as the brief
# prevention checklist when a scan is clean.
PREVENTION_STEPS = [
    (
        "Least-privilege file permissions",
        "Files 644, folders 755, config files 600 where possible. The web "
        "server should not be able to write to code folders.",
    ),
    (
        "Disable script execution in uploads",
        "Block PHP/ASP/JSP execution inside uploads and cache folders so an "
        "uploaded file can never run as code.",
    ),
    (
        "Use a Web Application Firewall (WAF)",
        "A WAF (hosting-level, plugin, or CDN such as Cloudflare) blocks "
        "common exploit attempts before they reach your site.",
    ),
    (
        "Two-factor authentication (2FA)",
        "Require 2FA for every admin/hosting account and use long, unique "
        "passwords stored in a password manager.",
    ),
    (
        "Automatic updates",
        "Enable automatic security updates for the CMS, plugins and themes, "
        "and remove anything unused.",
    ),
    (
        "Regular backups and scheduled scans",
        "Keep automatic off-site backups you have tested restoring, and run "
        "a ShellHunt-Pro scan on a schedule so new shells are caught early.",
    ),
]


def build_remediation_guide(high: int, medium: int, low: int = 0) -> dict:
    """Build the severity-aware remediation & prevention guide.

    High findings -> urgent full incident-response playbook.
    Medium only   -> review-and-clean steps.
    Clean / Low   -> brief prevention checklist.
    """
    if high > 0:
        severity = "high"
        title = "🚨 Remediation Guide — Act Now (High-risk findings)"
        intro = (
            f"{high} High-risk file(s) were found. Treat this as a possible "
            "website compromise and work through these steps in order. "
            "Do not skip the password rotation — removing the shell alone "
            "is not enough if the attacker kept your credentials."
        )
        steps = HIGH_STEPS
    elif medium > 0:
        severity = "medium"
        title = "⚠️ Remediation Guide — Review and Clean (Medium-risk findings)"
        intro = (
            f"{medium} Medium-risk file(s) were found. These may be "
            "legitimate code, but verify each one and follow these steps "
            "to be safe."
        )
        steps = MEDIUM_STEPS
    else:
        severity = "clean"
        title = "🛡️ Prevention Checklist — Keep It Clean"
        intro = (
            "No High or Medium findings. A clean scan is not a guarantee, "
            "so keep these protections in place to stay safe."
        )
        steps = []
    return {
        "severity": severity,
        "title": title,
        "intro": intro,
        "steps": [
            {"step": i + 1, "title": t, "detail": d}
            for i, (t, d) in enumerate(steps)
        ],
        "prevention": [
            {"title": t, "detail": d} for t, d in PREVENTION_STEPS
        ],
    }


def guide_to_text(guide: dict) -> str:
    """Render the guide as plain text (TXT report / GUI dialog)."""
    lines = [guide["title"], "", guide["intro"], ""]
    for step in guide["steps"]:
        lines.append(f"{step['step']}. {step['title']}")
        lines.append(f"   {step['detail']}")
        lines.append("")
    lines.append("Prevention — stop it happening again:")
    for item in guide["prevention"]:
        lines.append(f"• {item['title']}: {item['detail']}")
    return "\n".join(lines)
