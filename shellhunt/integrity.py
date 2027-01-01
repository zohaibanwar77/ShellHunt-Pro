"""Integrity monitor + multi-channel alerts (v6.0).

Baseline a website folder once (SHA-256 per file), then check on a
schedule: new / changed / deleted files are reported and can alert via
Telegram, email (SMTP), a generic webhook (Discord/Slack compatible
JSON) or a local log file.  Channels are configured by the user via
environment/config only — no token is ever hardcoded or logged.
"""
from __future__ import annotations

import hashlib
import json
import os
import smtplib
import urllib.request
from email.message import EmailMessage
from pathlib import Path

_SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv"}


def _hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_integrity_baseline(root: Path) -> dict:
    root = Path(root)
    files = {}
    for path in sorted(root.rglob("*")):
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.is_file():
            try:
                files[path.relative_to(root).as_posix()] = _hash(path)
            except OSError:
                continue
    return {"root": str(root), "files": files, "count": len(files)}


def check_integrity(root: Path, baseline: dict) -> dict:
    current = create_integrity_baseline(root)["files"]
    old = baseline.get("files", {})
    added = sorted(set(current) - set(old))
    deleted = sorted(set(old) - set(current))
    changed = sorted(k for k in set(current) & set(old)
                     if current[k] != old[k])
    return {"added": added, "changed": changed, "deleted": deleted,
            "clean": not (added or changed or deleted)}


def save_baseline(baseline: dict, path: Path) -> None:
    Path(path).write_text(json.dumps(baseline, indent=2), encoding="utf-8")


def load_baseline(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def format_alert(site: str, diff: dict) -> str:
    lines = [f"🛡️ ShellHunt-Pro integrity alert — {site}"]
    for label in ("added", "changed", "deleted"):
        for name in diff.get(label, [])[:20]:
            lines.append(f"{label.upper()}: {name}")
    lines.append("Review these files now; a new script file can be a "
                 "web shell. Run a full ShellHunt scan.")
    return "\n".join(lines)


def send_alerts(message: str, channels: dict | None = None,
                opener=None) -> dict:
    """Send *message* to every configured channel; never raise.

    Config keys (or env): telegram_token/telegram_chat_id, smtp_host,
    smtp_port, smtp_user, smtp_password, email_to, webhook_url,
    log_file.  Returns per-channel status dict.
    """
    cfg = dict(channels or {})
    env = os.environ
    cfg.setdefault("telegram_token", env.get("SHELLHUNT_TELEGRAM_BOT_TOKEN", ""))
    cfg.setdefault("telegram_chat_id", env.get("SHELLHUNT_TELEGRAM_CHAT_ID", ""))
    cfg.setdefault("webhook_url", env.get("SHELLHUNT_ALERT_WEBHOOK_URL", ""))
    cfg.setdefault("email_to", env.get("SHELLHUNT_ALERT_EMAIL_TO", ""))
    results: dict[str, str] = {}
    post = opener or (lambda url, data, ctype: urllib.request.urlopen(
        urllib.request.Request(url, data=data,
                               headers={"Content-Type": ctype}),
        timeout=10).status)

    if cfg.get("telegram_token") and cfg.get("telegram_chat_id"):
        try:
            import urllib.parse
            data = urllib.parse.urlencode(
                {"chat_id": cfg["telegram_chat_id"],
                 "text": message[:4000]}).encode()
            post(f"https://api.telegram.org/bot{cfg['telegram_token']}"
                 "/sendMessage", data,
                 "application/x-www-form-urlencoded")
            results["telegram"] = "sent"
        except Exception as exc:
            results["telegram"] = f"failed: {type(exc).__name__}"
    if cfg.get("webhook_url"):
        try:
            payload = json.dumps({"content": message[:1900],
                                  "text": message[:1900]}).encode()
            post(cfg["webhook_url"], payload, "application/json")
            results["webhook"] = "sent"
        except Exception as exc:
            results["webhook"] = f"failed: {type(exc).__name__}"
    if cfg.get("email_to") and cfg.get("smtp_host"):
        try:
            mail = EmailMessage()
            mail["Subject"] = "ShellHunt-Pro integrity alert"
            mail["From"] = cfg.get("smtp_user") or cfg["email_to"]
            mail["To"] = cfg["email_to"]
            mail.set_content(message)
            with smtplib.SMTP(cfg["smtp_host"],
                              int(cfg.get("smtp_port", 587)),
                              timeout=15) as smtp:
                smtp.starttls()
                if cfg.get("smtp_user") and cfg.get("smtp_password"):
                    smtp.login(cfg["smtp_user"], cfg["smtp_password"])
                smtp.send_message(mail)
            results["email"] = "sent"
        except Exception as exc:
            results["email"] = f"failed: {type(exc).__name__}"
    if cfg.get("log_file"):
        try:
            with Path(cfg["log_file"]).open("a", encoding="utf-8") as fh:
                fh.write(message + "\n---\n")
            results["log_file"] = "sent"
        except OSError as exc:
            results["log_file"] = f"failed: {type(exc).__name__}"
    if not results:
        results["none"] = "not_configured"
    return results
