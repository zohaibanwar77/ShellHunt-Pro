"""Scheduled scans + cloud monitor registration (v6.0).

Local schedule: persisted JSON config (folder, interval, alert
channels, last run).  The GUI/CLI checks ``due()`` and runs the scan +
integrity check, then alerts.  Cloud monitor: registers a site URL
with the free backend so checks continue while the PC is off —
free-tier limits are stated honestly in ``CLOUD_FREE_TIER_NOTE`` and
any backend failure degrades to local-only monitoring.
"""
from __future__ import annotations

import json
import time
import urllib.request
from pathlib import Path

CLOUD_FREE_TIER_NOTE = (
    "Cloud monitor runs on the free backend tier: checks are periodic "
    "(not real-time), the free server may sleep and wake on the next "
    "check, and alert volume is capped. It is a safety net, not a "
    "replacement for local scheduled scans. No subscription is needed "
    "to start.")
DEFAULT_BACKEND = "https://zohaib-anwar-backend.onrender.com"


def default_config() -> dict:
    return {"enabled": False, "root": "", "interval_minutes": 1440,
            "alert_channels": {}, "last_run": 0,
            "cloud": {"enabled": False, "site_url": "",
                      "backend": DEFAULT_BACKEND}}


def save_config(config: dict, path: Path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(config, indent=2), encoding="utf-8")


def load_config(path: Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        merged = default_config()
        merged.update(data)
        return merged
    except Exception:
        return default_config()


def due(config: dict, now: float | None = None) -> bool:
    if not config.get("enabled") or not config.get("root"):
        return False
    now = time.time() if now is None else now
    return now - float(config.get("last_run", 0)) >= \
        int(config.get("interval_minutes", 1440)) * 60


def register_cloud_monitor(site_url: str, alert_target: str,
                           backend: str = DEFAULT_BACKEND,
                           opener=None) -> dict:
    """Register *site_url* for 24/7 backend checks.  Never raises."""
    payload = json.dumps({"site_url": site_url,
                          "alert_target": alert_target}).encode()
    request = urllib.request.Request(
        backend.rstrip("/") + "/api/monitor/register", data=payload,
        headers={"Content-Type": "application/json"})
    try:
        open_fn = opener or urllib.request.urlopen
        with open_fn(request, timeout=20) as response:
            data = json.loads(response.read().decode("utf-8"))
        return {"status": "registered", "backend": backend,
                "detail": data, "free_tier_note": CLOUD_FREE_TIER_NOTE}
    except Exception as exc:
        return {"status": "unavailable",
                "reason": f"{type(exc).__name__}: {exc}",
                "fallback": "Local scheduled scans keep working.",
                "free_tier_note": CLOUD_FREE_TIER_NOTE}
