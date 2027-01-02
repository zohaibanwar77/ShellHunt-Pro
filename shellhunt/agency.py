"""Agency dashboard data layer (v6.3.0).

One place for many client sites: each site gets a SiteGuard check
(uptime + SSL + domain) and the results roll up into a single
worst-first summary an agency can act on. Free-first: runs locally /
in the phone app, no account needed. English by default.
"""
from __future__ import annotations

_LEVEL_RANK = {"critical": 0, "warning": 1, "ok": 2}


def agency_report(sites, checker=None, language: str = "en") -> dict:
    """Check every site URL and return a worst-first roll-up.

    ``checker`` is injectable for tests; default is SiteGuard.
    """
    if checker is None:
        from .suite import siteguard_check as checker
    rows = []
    for site in sites:
        url = site.get("url", "") if isinstance(site, dict) else str(site)
        name = site.get("name", url) if isinstance(site, dict) else url
        try:
            result = checker(url)
            level = result.get("level", "warning")
            detail = "; ".join(result.get("alerts") or []) or result.get("summary") or ""
        except Exception as exc:  # one bad site must not kill the board
            level, detail = "critical", f"Check failed: {exc}"
        rows.append({"name": name, "url": url, "level": level,
                     "detail": str(detail)})
    rows.sort(key=lambda r: _LEVEL_RANK.get(r["level"], 1))
    counts = {level: sum(1 for r in rows if r["level"] == level)
              for level in _LEVEL_RANK}
    return {"sites": rows, "counts": counts, "total": len(rows),
            "healthy": counts["critical"] == 0 and counts["warning"] == 0}


def format_agency_text(report: dict, language: str = "en") -> str:
    ur = language == "ur"
    c = report["counts"]
    lines = [(f"Agency dashboard — {report['total']} site(s): "
              f"{c['critical']} critical, {c['warning']} warning, "
              f"{c['ok']} ok") if not ur else
             (f"Agency dashboard — {report['total']} site(s): "
              f"{c['critical']} critical, {c['warning']} warning, "
              f"{c['ok']} theek")]
    icons = {"critical": "🚨", "warning": "⚠️", "ok": "✅"}
    for row in report["sites"]:
        lines.append(f"{icons.get(row['level'], '•')} {row['name']} "
                     f"({row['url']}) — {row['level']}"
                     + (f": {row['detail']}" if row["detail"] else ""))
    return "\n".join(lines)
