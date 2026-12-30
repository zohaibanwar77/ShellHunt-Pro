"""Unified backend + frontend findings for the Findings page (v5.7.8).

Before v5.7.8 the Findings table only listed backend file-scan results,
so a frontend/URL scan showed counts in the sidebar badge but an empty
table.  This module builds one row list from both scan kinds so the
table, badge, search/filter, detail dialog and export all agree.
"""
from __future__ import annotations

from urllib.parse import urlparse

SEVERITY_SCORES = {"Critical": 100, "High": 80, "Medium": 50,
                   "Low": 25, "Info": 10}


def frontend_rows(report: dict | None) -> list[dict]:
    if not report:
        return []
    url = report.get("final_url") or report.get("url") or ""
    host = urlparse(url).netloc or url
    rows = []
    for index, f in enumerate(report.get("findings", [])):
        severity = str(f.get("severity") or "Info").title()
        rows.append({
            "origin": "URL", "source": url, "identifier": host,
            "risk": severity, "score": SEVERITY_SCORES.get(severity, 10),
            "title": f.get("title", ""),
            "findings": f"{f.get('category', 'frontend')}: {f.get('title', '')}",
            "search": " ".join(str(f.get(k, "")) for k in
                               ("category", "title", "evidence", "why")),
            "frontend_index": index, "result": None,
        })
    return rows


def backend_rows(results) -> list[dict]:
    rows = []
    for r in results or []:
        rows.append({
            "origin": "File", "source": r.path,
            "identifier": (r.sha256[:16] if r.sha256 else "—"),
            "risk": r.risk, "score": r.score,
            "title": r.path,
            "findings": "; ".join(
                f"{f.category}: {f.description}" for f in r.findings)
                or (r.error or "No indicators"),
            "search": " ".join(
                [r.path, r.error or ""] +
                [f"{f.category} {f.description} {f.evidence}"
                 for f in r.findings]),
            "frontend_index": None, "result": r,
        })
    return rows


def unified_rows(results, frontend_report) -> list[dict]:
    """Frontend findings first (most recent scan kind on top is handled
    by caller ordering); here backend then frontend, stable."""
    return backend_rows(results) + frontend_rows(frontend_report)


def filter_rows(rows, selected: str, query: str) -> list[dict]:
    if selected == "No indicators":
        visible = [r for r in rows if r["origin"] == "File"
                   and r["score"] == 0]
    elif selected in ("All risk levels", "", None):
        visible = list(rows)
    else:
        visible = [r for r in rows if r["risk"] == selected]
    q = (query or "").strip().casefold()
    if q:
        visible = [r for r in visible
                   if q in (r["source"] + " " + r["search"]).casefold()]
    return visible


def badge_counts(rows) -> dict:
    """Sidebar dots: High includes Critical; Info not dotted."""
    return {
        "High": sum(r["risk"] in ("High", "Critical") for r in rows
                    if r["score"] > 0),
        "Medium": sum(r["risk"] == "Medium" and r["score"] > 0 for r in rows),
        "Low": sum(r["risk"] == "Low" and r["score"] > 0 for r in rows),
    }
