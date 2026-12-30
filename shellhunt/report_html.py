"""Professional HTML rendering of scan reports for the desktop GUI.

Zohaib's scan-report rule: every finding must clearly show its
damage/risk, possible attacks, how to defend/fix, and the benefit of
fixing — as readable, attractive sections, not a plain-text wall.
Used by the Frontend Scan page and the backend finding-details dialog.
"""
from __future__ import annotations

import html

SEVERITY_COLORS = {
    "critical": "#ff365e", "high": "#ff5c39", "medium": "#ffa51f",
    "low": "#ffd23f", "info": "#20c8ff",
}

_STYLE = """
body{font-family:'Segoe UI',Arial,sans-serif;background:#0a1122;color:#e8f1ff;
 font-size:14px;line-height:1.55;margin:0;padding:14px}
h1{font-size:20px;margin:0 0 4px;color:#2de2ff}
.sub{color:#9db4d4;margin:0 0 12px;word-break:break-all}
.summary{background:#101c38;border:1px solid #24406e;border-radius:12px;
 padding:12px 14px;margin-bottom:14px}
.pill{display:inline-block;border-radius:999px;padding:3px 12px;margin:2px 4px 2px 0;
 font-weight:700;font-size:13px;color:#0a1122}
.card{background:#0e1830;border:1px solid #24406e;border-left:6px solid #20c8ff;
 border-radius:12px;padding:12px 16px;margin-bottom:14px}
.badge{display:inline-block;border-radius:6px;padding:2px 9px;font-weight:800;
 font-size:12px;color:#0a1122;letter-spacing:.5px}
.title{font-size:16px;font-weight:700;margin:6px 0 8px}
.label{color:#2de2ff;font-weight:700}
.evidence{background:#08101f;border:1px solid #1c3054;border-radius:8px;
 padding:8px 10px;font-family:Consolas,monospace;font-size:12.5px;
 word-break:break-all;color:#bfe3ff;margin:6px 0}
.section{margin:10px 0 0;padding:9px 12px;border-radius:9px;background:#101c38}
.section h3{margin:0 0 4px;font-size:14px}
.damage h3{color:#ff7a93}.attacks h3{color:#ffb35c}
.defend h3{color:#4fe3b1}.benefit h3{color:#7dd7ff}
ul{margin:4px 0 4px 18px;padding:0}
.muted{color:#9db4d4;font-size:12.5px}
"""


def _e(value) -> str:
    return html.escape(str(value or ""))


def _sections(impact="", attacks=None, defense="", benefit="") -> str:
    parts = []
    if impact:
        parts.append(f'<div class="section damage"><h3>🔥 Damage / Risk</h3>{_e(impact)}</div>')
    if attacks:
        items = "".join(f"<li>{_e(a)}</li>" for a in attacks)
        parts.append(f'<div class="section attacks"><h3>🎯 Possible Attacks</h3><ul>{items}</ul></div>')
    if defense:
        parts.append(f'<div class="section defend"><h3>🛡️ How to Defend / Fix</h3>{_e(defense)}</div>')
    if benefit:
        parts.append(f'<div class="section benefit"><h3>✅ Benefit of Fixing</h3>{_e(benefit)}</div>')
    return "".join(parts)


def finding_card(severity, title, evidence="", why="", impact="",
                 attacks=None, defense="", benefit="") -> str:
    sev = str(severity or "info").lower()
    color = SEVERITY_COLORS.get(sev, "#20c8ff")
    body = [f'<div class="card" style="border-left-color:{color}">',
            f'<span class="badge" style="background:{color}">{_e(sev.upper())}</span>',
            f'<div class="title">{_e(title)}</div>']
    if evidence:
        body.append(f'<div class="evidence"><span class="label">Evidence:</span> {_e(evidence)}</div>')
    if why:
        body.append(f'<p><span class="label">Why it matters:</span> {_e(why)}</p>')
    body.append(_sections(impact, attacks, defense, benefit))
    body.append("</div>")
    return "".join(body)


def format_frontend_html(report: dict) -> str:
    s = report["summary"]
    pills = "".join(
        f'<span class="pill" style="background:{SEVERITY_COLORS[k]}">'
        f'{k.title()} {s[k]}</span>'
        for k in ("critical", "high", "medium", "low", "info"))
    tls = ""
    if report.get("tls"):
        t = report["tls"]
        tls = (f"<br>TLS: {_e(t.get('protocol','?'))}, expires "
               f"{_e(t.get('expires','?'))} ({_e(t.get('days_left','?'))} days)")
    cards = "".join(finding_card(
        f["severity"],
        f["title"] + (f" (line {f['line']})" if f.get("line") else ""),
        evidence=f.get("evidence", ""), why=f.get("why", ""),
        impact=f.get("impact", ""), attacks=f.get("attacks") or [],
        defense=f.get("defense") or f.get("fix", ""),
        benefit=f.get("benefit", "")) for f in report["findings"])
    if not report["findings"]:
        cards = ('<div class="card"><div class="title">✅ No findings</div>'
                 'Nothing suspicious was detected in this frontend scan.</div>')
    return (f"<html><head><style>{_STYLE}</style></head><body>"
            f"<h1>🌐 Frontend Security Report</h1>"
            f'<p class="sub">{_e(report["final_url"])}</p>'
            f'<div class="summary"><span class="label">HTTP:</span> {_e(report["status"])}'
            f"{tls}<br><br>{pills}</div>{cards}"
            f'<p class="muted">Limitations: {_e(" ".join(report.get("limitations", [])))}</p>'
            f"</body></html>")


def format_backend_finding_html(result) -> str:
    """Card report for one backend file result (finding-details dialog)."""
    sev = {"High": "high", "Medium": "medium", "Low": "low"}.get(result.risk, "info")
    cards = ""
    for f in result.findings:
        cards += finding_card(
            sev, f"[{f.category}] {f.description}",
            evidence=(f"Line {f.line}: {f.evidence}" if f.line else f.evidence),
            why=getattr(f, "why", ""),
            impact=getattr(f, "why", ""),
            attacks=["Attacker code execution / backdoor access on the server",
                     "Data theft, defacement or spam injection through this file",
                     "Persistence: re-infection even after other cleanup"],
            defense=getattr(f, "fix", ""),
            benefit="Removes the entry point, protects visitors and data, "
                    "and keeps search engines from blacklisting the site.")
    if not result.findings:
        cards = ('<div class="card"><div class="title">✅ No indicators</div>'
                 'No suspicious patterns were found in this file.</div>')
    error = f'<p class="muted">Note: {_e(result.error)}</p>' if result.error else ""
    return (f"<html><head><style>{_STYLE}</style></head><body>"
            f"<h1>🛡️ Finding Report</h1>"
            f'<p class="sub">{_e(result.path)}</p>'
            f'<div class="summary"><span class="label">Risk:</span> {_e(result.risk)}'
            f' &nbsp; <span class="label">Score:</span> {_e(result.score)}/100'
            f' &nbsp; <span class="label">Verdict:</span> {_e(getattr(result, "verdict", ""))}'
            f'<br><span class="label">SHA-256:</span> {_e(result.sha256 or "Unavailable")}</div>'
            f"{cards}{error}</body></html>")
