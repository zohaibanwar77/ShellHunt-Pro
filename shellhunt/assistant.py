"""In-tool AI assistant (v6.0) — scan-aware, free-first, offline-safe.

The assistant always answers from the actual scan results first
("sab se pehle ye karo" — do this first), even with no internet and no
API key.  If the user adds their own free API key (stored only in
their local settings/env, never in the repo), answers can be enriched
by an OpenAI-compatible free endpoint; any failure falls back to the
built-in guidance instead of erroring.
"""
from __future__ import annotations

import json
import os
import urllib.request

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def frontend_findings(report: dict | None) -> list[dict]:
    """Normalise a frontend URL-scan report into assistant findings.

    The AI gets direct access to what the frontend scan found (v6.0.1):
    severity, title, evidence, damage/attacks/defend/benefit and the
    scanned URL — not just the backend file scan.
    """
    if not report:
        return []
    url = report.get("final_url") or report.get("url") or ""
    out = []
    for f in report.get("findings") or []:
        out.append({
            "severity": str(f.get("severity", "low")).lower(),
            "title": f"[Frontend] {f.get('title', 'finding')}",
            "path": f.get("source") or url,
            "evidence": f.get("evidence", ""),
            "damage": f.get("impact") or f.get("why", ""),
            "attacks": f.get("attacks") or [],
            "defend": f.get("defense") or f.get("fix", ""),
            "benefit": f.get("benefit", ""),
            "source": "frontend",
            "url": url,
        })
    return out


def scan_context(findings: list[dict] | None = None,
                 frontend_report: dict | None = None) -> str:
    """One-line summary of exactly what the AI can see right now."""
    backend = [f for f in (findings or [])
               if f.get("source") != "frontend"]
    parts = []
    if backend:
        parts.append(f"backend file scan: {len(backend)} finding(s)")
    if frontend_report:
        s = frontend_report.get("summary") or {}
        total = sum(v for v in s.values() if isinstance(v, int))
        url = (frontend_report.get("final_url")
               or frontend_report.get("url") or "website")
        parts.append(
            f"frontend scan of {url}: {total} finding(s) "
            f"(critical {s.get('critical', 0)}, high {s.get('high', 0)}, "
            f"medium {s.get('medium', 0)}, low {s.get('low', 0)})")
    return ("AI scan context — " + "; ".join(parts) + "."
            if parts else
            "AI scan context — no scan yet. Run a file scan or a "
            "frontend URL scan, then ask me what to fix first.")


def prioritised_actions(findings: list[dict]) -> list[str]:
    """Ordered fix list from findings; worst first, duplicates removed."""
    ordered = sorted(findings, key=lambda f: _SEVERITY_ORDER.get(
        str(f.get("severity", "low")).lower(), 4))
    actions, seen = [], set()
    for finding in ordered:
        defend = (finding.get("defend") or finding.get("how_to_fix")
                  or "").strip()
        title = finding.get("title") or finding.get("path") or "finding"
        if defend and defend not in seen:
            seen.add(defend)
            extra = ""
            if finding.get("damage"):
                extra += f" Damage: {finding['damage']}"
            if finding.get("benefit"):
                extra += f" Benefit: {finding['benefit']}"
            actions.append(f"{title}: {defend}{extra}")
    if not actions:
        actions = ["No high-risk findings. Keep the integrity monitor "
                   "on and re-scan after every update."]
    return actions


def answer(question: str, findings: list[dict] | None = None,
           api_key: str | None = None, endpoint: str | None = None,
           opener=None, frontend_report: dict | None = None) -> dict:
    """Answer *question* about backend + frontend scans.  Never raises."""
    findings = list(findings or []) + frontend_findings(frontend_report)
    context = scan_context(findings, frontend_report)
    actions = prioritised_actions(findings)
    local = (context + "\n\nSab se pehle ye karo (do this first):\n1. "
             + actions[0]
             + ("\n" + "\n".join(f"{i}. {a}" for i, a in
                                 enumerate(actions[1:6], 2))
                if len(actions) > 1 else ""))
    key = api_key or os.environ.get("SHELLHUNT_AI_API_KEY", "")
    url = endpoint or os.environ.get(
        "SHELLHUNT_AI_ENDPOINT",
        "https://openrouter.ai/api/v1/chat/completions")
    if not key:
        return {"source": "built-in", "text": local,
                "note": "Add your own free API key in Settings for "
                        "richer AI answers; built-in guidance always "
                        "works offline."}
    try:
        payload = json.dumps({
            "model": os.environ.get("SHELLHUNT_AI_MODEL",
                                    "meta-llama/llama-3.3-70b-instruct:free"),
            "messages": [
                {"role": "system", "content":
                 "You are ShellHunt-Pro's defensive security assistant. "
                 "Answer briefly, worst finding first, damage/attacks/"
                 "defend/benefit. Never give offensive instructions."},
                {"role": "user", "content":
                 f"Question: {question}\n{context}\nFindings "
                 f"(backend + frontend): "
                 f"{json.dumps(findings[:20])[:6000]}"}]}).encode()
        request = urllib.request.Request(
            url, data=payload,
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {key}"})
        open_fn = opener or urllib.request.urlopen
        with open_fn(request, timeout=30) as response:
            data = json.loads(response.read().decode("utf-8"))
        text = data["choices"][0]["message"]["content"].strip()
        return {"source": "ai", "text": text or local}
    except Exception as exc:  # offline / quota / bad key: fall back
        return {"source": "built-in", "text": local,
                "note": f"AI service unavailable ({type(exc).__name__}); "
                        "built-in guidance shown."}
