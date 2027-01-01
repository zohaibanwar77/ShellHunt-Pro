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
            actions.append(f"{title}: {defend}")
    if not actions:
        actions = ["No high-risk findings. Keep the integrity monitor "
                   "on and re-scan after every update."]
    return actions


def answer(question: str, findings: list[dict] | None = None,
           api_key: str | None = None, endpoint: str | None = None,
           opener=None) -> dict:
    """Answer *question* about the scan.  Never raises."""
    findings = findings or []
    actions = prioritised_actions(findings)
    local = ("Sab se pehle ye karo (do this first):\n1. " + actions[0]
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
                 f"Question: {question}\nFindings: "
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
