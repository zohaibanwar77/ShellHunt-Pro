"""In-tool AI assistant — scan-aware, free-first, offline-safe (v6.0.4).

Rules (Zohaib, 2027-01-02):
- Language follows Settings: English by default; Roman Urdu ONLY when
  Urdu is selected in Settings.
- No API key is ever demanded. The built-in assistant answers fully
  offline; an optional free API key only enriches answers.
- It answers the actual question (frontend / backend / first fix /
  a named finding / how-to), worst finding first, with structured
  cards: damage, possible attacks, defend/fix, benefit.
"""
from __future__ import annotations

import json
import os
import re
import urllib.request

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

STRINGS = {
    "en": {
        "first": "Do this first",
        "damage": "Damage", "attacks": "Possible attacks",
        "defend": "Defend / fix", "benefit": "Benefit",
        "clean": "No high-risk findings. Keep the integrity monitor "
                 "on and re-scan after every update.",
        "no_scan": "No scan yet. Run a file scan (File Scanner) or a "
                   "frontend URL scan, then ask me what to fix first.",
        "context": "AI scan context",
        "backend": "backend file scan", "frontend": "frontend scan of",
        "findings": "finding(s)",
        "howto": ("How to use me — no API key needed, I work fully "
                  "offline from your scan results. Just type a question "
                  "and press Ask, for example:\n"
                  "• What should I fix first?\n"
                  "• Explain my frontend scan\n"
                  "• What is wrong in the backend?\n"
                  "• Is my website safe?\n"
                  "Optional: a free API key in Settings can enrich "
                  "answers, but it is never required."),
        "safe_yes": "Nothing high-risk was found in the scans I can "
                    "see. Keep monitoring on and re-scan after updates.",
        "safe_no": "Not fully safe yet — fix the worst finding below "
                   "first, then re-scan.",
        "summary": "Here is what your scans show, worst first:",
        "frontend_only": "Your frontend website scan, worst first:",
        "backend_only": "Your backend file scan, worst first:",
        "none_frontend": "No frontend findings. Run a Frontend Scan "
                         "to check your live website.",
        "none_backend": "No backend file findings. Run a File Scanner "
                        "scan to check your website files.",
        "defend_head": "How to defend — do these steps in order:",
        "protect_head": "How to protect your website — step by step:",
        "damage_head": "The damage these findings can cause:",
        "attacks_head": "Attacks these findings make possible:",
        "benefit_head": "What you gain by fixing these:",
        "clean_scan": "Your scan is done and nothing risky was found. "
                      "Keep the integrity monitor on, keep everything "
                      "updated, and re-scan after every change.",
    },
    "ur": {  # Roman Urdu — only when Urdu is selected in Settings
        "first": "Sab se pehle ye karo",
        "damage": "Nuqsan", "attacks": "Mumkin hamlay",
        "defend": "Bachao / fix", "benefit": "Faida",
        "clean": "Koi high-risk finding nahi. Integrity monitor on "
                 "rakho aur har update ke baad dobara scan karo.",
        "no_scan": "Abhi koi scan nahi huwa. File Scanner se file scan "
                   "ya Frontend Scan se website scan karo, phir poochho "
                   "sab se pehle kya fix karoon.",
        "context": "AI scan context",
        "backend": "backend file scan", "frontend": "frontend scan",
        "findings": "finding(s)",
        "howto": ("Mujhe kaisay istemal karna hai — API key ki koi "
                  "zaroorat nahi, main aapke scan results se offline "
                  "mukammal jawab deta hoon. Bas sawal likh kar Ask "
                  "dabao, masalan:\n"
                  "• Sab se pehle kya fix karoon?\n"
                  "• Frontend scan samjhao\n"
                  "• Backend mein kya masla hai?\n"
                  "• Kya meri website safe hai?\n"
                  "Ikhtiyari: Settings mein free API key jawab aur "
                  "behtar kar sakti hai, lekin lazmi kabhi nahi."),
        "safe_yes": "Jo scans main dekh sakta hoon un mein high-risk "
                    "kuch nahi mila. Monitor on rakho, update ke baad "
                    "dobara scan karo.",
        "safe_no": "Abhi mukammal safe nahi — pehle neeche wali sab "
                   "se buri finding fix karo, phir dobara scan karo.",
        "summary": "Aapke scans ye dikha rahe hain, sab se bura pehle:",
        "frontend_only": "Aapka frontend website scan, sab se bura pehle:",
        "backend_only": "Aapka backend file scan, sab se bura pehle:",
        "none_frontend": "Frontend findings nahi hain. Live website "
                         "check karne ke liye Frontend Scan chalao.",
        "none_backend": "Backend file findings nahi hain. Website "
                        "files check karne ke liye File Scanner chalao.",
        "defend_head": "Bachao kaisay karna hai — ye steps tartib se karo:",
        "protect_head": "Website protect kaisay karni hai — step by step:",
        "damage_head": "In findings se ye nuqsan ho sakta hai:",
        "attacks_head": "In findings se ye hamlay mumkin hain:",
        "benefit_head": "Fix karne se ye faida hoga:",
        "clean_scan": "Scan ho gaya hai aur risky kuch nahi mila. "
                      "Integrity monitor on rakho, sab update rakho, "
                      "har change ke baad dobara scan karo.",
    },
}


API_KEY_HOWTO = {
    "en": ("Add a free API key (optional) — never required. ShellHunt "
           "answers fully offline without it; a key only makes answers "
           "richer.\n1. Open openrouter.ai and create a free account "
           "(no card needed).\n2. Go to Keys and press Create Key, "
           "then copy the key.\n3. Paste it below and press Save. It "
           "stays only on this computer.\n4. Press Test to check it. "
           "If it fails, nothing breaks — the built-in assistant "
           "keeps answering.\nNever share your key with anyone."),
    "ur": ("Free API key laghao (ikhtiyari) — lazmi kabhi nahi. "
           "ShellHunt baghair key ke bhi offline mukammal jawab deta "
           "hai; key sirf jawab aur behtar karti hai.\n1. openrouter.ai "
           "par free account banao (card nahi chahiye).\n2. Keys mein "
           "ja kar Create Key dabao aur key copy kar lo.\n3. Neeche "
           "paste karke Save dabao. Key sirf isi computer par rahegi."
           "\n4. Test dabao check karne ke liye. Na chale to bhi koi "
           "error nahi — built-in assistant jawab deta rahega.\nKey "
           "kisi ko mat bhejo."),
}


def mask_api_key(key: str | None) -> str:
    """Safe display form; never reveals the key itself."""
    key = (key or "").strip()
    return f"••••{key[-4:]}" if len(key) >= 8 else ("••••" if key else "")


def test_api_key(key, opener=None, timeout=10.0) -> dict:
    """Check an optional OpenRouter key. Never raises, never echoes it."""
    key = (key or "").strip()
    if not key:
        return {"ok": False, "message": "No key entered — that is fine, "
                "the built-in assistant works without one."}
    try:
        request = urllib.request.Request(
            "https://openrouter.ai/api/v1/auth/key",
            headers={"Authorization": f"Bearer {key}"})
        open_fn = opener or urllib.request.urlopen
        with open_fn(request, timeout=timeout) as response:
            json.loads(response.read().decode("utf-8"))
        return {"ok": True, "message": "Key works — richer AI answers on."}
    except Exception:
        return {"ok": False, "message": "Key did not verify (wrong key "
                "or no internet). No problem — built-in AI still answers."}


def _lang(language: str | None) -> str:
    return "ur" if str(language or "en").lower().startswith("ur") else "en"


def frontend_findings(report: dict | None) -> list[dict]:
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
            "source": "frontend", "url": url,
        })
    return out


def scan_context(findings=None, frontend_report=None, language="en") -> str:
    s = STRINGS[_lang(language)]
    backend = [f for f in (findings or []) if f.get("source") != "frontend"]
    parts = []
    if backend:
        parts.append(f"{s['backend']}: {len(backend)} {s['findings']}")
    if frontend_report:
        sm = frontend_report.get("summary") or {}
        total = sum(v for v in sm.values() if isinstance(v, int))
        url = (frontend_report.get("final_url")
               or frontend_report.get("url") or "website")
        parts.append(f"{s['frontend']} {url}: {total} {s['findings']} "
                     f"(critical {sm.get('critical', 0)}, "
                     f"high {sm.get('high', 0)}, "
                     f"medium {sm.get('medium', 0)}, "
                     f"low {sm.get('low', 0)})")
    return (f"{s['context']} — " + "; ".join(parts) + "."
            if parts else f"{s['context']} — {s['no_scan']}")


def _ordered(findings):
    return sorted(findings, key=lambda f: _SEVERITY_ORDER.get(
        str(f.get("severity", "low")).lower(), 4))


def prioritised_actions(findings, language="en") -> list[str]:
    s = STRINGS[_lang(language)]
    actions, seen = [], set()
    for f in _ordered(findings):
        defend = (f.get("defend") or f.get("how_to_fix") or "").strip()
        title = f.get("title") or f.get("path") or "finding"
        if defend and defend not in seen:
            seen.add(defend)
            extra = ""
            if f.get("damage"):
                extra += f" {s['damage']}: {f['damage']}"
            if f.get("benefit"):
                extra += f" {s['benefit']}: {f['benefit']}"
            actions.append(f"{title}: {defend}{extra}")
    return actions or [s["clean"]]


def _cards(findings, limit=6):
    cards = []
    for f in _ordered(findings)[:limit]:
        attacks = f.get("attacks") or []
        if isinstance(attacks, str):
            attacks = [attacks]
        cards.append({
            "severity": str(f.get("severity", "low")).lower(),
            "title": f.get("title") or f.get("path") or "finding",
            "source": f.get("source", "backend"),
            "evidence": f.get("evidence", ""),
            "damage": f.get("damage", ""), "attacks": list(attacks),
            "defend": (f.get("defend") or f.get("how_to_fix") or ""),
            "benefit": f.get("benefit", ""),
        })
    return cards


def _intent(question: str) -> str:
    q = question.lower()
    if re.search(r"api|key|how (do|to) (i )?(use|ask)|kaise "
                 r"(istemal|use)|madad|help", q):
        return "howto"
    if re.search(r"first|pehle", q):
        return "first"
    if re.search(r"protect|hifazat|secure (my|the|this)|hardening|"
                 r"mehfooz", q):
        return "protect"
    if re.search(r"benefit|faida|gain|why fix", q):
        return "benefit"
    if re.search(r"damage|harm|nuqsan", q):
        return "damage"
    if re.search(r"defend|defense|defence|bachao|fix|remov|clean|"
                 r"theek kar|hal\b|solution|steps?", q):
        return "defend"
    if re.search(r"damage|harm|nuqsan|khatra|what.*happen", q):
        return "damage"
    if re.search(r"attack|hamla|exploit|hack.*(kaise|how)", q):
        return "attacks"
    if re.search(r"benefit|faida|gain|why fix", q):
        return "benefit"
    if re.search(r"frontend|website|url|header|csp|tls|ssl", q):
        return "frontend"
    if re.search(r"backend|file|shell|php|server", q):
        return "backend"
    if re.search(r"safe|secure|theek|thik|risk", q):
        return "safe"
    if re.search(r"first|pehle|kya kar|what.*do", q):
        return "first"
    return "summary"


def answer(question, findings=None, api_key=None, endpoint=None,
           opener=None, frontend_report=None, language="en",
           backend_scanned=False) -> dict:
    """Answer the actual question. Never raises, never demands a key."""
    lang = _lang(language)
    s = STRINGS[lang]
    backend = [f for f in (findings or []) if f.get("source") != "frontend"]
    front = frontend_findings(frontend_report)
    all_f = backend + front
    context = scan_context(all_f, frontend_report, lang)
    intent = _intent(question or "")
    # Named-finding question: match words from finding titles.
    named = [f for f in all_f if any(
        w in (question or "").lower()
        for w in re.findall(r"[a-z]{4,}", (f.get("title") or "").lower())
        if w not in ("frontend", "backend", "finding"))]
    has_scan = bool(all_f or frontend_report or backend_scanned)
    steps: list[str] = []
    if intent == "howto":
        heading, cards = s["howto"], []
    elif not has_scan:
        heading, cards = s["no_scan"] + "\n\n" + s["howto"], []
    elif not all_f:
        heading, cards = s["clean_scan"], []
    elif intent in ("defend", "protect"):
        pool = named or all_f
        heading = s["protect_head"] if intent == "protect" else s["defend_head"]
        cards = _cards(pool)
        steps = prioritised_actions(pool, lang)
    elif intent in ("damage", "attacks", "benefit"):
        heading = s[intent + "_head"]
        cards = _cards(named or all_f)
    elif intent == "frontend":
        heading = s["frontend_only"] if front else s["none_frontend"]
        cards = _cards(front)
    elif intent == "backend":
        heading = s["backend_only"] if backend else s["none_backend"]
        cards = _cards(backend)
    elif intent == "safe":
        worst = _ordered(all_f)[0]
        heading = (s["safe_no"] if worst["severity"] in
                   ("critical", "high", "medium") else s["safe_yes"])
        cards = _cards(all_f, 3)
    elif named and intent in ("summary", "frontend", "backend"):
        heading, cards = s["summary"], _cards(named, 3)
    else:  # first / summary
        heading = f"{s['first']}:" if intent == "first" else s["summary"]
        cards = _cards(all_f)
    lines = [context, "", heading]
    for i, step in enumerate(steps, 1):
        lines.append(f"Step {i}: {step}")
    for i, c in enumerate(cards, 1):
        lines.append(f"\n{i}. [{c['severity'].upper()}] {c['title']}")
        if c["damage"]:
            lines.append(f"   {s['damage']}: {c['damage']}")
        if c["attacks"]:
            lines.append(f"   {s['attacks']}: {', '.join(c['attacks'])}")
        if c["defend"]:
            lines.append(f"   {s['defend']}: {c['defend']}")
        if c["benefit"]:
            lines.append(f"   {s['benefit']}: {c['benefit']}")
    local = "\n".join(lines)
    result = {"source": "built-in", "text": local, "cards": cards,
              "heading": heading, "context": context, "language": lang,
              "intent": intent, "steps": steps}
    key = api_key or os.environ.get("SHELLHUNT_AI_API_KEY", "")
    if not key:
        return result  # complete offline answer; no key demanded
    url = endpoint or os.environ.get(
        "SHELLHUNT_AI_ENDPOINT",
        "https://openrouter.ai/api/v1/chat/completions")
    try:
        payload = json.dumps({
            "model": os.environ.get(
                "SHELLHUNT_AI_MODEL",
                "meta-llama/llama-3.3-70b-instruct:free"),
            "messages": [
                {"role": "system", "content":
                 "You are ShellHunt-Pro's defensive security assistant. "
                 + ("Answer in Roman Urdu. " if lang == "ur"
                    else "Answer in English. ")
                 + "Brief, worst first, damage/attacks/defend/benefit. "
                   "Never give offensive instructions."},
                {"role": "user", "content":
                 f"Question: {question}\n{context}\nFindings: "
                 f"{json.dumps(all_f[:20])[:6000]}"}]}).encode()
        request = urllib.request.Request(
            url, data=payload,
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {key}"})
        open_fn = opener or urllib.request.urlopen
        with open_fn(request, timeout=30) as response:
            data = json.loads(response.read().decode("utf-8"))
        text = data["choices"][0]["message"]["content"].strip()
        if text:
            result.update(source="ai", text=text)
    except Exception:
        pass  # built-in answer already complete; stay silent, no error
    return result
