"""Scheduled scans, folder watch, Telegram alerts (v5.4).
Bot token/chat id come from user config/env only, never hardcoded.
"""
from __future__ import annotations
import json, os, time, urllib.request, urllib.parse
from pathlib import Path
def telegram_alert(message, token=None, chat_id=None, timeout=10):
    token=token or os.environ.get("SHELLHUNT_TELEGRAM_BOT_TOKEN","")
    chat_id=chat_id or os.environ.get("SHELLHUNT_TELEGRAM_CHAT_ID","")
    if not token or not chat_id: return {"status":"not_configured"}
    try:
        data=urllib.parse.urlencode({"chat_id":chat_id,"text":message[:4000]}).encode()
        req=urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage",data=data)
        with urllib.request.urlopen(req,timeout=timeout) as r: return {"status":"sent","code":r.status}
    except Exception as exc: return {"status":"failed","reason":str(exc)}
def snapshot(root):
    root=Path(root); return {str(p.relative_to(root)):p.stat().st_mtime for p in root.rglob("*") if p.is_file()}
def watch_folder(root, seconds=60, interval=2, on_change=None, max_cycles=None):
    """Polling folder watch (no dependency). Returns changed paths seen."""
    prev=snapshot(root); seen=[]; cycles=0; start=time.time()
    while time.time()-start<seconds:
        time.sleep(interval); cycles+=1; cur=snapshot(root)
        changed=sorted(k for k in cur if prev.get(k)!=cur[k]) + sorted(k for k in prev if k not in cur)
        if changed:
            seen.extend(changed)
            if on_change: on_change(changed)
        prev=cur
        if max_cycles and cycles>=max_cycles: break
    return seen
def schedule_config(root, interval_minutes, out="reports/shellhunt-report"):
    """Return cron/Task Scheduler command for scheduled scans."""
    return {"interval_minutes":interval_minutes,"command":f"shellhunt --root \"{root}\" --out \"{out}\" --pdf --cms-whitelist",
            "cron":f"*/{interval_minutes} * * * * shellhunt --root \"{root}\" --out \"{out}\" --pdf --cms-whitelist",
            "windows_task":f"schtasks /Create /SC MINUTE /MO {interval_minutes} /TN ShellHuntScan /TR \"shellhunt --root \\\"{root}\\\" --out \\\"{out}\\\" --pdf\""}
