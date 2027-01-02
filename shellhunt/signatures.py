"""Signature/hash database + verified auto-update (v5.3).
Offline-safe: bundled DB works without network. Updates download
signatures.json + signatures.json.sha256 from GitHub Releases and are
only applied when SHA-256 matches. No file is ever executed.
"""
from __future__ import annotations
import hashlib, json, urllib.request
from pathlib import Path
DEFAULT_UPDATE_URL="https://github.com/zohaibanwar77/ShellHunt-Pro/releases/latest/download/signatures.json"
def bundled_db_path(): return Path(__file__).with_name("signatures.json")
def default_db_path():
    p=Path.home()/".shellhunt"/"signatures.json"; return p
def load_signature_db(path=None):
    candidates=[Path(path)] if path else [default_db_path(),bundled_db_path()]
    for c in candidates:
        try:
            data=json.loads(c.read_text(encoding="utf-8"))
            if isinstance(data,dict) and "signatures" in data: return data
        except Exception: continue
    return {"version":"0","signatures":[],"hashes":{}}
def match_signatures(text, sha256, db):
    hits=[]
    hashes=db.get("hashes",{})
    if sha256 and sha256.lower() in {k.lower() for k in hashes}:
        hits.append({"name":hashes.get(sha256.lower(),hashes.get(sha256,"known hash")),"type":"sha256"})
    low=text.lower()
    validated_upload = any(k in low for k in (
        "in_array", "mime_content_type", "getimagesize", "finfo_file",
        "wp_check_filetype"))
    for sig in db.get("signatures",[]):
        pats=sig.get("patterns",[])
        if validated_upload and "upload" in sig.get("name", "").lower():
            continue
        if pats and all(p.lower() in low for p in pats):
            hits.append({"name":sig.get("name","signature"),"type":"pattern","severity":sig.get("severity","High")})
    return hits
def update_signatures(url=DEFAULT_UPDATE_URL, dest=None, timeout=15):
    """Download + SHA256-verify signature DB. Returns status dict, never raises."""
    dest=Path(dest) if dest else default_db_path()
    try:
        with urllib.request.urlopen(url,timeout=timeout) as r: data=r.read()
        with urllib.request.urlopen(url+".sha256",timeout=timeout) as r: expected=r.read().decode().split()[0].strip().lower()
        actual=hashlib.sha256(data).hexdigest()
        if actual!=expected: return {"status":"rejected","reason":"sha256 mismatch","expected":expected,"actual":actual}
        parsed=json.loads(data)
        if "signatures" not in parsed: return {"status":"rejected","reason":"invalid db"}
        dest.parent.mkdir(parents=True,exist_ok=True); dest.write_bytes(data)
        return {"status":"updated","version":parsed.get("version"),"path":str(dest),"sha256":actual}
    except Exception as exc:
        return {"status":"unavailable","reason":str(exc)}
