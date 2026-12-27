"""Quarantine/clean/restore with backup manifest (v5.4). Opt-in only."""
from __future__ import annotations
import hashlib, json, shutil
from datetime import datetime, timezone
from pathlib import Path
def _manifest(qdir): return Path(qdir)/"quarantine-manifest.json"
def load_manifest(qdir):
    try: return json.loads(_manifest(qdir).read_text())
    except Exception: return {"items":[]}
def quarantine_file(root, relative, qdir):
    root=Path(root).resolve(); src=(root/relative).resolve()
    if root not in src.parents and src!=root: raise ValueError("path outside scan root")
    if not src.is_file(): raise ValueError(f"not a file: {relative}")
    qdir=Path(qdir); qdir.mkdir(parents=True,exist_ok=True)
    digest=hashlib.sha256(src.read_bytes()).hexdigest()
    dest=qdir/(digest[:12]+"_"+src.name+".quarantined")
    shutil.copy2(src,dest)
    if hashlib.sha256(dest.read_bytes()).hexdigest()!=digest: raise ValueError("backup verify failed, original kept")
    src.unlink()
    m=load_manifest(qdir); item={"original":relative,"quarantined":str(dest),"sha256":digest,"time":datetime.now(timezone.utc).isoformat()}
    m["items"].append(item); _manifest(qdir).write_text(json.dumps(m,indent=2)); return item
def restore_file(qdir, original, root):
    m=load_manifest(qdir)
    for item in reversed(m["items"]):
        if item["original"]==original:
            dest=Path(root)/original; dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(item["quarantined"],dest)
            ok=hashlib.sha256(dest.read_bytes()).hexdigest()==item["sha256"]
            return {"restored":str(dest),"sha256_ok":ok}
    raise ValueError("not in quarantine manifest")
def quarantine_high(results, root, qdir, min_score=60):
    done=[]
    for r in results:
        if r.score>=min_score and not r.allowlisted:
            try: done.append(quarantine_file(root,r.path,qdir))
            except Exception as exc: done.append({"original":r.path,"error":str(exc)})
    return done
