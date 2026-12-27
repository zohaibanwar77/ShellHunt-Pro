import hashlib,json
from shellhunt.signatures import load_signature_db, match_signatures, update_signatures
from shellhunt.scanner import scan_directory
from shellhunt.cli import main
def test_bundled_db(): assert load_signature_db()["signatures"]
def test_pattern_match():
    hits=match_signatures("<?php eval($_GET['c']);","",load_signature_db()); assert hits
def test_hash_match():
    db={"signatures":[],"hashes":{"a"*64:"known shell"}}
    assert match_signatures("", "a"*64, db)[0]["name"]=="known shell"
def test_scan_signature(tmp_path):
    (tmp_path/"s.php").write_text("<?php eval($_GET['c']);")
    r=scan_directory(tmp_path)[0]; assert any(f.category=="signature_match" for f in r.findings) and r.score>=60
def test_update_offline_safe(tmp_path):
    res=update_signatures("https://invalid.example/signatures.json",dest=tmp_path/"s.json",timeout=2)
    assert res["status"] in ("unavailable","rejected")
def test_cli_no_signatures(tmp_path):
    (tmp_path/"a.php").write_text("<?php echo 1;")
    assert main(["--root",str(tmp_path),"--out",str(tmp_path/"r"),"--no-signatures"])==0
