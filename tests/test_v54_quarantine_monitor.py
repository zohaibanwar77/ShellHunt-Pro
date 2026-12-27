from shellhunt.quarantine import quarantine_file, restore_file, quarantine_high
from shellhunt.monitor import telegram_alert, schedule_config, watch_folder
from shellhunt.scanner import FileResult
from shellhunt.cli import main
def test_quarantine_restore(tmp_path):
    (tmp_path/"evil.php").write_text("<?php eval($_GET['c']);")
    item=quarantine_file(tmp_path,"evil.php",tmp_path/"q")
    assert not (tmp_path/"evil.php").exists()
    res=restore_file(tmp_path/"q","evil.php",tmp_path)
    assert res["sha256_ok"] and (tmp_path/"evil.php").exists()
def test_quarantine_high_only(tmp_path):
    (tmp_path/"a.php").write_text("x"); (tmp_path/"b.php").write_text("y")
    rs=[FileResult("a.php",1,"",score=90),FileResult("b.php",1,"",score=10)]
    done=quarantine_high(rs,tmp_path,tmp_path/"q"); assert len(done)==1 and (tmp_path/"b.php").exists()
def test_telegram_not_configured(monkeypatch):
    monkeypatch.delenv("SHELLHUNT_TELEGRAM_BOT_TOKEN",raising=False)
    assert telegram_alert("hi")["status"]=="not_configured"
def test_schedule(): assert "cron" in schedule_config("/tmp",60)
def test_watch_no_change(tmp_path):
    (tmp_path/"a.txt").write_text("x"); assert watch_folder(tmp_path,seconds=1,interval=0.2,max_cycles=2)==[]
def test_cli_schedule(capsys):
    assert main(["--schedule","60","--root","/tmp"])==0
