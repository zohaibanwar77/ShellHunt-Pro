"""v4.2 Remediation & Prevention Guide tests."""

from pathlib import Path

from shellhunt.remediation import build_remediation_guide, guide_to_text
from shellhunt.reporting import (
    build_report,
    build_sarif_report,
    write_html_report,
    write_text_report,
)
from shellhunt.scanner import scan_directory


def test_high_guide_is_full_playbook():
    guide = build_remediation_guide(high=1, medium=1, low=7)
    assert guide["severity"] == "high"
    titles = [s["title"] for s in guide["steps"]]
    assert len(titles) == 8
    assert "Isolate" in titles[0]
    assert any("Rotate every password" in t for t in titles)
    assert any("Rescan until clean" in t for t in titles)
    assert guide["prevention"]


def test_medium_guide_is_review_steps():
    guide = build_remediation_guide(high=0, medium=2)
    assert guide["severity"] == "medium"
    assert 4 <= len(guide["steps"]) <= 8
    assert guide["prevention"]


def test_clean_guide_is_prevention_only():
    guide = build_remediation_guide(high=0, medium=0, low=3)
    assert guide["severity"] == "clean"
    assert guide["steps"] == []
    text = guide_to_text(guide)
    assert "Prevention" in text
    assert "Two-factor" in text


def test_guide_in_all_reports(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "shell.php").write_text(
        "<?php eval($_POST['cmd']); system($_REQUEST['c']); ?>",
        encoding="utf-8",
    )
    (site / "index.php").write_text("<?php echo 'hello'; ?>", encoding="utf-8")
    results = scan_directory(site)
    report = build_report(site, results)
    guide = report["remediation_guide"]
    assert guide["severity"] in ("high", "medium")
    assert guide["steps"]

    txt = tmp_path / "r.txt"
    write_text_report(report, txt)
    assert "REMEDIATION & PREVENTION GUIDE" in txt.read_text(encoding="utf-8")

    html_file = tmp_path / "r.html"
    write_html_report(report, html_file)
    html_text = html_file.read_text(encoding="utf-8")
    assert "Remediation Guide" in html_text
    assert "Prevention" in html_text

    sarif = build_sarif_report(report)
    props = sarif["runs"][0]["properties"]
    assert props["remediation_guide"]["severity"] == guide["severity"]


def test_clean_scan_report_guide(tmp_path):
    site = tmp_path / "clean"
    site.mkdir()
    (site / "index.php").write_text("<?php echo 'ok'; ?>", encoding="utf-8")
    report = build_report(site, scan_directory(site))
    assert report["remediation_guide"]["severity"] == "clean"
    assert Path(site).exists()
