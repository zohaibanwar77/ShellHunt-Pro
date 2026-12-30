"""v5.7.8: frontend findings in the Findings table + honest test count."""
import pathlib
import tempfile
import unittest

from shellhunt import __version__
from shellhunt.findings import badge_counts, filter_rows, unified_rows
from shellhunt.report_html import format_frontend_finding_html
from shellhunt.reporting import build_report, write_html_report, write_text_report
from shellhunt.scanner import FileResult, Finding

ROOT = pathlib.Path(__file__).resolve().parents[1]
FRONTEND = {
    "final_url": "https://thehaxornews.com", "status": 200,
    "server": "nginx",
    "domain": {"expires": "19 Sep 2027", "days_left": 262,
               "registrar": "OpusDNS"},
    "tls": {"expires": "25 Mar 2027", "days_left": 85,
            "protocol": "TLSv1.3"},
    "summary": {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 1},
    "findings": [
        {"severity": "Medium", "category": "hidden_spam",
         "title": "93 hidden links in page", "evidence": "#main",
         "why": "SEO spam", "impact": "penalty", "attacks": ["spam"],
         "defense": "remove", "benefit": "trust"},
        {"severity": "Info", "category": "external_script",
         "title": "External script inventory", "evidence": "cdn",
         "why": "inventory", "impact": "risk", "attacks": ["supply"],
         "defense": "pin", "benefit": "control"},
    ],
}


def backend():
    r = FileResult(path="shell.php", size_bytes=10, modified_utc="",
                   sha256="a" * 64, score=90, risk="High")
    r.findings = [Finding(category="command_execution",
                          description="eval", evidence="eval($_GET)")]
    return [r]


class UnifiedRowsTests(unittest.TestCase):
    def test_frontend_rows_present_with_origin_and_host(self):
        rows = unified_rows([], FRONTEND)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["origin"], "URL")
        self.assertEqual(rows[0]["identifier"], "thehaxornews.com")
        self.assertEqual(rows[0]["risk"], "Medium")

    def test_unified_backend_and_frontend_badge_matches(self):
        rows = unified_rows(backend(), FRONTEND)
        self.assertEqual(len(rows), 3)
        self.assertEqual(badge_counts(rows),
                         {"High": 1, "Medium": 1, "Low": 0})

    def test_filter_and_search_both_origins(self):
        rows = unified_rows(backend(), FRONTEND)
        self.assertEqual(len(filter_rows(rows, "Medium", "")), 1)
        self.assertEqual(len(filter_rows(rows, "Info", "")), 1)
        self.assertEqual(len(filter_rows(rows, "All risk levels",
                                         "hidden links")), 1)
        self.assertEqual(len(filter_rows(rows, "All risk levels",
                                         "shell.php")), 1)


class DetailAndExportTests(unittest.TestCase):
    def test_frontend_detail_card_sections_and_expiry(self):
        html = format_frontend_finding_html(FRONTEND,
                                            FRONTEND["findings"][0])
        for text in ("Damage / Risk", "Possible Attacks",
                     "How to Defend", "Benefit of Fixing",
                     "19 Sep 2027", "25 Mar 2027"):
            self.assertIn(text, html)

    def test_export_includes_frontend(self):
        report = build_report(None, [], frontend=FRONTEND)
        self.assertEqual(report["summary"]["frontend_findings"], 2)
        with tempfile.TemporaryDirectory() as tmp:
            txt = pathlib.Path(tmp) / "r.txt"
            html_file = pathlib.Path(tmp) / "r.html"
            write_text_report(report, txt)
            write_html_report(report, html_file)
            self.assertIn("93 hidden links", txt.read_text(encoding="utf-8"))
            self.assertIn("93 hidden links", html_file.read_text(encoding="utf-8"))


class GuiWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gui = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")

    def test_populate_uses_unified_and_empty_state(self):
        self.assertIn("unified_rows(self.results", self.gui)
        self.assertIn("findings_empty", self.gui)
        self.assertIn('"Source", "Origin", "Risk"', self.gui)

    def test_frontend_done_populates_table(self):
        self.assertIn("self.populate_table()\n        self.refresh_summary()",
                      self.gui)

    def test_version_parity(self):
        self.assertEqual(__version__, "5.7.8")
        iss = (ROOT / "installer/ShellHunt.iss").read_text(encoding="utf-8")
        self.assertIn('#define AppVersion "5.7.8"', iss)
        hero = ROOT / "docs/images/shellhunt-dashboard-v5.7.8.svg"
        self.assertIn("v5.7.8", hero.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()


class KaliLinuxTests(unittest.TestCase):
    def test_updater_source_on_linux_never_windows_installer(self):
        from shellhunt import updater
        # Not frozen = source on every platform.
        self.assertEqual(updater.install_kind(frozen=False), "source")
        gui = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")
        self.assertIn("git pull", gui)
        self.assertIn('else None)', gui)

    def test_launcher_prefers_venv_and_kali_apt_line(self):
        script = (ROOT / "launch_shellhunt_gui.sh").read_text(encoding="utf-8")
        self.assertIn(".venv/bin/python", script)
        self.assertIn("python3-venv", script)
        self.assertIn("libxcb-cursor0", script)

    def test_kali_docs_exact_commands(self):
        for name in ("README.md", "INSTALL.md", "USER_GUIDE.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("sudo apt install -y git python3 python3-venv",
                          text, name)
            self.assertIn("~/.shellhunt", text, name)
