"""v5.7.6: professional card report + sidebar status after frontend scan."""
import pathlib
import unittest
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parent.parent

REPORT = {
    "url": "https://thehaxornews.com", "final_url": "https://thehaxornews.com",
    "status": 200,
    "tls": {"protocol": "TLSv1.3", "expires": "Mar 25 2027", "days_left": 85},
    "summary": {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 1},
    "findings": [{
        "severity": "medium", "title": "93 hidden links in page",
        "evidence": "#main, https://thehaxornews.com/about",
        "why": "Clusters of hidden links are usually injected SEO spam.",
        "fix": "Review each hidden link.",
        "impact": "Hidden spam proves an entry point exists.",
        "attacks": ["SEO poisoning", "Skimmers via same hole"],
        "defense": "Remove injected content and patch the hole.",
        "benefit": "SEO and reputation recover.",
    }],
    "limitations": ["JavaScript is not executed."],
}


class FrontendHtmlReportTests(unittest.TestCase):
    def test_four_sections_per_finding(self):
        from shellhunt.report_html import format_frontend_html
        page = format_frontend_html(REPORT)
        for heading in ("🔥 Damage / Risk", "🎯 Possible Attacks",
                        "🛡️ How to Defend / Fix", "✅ Benefit of Fixing"):
            self.assertIn(heading, page)
        self.assertIn("93 hidden links", page)
        self.assertIn("Medium&nbsp;1", page)
        self.assertIn("TLSv1.3", page)

    def test_html_escaped(self):
        from shellhunt.report_html import format_frontend_html
        bad = dict(REPORT, final_url="https://x.example/<script>")
        self.assertNotIn("<script>", format_frontend_html(bad))

    def test_backend_card_sections(self):
        from shellhunt.report_html import format_backend_finding_html
        result = SimpleNamespace(
            path="shell.php", risk="High", score=90, verdict="Web shell",
            sha256="abc", error="",
            findings=[SimpleNamespace(
                category="eval", description="eval(base64_decode(...))",
                line=3, evidence="eval($_POST['x'])",
                why="Remote code execution.", fix="Delete the file.")])
        page = format_backend_finding_html(result)
        for heading in ("🔥 Damage / Risk", "🎯 Possible Attacks",
                        "🛡️ How to Defend / Fix", "✅ Benefit of Fixing"):
            self.assertIn(heading, page)


class GuiWiringTests(unittest.TestCase):
    def setUp(self):
        self.gui = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")

    def test_frontend_uses_html_cards(self):
        self.assertIn("setHtml(format_frontend_html(report))", self.gui)
        self.assertNotIn("setPlainText(format_frontend_text(report))", self.gui)

    def test_frontend_done_updates_sidebar_status(self):
        done = self.gui.split("def _frontend_done")[1].split("def _frontend_failed")[0]
        self.assertIn("self.last_scan_at = datetime.now()", done)
        self.assertIn("self.system_title.setText", done)
        self.assertIn("self.system_detail.setText", done)

    def test_version_parity_575(self):
        from shellhunt import __version__
        self.assertEqual(__version__, "6.0.2")
        iss = (ROOT / "installer/ShellHunt.iss").read_text(encoding="utf-8")
        self.assertIn('#define AppVersion "6.0.2"', iss)
        hero = ROOT / "docs/images/shellhunt-dashboard-v6.0.2.svg"
        self.assertTrue(hero.exists())
        self.assertIn("v6.0.2", hero.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
