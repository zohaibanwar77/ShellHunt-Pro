"""v6.0.1: floating AI bubble + frontend-aware assistant + label fixes."""
import unittest
from pathlib import Path

from shellhunt import __version__
from shellhunt.assistant import answer, frontend_findings, scan_context

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = {
    "final_url": "https://example.com", "url": "https://example.com",
    "summary": {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0},
    "findings": [
        {"severity": "High", "title": "Missing CSP header",
         "evidence": "no CSP", "impact": "XSS injection",
         "defense": "Add a Content-Security-Policy header",
         "benefit": "Blocks injected scripts"},
        {"severity": "Medium", "title": "Mixed content",
         "evidence": "http asset", "impact": "Tampering",
         "fix": "Serve every asset over HTTPS", "benefit": "Integrity"},
    ],
}


class FrontendAwareAssistantTests(unittest.TestCase):
    def test_frontend_findings_normalised(self):
        findings = frontend_findings(FRONTEND)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["source"], "frontend")
        self.assertIn("[Frontend]", findings[0]["title"])
        self.assertIn("Content-Security-Policy", findings[0]["defend"])

    def test_ai_reads_frontend_scan_directly(self):
        reply = answer("What should I fix first?", [],
                       frontend_report=FRONTEND)
        self.assertIn("frontend scan of https://example.com", reply["text"])
        self.assertIn("Sab se pehle ye karo", reply["text"])
        self.assertIn("Missing CSP", reply["text"])  # worst first
        self.assertIn("Damage:", reply["text"])
        self.assertIn("Benefit:", reply["text"])

    def test_backend_and_frontend_combined_worst_first(self):
        backend = [{"severity": "low", "title": "old.php",
                    "defend": "Review old.php"}]
        reply = answer("first?", backend, frontend_report=FRONTEND)
        self.assertLess(reply["text"].index("Missing CSP"),
                        reply["text"].index("old.php"))
        self.assertIn("backend file scan: 1", reply["text"])

    def test_no_scan_context_is_honest(self):
        self.assertIn("no scan yet", scan_context([], None))


class GuiBubbleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gui = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")

    def test_floating_bubble_and_chat_panel(self):
        for needle in ("_build_ai_bubble", "AiBubble", "_toggle_ai_chat",
                       "_position_ai_bubble", "_ai_chat_ask",
                       "frontend_report=getattr"):
            self.assertIn(needle, self.gui)

    def test_monitor_label_ampersand_escaped(self):
        self.assertIn('Monitor && AI', self.gui)
        self.assertNotIn('QPushButton("🛡️🤖   Monitor & AI")', self.gui)

    def test_version_and_installer_parity(self):
        self.assertEqual(__version__, "6.0.1")
        iss = (ROOT / "installer/ShellHunt.iss").read_text(encoding="utf-8")
        self.assertIn('#define AppVersion "6.0.1"', iss)
        hero = ROOT / "docs/images/shellhunt-dashboard-v6.0.1.svg"
        self.assertIn("v6.0.1", hero.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
