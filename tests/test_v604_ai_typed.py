"""v6.0.4: typed AI questions, shared scan context, bubble UX."""
import unittest
from pathlib import Path
from shellhunt.assistant import answer, scan_context

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = {
    "final_url": "https://example.com",
    "summary": {"critical": 0, "high": 1, "medium": 0, "low": 0},
    "findings": [{"severity": "High", "title": "Missing CSP header",
                  "impact": "XSS injection", "defense": "Add CSP header",
                  "attacks": ["script injection"],
                  "benefit": "Blocks injected scripts"}],
}
CLEAN = {"final_url": "https://example.com",
         "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0},
         "findings": []}


class TypedAiTests(unittest.TestCase):
    def test_how_i_defend_gives_steps(self):
        r = answer("how i defend", [], frontend_report=FRONTEND)
        self.assertEqual(r["intent"], "defend")
        self.assertIn("How to defend", r["heading"])
        self.assertTrue(any("Add CSP" in s for s in r["steps"]))
        self.assertIn("Step 1:", r["text"])

    def test_how_to_protect_specific_not_same_list(self):
        r = answer("how to protect my website", [], frontend_report=FRONTEND)
        self.assertEqual(r["intent"], "protect")
        self.assertIn("protect your website", r["heading"])
        d = answer("how i defend", [], frontend_report=FRONTEND)
        self.assertNotEqual(r["heading"], d["heading"])

    def test_fix_first_uses_frontend_scan(self):
        r = answer("What should I fix first?", [], frontend_report=FRONTEND)
        self.assertEqual(r["intent"], "first")
        self.assertNotIn("No scan yet", r["text"])
        self.assertTrue(r["cards"])

    def test_clean_frontend_scan_not_no_scan(self):
        r = answer("Fix first?", [], frontend_report=CLEAN)
        self.assertNotIn("No scan yet", r["text"])
        self.assertIn("scan is done", r["heading"])
        self.assertIn("example.com", scan_context([], CLEAN))

    def test_damage_and_benefit_questions(self):
        self.assertEqual(answer("what damage can happen?", [],
                                frontend_report=FRONTEND)["intent"], "damage")
        self.assertEqual(answer("what is the benefit of fixing?", [],
                                frontend_report=FRONTEND)["intent"], "benefit")

    def test_named_finding_defend(self):
        r = answer("how do I defend against missing CSP header?", [],
                   frontend_report=FRONTEND)
        self.assertTrue(any("CSP" in c["title"] for c in r["cards"]))

    def test_gui_bubble_ux_wiring(self):
        gui = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")
        for needle in ("eventFilter", "scrollToAnchor", "ai-answer-",
                       "highlight=True", "backend_scanned",
                       "installEventFilter"):
            self.assertIn(needle, gui)
        # Same mascot in bubble, panel, Ask buttons and search inputs.
        self.assertGreaterEqual(gui.count("make_ai_mascot_pixmap"), 8)
        self.assertIn("ActionPosition.LeadingPosition", gui)

    def test_urdu_defend_only_when_selected(self):
        r = answer("bachao kaisay karoon", [], frontend_report=FRONTEND,
                   language="ur")
        self.assertIn("Bachao", r["heading"])


if __name__ == "__main__":
    unittest.main()
