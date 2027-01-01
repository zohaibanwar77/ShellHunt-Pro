"""v6.0.2: AI language follows Settings, no API demand, cards."""
import unittest
from pathlib import Path

from shellhunt.assistant import answer

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = {
    "final_url": "https://example.com",
    "summary": {"critical": 0, "high": 1, "medium": 0, "low": 0},
    "findings": [{"severity": "High", "title": "Missing CSP header",
                  "impact": "XSS", "defense": "Add CSP header",
                  "benefit": "Blocks injected scripts"}],
}
BACKEND = [{"severity": "medium", "title": "uploads/shell.php",
            "source": "backend", "defend": "Quarantine it"}]


class AiLanguageTests(unittest.TestCase):
    def test_english_default_no_roman_urdu_no_api_demand(self):
        r = answer("What should I fix first?", BACKEND,
                   frontend_report=FRONTEND)
        self.assertIn("Do this first", r["text"])
        self.assertNotIn("Sab se pehle", r["text"])
        self.assertNotIn("API key", r["text"])
        self.assertNotIn("note", r)

    def test_roman_urdu_only_when_urdu_selected(self):
        r = answer("Sab se pehle kya fix karoon?", BACKEND,
                   frontend_report=FRONTEND, language="ur")
        self.assertIn("Sab se pehle ye karo", r["text"])
        self.assertIn("Nuqsan", r["text"])

    def test_answers_actual_question_frontend_vs_backend(self):
        f = answer("Explain my frontend scan", BACKEND,
                   frontend_report=FRONTEND)
        self.assertTrue(all(c["source"] == "frontend"
                            for c in f["cards"]))
        b = answer("What is wrong in the backend?", BACKEND,
                   frontend_report=FRONTEND)
        self.assertTrue(all(c["source"] == "backend"
                            for c in b["cards"]))

    def test_howto_explains_no_key_needed(self):
        r = answer("How do I use you? Do I need an API key?", [])
        self.assertIn("no API key needed", r["text"])
        self.assertIn("What should I fix first?", r["text"])

    def test_cards_structured_damage_defend_benefit(self):
        r = answer("first?", [], frontend_report=FRONTEND)
        card = r["cards"][0]
        self.assertEqual(card["severity"], "high")
        self.assertEqual(card["damage"], "XSS")
        self.assertIn("CSP", card["defend"])
        self.assertTrue(card["benefit"])

    def test_gui_language_and_cards_wiring(self):
        gui = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")
        for needle in ("_refresh_ai_language", "_ai_cards_html",
                       "language=self.language", "no API key"):
            self.assertIn(needle, gui)
        self.assertNotIn("Assalam-o-Alaikum! Main aapke", gui)
