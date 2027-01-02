"""v5.7.9: video-review fixes — ghosting, scanner fill, chart labels,
toast stacking, report banding."""
import pathlib
import unittest

from shellhunt import __version__
from shellhunt.report_html import finding_card, format_frontend_html

ROOT = pathlib.Path(__file__).resolve().parents[1]
GUI = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")
REPORT = {
    "final_url": "https://thehaxornews.com", "status": 200,
    "server": "nginx", "powered_by": "",
    "domain": {"expires": "19 Sep 2027", "days_left": 262,
               "registrar": "OpusDNS"},
    "tls": {"expires": "25 Mar 2027", "days_left": 84,
            "protocol": "TLSv1.3"},
    "summary": {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 1},
    "findings": [{"severity": "medium", "title": "93 hidden links",
                  "evidence": "#main", "why": "SEO spam",
                  "impact": "penalty", "attacks": ["poisoning"],
                  "defense": "remove", "benefit": "trust"}],
    "limitations": [],
}


class TransitionTests(unittest.TestCase):
    def test_no_opacity_effect_on_page_stack(self):
        self.assertNotIn("page_opacity", GUI)
        self.assertNotIn("QGraphicsOpacityEffect(self.pages)", GUI)

    def test_navigate_forces_repaint(self):
        self.assertIn("current.update()", GUI)
        self.assertIn("self.pages.update()", GUI)


class ScannerPageTests(unittest.TestCase):
    def test_scanner_page_filled(self):
        self.assertIn("What gets scanned", GUI)
        self.assertIn("Recent folders", GUI)
        self.assertIn("one-click rescans", GUI)


class ChartLabelTests(unittest.TestCase):
    def test_axis_by_origin(self):
        self.assertIn('axis="Finding"', GUI)
        self.assertIn('axis="File"', GUI)
        self.assertIn('f"{self.axis} 1"', GUI)
        self.assertNotIn('"File 1"', GUI)


class ToastTests(unittest.TestCase):
    def test_toasts_stack_upward(self):
        self.assertIn("stack_offset", GUI)
        self.assertIn("sum(t.height() + 10", GUI)


class ReportCardTests(unittest.TestCase):
    def test_table_cells_not_div_bands(self):
        html = format_frontend_html(REPORT)
        self.assertIn('bgcolor="#0e1830"', html)
        self.assertNotIn('class="card"', html)
        self.assertNotIn('class="section', html)
        for text in ("Damage / Risk", "Possible Attacks",
                     "How to Defend", "Benefit of Fixing",
                     "DOMAIN EXPIRY", "262 days left"):
            self.assertIn(text, html)

    def test_finding_card_sections(self):
        html = finding_card("high", "Shell", evidence="eval",
                            impact="i", attacks=["a"], defense="d",
                            benefit="b")
        self.assertIn('bgcolor="#ff5c39"', html)
        self.assertIn("Evidence:", html)


class VersionTests(unittest.TestCase):
    def test_version_579(self):
        self.assertEqual(__version__, "6.3.0")
        iss = (ROOT / "installer" / "ShellHunt.iss").read_text(
            encoding="utf-8")
        self.assertIn('#define AppVersion "6.3.0"', iss)


if __name__ == "__main__":
    unittest.main()
