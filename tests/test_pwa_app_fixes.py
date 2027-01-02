"""Phone PWA regression checks (Zohaib: app mein maslay hain — khud check karo).

Bare scam domains without http/www must be detected, language must stay in
sync between the main UI and the AI bubble, secrets must never be echoed,
and the footer must not hide behind the fixed bottom nav.
"""
import pathlib
import unittest

APP = pathlib.Path(__file__).resolve().parents[1] / "docs" / "app"
HTML = (APP / "index.html").read_text(encoding="utf-8")
SW = (APP / "sw.js").read_text(encoding="utf-8")


class PwaAppFixes(unittest.TestCase):
    def test_bare_domain_detection(self):
        self.assertIn("xyz|top|click", HTML)  # bare-domain regex TLDs
        self.assertIn("ly|me|gl", HTML)  # bare shorteners (bit.ly)
        self.assertIn("Parcel/delivery-fee", HTML)

    def test_language_sync_both_ways(self):
        self.assertIn("window.__shAiSetLang", HTML)
        self.assertIn("window.__shMainSetLang", HTML)

    def test_secret_never_echoed(self):
        self.assertNotIn("x.slice(0,6)", HTML)
        self.assertIn("found (hidden,", HTML)

    def test_footer_not_behind_nav_and_no_alert(self):
        self.assertIn("calc(110px + env(safe-area-inset-bottom))", HTML)
        self.assertNotIn("else alert(", HTML)
        self.assertIn("display-mode: standalone", HTML)

    def test_scan_timeout_and_sw_cache_bumped(self):
        self.assertIn("AbortController", HTML)
        self.assertIn("shellhunt-app-v6.3.0-fix1", SW)


if __name__ == "__main__":
    unittest.main()
