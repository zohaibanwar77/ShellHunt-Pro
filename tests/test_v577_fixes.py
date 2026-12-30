"""v5.7.7 fixes: scrollable Help guide, Toast deleted-object guard,
new logo actually in the published build, light-theme title readability,
version parity."""
import unittest
from pathlib import Path

from shellhunt import __version__

ROOT = Path(__file__).resolve().parent.parent
GUI = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")


class ScrollableDialogTests(unittest.TestCase):
    def test_help_guide_is_scrollable_dialog_not_messagebox(self):
        self.assertIn("_show_scrollable_text", GUI)
        self.assertIn(
            'self._show_scrollable_text("ShellHunt — Quick User Guide", guide)',
            GUI)
        self.assertNotIn(
            'QMessageBox.information(self, "ShellHunt — Quick User Guide"',
            GUI)

    def test_scrollable_dialog_fits_screen_with_close_button(self):
        start = GUI.index("def _show_scrollable_text")
        body = GUI[start:start + 1400]
        self.assertIn("_fit_to_screen(dialog", body)
        self.assertIn("QTextBrowser()", body)  # own scrollbar
        self.assertIn("StandardButton.Close", body)

    def test_update_and_integrity_dialogs_also_scroll(self):
        # Long release notes / integrity lines must not overflow either.
        self.assertIn(
            'self._show_scrollable_text("Integrity Monitoring"', GUI)
        start = GUI.index('dialog.setWindowTitle("Update available")')
        self.assertIn("QTextBrowser()", GUI[start:start + 600])
        self.assertIn("_fit_to_screen(dialog, 620, 520)",
                      GUI[start - 200:start + 600])


class ToastLifecycleTests(unittest.TestCase):
    def test_qt_alive_guard_exists(self):
        self.assertIn("def _qt_alive(obj)", GUI)
        self.assertIn("from shiboken6 import isValid", GUI)

    def test_show_toast_never_touches_deleted_toast(self):
        start = GUI.index("def show_toast(self, title")
        body = GUI[start:start + 900]
        self.assertIn("_qt_alive(t) and t.isVisible()", body)
        self.assertIn("toast.destroyed.connect", body)
        self.assertIn("_forget_toast", body)

    def test_dismiss_is_idempotent_and_stops_timer(self):
        start = GUI.index("class Toast")
        body = GUI[start:start + 2600]
        self.assertIn("if not _qt_alive(self):", body)
        self.assertIn("self._timer.stop()", body)


class LogoAndThemeTests(unittest.TestCase):
    def test_sidebar_uses_shared_new_logo(self):
        # Sidebar, window icon and installer artwork share one drawing.
        self.assertIn("self.brand_mark = BrandMark(size=96)", GUI)
        self.assertIn("draw_brand_mark(painter, QRectF(self.rect()))", GUI)
        self.assertIn("#ff2d55", GUI)  # red-blue neon, not old plain blue
        self.assertIn("make_brand_pixmap", GUI)

    def test_gradient_title_readable_on_light_theme(self):
        self.assertIn("set_theme_colors", GUI)
        self.assertIn('("#0b1c33", "#087fca")', GUI)
        self.assertIn("GradientLabel.set_theme_colors", GUI)

    def test_version_parity_577(self):
        self.assertEqual(__version__, "5.7.7")
        iss = (ROOT / "installer" / "ShellHunt.iss").read_text(
            encoding="utf-8")
        self.assertIn('#define AppVersion "5.7.7"', iss)
        hero = ROOT / "docs/images/shellhunt-dashboard-v5.7.7.svg"
        self.assertTrue(hero.exists())
        self.assertIn("v5.7.7", hero.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()


class ExpiryAndOverviewTests(unittest.TestCase):
    def test_rdap_expiry_parsing(self):
        from datetime import datetime, timezone
        from shellhunt.frontend import parse_rdap_expiry
        info = parse_rdap_expiry(
            {"events": [{"eventAction": "expiration",
                         "eventDate": "2027-03-25T00:00:00Z"}],
             "entities": [{"roles": ["registrar"],
                           "vcardArray": ["vcard", [["fn", {}, "text",
                                                     "Example Registrar"]]]}]},
            now=datetime(2026, 12, 31, tzinfo=timezone.utc))
        self.assertEqual(info["expires"], "25 Mar 2027")
        self.assertEqual(info["days_left"], 84)
        self.assertEqual(info["registrar"], "Example Registrar")
        self.assertIsNone(parse_rdap_expiry({"events": []}))
        self.assertIsNone(parse_rdap_expiry(None))

    def test_scan_report_has_domain_server_and_expiry_cards(self):
        from shellhunt.report_html import format_frontend_html
        html = format_frontend_html({
            "final_url": "https://example.com", "status": 200,
            "summary": {"critical": 0, "high": 0, "medium": 1,
                        "low": 0, "info": 1},
            "tls": {"protocol": "TLSv1.3", "expires": "25 Mar 2027",
                    "days_left": 85},
            "domain": {"domain": "example.com", "expires": "13 Aug 2027",
                       "days_left": 225, "registrar": "Example Registrar"},
            "server": "nginx", "powered_by": "",
            "findings": [], "limitations": []})
        for needle in ("DOMAIN EXPIRY", "13 Aug 2027", "225 days left",
                       "SSL / TLS EXPIRY", "25 Mar 2027", "85 days left",
                       "HTTP STATUS", "nginx"):
            self.assertIn(needle, html)

    def test_pills_are_spaced_table_not_jammed_spans(self):
        from shellhunt.report_html import format_frontend_html
        html = format_frontend_html({
            "final_url": "https://example.com", "status": 200,
            "summary": {"critical": 0, "high": 0, "medium": 1,
                        "low": 0, "info": 1},
            "tls": None, "domain": None, "server": "", "powered_by": "",
            "findings": [], "limitations": []})
        self.assertIn('<table class="pills">', html)
        self.assertIn("border-spacing:8px", html)
        self.assertIn("Medium&nbsp;1", html)
        # Graceful missing expiry, never a crash or fake date.
        self.assertIn("not available via RDAP", html)

    def test_overview_reflects_frontend_scan(self):
        for needle in ("Frontend Findings", "URLs Scanned",
                       "_last_frontend_report", "Domain expires",
                       "SSL expires"):
            self.assertIn(needle, GUI)

    def test_donut_label_shrinks_to_fit(self):
        self.assertIn("label_size", GUI)
        self.assertIn("horizontalAdvance(label) > inner.width()", GUI)

    def test_free_scan_site_shows_expiry_facts(self):
        site = (ROOT / "docs" / "index.md").read_text(encoding="utf-8")
        self.assertIn("DOMAIN EXPIRY", site)
        self.assertIn("SSL / TLS EXPIRY", site)
        self.assertIn("scan-facts", site)
