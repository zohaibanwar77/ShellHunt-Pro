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
