"""v5.7.1 responsive GUI/installer regression tests.

Zohaib's rule: GUI + installer perfect on any screen size/resolution/DPI —
text, borders, tables and controls exactly in place, nothing overflowing,
overlapping or spilling between boxes.
"""
import os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUI = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")
ISS = (ROOT / "installer" / "ShellHunt.iss").read_text(encoding="utf-8")


class ResponsiveSourceTests(unittest.TestCase):
    def test_window_fits_small_and_high_dpi_screens(self):
        self.assertIn("setMinimumSize(760, 480)", GUI)
        self.assertNotIn("setMinimumSize(900, 600)", GUI)
        self.assertIn("_fit_to_screen(self, 1280, 800)", GUI)

    def test_no_label_policy_that_inflates_status_bar(self):
        # Ignored horizontal policy + word wrap made the status bar and
        # history bar balloon and squeeze every page.
        self.assertNotIn("QSizePolicy.Policy.Ignored,\n                                    QSizePolicy.Policy.Preferred", GUI)

    def test_pages_scroll_instead_of_clipping(self):
        self.assertIn("_scrollable(self._build_scanner())", GUI)
        self.assertIn("_scrollable(self._build_settings())", GUI)
        self.assertIn("_scrollable(self._build_frontend())", GUI)
        self.assertIn("ScrollBarAlwaysOff", GUI)

    def test_sidebar_adapts_to_height_and_width(self):
        self.assertIn("brand_mark.set_size(", GUI)
        self.assertIn("wave_footer.setVisible(not short)", GUI)
        self.assertIn("176 if width < 1100", GUI)

    def test_dialogs_fit_screen_and_dpi_policy_set(self):
        self.assertIn("setHighDpiScaleFactorRoundingPolicy", GUI)
        self.assertIn("PassThrough", GUI)
        self.assertNotIn("dialog.resize(760, 620)", GUI)

    def test_installer_wizard_resizable_and_dpi_aware(self):
        self.assertIn("WizardStyle=modern dynamic", ISS)


@unittest.skipUnless(os.environ.get("QT_QPA_PLATFORM") == "offscreen",
                     "offscreen Qt only")
class ResponsiveWindowTests(unittest.TestCase):
    def test_window_at_multiple_sizes(self):
        try:
            from PySide6.QtWidgets import QApplication
        except ModuleNotFoundError:
            self.skipTest("PySide6 not installed")
        import sys
        sys.path.insert(0, str(ROOT))
        from shellhunt_gui import ShellHuntWindow, DARK_STYLE
        app = QApplication.instance() or QApplication([])
        app.setStyleSheet(DARK_STYLE)
        window = ShellHuntWindow()
        window.show()
        for width, height in ((760, 480), (1024, 600), (1280, 800), (1920, 1080)):
            window.resize(width, height)
            app.processEvents()
            self.assertEqual((window.width(), window.height()), (width, height))
            # Status bar stays a bar, pages get the real height.
            self.assertLess(window.statusBar().height(), 60)
            self.assertGreater(window.pages.height(), height // 2)
            for index in range(window.pages.count()):
                window.pages.setCurrentIndex(index)
                app.processEvents()
                page = window.pages.currentWidget()
                self.assertLessEqual(page.width(), window.width())
        window.close()


if __name__ == "__main__":
    unittest.main()
