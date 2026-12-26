import os
import unittest
from datetime import datetime

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtWidgets import QApplication, QLabel
    from shellhunt.scanner import FileResult, Finding
    from shellhunt_gui import (
        ShellHuntWindow, ShineProgressBar, donut_center_text, severity_dot_text,
    )
except ImportError as exc:
    raise unittest.SkipTest(f"GUI dependency unavailable: {exc}")


def _result(path, score, risk):
    findings = [Finding("code_evaluation", "eval", 3, "eval(")] if score else []
    return FileResult(path, 100, "2026-12-26T00:00:00+00:00", "ab" * 32, score, risk, findings)


class GuiPolishV43Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def _window_with_scan(self):
        window = ShellHuntWindow()
        window.results = [
            _result("uploads/a.php", 80, "High"), _result("b.php", 40, "Medium"),
            _result("c.php", 10, "Low"), _result("clean.php", 0, "Low"),
        ]
        window.last_scan_at = datetime(2026, 12, 26, 23, 55)
        window.refresh_summary()
        for card in (window.card_scanned, window.card_flagged, window.card_high,
                     window.card_medium, window.card_low):
            card.finish_count_up()
        return window

    def test_donut_center_text(self):
        self.assertEqual(donut_center_text({"High": 1, "Medium": 1, "Low": 7}),
                         ("77.8%", "Low Risk"))
        self.assertEqual(donut_center_text({"High": 0, "Medium": 0, "Low": 0}),
                         ("0", "No scan yet"))

    def test_severity_dots_and_alert_and_empty_state(self):
        window = ShellHuntWindow()
        self.assertTrue(window.empty_state.isVisibleTo(window))
        window.close()
        window = self._window_with_scan()
        self.assertEqual(window.severity_dots["High"].text(), severity_dot_text("High", 1))
        self.assertTrue(window.card_high._alert)
        self.assertFalse(window.empty_state.isVisibleTo(window))
        window.close()

    def test_count_up_reaches_real_value(self):
        window = self._window_with_scan()
        self.assertEqual(window.card_scanned.value.text(), "4")
        self.assertEqual(window.card_high.value.text(), "1")
        window.close()

    def test_risk_pills_and_tooltips(self):
        window = self._window_with_scan()
        pill = window.report_table.cellWidget(0, 1)
        self.assertIsInstance(pill, QLabel)
        self.assertEqual(pill.text(), "High")
        self.assertEqual(window.report_table.item(0, 0).toolTip(), "uploads/a.php")
        window.populate_table()
        self.assertIsInstance(window.findings_table.cellWidget(0, 1), QLabel)
        window.close()

    def test_trend_labels_and_shine_bar(self):
        window = self._window_with_scan()
        self.assertEqual(window.risk_trend.labels[0], "uploads/a.php")
        self.assertIsInstance(window.quick_progress, ShineProgressBar)
        self.assertIsInstance(window.progress, ShineProgressBar)
        window.close()


if __name__ == "__main__":
    unittest.main()
