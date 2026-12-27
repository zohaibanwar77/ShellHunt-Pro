import os, unittest
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtWidgets import QApplication
    from shellhunt_gui import ShellHuntWindow
except ImportError as exc:
    raise unittest.SkipTest(f"GUI dependency unavailable: {exc}")

class NavigationShortcutsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
    def test_back_forward_history_and_disabled_states(self):
        w = ShellHuntWindow()
        self.assertFalse(w.back_button.isEnabled()); self.assertFalse(w.forward_button.isEnabled())
        self.assertEqual(w.back_button.toolTip(), "Back (Alt+Left)")
        w._navigate(1); w._navigate(2); w._navigate(3)
        self.assertEqual(w._nav_history, [0,1,2,3]); self.assertTrue(w.back_button.isEnabled())
        w.go_back(); self.assertEqual(w.pages.currentIndex(), 2); self.assertTrue(w.forward_button.isEnabled())
        w.go_back(); w.go_forward(); self.assertEqual(w.pages.currentIndex(), 2)
        w._navigate(0)  # new branch truncates forward history
        self.assertEqual(w._nav_history, [0,1,2,0]); self.assertFalse(w.forward_button.isEnabled())
        self.assertEqual(w.history_label.text(), "Overview")
        w.close()
    def test_shortcut_actions_registered(self):
        w = ShellHuntWindow()
        keys = {a.shortcut().toString() for a in w.findChildren(type(w.back_action)) if a.shortcut().toString()}
        for expected in ("Alt+Left","Alt+Right","Ctrl+1","Ctrl+2","Ctrl+3","Ctrl+4","Ctrl+5","Ctrl+6","Ctrl+7","Ctrl+O","Ctrl+E","Ctrl+Return","Esc","F1"):
            self.assertIn(expected, keys)
        w.close()
if __name__ == "__main__":
    unittest.main()
