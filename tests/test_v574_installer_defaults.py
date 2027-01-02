"""v5.7.6 regression tests: installer defaults + frontend thread audit.

Zohaib's instruction (2026-12-30): during install, everything necessary
must already be ticked by default — he had to tick the last
"Offer ShellHunt in 'Open with' for script files" checkbox himself
because the fileassoc task carried Flags: unchecked.

Full error audit for v5.7.6 also found the frontend URL scan thread
had the same lifecycle risk class as the v5.7.3 update-thread crash:
starting a second frontend scan overwrote self._frontend_thread while
the previous QThread could still be quitting, dropping its last
reference. References must clear only in a thread.finished handler,
and a new scan must not start while one is running.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class InstallerDefaultTasksTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.iss = (ROOT / "installer" / "ShellHunt.iss").read_text(
            encoding="utf-8")
        tasks = re.search(r"\[Tasks\](.*?)\n\[", cls.iss, re.S)
        cls.tasks_section = tasks.group(1) if tasks else ""

    def test_all_additional_tasks_ticked_by_default(self):
        # No task may carry the unchecked flag: desktop shortcut,
        # Start Menu shortcuts, right-click scan and Open-with
        # association are all pre-ticked in the wizard.
        self.assertNotIn("unchecked", self.tasks_section)

    def test_expected_tasks_present(self):
        for name in ("desktopicon", "startmenuicon", "contextmenu",
                     "fileassoc"):
            self.assertIn(f'Name: "{name}"', self.tasks_section)


class FrontendThreadLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gui = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")

    def test_frontend_thread_cleared_on_finished(self):
        self.assertIn("_frontend_thread_finished", self.gui)
        self.assertIn("self._frontend_thread.finished.connect",
                      self.gui)

    def test_frontend_scan_guards_running_thread(self):
        start = self.gui.split("def start_frontend_scan", 1)[1]
        start = start.split("def _frontend_done", 1)[0]
        self.assertIn("isRunning()", start)


class VersionParityV574Tests(unittest.TestCase):
    def test_version_574_everywhere_in_repo(self):
        version = (ROOT / "shellhunt" / "_version.py").read_text(
            encoding="utf-8")
        self.assertIn('__version__ = "6.1.0"', version)
        iss = (ROOT / "installer" / "ShellHunt.iss").read_text(
            encoding="utf-8")
        self.assertIn('#define AppVersion "6.1.0"', iss)

    def test_hero_dashboard_v574_exists(self):
        hero = ROOT / "docs" / "images" / "shellhunt-dashboard-v6.1.0.svg"
        self.assertTrue(hero.exists())
        text = hero.read_text(encoding="utf-8")
        self.assertIn("v6.1.0", text)
        self.assertIn("321 tests", text)


if __name__ == "__main__":
    unittest.main()
