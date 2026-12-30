"""v5.5: all 15 GUI/installer improvements (Zohaib: saray karo)."""
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from shellhunt import __version__, preferences as prefs

ROOT = Path(__file__).resolve().parent.parent


class PreferencesTest(unittest.TestCase):
    def test_settings_roundtrip_and_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            settings = prefs.load_settings(path)
            self.assertEqual(settings["theme"], "dark")
            settings["theme"] = "light"
            prefs.save_settings(settings, path)
            self.assertEqual(prefs.load_settings(path)["theme"], "light")
            path.write_text("{broken", encoding="utf-8")
            self.assertEqual(prefs.load_settings(path)["theme"], "dark")

    def test_backup_and_restore_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings = Path(tmp) / ".shellhunt" / "settings.json"
            backup = Path(tmp) / "ShellHunt-Settings-Backup.json"
            prefs.save_settings({"theme": "light"}, settings)
            self.assertEqual(prefs.backup_settings(settings, backup), backup)
            settings.unlink()
            self.assertTrue(prefs.restore_settings(settings, backup))
            self.assertEqual(prefs.load_settings(settings)["theme"], "light")
            self.assertFalse(prefs.restore_settings(settings, backup))

    def test_recent_folders_and_scans_capped_and_deduped(self):
        settings = prefs.load_settings(Path("/nonexistent/settings.json"))
        for i in range(12):
            prefs.add_recent_folder(settings, f"/site{i}")
        prefs.add_recent_folder(settings, "/site5")
        self.assertEqual(len(settings["recent_folders"]), prefs.MAX_RECENT)
        self.assertEqual(settings["recent_folders"][0], "/site5")
        prefs.add_recent_scan(settings, "/a", 100, 5, 1)
        prefs.add_recent_scan(settings, "/a", 120, 2, 0)
        self.assertEqual(len(settings["recent_scans"]), 1)
        self.assertEqual(settings["recent_scans"][0]["files"], 120)

    def test_version_compare_and_update_check(self):
        self.assertTrue(prefs.is_newer_version("v5.5.0", "5.4.1"))
        self.assertFalse(prefs.is_newer_version("5.5.0", "5.5.0"))
        self.assertFalse(prefs.is_newer_version("5.4.9", "5.5.0"))

        def fake_opener(request, timeout=0):
            payload = json.dumps({"tag_name": "v99.0.0",
                                  "html_url": "https://example.invalid/r",
                                  "name": "future"}).encode()
            return io.BytesIO(payload)
        result = prefs.check_for_update(__version__, opener=fake_opener)
        self.assertTrue(result["update_available"])
        self.assertEqual(result["latest"], "99.0.0")

        def broken_opener(request, timeout=0):
            raise OSError("offline")
        result = prefs.check_for_update(__version__, opener=broken_opener)
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["update_available"])

    def test_progress_stats_and_eta(self):
        stats = prefs.progress_stats(50, 200, 10.0)
        self.assertEqual(stats["speed"], 5.0)
        self.assertEqual(stats["eta_s"], 30.0)
        self.assertEqual(stats["percent"], 25.0)
        self.assertEqual(prefs.format_eta(90), "ETA 1m 30s")
        self.assertEqual(prefs.format_eta(None), "ETA —")

    def test_code_preview_highlights_center_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "shell.php"
            path.write_text("\n".join(f"line{i}" for i in range(1, 41)),
                            encoding="utf-8")
            preview = prefs.code_preview(path, 20, radius=3)
            self.assertEqual([n for n, _ in preview["lines"]],
                             [17, 18, 19, 20, 21, 22, 23])
            self.assertEqual(preview["lines"][preview["highlight"]][0], 20)
            self.assertEqual(prefs.code_preview(Path(tmp) / "nope.php", 1)
                             ["lines"], [])

    def test_command_filter_and_dropped_target(self):
        commands = [{"title": "Start scan", "hint": "Ctrl+Enter"},
                    {"title": "Export reports", "hint": "Ctrl+E"}]
        self.assertEqual(len(prefs.filter_commands(commands, "scan")), 1)
        self.assertEqual(len(prefs.filter_commands(commands, "")), 2)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            self.assertEqual(prefs.dropped_scan_target([str(folder)]), folder)
            file = folder / "a.php"
            file.write_text("<?php", encoding="utf-8")
            self.assertEqual(prefs.dropped_scan_target([str(file)]), folder)
            self.assertIsNone(prefs.dropped_scan_target(["/no/such/path"]))


class InstallerParityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.iss = (ROOT / "installer" / "ShellHunt.iss").read_text(
            encoding="utf-8")

    def test_version_parity(self):
        self.assertEqual(__version__, "5.7.7")
        self.assertIn('#define AppVersion "5.7.7"', self.iss)

    def test_shortcut_tasks_and_update_offer(self):
        for task in ("desktopicon", "startmenuicon", "contextmenu",
                     "fileassoc"):
            self.assertIn(f'Name: "{task}"', self.iss)
        self.assertIn("Check for ShellHunt updates", self.iss)
        self.assertIn('Parameters: "--check-updates"', self.iss)

    def test_context_menu_and_file_association_registry(self):
        self.assertIn(r"Directory\shell\ShellHuntScan", self.iss)
        self.assertIn(r"Directory\Background\shell\ShellHuntScan", self.iss)
        self.assertIn("Scan with ShellHunt", self.iss)
        self.assertIn("ShellHunt.ScriptFile", self.iss)
        for ext in (".php", ".asp", ".jsp", ".js", ".py", ".rb", ".go",
                    ".ps1"):
            self.assertIn(rf"Classes\{ext}\OpenWithProgids", self.iss)
        self.assertIn("--scan", self.iss)

    def test_uninstall_settings_backup_and_restore(self):
        self.assertIn("CurUninstallStepChanged", self.iss)
        self.assertIn("ShellHunt-Settings-Backup.json", self.iss)
        self.assertIn("ssPostInstall", self.iss)

    def test_portable_zip_builder(self):
        from scripts.make_portable import make_portable
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "ShellHunt"
            app.mkdir()
            (app / "ShellHunt.exe").write_bytes(b"MZ")
            out = make_portable(app, Path(tmp) / "portable.zip")
            names = zipfile.ZipFile(out).namelist()
            self.assertTrue(any(n.endswith("ShellHunt.exe") for n in names))
            self.assertTrue(any("PORTABLE-README" in n for n in names))


try:
    from PySide6.QtWidgets import QApplication
    from shellhunt_gui import CommandPalette, ShellHuntWindow, Toast
except ImportError as exc:  # pragma: no cover
    raise unittest.SkipTest(f"GUI dependency unavailable: {exc}")


class GuiFeaturesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.window = ShellHuntWindow()
        self.addCleanup(self.window.close)

    def test_command_palette_ctrl_k_and_filter(self):
        keys = {a.shortcut().toString()
                for a in self.window.findChildren(type(self.window.back_action))}
        self.assertIn("Ctrl+K", keys)
        palette = CommandPalette(self.window, self.window._commands())
        palette.search.setText("quarantine")
        self.assertEqual(len(palette._visible), 1)
        palette._accept_current()
        self.assertIn("Quarantine", palette.chosen["title"])
        palette.close()

    def test_drag_drop_and_recent_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertTrue(self.window._accept_dropped_paths([tmp]))
            self.assertEqual(str(self.window.scan_root), tmp)
            self.assertEqual(self.window.settings["recent_folders"][0], tmp)
            self.assertFalse(
                self.window._accept_dropped_paths(["/no/such/path"]))

    def test_theme_and_accent_switch(self):
        self.window._apply_theme("light", persist=False)
        self.assertEqual(self.window.theme, "light")
        self.assertIn("#eef2f8", self.app.styleSheet())
        self.window._apply_theme("dark", persist=False)
        self.assertIn("#0a1020", self.app.styleSheet())
        self.window._apply_accent("#ff365e", persist=False)
        self.assertIn("#ff365e", self.window.quick_scan_button.styleSheet())
        self.assertEqual(self.window.theme_selector.count(), 2)
        self.assertEqual(self.window.accent_selector.count(), 5)

    def test_toast_and_first_run_wizard_flag(self):
        self.window.show()
        toast = self.window.show_toast("Scan complete", "10 files")
        self.assertIsInstance(toast, Toast)
        self.assertTrue(toast.isVisible())
        toast.dismiss()
        self.window.settings["first_run_done"] = True
        self.window.show_first_run_wizard()  # must not open when done

    def test_context_menu_actions_exist(self):
        menu, actions = self.window._build_finding_menu()
        self.assertEqual(set(actions), {"details", "quarantine",
                                        "allowlist", "copy", "open"})
        labels = " ".join(a.text() for a in actions.values())
        for word in ("Quarantine", "allowlist", "Copy path",
                     "Open containing folder", "code preview"):
            self.assertIn(word, labels)
        menu.close()


if __name__ == "__main__":
    unittest.main()
