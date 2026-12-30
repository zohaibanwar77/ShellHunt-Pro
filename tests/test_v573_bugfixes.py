"""v5.7.3 regression tests: installer constant + update-thread crash.

Bugs reported on a real Windows PC (2026-12-30):
1. Install AND uninstall aborted with Inno Setup
   'Runtime error: Internal error: Unknown constant "userprofile"'
   because installer/ShellHunt.iss used ExpandConstant('{userprofile}...')
   and Inno Setup has no such constant.
2. The app vanished 4-5 seconds after opening: _update_checked()
   dropped the only reference to the still-running update QThread,
   which Qt treats as fatal.
"""
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Inno Setup constants this project is allowed to use. Environment
# variables use {%NAME} and preprocessor defines use {#Name}; both are
# validated separately below.
KNOWN_INNO_CONSTANTS = {
    "app", "group", "autodesktop", "uninstallexe", "localappdata",
    "userdocs", "commonappdata", "win", "sys", "tmp", "src",
    "userappdata", "commonprograms", "userprograms", "userdesktop",
    "commondesktop", "userstartmenu", "commonstartmenu", "userstartup",
    "commonstartup", "fonts", "dao", "dotnet11", "dotnet20",
    "dotnet2032", "dotnet2064", "dotnet40", "dotnet4032", "dotnet4064",
    "cmd", "computername", "groupname", "hwnd", "language",
    "log", "reg", "sd", "sysnative", "syswow64", "username",
}


class InstallerConstantTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.iss = (ROOT / "installer" / "ShellHunt.iss").read_text(
            encoding="utf-8")

    def test_no_unknown_inno_constants(self):
        found = set(re.findall(r"\{([a-zA-Z][a-zA-Z0-9]*)\}", self.iss))
        unknown = {c for c in found
                   if c.lower() not in KNOWN_INNO_CONSTANTS}
        self.assertEqual(unknown, set(),
                         f"unknown Inno Setup constants: {unknown}")

    def test_userprofile_uses_env_var_syntax(self):
        self.assertNotIn("{userprofile}", self.iss)
        self.assertIn("{%USERPROFILE}", self.iss)

    def test_settings_backup_restore_cannot_abort(self):
        # Both install-restore and uninstall-backup are wrapped so a
        # settings-copy failure can never abort setup/uninstall again.
        self.assertGreaterEqual(self.iss.count("except"), 2)


class UpdateThreadLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gui = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")

    def test_update_checked_keeps_thread_reference(self):
        body = re.search(
            r"def _update_checked\(self, result\):(.*?)\n    # ---",
            self.gui, re.S).group(1)
        self.assertNotIn("self._update_thread = None", body)

    def test_references_cleared_on_thread_finished(self):
        self.assertIn("_update_thread_finished", self.gui)
        self.assertIn("self._update_thread.finished.connect", self.gui)


class SettingsDirAndLogTests(unittest.TestCase):
    def test_ensure_settings_dir_and_crash_log_with_spaces(self):
        from shellhunt import preferences as prefs
        with tempfile.TemporaryDirectory() as tmp:
            # Profile paths may contain spaces (e.g. C:\\Users\\MR ...).
            target = Path(tmp) / "MR Zohaib" / ".shellhunt"
            prefs.ensure_settings_dir(target)
            self.assertTrue(target.is_dir())
            log = prefs.write_crash_log("test entry",
                                        target / "shellhunt.log")
            self.assertIsNotNone(log)
            self.assertIn("test entry",
                          log.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
