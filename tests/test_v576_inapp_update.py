"""v5.7.6 in-app update: asset selection, verified download, cancel,
failure paths, install-kind detection, GUI wiring, version parity."""
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from threading import Event

from shellhunt import __version__, preferences as prefs, updater

ROOT = Path(__file__).resolve().parent.parent
PAYLOAD = b"fake-installer-bytes" * 1000
DIGEST = "sha256:" + hashlib.sha256(PAYLOAD).hexdigest()
RELEASE = {
    "tag_name": "v9.9.9", "html_url": "https://example.test/r",
    "name": "ShellHunt-Pro v9.9.9",
    "body": "## Notes\n- In-app update\n- Faster scan\ntext\n- Third",
    "assets": [
        {"name": "ShellHunt-Setup-9.9.9-Windows-x64.exe",
         "browser_download_url": "https://example.test/setup.exe",
         "size": len(PAYLOAD), "digest": DIGEST},
        {"name": "ShellHunt-Portable-9.9.9-Windows-x64.zip",
         "browser_download_url": "https://example.test/port.zip",
         "size": 123, "digest": ""},
        {"name": "dependency-license-audit.txt",
         "browser_download_url": "https://example.test/a.txt",
         "size": 5, "digest": ""},
    ],
}


class FakeResponse(io.BytesIO):
    headers = {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def opener_for(data):
    return lambda req, timeout=0: FakeResponse(data)


class InAppUpdateTests(unittest.TestCase):
    def test_asset_selection_and_highlights(self):
        assets = updater.select_assets(RELEASE)
        self.assertTrue(assets["installer"]["name"].endswith(".exe"))
        self.assertTrue(assets["portable"]["name"].endswith(".zip"))
        self.assertEqual(assets["installer"]["digest"], DIGEST)
        self.assertEqual(updater.release_highlights(RELEASE["body"]),
                         ["In-app update", "Faster scan", "Third"])
        self.assertEqual(updater.select_assets({}),
                         {"installer": None, "portable": None})

    def test_check_for_update_carries_assets(self):
        def fake_opener(req, timeout=0):
            return FakeResponse(json.dumps(RELEASE).encode())
        result = prefs.check_for_update(__version__, opener=fake_opener)
        self.assertTrue(result["update_available"])
        self.assertIsNotNone(result["installer"])
        self.assertEqual(result["highlights"][0], "In-app update")

    def test_download_verified_with_progress(self):
        asset = updater.select_assets(RELEASE)["installer"]
        seen = []
        with tempfile.TemporaryDirectory() as tmp:
            path = updater.download_asset(
                asset, Path(tmp), progress=lambda d, t: seen.append((d, t)),
                opener=opener_for(PAYLOAD))
            self.assertEqual(path.read_bytes(), PAYLOAD)
            self.assertFalse(Path(str(path) + ".part").exists())
        self.assertTrue(seen and seen[-1][0] == len(PAYLOAD))

    def test_download_cancel_leaves_nothing(self):
        asset = updater.select_assets(RELEASE)["installer"]
        cancel = Event()
        cancel.set()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(updater.DownloadCancelled):
                updater.download_asset(asset, Path(tmp),
                                       cancel_event=cancel,
                                       opener=opener_for(PAYLOAD))
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_bad_digest_and_short_download_rejected(self):
        asset = dict(updater.select_assets(RELEASE)["installer"])
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(updater.UpdateError):
                updater.download_asset(asset, Path(tmp),
                                       opener=opener_for(b"short"))
            self.assertEqual(list(Path(tmp).iterdir()), [])
        asset["size"] = 5
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(updater.UpdateError):
                updater.download_asset(asset, Path(tmp),
                                       opener=opener_for(b"12345"))

    def test_offline_download_is_clean_error(self):
        asset = updater.select_assets(RELEASE)["installer"]

        def broken(req, timeout=0):
            raise OSError("no network")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(updater.UpdateError):
                updater.download_asset(asset, Path(tmp), opener=broken)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_install_kind_detection(self):
        self.assertEqual(updater.install_kind(frozen=False), "source")
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "ShellHunt.exe"
            exe.touch()
            self.assertEqual(
                updater.install_kind(str(exe), frozen=True, platform='win32'), "portable")
            (Path(tmp) / "unins000.exe").touch()
            self.assertEqual(
                updater.install_kind(str(exe), frozen=True, platform='win32'), "installed")

    def test_gui_wiring_and_installer_upgrade_path(self):
        gui = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")
        for needle in ("Update Now", "_offer_in_app_update",
                       "UpdateDownloadWorker", "_dl_thread_finished",
                       "QProgressDialog", "upgrades this install"):
            self.assertIn(needle, gui)
        iss = (ROOT / "installer" / "ShellHunt.iss").read_text(
            encoding="utf-8")
        # In-place upgrade: same AppId + close running app + keep dir/tasks.
        self.assertIn("AppId={{A2D52E53-BA3D-4B47-AC1E-6F6E0E9D31A7}", iss)
        self.assertIn("CloseApplications=yes", iss)
        self.assertIn("UsePreviousAppDir=yes", iss)
        self.assertIn("UsePreviousTasks=yes", iss)

    def test_version_parity_576(self):
        self.assertEqual(__version__, "6.2.0")
        iss = (ROOT / "installer" / "ShellHunt.iss").read_text(
            encoding="utf-8")
        self.assertIn('#define AppVersion "6.2.0"', iss)


if __name__ == "__main__":
    unittest.main()


class LogoRedesignTests(unittest.TestCase):
    def test_new_logo_everywhere(self):
        gui = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")
        self.assertIn("v5.7.6 redesign", gui)
        self.assertIn("#ff2d55", gui)  # red accent, red-blue neon
        svg = (ROOT / "assets" / "shellhunt-pro-mark.svg").read_text()
        self.assertIn("#ff2d55", svg)
        self.assertIn("viewBox=\"0 0 150 150\"", svg)
        site = (ROOT / "docs" / "index.md").read_text(encoding="utf-8")
        self.assertIn("#ff2d55", site)  # inline logo + favicon
        self.assertTrue((ROOT / "docs" / "images" /
                         "shellhunt-logo.svg").exists())
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("assets/shellhunt-pro-mark.svg", readme)
