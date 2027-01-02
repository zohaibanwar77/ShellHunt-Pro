"""v6.2.0 WordPress vulnerability matching + signing/MSIX prep tests."""
import json
import pathlib
import tempfile
import unittest

from shellhunt.cli import main as cli_main
from shellhunt.wp_vuln_db import ENTRIES
from shellhunt.wp_vulns import (compare_versions, format_wp_vuln_text,
                                match_component, parse_version,
                                scan_wordpress_vulns, validate_db,
                                version_in_range)

ROOT = pathlib.Path(__file__).resolve().parents[1]


def make_wp(root: pathlib.Path, core="6.4.2", plugins=None, themes=None):
    (root / "wp-includes").mkdir(parents=True)
    (root / "wp-includes" / "version.php").write_text(
        f"<?php\n$wp_version = '{core}';\n", encoding="utf-8")
    for slug, (name, version) in (plugins or {}).items():
        folder = root / "wp-content" / "plugins" / slug
        folder.mkdir(parents=True)
        (folder / f"{slug}.php").write_text(
            f"<?php\n/*\nPlugin Name: {name}\nVersion: {version}\n*/\n",
            encoding="utf-8")
    for slug, (name, version) in (themes or {}).items():
        folder = root / "wp-content" / "themes" / slug
        folder.mkdir(parents=True)
        (folder / "style.css").write_text(
            f"/*\nTheme Name: {name}\nVersion: {version}\n*/\n",
            encoding="utf-8")
    return root


class VersionCompareTests(unittest.TestCase):
    def test_basic_ordering(self):
        self.assertEqual(compare_versions("1.9.6", "1.9.6.1"), -1)
        self.assertEqual(compare_versions("6.9", "6.9.0"), 0)
        self.assertEqual(compare_versions("6.10", "6.9"), 1)
        self.assertEqual(compare_versions("5.8.3", "5.8.2"), 1)

    def test_prerelease_and_garbage(self):
        self.assertEqual(compare_versions("2.0-beta1", "2.0"), -1)
        self.assertIsNone(parse_version("unknown"))
        self.assertIsNone(parse_version(""))
        self.assertIsNone(compare_versions("x", "1.0"))

    def test_range_bounds(self):
        self.assertTrue(version_in_range("3.6.1", "3.6.0", "3.6.3"))
        self.assertFalse(version_in_range("3.6.3", "3.6.0", "3.6.3"))
        self.assertFalse(version_in_range("3.5.9", "3.6.0", "3.6.3"))
        self.assertTrue(version_in_range("1.0", None, "1.3.28"))


class CuratedDbTests(unittest.TestCase):
    def test_db_is_valid_and_sourced(self):
        self.assertEqual(validate_db(), [])
        self.assertGreaterEqual(len(ENTRIES), 10)
        kinds = {entry["kind"] for entry in ENTRIES}
        self.assertEqual(kinds, {"core", "plugin", "theme"})

    def test_no_wpscan_api_anywhere(self):
        for rel in ("shellhunt/wp_vulns.py", "shellhunt/wp_vuln_db.py"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("wpscan.com/api", text)
            self.assertNotIn("api.wpscan", text)


class MatchingTests(unittest.TestCase):
    def test_vulnerable_plugin_matches_with_guidance(self):
        hits = match_component("plugin", "wp-file-manager", "6.8")
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit["cve"], "CVE-2020-25213")
        self.assertEqual(hit["severity"], "critical")
        for field in ("damage", "attacks", "defend", "benefit", "source"):
            self.assertTrue(hit[field], field)
        self.assertIn("6.9", hit["defend"])

    def test_fixed_and_out_of_range_versions_do_not_match(self):
        self.assertEqual(match_component("plugin", "wp-file-manager", "6.9"), [])
        self.assertEqual(match_component("plugin", "elementor", "3.5.0"), [])
        self.assertEqual(match_component("plugin", "elementor", "3.6.3"), [])
        self.assertEqual(len(match_component("plugin", "elementor", "3.6.2")), 1)

    def test_unknown_version_never_matches(self):
        self.assertEqual(match_component("plugin", "duplicator", None), [])
        self.assertEqual(match_component("plugin", "duplicator", "unknown"), [])


class ScanTests(unittest.TestCase):
    def test_full_site_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_wp(
                pathlib.Path(tmp), core="5.8.2",
                plugins={"litespeed-cache": ("LiteSpeed Cache", "6.3.1.1"),
                         "akismet": ("Akismet", "5.3")},
                themes={"bricks": ("Bricks", "1.9.6")})
            result = scan_wordpress_vulns(root)
            self.assertEqual(result["status"], "ok")
            cves = {f["cve"] for f in result["findings"]}
            self.assertEqual(cves, {"CVE-2022-21661", "CVE-2024-28000",
                                    "CVE-2024-25600"})
            # Critical findings sort before high.
            self.assertEqual(result["findings"][0]["severity"], "critical")

    def test_clean_site_and_not_wordpress(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_wp(pathlib.Path(tmp) / "wp", core="6.4.2",
                           plugins={"elementor": ("Elementor", "3.18.0")})
            result = scan_wordpress_vulns(root)
            self.assertEqual(result["findings"], [])
            text = format_wp_vuln_text(result)
            self.assertIn("No known-vulnerable version matched", text)
            self.assertIn("not a guarantee", text)
        with tempfile.TemporaryDirectory() as tmp:
            result = scan_wordpress_vulns(pathlib.Path(tmp))
            self.assertEqual(result["status"], "not_wordpress")

    def test_english_default_roman_urdu_on_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_wp(pathlib.Path(tmp),
                           plugins={"duplicator": ("Duplicator", "1.3.26")})
            result = scan_wordpress_vulns(root)
            english = format_wp_vuln_text(result)
            self.assertIn("Damage:", english)
            self.assertIn("How to defend:", english)
            urdu = format_wp_vuln_text(result, "ur")
            self.assertIn("Nuqsan:", urdu)
            self.assertIn("Bachao:", urdu)

    def test_deep_scan_includes_vuln_findings(self):
        from shellhunt.wordpress_deep import scan_wordpress_deep
        with tempfile.TemporaryDirectory() as tmp:
            root = make_wp(pathlib.Path(tmp),
                           plugins={"contact-form-7": ("Contact Form 7", "5.2")})
            deep = scan_wordpress_deep(root)
            self.assertEqual(len(deep["vuln_findings"]), 1)
            self.assertEqual(deep["findings"][0]["cve"], "CVE-2020-35489")


class CliAndGuiWiringTests(unittest.TestCase):
    def test_cli_flag_exit_codes_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_wp(pathlib.Path(tmp) / "wp",
                           plugins={"duplicator": ("Duplicator", "1.3.26")})
            out = pathlib.Path(tmp) / "reports" / "wp"
            code = cli_main(["--root", str(root), "--wordpress-vulns",
                             "--out", str(out)])
            self.assertEqual(code, 1)
            payload = json.loads(out.with_suffix(".json").read_text(
                encoding="utf-8"))
            self.assertEqual(payload["findings"][0]["cve"], "CVE-2020-11738")

    def test_gui_suite_and_monitor_wired(self):
        gui = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")
        for marker in ("WP Vulns", "_suite_wp_vulns", "_monitor_wp_vulns",
                       "WordPress vuln check"):
            self.assertIn(marker, gui)


class SigningPrepTests(unittest.TestCase):
    def test_msix_prep_files_exist_and_are_honest(self):
        manifest = (ROOT / "packaging/msix/AppxManifest.xml").read_text(
            encoding="utf-8")
        self.assertIn("REPLACE_WITH_PARTNER_CENTER_IDENTITY", manifest)
        self.assertIn("ShellHunt.exe", manifest)
        listing = json.loads((ROOT / "packaging/msix/store-listing.json")
                             .read_text(encoding="utf-8"))
        self.assertEqual(listing["app_name"], "ShellHunt-Pro")
        doc = (ROOT / "docs/MSIX_MICROSOFT_STORE.md").read_text(
            encoding="utf-8")
        self.assertIn("Partner Center", doc)

    def test_signpath_pack_current(self):
        pack = (ROOT / "docs/SIGNPATH_REAPPLY.md").read_text(encoding="utf-8")
        self.assertIn("v6.3.1", pack)


if __name__ == "__main__":
    unittest.main()
