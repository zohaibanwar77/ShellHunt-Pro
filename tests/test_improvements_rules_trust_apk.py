"""Rules-feed auto-update, SHA256SUMS, trust docs, APK/TWA prep."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _manifest(files):
    return json.dumps({"feed_version": "2027-01-02", "files": files}).encode()


class RulesFeedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _opener(self, payloads):
        return lambda url: payloads[url]

    def test_repo_manifest_matches_bundled_files(self):
        from shellhunt.rules_feed import parse_manifest
        manifest = parse_manifest((ROOT / "docs/rules-feed.json").read_bytes())
        by_name = {f["name"]: f for f in manifest["files"]}
        self.assertEqual(set(by_name), {"signatures.json", "rules.json",
                                       "wp-vuln-db.json"})
        for name, path in [("signatures.json", ROOT / "shellhunt/signatures.json"),
                           ("rules.json", ROOT / "rules.json"),
                           ("wp-vuln-db.json", ROOT / "docs/wp-vuln-db.json")]:
            data = path.read_bytes()
            self.assertEqual(by_name[name]["sha256"],
                             hashlib.sha256(data).hexdigest(), name)
            self.assertEqual(by_name[name]["version"],
                             str(json.loads(data)["version"]), name)

    def test_update_applies_verified_file(self):
        from shellhunt.rules_feed import check_and_update
        sig = json.dumps({"version": "2099.01.01", "signatures": [],
                          "hashes": {}}).encode()
        entry = {"name": "signatures.json", "version": "2099.01.01",
                 "url": "https://example.test/signatures.json",
                 "sha256": hashlib.sha256(sig).hexdigest(), "size": len(sig)}
        result = check_and_update(
            feed_url="https://example.test/feed.json", base=self.base,
            force=True, opener=self._opener(
                {"https://example.test/feed.json": _manifest([entry]),
                 entry["url"]: sig}))
        self.assertEqual(result["status"], "updated")
        self.assertEqual(result["versions"]["signatures.json"], "2099.01.01")
        self.assertTrue((self.base / "signatures.json").is_file())

    def test_tampered_file_rejected_old_db_kept(self):
        from shellhunt.rules_feed import check_and_update
        good = json.dumps({"version": "1", "signatures": []}).encode()
        (self.base / "signatures.json").write_bytes(good)
        evil = json.dumps({"version": "2", "signatures": []}).encode()
        entry = {"name": "signatures.json", "version": "2",
                 "url": "https://example.test/signatures.json",
                 "sha256": hashlib.sha256(good).hexdigest(), "size": len(evil)}
        result = check_and_update(
            feed_url="https://example.test/feed.json", base=self.base,
            force=True, opener=self._opener(
                {"https://example.test/feed.json": _manifest([entry]),
                 entry["url"]: evil}))
        self.assertEqual(result["status"], "rejected")
        self.assertEqual((self.base / "signatures.json").read_bytes(), good)

    def test_manifest_rejects_disallowed_file_and_http(self):
        from shellhunt.rules_feed import parse_manifest
        bad = {"name": "evil.py", "version": "1",
               "url": "https://example.test/evil.py",
               "sha256": "a" * 64, "size": 1}
        with self.assertRaises(ValueError):
            parse_manifest(_manifest([bad]))
        bad2 = dict(bad, name="rules.json", url="http://example.test/rules.json")
        with self.assertRaises(ValueError):
            parse_manifest(_manifest([bad2]))

    def test_daily_interval_and_offline_safe(self):
        from shellhunt.rules_feed import check_and_update, save_state
        save_state({"last_check": 1000.0}, self.base)
        result = check_and_update(base=self.base, now=1000.0 + 3600,
                                  opener=lambda url: (_ for _ in ()).throw(OSError("down")))
        self.assertEqual(result["status"], "not_due")
        result = check_and_update(base=self.base, force=True,
                                  opener=lambda url: (_ for _ in ()).throw(OSError("down")))
        self.assertEqual(result["status"], "unavailable")

    def test_gui_wiring_and_english_siteguard(self):
        gui = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")
        self.assertIn("auto_check_rules_feed", gui)
        self.assertIn("rules_auto_update", gui)
        self.assertIn("enter your website URL first", gui)
        self.assertNotIn("pehle website URL likho", gui)


class ChecksumsTests(unittest.TestCase):
    def test_make_parse_verify_roundtrip_and_mismatch(self):
        from shellhunt.checksums import make_sums, parse_sums, verify_sums
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "ShellHunt-Setup-6.1.0-Windows-x64.exe").write_bytes(b"installer")
            (folder / "ShellHunt-Portable-6.1.0.zip").write_bytes(b"portable")
            sums = make_sums(list(folder.iterdir()))
            self.assertEqual(len(parse_sums(sums)), 2)
            self.assertTrue(verify_sums(folder, sums)["ok"])
            (folder / "ShellHunt-Portable-6.1.0.zip").write_bytes(b"tampered!")
            result = verify_sums(folder, sums)
            self.assertFalse(result["ok"])
            self.assertEqual(result["files"]["ShellHunt-Portable-6.1.0.zip"],
                             "mismatch")


class TrustDocsTests(unittest.TestCase):
    def test_signpath_pack_current_and_honest(self):
        pack = (ROOT / "docs/SIGNPATH_REAPPLY.md").read_text(encoding="utf-8")
        self.assertIn("v6.3.1", pack)
        self.assertIn("364", pack)
        self.assertNotIn("v3.3.0", pack)
        signing = (ROOT / "docs/CODE_SIGNING.md").read_text(encoding="utf-8")
        self.assertIn("SHA256SUMS", signing)
        self.assertIn("unsigned", signing.lower())

    def test_honest_star_ask_readme_and_website(self):
        for rel in ("README.md", "docs/index.md"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("Honest ask", text, rel)
            self.assertIn("No fake reviews", text, rel)


class ApkPrepTests(unittest.TestCase):
    def test_twa_manifest_and_assetlinks_template(self):
        twa = json.loads((ROOT / "android/twa-manifest.json").read_text())
        self.assertEqual(twa["packageId"], "io.github.zohaibanwar77.shellhunt")
        self.assertEqual(twa["host"], "zohaibanwar77.github.io")
        self.assertIn("/ShellHunt-Pro/app/", twa["startUrl"])
        links = json.loads((ROOT / "docs/.well-known/assetlinks.json").read_text())
        target = links[0]["target"]
        self.assertEqual(target["package_name"], twa["packageId"])
        self.assertIn("REPLACE_WITH", target["sha256_cert_fingerprints"][0])

    def test_pwa_manifest_icons_exist_at_declared_sizes(self):
        manifest = json.loads((ROOT / "docs/app/manifest.webmanifest").read_text())
        self.assertEqual(manifest["lang"], "en")
        sizes = {icon["sizes"] for icon in manifest["icons"]}
        self.assertIn("192x192", sizes)
        self.assertIn("512x512", sizes)
        for icon in manifest["icons"]:
            self.assertTrue((ROOT / "docs/app" / icon["src"].split("?")[0]).is_file(), icon)

    def test_apk_workflow_manual_and_secret_based(self):
        workflow = ROOT / ".github/workflows/android-apk.yml"
        if not workflow.is_file():
            self.skipTest("android-apk.yml not in repo yet "
                          "(GitHub App cannot push workflows; "
                          "see docs/ANDROID_APK.md)")
        wf = workflow.read_text()
        self.assertIn("workflow_dispatch", wf)
        self.assertIn("ANDROID_KEYSTORE_BASE64", wf)
        self.assertNotIn("push:", wf)


if __name__ == "__main__":
    unittest.main()
