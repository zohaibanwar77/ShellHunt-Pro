"""v6.1.0 Security Suite + phone PWA tests."""
import json
import tempfile
import unittest
from pathlib import Path

from shellhunt.suite import (
    analyze_log, analyze_url, check_canaries, create_backup,
    find_secrets, log_report_text, network_doctor, network_report_text,
    parse_arp_table, plant_canaries, scam_check, siteguard_alert_text,
    siteguard_check, verify_backup,
)

ROOT = Path(__file__).resolve().parent.parent


class ScamShieldTests(unittest.TestCase):
    def test_easypaisa_scam_urdu(self):
        r = scam_check("Easypaisa account blocked, OTP bhejo "
                       "http://easypaisa-verify.xyz/login", "ur")
        self.assertEqual(r["verdict"], "scam")
        self.assertGreaterEqual(r["score"], 50)
        self.assertIn("SCAM", r["headline"])
        self.assertTrue(any("OTP" in x for x in r["reasons"]))

    def test_clean_message_ok(self):
        r = scam_check("Assalamualaikum, kal meeting 10 baje hai.")
        self.assertEqual(r["verdict"], "looks_ok")

    def test_official_brand_link_not_flagged_as_fake(self):
        reasons = [x for _, x in analyze_url("https://easypaisa.com.pk/login")]
        self.assertFalse(any("Imitates" in x for x in reasons))

    def test_ip_and_shortener_links(self):
        self.assertTrue(analyze_url("http://192.168.1.1/login"))
        self.assertTrue(any("Shortened" in x
                            for _, x in analyze_url("https://bit.ly/abc")))

    def test_empty(self):
        self.assertEqual(scam_check("")["verdict"], "empty")


class SecretLeakTests(unittest.TestCase):
    def test_finds_and_masks_secrets(self):
        fake_openai = "sk-" + "proj-" + "a" * 40
        hits = find_secrets('aws = "AKIA' + "Z" * 16 + '"\n'
                            f'api_key = "{fake_openai}"')
        kinds = {h["kind"] for h in hits}
        self.assertIn("aws_access_key", kinds)
        self.assertIn("openai_key", kinds)
        for h in hits:  # full secret never echoed
            self.assertIn("••••", h["evidence"])
            self.assertLess(len(h["evidence"]), 20)

    def test_placeholder_ignored(self):
        self.assertEqual(find_secrets('api_key = "your_api_key_here_123456"'), [])

    def test_scanner_integration(self):
        from shellhunt.scanner import analyze_content, calculate_score
        findings = analyze_content(
            'token = "ghp_' + "a" * 40 + '"',
            filename="config.py")
        cats = {f.category for f in findings}
        self.assertIn("secret_leak", cats)
        self.assertGreaterEqual(calculate_score(findings), 40)


class SiteGuardTests(unittest.TestCase):
    def test_ok_site(self):
        r = siteguard_check("example.com", fetch=lambda u: 200,
                            ssl_check=lambda h: (None, 90),
                            domain_check=lambda h: (None, 300))
        self.assertTrue(r["up"])
        self.assertEqual(r["level"], "ok")
        self.assertIn("SiteGuard", siteguard_alert_text(r))

    def test_expired_ssl_critical(self):
        r = siteguard_check("example.com", fetch=lambda u: 200,
                            ssl_check=lambda h: (None, -2),
                            domain_check=lambda h: None)
        self.assertEqual(r["level"], "critical")

    def test_down_site(self):
        def boom(u):
            raise OSError("unreachable")
        r = siteguard_check("example.com", fetch=boom,
                            ssl_check=lambda h: (None, 90),
                            domain_check=lambda h: None)
        self.assertFalse(r["up"])
        self.assertEqual(r["level"], "critical")


class LogAnalyzerTests(unittest.TestCase):
    def test_brute_force_detected(self):
        log = "\n".join(
            f"Jan 2 sshd: Failed password for root from 203.0.113.9 port {i}"
            for i in range(8))
        r = analyze_log(log)
        self.assertEqual(r["counts"]["failed_login"], 8)
        self.assertTrue(any("Brute force" in a for a in r["alerts"]))
        self.assertIn("Log Analyzer", log_report_text(r, "ur"))

    def test_clean_log(self):
        r = analyze_log("service started\nbackup done")
        self.assertEqual(r["level"], "ok")


class BackupCanaryTests(unittest.TestCase):
    def test_canary_and_verified_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "site"
            (root / "uploads").mkdir(parents=True)
            (root / "index.php").write_text("<?php echo 1;")
            planted = plant_canaries(root)
            self.assertGreaterEqual(len(planted), 2)
            self.assertFalse(check_canaries(root)["alert"])
            dest = Path(tmp) / "backup.zip"
            made = create_backup(root, dest)
            self.assertGreaterEqual(made["files"], 3)
            self.assertTrue(verify_backup(dest)["ok"])
            Path(planted[0]).write_text("encrypted!")
            self.assertTrue(check_canaries(root)["alert"])


class NetworkDoctorTests(unittest.TestCase):
    def test_arp_parse_and_report(self):
        devices = parse_arp_table(
            "192.168.1.1 aa-bb-cc-dd-ee-ff dynamic\n"
            "192.168.1.255 ff-ff-ff-ff-ff-ff static\n")
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["mac"], "aa:bb:cc:dd:ee:ff")
        r = network_doctor(arp_text="192.168.1.5 11:22:33:44:55:66",
                           port_probe=lambda p: p == 3389,
                           dns_probe=lambda h: "93.184.216.34")
        self.assertTrue(r["dns_ok"])
        self.assertTrue(any("RDP" in a for a in r["alerts"]))
        self.assertIn("Network Doctor", network_report_text(r))


class PwaAndGuiTests(unittest.TestCase):
    def test_pwa_files(self):
        app = ROOT / "docs" / "app"
        # PNG icons are uploaded via browser (binary); SVG is in-repo.
        for name in ("index.html", "manifest.webmanifest", "sw.js",
                     "icon.svg"):
            self.assertTrue((app / name).is_file(), name)
        manifest = json.loads((app / "manifest.webmanifest").read_text(encoding="utf-8"))
        self.assertEqual(manifest["display"], "standalone")
        html = (app / "index.html").read_text(encoding="utf-8")
        for marker in ("ScamShield", "Website Scan", "AI Assistant",
                       "SiteGuard", "serviceWorker", "beforeinstallprompt",
                       "manifest.webmanifest", "logo-wrap", "ai-chips",
                       "whatsapp.com/channel", "t.me/ethicalhackingnetworkinghub",
                       "@media(max-width:380px)", "@media(min-width:700px)"):
            self.assertIn(marker, html)

    def test_website_install_ai_discuss(self):
        site = (ROOT / "docs" / "index.md").read_text(encoding="utf-8")
        for marker in ("Install Phone App", "sh-chips", "AI Assistant",
                       "whatsapp.com/channel",
                       "t.me/ethicalhackingnetworkinghub", 'href="app/"'):
            self.assertIn(marker, site)

    def test_gui_suite_page_wired(self):
        gui = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")
        for marker in ("Security Suite", "_build_suite", "suite_nav",
                       "_monitor_siteguard", "Ctrl+9"):
            self.assertIn(marker, gui)

    def test_body_text_never_purple(self):
        gui = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")
        self.assertNotIn("#8302ad", gui)
        self.assertIn("QLabel#Muted { color:#b8cbe4; }", gui)

    def test_cli_suite_flags(self):
        from shellhunt.cli import main
        self.assertEqual(main(["--scam-check", "kal meeting hai"]), 0)
        self.assertEqual(
            main(["--scam-check",
                  "OTP bhejo account blocked http://easypaisa-verify.xyz"]), 1)


if __name__ == "__main__":
    unittest.main()
