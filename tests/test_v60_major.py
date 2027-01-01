"""v6.0 major upgrade tests."""
import json
import tempfile
import unittest
from pathlib import Path

from shellhunt.assistant import answer, prioritised_actions
from shellhunt.fix import apply_fix, plan_fix, undo_fix
from shellhunt.i18n import TRANSLATIONS, tr
from shellhunt.incident import build_ir_checklist, checklist_markdown
from shellhunt.integrity import (check_integrity,
                                 create_integrity_baseline, format_alert,
                                 send_alerts)
from shellhunt.scheduler import (CLOUD_FREE_TIER_NOTE, due,
                                 register_cloud_monitor)
from shellhunt.wordpress_deep import scan_database_dump, scan_wordpress_deep


def make_wp(root: Path):
    (root / "wp-content/plugins/akismet").mkdir(parents=True)
    (root / "wp-content/plugins/akismet/akismet.php").write_text(
        "<?php\n/*\nPlugin Name: Akismet\nVersion: 5.3\n*/\n")
    (root / "wp-content/themes/twentytwentyfour").mkdir(parents=True)
    (root / "wp-content/themes/twentytwentyfour/style.css").write_text(
        "/*\nTheme Name: Twenty Twenty-Four\nVersion: 1.0\n*/\n")
    (root / "wp-content/uploads").mkdir(parents=True)
    (root / "wp-content/uploads/shell.php").write_text("<?php // inert")
    (root / "wp-config.php").write_text(
        "<?php define('WP_DEBUG', true);")


class WordPressDeepTests(unittest.TestCase):
    def test_inventory_and_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); make_wp(root)
            result = scan_wordpress_deep(root)
            self.assertEqual(result["status"], "ok")
            self.assertEqual(result["plugins"][0]["name"], "Akismet")
            self.assertEqual(result["plugins"][0]["version"], "5.3")
            self.assertEqual(result["themes"][0]["version"], "1.0")
            kinds = {f["kind"] for f in result["findings"]}
            self.assertIn("script_in_uploads", kinds)
            self.assertIn("config_debug_on", kinds)
            self.assertIn("config_file_edit_enabled", kinds)
            for f in result["findings"]:
                for key in ("damage", "attacks", "defend", "benefit"):
                    self.assertTrue(f[key])

    def test_not_wordpress(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(scan_wordpress_deep(Path(tmp))["status"],
                             "not_wordpress")

    def test_database_dump(self):
        with tempfile.TemporaryDirectory() as tmp:
            dump = Path(tmp) / "db.sql"
            dump.write_text(
                "INSERT INTO wp_options VALUES "
                "('x','<script src=\"https://evil.example/a.js\"></script>');"
                " eval(base64_decode('x'));")
            result = scan_database_dump(dump)
            kinds = {f["kind"] for f in result["findings"]}
            self.assertIn("db_injected_script", kinds)
            self.assertIn("db_eval_payload", kinds)


class IntegrityTests(unittest.TestCase):
    def test_baseline_diff_and_alerts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.php").write_text("clean")
            base = create_integrity_baseline(root)
            self.assertTrue(check_integrity(root, base)["clean"])
            (root / "shell.php").write_text("new")
            (root / "index.php").write_text("changed")
            diff = check_integrity(root, base)
            self.assertEqual(diff["added"], ["shell.php"])
            self.assertEqual(diff["changed"], ["index.php"])
            log = Path(tmp) / "alerts.log"
            sent = []
            results = send_alerts(
                format_alert("site", diff),
                {"webhook_url": "https://example.invalid/hook",
                 "log_file": str(log)},
                opener=lambda url, data, ctype: sent.append(url) or 200)
            self.assertEqual(results["webhook"], "sent")
            self.assertEqual(results["log_file"], "sent")
            self.assertIn("shell.php", log.read_text(encoding="utf-8"))

    def test_no_channels(self):
        self.assertEqual(send_alerts("hi", {})["none"], "not_configured")


class FixTests(unittest.TestCase):
    def test_permission_backup_and_undo(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "index.php"
            target.write_text("<?php echo 'ok';\n"
                              "eval(base64_decode($_POST['x']));\n")
            self.assertTrue(plan_fix(target)["fixable"])
            denied = apply_fix(target, Path(tmp) / "backups")
            self.assertEqual(denied["status"], "needs_permission")
            self.assertIn("eval", target.read_text())
            fixed = apply_fix(target, Path(tmp) / "backups",
                              confirmed=True)
            self.assertEqual(fixed["status"], "fixed")
            self.assertNotIn("eval", target.read_text())
            restored = undo_fix(Path(tmp) / "backups", str(target))
            self.assertTrue(restored["sha256_ok"])
            self.assertIn("eval", target.read_text())


class AssistantIncidentSchedulerTests(unittest.TestCase):
    def test_assistant_offline_first_action(self):
        findings = [{"severity": "low", "title": "a", "defend": "later"},
                    {"severity": "high", "title": "shell",
                     "defend": "quarantine now"}]
        self.assertTrue(prioritised_actions(findings)[0]
                        .startswith("shell"))
        reply = answer("what first?", findings, api_key="")
        self.assertEqual(reply["source"], "built-in")
        self.assertIn("Do this first", reply["text"])

    def test_assistant_ai_failure_falls_back(self):
        def boom(*a, **k):
            raise OSError("offline")
        reply = answer("q", [], api_key="test-key", opener=boom)
        self.assertEqual(reply["source"], "built-in")

    def test_incident_kit(self):
        kit = build_ir_checklist(
            [{"severity": "high", "title": "shell",
              "defend": "quarantine"}], "example.com")
        self.assertEqual(kit["high_findings"], 1)
        self.assertIn("Contain", checklist_markdown(kit))

    def test_scheduler_due_and_cloud_note(self):
        cfg = {"enabled": True, "root": "/site",
               "interval_minutes": 60, "last_run": 0}
        self.assertTrue(due(cfg, now=7200))
        self.assertFalse(due({**cfg, "enabled": False}, now=7200))
        self.assertIn("free", CLOUD_FREE_TIER_NOTE.lower())
        result = register_cloud_monitor(
            "https://example.com", "",
            opener=lambda *a, **k: (_ for _ in ()).throw(OSError("down")))
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("Local", result["fallback"])


class UrduTests(unittest.TestCase):
    def test_complete_urdu_parity(self):
        self.assertEqual(set(TRANSLATIONS["en"]),
                         set(TRANSLATIONS["ur"]))
        self.assertGreaterEqual(len(TRANSLATIONS["ur"]), 40)
        self.assertNotEqual(tr("ur", "monitor"), tr("en", "monitor"))


if __name__ == "__main__":
    unittest.main()
