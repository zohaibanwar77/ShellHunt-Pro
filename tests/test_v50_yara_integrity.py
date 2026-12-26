import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from shellhunt.scanner import (
    analyze_content, compare_baseline, create_baseline, scan_directory,
)
from shellhunt.yara_rules import default_yara_rules, parse_yara_rules


class YaraRulesTest(unittest.TestCase):
    def test_builtin_rule_matches_request_eval(self):
        findings = analyze_content("<?php eval($_GET['c']);", filename="a.php")
        yara = [f for f in findings if f.category == "yara_match"]
        self.assertTrue(yara)
        self.assertIn("ShellHunt_RequestEval", yara[0].evidence)
        self.assertTrue(yara[0].why and yara[0].fix)

    def test_clean_code_no_yara_match(self):
        findings = analyze_content("<?php echo 'hello world';", filename="b.php")
        self.assertFalse([f for f in findings if f.category == "yara_match"])

    def test_custom_rule_text_regex_nocase(self):
        rules = parse_yara_rules(
            'rule T { meta: description = "demo" severity = "high" '
            'strings: $a = "hello" nocase $b = /w.rld/ '
            'condition: $a and $b }')
        self.assertEqual(rules[0].match("HELLO world"), ["$a", "$b"])
        self.assertEqual(rules[0].match("hello"), [])
        self.assertEqual(rules[0].severity, "high")

    def test_condition_any_all_n_of_them_filesize(self):
        rules = parse_yara_rules(
            'rule U { strings: $a="x" $b="y" $c="z" '
            'condition: 2 of them and filesize < 1KB }')
        self.assertTrue(rules[0].match("xy"))
        self.assertFalse(rules[0].match("x"))
        rules = parse_yara_rules(
            'rule V { strings: $a="x" $b="y" condition: all of them }')
        self.assertFalse(rules[0].match("x"))
        self.assertTrue(rules[0].match("xy"))

    def test_hex_string_and_invalid_rule(self):
        rules = parse_yara_rules(
            'rule H { strings: $mz = { 4D 5A } condition: $mz }')
        self.assertTrue(rules[0].match("MZ header"))
        with self.assertRaises(ValueError):
            parse_yara_rules("not a rule")
        with self.assertRaises(ValueError):
            parse_yara_rules('rule B { strings: $a="x" condition: $a and unknown }')

    def test_default_rules_parse(self):
        self.assertEqual(len(default_yara_rules()), 3)


class IntegrityMonitoringTest(unittest.TestCase):
    def test_baseline_added_modified_removed(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.php").write_text("<?php echo 1;", encoding="utf-8")
            (root / "b.php").write_text("<?php echo 2;", encoding="utf-8")
            baseline = create_baseline(scan_directory(root), root)
            (root / "a.php").write_text("<?php echo 99;", encoding="utf-8")
            (root / "b.php").unlink()
            (root / "c.php").write_text("<?php echo 3;", encoding="utf-8")
            changes = compare_baseline(scan_directory(root), baseline)
            self.assertEqual(changes["added"], ["c.php"])
            self.assertEqual(changes["modified"], ["a.php"])
            self.assertEqual(changes["removed"], ["b.php"])

    def test_gui_integrity_buttons_exist(self):
        try:
            from PySide6.QtWidgets import QApplication
            from shellhunt_gui import ShellHuntWindow
        except ImportError as exc:
            self.skipTest(f"GUI dependency unavailable: {exc}")
        app = QApplication.instance() or QApplication([])
        window = ShellHuntWindow()
        self.assertIn("Baseline", window.baseline_save_button.text())
        self.assertIn("Integrity", window.baseline_compare_button.text())
        self.assertIsNone(window.integrity_changes)
        window.close()


if __name__ == "__main__":
    unittest.main()
