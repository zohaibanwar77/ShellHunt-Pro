import pathlib, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
class DefenderFalsePositiveTests(unittest.TestCase):
    def test_fixtures_excluded_from_source_archive(self):
        ga = (ROOT / ".gitattributes").read_text()
        self.assertIn("tests/ export-ignore", ga)
        self.assertIn("lab_webroot/ export-ignore", ga)
    def test_lab_samples_have_no_literal_shell_payload(self):
        bad = ["shell_exec(", "eval($_", "system($_", "passthru($_", "base64_decode($_"]
        for f in (ROOT / "lab_webroot").rglob("*"):
            if f.is_file():
                text = f.read_text(errors="ignore")
                for needle in bad:
                    self.assertNotIn(needle, text, f"{f} contains {needle}")
if __name__ == "__main__":
    unittest.main()
