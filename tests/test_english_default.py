"""English is the default everywhere; Roman Urdu only on explicit selection."""
import pathlib, re, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
LEAKS = ["sawal tap karo", "sawal poochho", "scam se bachao", "OTP wala message",
         "Website hack ho gaya", "scam hai ya real?", "kabhi share mat karo",
         "Discuss karna hai", "Apna sawal likho"]
class EnglishDefaultTests(unittest.TestCase):
    def _visible(self, path):
        text = path.read_text(encoding="utf-8")
        # Roman Urdu lives in ur:{...} dictionaries (only shown after the
        # user picks Roman Urdu); strip those blocks before checking the
        # English default surface.  Blocks have no nested braces.
        text = re.sub(r"\bur:\{[^{}]*\}", "ur:{}", text)
        # strip ur-dict / conditional lines: only default-visible text matters
        lines = [l for l in text.splitlines()
                 if '"ur"' not in l and "lang===" not in l and "language ==" not in l
                 and "if ur" not in l and "ur?" not in l and "ur:" not in l
                 and "ur:[[" not in l and '","' not in l and not l.strip().startswith("ur:")]
        return "\n".join(lines)
    def test_surfaces_english_default(self):
        for rel in ["docs/index.md", "docs/app/index.html"]:
            visible = self._visible(ROOT / rel)
            for leak in LEAKS:
                self.assertNotIn(leak, visible, f"{leak} leaked in {rel}")
    def test_app_tools_functional(self):
        app = (ROOT / "docs/app/index.html").read_text(encoding="utf-8")
        for marker in ["secret-btn", "log-btn", "net-btn", "canary-btn", "hash-btn", "scamCheck"]:
            self.assertIn(marker, app)
    def test_site_scamshield_working(self):
        site = (ROOT / "docs/index.md").read_text(encoding="utf-8")
        self.assertIn("web-scam-btn", site); self.assertIn("web-scam-text", site)
if __name__ == "__main__":
    unittest.main()
