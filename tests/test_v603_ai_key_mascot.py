"""v6.0.3: optional API key Settings, cute mascot, secure local storage."""
import json, tempfile, unittest
from pathlib import Path
from shellhunt.assistant import API_KEY_HOWTO, mask_api_key, test_api_key, answer
from shellhunt import preferences as prefs
ROOT=Path(__file__).resolve().parent.parent
class T(unittest.TestCase):
    def test_howto_benefit_never_required(self):
        for lang in ("en","ur"):
            t=API_KEY_HOWTO[lang].lower()
            self.assertIn("openrouter",t); self.assertIn("test",t)
        self.assertIn("never required",API_KEY_HOWTO["en"])
        self.assertIn("lazmi kabhi nahi",API_KEY_HOWTO["ur"])
    def test_mask_never_reveals(self):
        self.assertEqual(mask_api_key("sk-secret-1234"),"••••1234")
        self.assertNotIn("secret",mask_api_key("sk-secret-1234"))
        self.assertEqual(mask_api_key(""),"")
    def test_test_key_empty_and_bad_fallback(self):
        self.assertFalse(test_api_key("")["ok"])
        def boom(*a,**k): raise OSError("offline")
        r=test_api_key("sk-x",opener=boom); self.assertFalse(r["ok"])
        self.assertNotIn("sk-x",r["message"])
    def test_test_key_ok(self):
        class R:
            def __enter__(self): return self
            def __exit__(self,*a): pass
            def read(self): return b'{"data":{}}'
        self.assertTrue(test_api_key("sk-x",opener=lambda *a,**k:R())["ok"])
    def test_key_saved_local_settings(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"settings.json"; s=dict(prefs.DEFAULTS); s["ai_api_key"]="sk-local"
            prefs.save_settings(s,p)
            self.assertEqual(prefs.load_settings(p)["ai_api_key"],"sk-local")
    def test_mascot_and_settings_ui_in_gui(self):
        gui=(ROOT/"shellhunt_gui.py").read_text(encoding="utf-8")
        for s in ("draw_ai_mascot","make_ai_mascot_pixmap","ai_key_input",
                  "_save_ai_key","_test_ai_key","_remove_ai_key",
                  "Get free key","EchoMode.Password"):
            self.assertIn(s,gui)
        self.assertIn("draw_ai_mascot",(ROOT/"scripts/make_icon.py").read_text())
    def test_answer_without_key_still_complete(self):
        r=answer("What should I fix first?",[],language="en")
        self.assertEqual(r["source"],"built-in"); self.assertTrue(r["text"])
if __name__=="__main__": unittest.main()
