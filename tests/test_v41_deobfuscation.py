"""v4.1 tests: deobfuscation engine + entropy analysis.

All samples are synthetic detection fixtures (inert strings); nothing
here is executed by the scanner or the tests.
"""

import base64
import codecs
import random
import string
import unittest

from shellhunt.deobfuscate import (
    decode_layers,
    extract_candidates,
    high_entropy_segments,
    shannon_entropy,
)
from shellhunt.scanner import analyze_content, calculate_score


def categories(source: str) -> set[str]:
    return {finding.category for finding in analyze_content(source)}


class DeobfuscationTests(unittest.TestCase):
    def test_base64_eval_payload_decoded(self):
        payload = base64.b64encode(b"system($_GET['cmd']);").decode()
        source = f"<?php eval(base64_decode('{payload}')); ?>"
        findings = analyze_content(source)
        decoded = [f for f in findings if f.category == "decoded_payload"]
        self.assertTrue(decoded)
        self.assertIn("base64", decoded[0].description)
        self.assertIn("chain:", decoded[0].evidence)
        self.assertGreaterEqual(calculate_score(findings), 60)

    def test_layered_base64_rot13_chain(self):
        inner = codecs.encode("system($_GET['x']);", "rot_13")
        payload = base64.b64encode(inner.encode()).decode()
        source = f"<?php eval(str_rot13(base64_decode('{payload}'))); ?>"
        descriptions = [f.description for f in analyze_content(source)]
        self.assertTrue(
            any("base64 -> rot13" in d for d in descriptions), descriptions
        )

    def test_hex_payload_decoded(self):
        payload = b"eval($_POST['c']);".hex()
        source = f"<?php eval(hex2bin('{payload}')); ?>"
        self.assertIn("decoded_payload", categories(source))

    def test_chr_chain_decoded(self):
        chain = ".".join(f"chr({ord(c)})" for c in "system($_GET['c'])")
        source = f"<?php {chain}; ?>"
        self.assertIn("decoded_payload", categories(source))
        self.assertIn("obfuscation", categories(source))

    def test_from_char_code_decoded(self):
        numbers = ",".join(str(ord(c)) for c in "eval(req.query.cmd)")
        source = f"eval(String.fromCharCode({numbers}))"
        self.assertIn("decoded_payload", categories(source))

    def test_powershell_encoded_command_utf16(self):
        payload = base64.b64encode(
            "Invoke-Expression $env:COMSPEC".encode("utf-16-le")
        ).decode()
        source = f"powershell -EncodedCommand {payload}"
        self.assertIn("decoded_payload", categories(source))

    def test_string_concat_reassembled(self):
        source = "<?php $x='sys'.'tem($_'.'GET[1])'; eval($x); ?>"
        self.assertIn("decoded_payload", categories(source))

    def test_eval_of_decoded_pattern_without_payload(self):
        source = "<?php eval(base64_decode($data)); ?>"
        self.assertIn("code_evaluation", categories(source))

    def test_benign_base64_not_flagged_as_payload(self):
        payload = base64.b64encode(
            b"hello world, this is a benign greeting for our users"
        ).decode()
        source = f"const greeting = '{payload}';"
        self.assertNotIn("decoded_payload", categories(source))

    def test_clean_code_stays_clean(self):
        source = (
            "<?php $title = 'Welcome to our store'; "
            "echo htmlspecialchars($title); ?>"
        )
        self.assertEqual(analyze_content(source), [])

    def test_data_uri_asset_not_flagged(self):
        payload = base64.b64encode(bytes(range(200))).decode()
        source = f"img{{background:url(data:image/png;base64,{payload})}}"
        found = categories(source)
        self.assertNotIn("encoded_blob", found)
        self.assertNotIn("high_entropy", found)

    def test_decode_layers_depth_capped(self):
        text = "system($_GET['x']);"
        for _ in range(6):
            text = base64.b64encode(text.encode()).decode()
        layers = decode_layers(f"<?php $x='{text}'; ?>")
        self.assertTrue(all(len(layer.chain) <= 3 for layer in layers))

    def test_extract_candidates_never_executes(self):
        # Decoding is data-only: a payload naming a file must not create it.
        payload = base64.b64encode(
            b"file_put_contents('pwned.txt','x');"
        ).decode()
        candidates = extract_candidates(f"<?php $x='{payload}'; ?>")
        self.assertTrue(any("file_put_contents" in c[1] for c in candidates))


class EntropyTests(unittest.TestCase):
    def test_shannon_entropy_values(self):
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertGreater(shannon_entropy("abcdefgh"), 2.9)

    def test_packed_segment_flagged_but_dampened_alone(self):
        rng = random.Random(7)
        alphabet = string.ascii_letters + string.digits + "!#$%&*+-.:;<=>?@^_|~"
        packed = "".join(rng.choice(alphabet) for _ in range(160))
        findings = analyze_content(f"var p = '{packed}';")
        self.assertIn("high_entropy", {f.category for f in findings})
        # Alone, entropy is a weak signal and must stay Low risk.
        self.assertLess(calculate_score(findings), 30)

    def test_entropy_plus_eval_scores_higher(self):
        rng = random.Random(11)
        alphabet = string.ascii_letters + string.digits + "!#$%&*+-.:;<=>?@^_|~"
        packed = "".join(rng.choice(alphabet) for _ in range(160))
        alone = calculate_score(analyze_content(f"var p = '{packed}';"))
        combined = calculate_score(
            analyze_content(f"var p = '{packed}'; eval(atob(p));")
        )
        self.assertGreater(combined, alone + 20)

    def test_minified_clean_js_not_flagged(self):
        source = (
            "function add(a,b){return a+b}console.log(add(1,2));"
            "var msg='welcome to our store, thanks for visiting today';"
        )
        self.assertNotIn("high_entropy", categories(source))
        self.assertEqual(high_entropy_segments(source), [])

    def test_hash_like_hex_not_entropy_flagged(self):
        digest = "a" * 64
        self.assertEqual(high_entropy_segments(f"const h='{digest}';"), [])


if __name__ == "__main__":
    unittest.main()
