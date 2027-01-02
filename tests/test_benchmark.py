"""Detection benchmark + gaps it found (2027-01-02).

The benchmark corpus is synthetic and inert; these tests lock in the
detection fixes it exposed and guard against the validated-upload
false positive coming back.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_benchmark():
    spec = importlib.util.spec_from_file_location(
        "benchmark", ROOT / "scripts" / "benchmark.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BenchmarkTests(unittest.TestCase):
    def test_benchmark_recall_and_no_false_positives_at_30(self):
        data = _load_benchmark().run_benchmark(runs=1)
        self.assertEqual(data["corpus"]["unscanned"], [])
        m30 = next(m for m in data["thresholds"] if m["threshold"] == 30)
        self.assertGreaterEqual(m30["recall"], 0.95)
        self.assertEqual(m30["fp"], 0)

    def test_public_page_and_results_exist(self):
        page = (ROOT / "docs" / "benchmark.html").read_text(encoding="utf-8")
        self.assertIn("Detection Benchmark", page)
        self.assertIn("Honest limitations", page)
        self.assertTrue((ROOT / "docs" / "benchmark-results.json").is_file())


class BenchmarkGapFixTests(unittest.TestCase):
    def _score(self, text, filename):
        from shellhunt.scanner import analyze_content, calculate_score
        return calculate_score(analyze_content(text, filename=filename))

    def test_aspx_process_start_request_detected(self):
        text = '<% System.Diagnostics.Process.Start("cmd.exe", "/c " + Request["c"]); %>'
        self.assertGreaterEqual(self._score(text, "x.aspx"), 30)

    def test_python_pickle_request_detected(self):
        text = "import pickle\nfrom flask import request\npickle.loads(request.data)\n"
        self.assertGreaterEqual(self._score(text, "x.py"), 30)

    def test_php_backticks_and_curl_eval_detected(self):
        self.assertGreaterEqual(
            self._score("<?php echo `{$_GET['cmd']}`; ?>", "x.php"), 30)
        self.assertGreaterEqual(
            self._score("<?php eval(curl_exec($c)); ?>", "x.php"), 30)

    def test_validated_upload_not_high(self):
        text = ("<?php $ext=pathinfo($_FILES['f']['name'],PATHINFO_EXTENSION); "
                "if(in_array($ext,['jpg','png'])){ "
                "move_uploaded_file($_FILES['f']['tmp_name'],"
                "'uploads/'.uniqid().'.'.$ext); } ?>")
        self.assertLess(self._score(text, "upload.php"), 30)


if __name__ == "__main__":
    unittest.main()
