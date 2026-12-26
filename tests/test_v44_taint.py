import unittest

from shellhunt.scanner import analyze_content, calculate_score
from shellhunt.taint import analyze_taint


def taint(code, name):
    return [f for f in analyze_content(code, filename=name)
            if f.category == "taint_flow"]


class TaintAnalysisTest(unittest.TestCase):
    def test_php_get_to_system_chain(self):
        flows = taint("<?php $c=$_GET['c']; $x=$c; system($x);", "a.php")
        self.assertEqual(len(flows), 1)
        self.assertIn("$_GET -> $c -> $x -> shell command", flows[0].evidence)
        self.assertTrue(flows[0].why and flows[0].fix)

    def test_python_ast_request_to_os_system(self):
        code = ("import os\nfrom flask import request\n"
                "cmd = request.args.get('c')\nos.system(cmd)\n")
        flows = analyze_taint(code, "b.py")
        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0].language, "Python")
        self.assertIn("request.args -> cmd -> os.system", flows[0].evidence)

    def test_js_req_query_to_eval(self):
        flows = taint("const q = req.query.q; eval(q);", "c.js")
        self.assertEqual(len(flows), 1)
        self.assertIn("eval", flows[0].evidence)

    def test_asp_jsp_powershell(self):
        self.assertTrue(taint('<% Dim c : c = Request.Form("c") : Execute(c) %>', "d.aspx"))
        self.assertTrue(taint('<% String c = request.getParameter("c"); '
                              'Runtime.getRuntime().exec(c); %>', "e.jsp"))
        self.assertTrue(taint("$c = $env:CMD; Invoke-Expression $c", "f.ps1"))

    def test_upload_and_include_sinks(self):
        self.assertTrue(taint(
            "<?php $p=$_FILES['f']['name']; "
            "move_uploaded_file($_FILES['f']['tmp_name'], $p);", "g.php"))
        self.assertTrue(taint("<?php $a=$_COOKIE['x']; include $a;", "h.php"))

    def test_sanitized_input_is_clean(self):
        self.assertFalse(taint("<?php $id=intval($_GET['id']); system('id '.$id);", "i.php"))
        self.assertFalse(analyze_taint("x = int(input())\nprint(x)\n", "j.py"))
        self.assertFalse(taint("const n = parseInt(req.query.n); eval('1+'+n);", "k.js"))

    def test_reassignment_clears_taint(self):
        self.assertFalse(taint("<?php $c=$_GET['c']; $c='safe'; system($c);", "l.php"))

    def test_clean_code_no_flow_and_score(self):
        code = "<?php echo 'hello'; $name='world'; echo $name;"
        findings = analyze_content(code, filename="clean.php")
        self.assertFalse([f for f in findings if f.category == "taint_flow"])
        shell = analyze_content("<?php system($_GET['c']);", filename="s.php")
        self.assertGreaterEqual(calculate_score(shell), 60)


if __name__ == "__main__":
    unittest.main()
