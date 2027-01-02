"""AST + taint analysis for ShellHunt-Pro (v4.4).

Tracks user-controlled input (request parameters, cookies, headers,
uploaded files, environment/argv) through assignments into dangerous
sinks (eval/exec, shell commands, dynamic include, file write/upload).

Python files are parsed with the real ``ast`` module.  PHP, JavaScript,
ASP/JSP and PowerShell use a lightweight structural statement parser
(assignments, concatenation and call arguments) so no native parser
dependency is needed and the Windows installer stays self-contained.

Scanned code is only ever parsed as data — never executed.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field


@dataclass
class TaintFlow:
    source: str
    sink: str
    line: int
    path: list[str] = field(default_factory=list)
    language: str = ""

    @property
    def evidence(self) -> str:
        chain = " -> ".join(self.path) if self.path else self.source
        return f"{chain} -> {self.sink} (line {self.line})"


# ---------------------------------------------------------------- Python AST

_PY_SOURCES = (
    "request.args", "request.form", "request.values", "request.json",
    "request.files", "request.cookies", "request.headers", "request.data",
    "input(", "os.environ", "os.getenv", "sys.argv",
)
_PY_SINKS = {
    "eval": "eval", "exec": "exec", "compile": "compile",
    "__import__": "dynamic import",
    "os.system": "os.system", "os.popen": "os.popen",
    "subprocess.Popen": "subprocess.Popen", "subprocess.call": "subprocess.call",
    "subprocess.run": "subprocess.run", "subprocess.check_output": "subprocess.check_output",
    "open": "file open/write",
    "pickle.loads": "pickle deserialization", "pickle.load": "pickle deserialization",
    "marshal.loads": "marshal deserialization", "yaml.load": "yaml deserialization",
}
_PY_SANITIZERS = {"int", "float", "bool", "shlex.quote", "html.escape",
                  "urllib.parse.quote", "len", "hashlib.sha256"}


def _py_dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _py_expr_taint(node: ast.AST, tainted: dict[str, str]) -> str | None:
    """Return the taint source reaching *node*, or None."""
    if isinstance(node, ast.Call):
        if _py_dotted(node.func) in _PY_SANITIZERS:
            return None
    src = ast.unparse(node) if hasattr(ast, "unparse") else ""
    for marker in _PY_SOURCES:
        if marker in src:
            return marker.rstrip("(")
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in tainted:
            return tainted[child.id]
    return None


def _analyze_python(text: str) -> list[TaintFlow]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    flows: list[TaintFlow] = []
    tainted: dict[str, str] = {}
    chains: dict[str, list[str]] = {}

    def record_sink(call: ast.Call) -> None:
        name = _py_dotted(call.func)
        sink = _PY_SINKS.get(name)
        if not sink:
            return
        for arg in list(call.args) + [kw.value for kw in call.keywords]:
            source = _py_expr_taint(arg, tainted)
            if source:
                path = [source]
                for child in ast.walk(arg):
                    if isinstance(child, ast.Name) and child.id in chains:
                        path = chains[child.id]
                        break
                flows.append(TaintFlow(source, sink, call.lineno, path, "Python"))
                return

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            source = _py_expr_taint(node.value, tainted)
            for target in node.targets:
                for child in ast.walk(target):
                    if isinstance(child, ast.Name):
                        if source:
                            tainted[child.id] = source
                            base = [source]
                            for sub in ast.walk(node.value):
                                if isinstance(sub, ast.Name) and sub.id in chains:
                                    base = chains[sub.id]
                                    break
                            chains[child.id] = base + [child.id]
                        else:
                            tainted.pop(child.id, None)
                            chains.pop(child.id, None)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            source = _py_expr_taint(node.value, tainted)
            if isinstance(node.target, ast.Name):
                if source:
                    tainted[node.target.id] = source
                    chains[node.target.id] = [source, node.target.id]
                else:
                    tainted.pop(node.target.id, None)
        elif isinstance(node, ast.Call):
            record_sink(node)
    return flows


# ------------------------------------------------- structural statement parser

_LANG_SOURCES = {
    "PHP": [r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|ENV)\b",
            r"\$_SERVER\s*\[\s*['\"]HTTP_[A-Z_]*['\"]?\s*\]?",
            r"\$_SERVER\s*\[\s*['\"](?:REQUEST_URI|QUERY_STRING|PHP_SELF)['\"]",
            r"\b(?:getallheaders|apache_request_headers)\s*\(",
            r"\bgetenv\s*\(",
            r"file_get_contents\s*\(\s*['\"]php://input"],
    "JavaScript": [r"\breq(?:uest)?\s*\.\s*(?:query|body|params|headers|cookies)\b",
                   r"\bprocess\s*\.\s*env\b", r"\bprocess\s*\.\s*argv\b"],
    "ASP": [r"\bRequest\s*\.\s*(?:Form|QueryString|Cookies|Files|ServerVariables)\b",
            r"\bRequest\s*\("],
    "JSP": [r"\brequest\s*\.\s*(?:getParameter|getHeader|getCookies|getInputStream)\s*\("],
    "PowerShell": [r"\$env:", r"\$args\b", r"\bRead-Host\b"],
}
_LANG_SINKS = {
    "PHP": [(r"\beval\s*\(", "eval"),
            (r"\bassert\s*\(", "assert (string eval)"),
            (r"\bcreate_function\s*\(", "create_function"),
            (r"\bpreg_replace\s*\(\s*['\"][^'\"]*/[a-zA-Z]*e[a-zA-Z]*['\"]",
             "preg_replace /e (code execution)"),
            (r"\b(?:system|exec|shell_exec|passthru|proc_open|popen)\s*\(", "shell command"),
            (r"\b(?:include|include_once|require|require_once)\b", "dynamic include"),
            (r"\b(?:file_put_contents|move_uploaded_file|fwrite)\s*\(", "file write/upload"),
            (r"\$\w+\s*\(", "variable function call")],
    "JavaScript": [(r"\beval\s*\(", "eval"), (r"\bnew\s+Function\s*\(", "Function constructor"),
                   (r"\b(?:exec|execSync|spawn|spawnSync|execFile)\s*\(", "child_process"),
                   (r"\bfs\s*\.\s*(?:writeFile|writeFileSync|createWriteStream)\s*\(", "file write"),
                   (r"\brequire\s*\(", "dynamic require")],
    "ASP": [(r"\bExecute(?:Global)?\s*\(", "Execute"),
            (r"\bServer\s*\.\s*Execute\s*\(", "Server.Execute"),
            (r"\bWScript\s*\.\s*Shell\b", "WScript.Shell"),
            (r"\bCreateTextFile\s*\(", "file write")],
    "JSP": [(r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(", "Runtime.exec"),
            (r"\bProcessBuilder\s*\(", "ProcessBuilder"),
            (r"\bScriptEngine\b[^;]*\.eval\s*\(", "ScriptEngine.eval"),
            (r"\bFileOutputStream\s*\(", "file write")],
    "PowerShell": [(r"\bInvoke-Expression\b|\bIEX\b", "Invoke-Expression"),
                   (r"\bStart-Process\b", "Start-Process"),
                   (r"\b(?:Out-File|Set-Content|Add-Content)\b", "file write")],
}
_SANITIZERS = re.compile(
    r"\b(?:intval|floatval|htmlspecialchars|htmlentities|escapeshellarg|"
    r"escapeshellcmd|addslashes|mysql_real_escape_string|parseInt|parseFloat|"
    r"encodeURIComponent|Number|Boolean)\s*\(", re.I)
_ASSIGN = re.compile(
    r"(?:^|[;{:\n])\s*(?:var|let|const|dim|my|string|int|object)?\s*(\$?[A-Za-z_]\w*)\s*(?:\.=|\+=|=(?!=))\s*([^;\n]+)",
    re.I)
_VAR = re.compile(r"\$?[A-Za-z_]\w*")


def _detect_language(text: str, filename: str = "") -> str:
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    by_ext = {"php": "PHP", "phtml": "PHP", "js": "JavaScript", "mjs": "JavaScript",
              "cjs": "JavaScript", "asp": "ASP", "aspx": "ASP", "jsp": "JSP",
              "jspx": "JSP", "ps1": "PowerShell", "psm1": "PowerShell", "py": "Python"}
    if ext in by_ext:
        return by_ext[ext]
    if "$_GET" in text or "<?php" in text:
        return "PHP"
    if "Request." in text:
        return "ASP"
    if "getParameter" in text:
        return "JSP"
    if "Invoke-Expression" in text or "$env:" in text:
        return "PowerShell"
    if "req." in text or "require(" in text:
        return "JavaScript"
    return ""


_UPLOAD_VALIDATION = re.compile(
    r"\bin_array\s*\([^)]*(?:pathinfo|PATHINFO_EXTENSION|extension)"
    r"|\b(?:mime_content_type|getimagesize|finfo_file|wp_check_filetype)\s*\("
    r"|\bin_array\s*\(\s*\$\w+\s*,\s*\[\s*['\"]"
    r"|PATHINFO_EXTENSION[\s\S]{0,400}?\bin_array\s*\(\s*\$\w+\s*,\s*\$\w+",
    re.I)


def _analyze_structural(text: str, language: str) -> list[TaintFlow]:
    sources = [re.compile(p, re.I) for p in _LANG_SOURCES.get(language, [])]
    sinks = [(re.compile(p, re.I), name) for p, name in _LANG_SINKS.get(language, [])]
    if not sources or not sinks:
        return []
    flows: list[TaintFlow] = []
    tainted: dict[str, str] = {}
    chains: dict[str, list[str]] = {}

    def expr_source(expr: str) -> str | None:
        if _SANITIZERS.search(expr):
            return None
        for pattern in sources:
            match = pattern.search(expr)
            if match:
                return " ".join(match.group(0).split())
        for var in _VAR.findall(expr):
            if var in tainted:
                return tainted[var]
        return None

    # Statement stream in source order, with line numbers.
    offset = 0
    for chunk in re.split(r"(?<=[;\n])", text):
        start = offset
        offset += len(chunk)
        statement = re.sub(r"<\?(?:php|=)?|<%[@=#]?", ";", chunk).strip()
        if not statement:
            continue
        line = text.count("\n", 0, start) + 1
        assign = _ASSIGN.search(";" + statement)
        if assign:
            var, expr = assign.group(1), assign.group(2)
            source = expr_source(expr)
            if source:
                base = [source]
                for other in _VAR.findall(expr):
                    if other in chains and other != var:
                        base = chains[other]
                        break
                tainted[var] = source
                chains[var] = base + [var]
            elif "=" in statement and ".=" not in statement and "+=" not in statement:
                tainted.pop(var, None)
                chains.pop(var, None)
        for pattern, sink_name in sinks:
            match = pattern.search(statement)
            if not match:
                continue
            if sink_name == "file write/upload" and _UPLOAD_VALIDATION.search(text):
                continue  # extension/MIME allow-list validated upload
            args = statement[match.end():]
            source = expr_source(args)
            if not source:
                continue
            path = [source]
            for var in _VAR.findall(args):
                if var in chains:
                    path = chains[var]
                    break
            flows.append(TaintFlow(source, sink_name, line, path, language))
            break
    return flows


def analyze_taint(text: str, filename: str = "") -> list[TaintFlow]:
    """Return source->sink taint flows found in *text* (data only)."""
    language = _detect_language(text, filename)
    if language == "Python":
        return _analyze_python(text)
    if language:
        return _analyze_structural(text, language)
    return []
