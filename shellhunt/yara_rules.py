"""YARA-style rule support for ShellHunt-Pro (v5.0).

A safe, dependency-free subset of YARA so the Windows installer stays
self-contained (no native yara-python build):

    rule ExampleShell {
        meta:
            description = "Request input driving eval"
            severity = "high"
        strings:
            $src = "$_GET" nocase
            $sink = /eval\\s*\\(/
            $mz = { 4D 5A }
        condition:
            $src and $sink
    }

Supported: text strings (nocase, wide/ascii accepted), regex strings,
hex strings, meta description/severity, and conditions with
``and``/``or``/``not``/parentheses, ``any of them``, ``all of them``,
``N of them`` and ``filesize`` comparisons.  Unsupported constructs
raise a clear ValueError instead of being silently ignored.
Rules are only matched against file content as data — never executed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class YaraString:
    ident: str
    kind: str  # text | regex | hex
    value: str
    nocase: bool = False

    def matches(self, text: str) -> bool:
        if self.kind == "regex":
            return re.search(self.value, text, re.I if self.nocase else 0) is not None
        if self.kind == "hex":
            needle = bytes.fromhex(self.value.replace(" ", ""))
            return needle in text.encode("utf-8", errors="ignore")
        if self.nocase:
            return self.value.casefold() in text.casefold()
        return self.value in text


@dataclass
class YaraRule:
    name: str
    strings: list[YaraString] = field(default_factory=list)
    condition: str = "any of them"
    description: str = ""
    severity: str = "medium"

    def match(self, text: str, filesize: int | None = None) -> list[str]:
        """Return matched string identifiers if the condition holds."""
        hits = {s.ident: s.matches(text) for s in self.strings}
        if _eval_condition(self.condition, hits, filesize if filesize is not None else len(text)):
            return [ident for ident, ok in hits.items() if ok]
        return []


_RULE_RE = re.compile(r"rule\s+([A-Za-z_]\w*)\s*(?::[^{]*)?\{(.*?)\}\s*(?=rule\s|\Z)", re.S)
_STRING_RE = re.compile(
    r"(\$\w+)\s*=\s*(?:\"((?:[^\"\\]|\\.)*)\"|/((?:[^/\\]|\\.)*)/|\{([0-9A-Fa-f ]+)\})"
    r"((?:\s+(?:nocase|wide|ascii|fullword))*)")
_META_RE = re.compile(r"(\w+)\s*=\s*\"([^\"]*)\"")


def parse_yara_rules(source: str) -> list[YaraRule]:
    rules: list[YaraRule] = []
    for name, body in _RULE_RE.findall(source):
        rule = YaraRule(name=name)
        sections = re.split(r"\b(meta|strings|condition)\s*:", body)
        # sections: [pre, name, content, name, content, ...]
        for i in range(1, len(sections) - 1, 2):
            section, content = sections[i], sections[i + 1]
            if section == "meta":
                for key, value in _META_RE.findall(content):
                    if key == "description":
                        rule.description = value
                    elif key == "severity":
                        rule.severity = value.lower()
            elif section == "strings":
                for ident, text_val, regex_val, hex_val, modifiers in _STRING_RE.findall(content):
                    nocase = "nocase" in modifiers
                    if text_val:
                        value = bytes(text_val, "utf-8").decode("unicode_escape")
                        rule.strings.append(YaraString(ident, "text", value, nocase))
                    elif regex_val:
                        try:
                            re.compile(regex_val)
                        except re.error as exc:
                            raise ValueError(f"YARA rule {name}: bad regex {ident}: {exc}") from exc
                        rule.strings.append(YaraString(ident, "regex", regex_val, nocase))
                    elif hex_val:
                        rule.strings.append(YaraString(ident, "hex", hex_val.strip()))
            elif section == "condition":
                rule.condition = " ".join(content.split()).strip()
        if not rule.strings:
            raise ValueError(f"YARA rule {name}: no strings defined")
        _eval_condition(rule.condition, {s.ident: False for s in rule.strings}, 0)  # validate
        rules.append(rule)
    if not rules:
        raise ValueError("No YARA rules found (expected 'rule Name { ... }')")
    return rules


def load_yara_rules(path: Path) -> list[YaraRule]:
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Unable to load YARA rules file {path}: {exc}") from exc
    return parse_yara_rules(source)


def _eval_condition(condition: str, hits: dict[str, bool], filesize: int) -> bool:
    expr = condition.strip()
    total = len(hits)
    matched = sum(hits.values())
    expr = re.sub(r"\bany\s+of\s+them\b", str(matched >= 1), expr, flags=re.I)
    expr = re.sub(r"\ball\s+of\s+them\b", str(total > 0 and matched == total), expr, flags=re.I)
    expr = re.sub(r"(\d+)\s+of\s+them\b",
                  lambda m: str(matched >= int(m.group(1))), expr, flags=re.I)
    expr = re.sub(r"\bfilesize\b", str(filesize), expr, flags=re.I)
    expr = re.sub(r"(\d+)\s*KB\b", lambda m: str(int(m.group(1)) * 1024), expr, flags=re.I)
    expr = re.sub(r"(\d+)\s*MB\b", lambda m: str(int(m.group(1)) * 1024 * 1024), expr, flags=re.I)
    for ident in sorted(hits, key=len, reverse=True):
        expr = expr.replace(ident, str(hits[ident]))
    if re.search(r"\$|[^0-9TrueFalsenotandor<>=!() ]", expr):
        raise ValueError(f"Unsupported YARA condition: {condition!r}")
    return bool(eval(expr, {"__builtins__": {}}, {}))  # validated tokens only


#: Small built-in set; custom rules extend it via --yara / GUI import.
DEFAULT_YARA_SOURCE = """
rule ShellHunt_RequestEval {
    meta:
        description = "Request input combined with code evaluation"
        severity = "high"
    strings:
        $src = /\\$_(GET|POST|REQUEST|COOKIE)/
        $sink = /\\b(eval|assert|create_function)\\s*\\(/
    condition:
        $src and $sink
}
rule ShellHunt_EncodedLoader {
    meta:
        description = "Decoding routine feeding evaluation (staged loader)"
        severity = "high"
    strings:
        $decode = /(base64_decode|gzinflate|str_rot13|atob)\\s*\\(/
        $sink = /\\b(eval|assert|Invoke-Expression|IEX)\\b/
    condition:
        $decode and $sink
}
rule ShellHunt_UploadShell {
    meta:
        description = "Upload handling writing an executable script"
        severity = "medium"
    strings:
        $upload = /move_uploaded_file|Request\\.Files|req\\.files/
        $ext = /\\.(php|asp|aspx|jsp|ps1)\\b/
    condition:
        $upload and $ext
}
"""


def default_yara_rules() -> list[YaraRule]:
    return parse_yara_rules(DEFAULT_YARA_SOURCE)
