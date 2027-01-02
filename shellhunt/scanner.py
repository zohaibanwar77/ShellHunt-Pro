"""Core static-analysis scanner for ShellHunt.

Scanned files are read as data only: they are never executed, imported,
edited, deleted, or quarantined.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable

from shellhunt.deobfuscate import decode_layers, high_entropy_segments
from shellhunt.taint import analyze_taint
from shellhunt.yara_rules import YaraRule, default_yara_rules
from shellhunt.signatures import load_signature_db, match_signatures

DEFAULT_EXTENSIONS = {
    ".php", ".phtml", ".php3", ".php4", ".php5", ".asp", ".aspx",
    ".ashx", ".asmx", ".axd", ".jsp", ".jspx", ".jspa", ".jsw", ".jsv",
    ".jspf", ".js", ".mjs", ".cjs", ".py", ".pyw", ".pl", ".cgi",
    ".sh", ".ps1", ".psm1", ".cfm", ".rb", ".erb", ".rake", ".gemspec",
    ".go", ".shtml", ".config", ".jsx", ".tsx", ".html", ".htm",
}
# Server config files whose name matters more than their suffix.
SPECIAL_FILENAMES = {".htaccess", "web.config"}
DEFAULT_WATCH_DIRS = {"uploads", "upload", "tmp", "temp", "cache", "backup"}
DEFAULT_WEIGHTS = {
    "command_execution": 25,
    "code_evaluation": 20,
    "file_writing": 12,
    "encoded_blob": 18,
    "obfuscation": 18,
    "payload_decoding": 15,
    "remote_fetch": 12,
    "request_input": 10,
    "dynamic_include": 18,
    "hidden_name": 8,
    "unusual_location": 8,
    "recently_modified": 5,
    "double_extension": 15,
    "htaccess_tampering": 20,
    "config_tampering": 15,
    "decoded_payload": 22,
    "high_entropy": 10,
    "taint_flow": 35,
    "yara_match": 30,
    "wordpress_tampering": 25,
    "signature_match": 40,
    "crypto_miner": 45,
    "card_skimmer": 45,
    "data_exfiltration": 35,
    "js_obfuscation": 20,
    "suspicious_redirect": 25,
    "js_injection": 15,
    "secret_leak": 40,
}
DEFAULT_PATTERNS = {
    "command_execution": [
        r"\b(?:shell_exec|passthru|proc_open)\s*\(",
        r"\b(?:exec|system|popen)\s*\(\s*\$",
        r"\$[A-Za-z_]\w*\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b",
        r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(",
        r"\bProcessBuilder\s*\(",
        r"\bWScript\s*\.\s*Shell\b",
        r"\bServer\s*\.\s*CreateObject\s*\(\s*[\"']WScript\.Shell",
        r"\bCreateObject\s*\(\s*[\"'](?:WScript\.Shell|Shell\.Application)",
        r"\bchild_process\b",
        r"\b(?:execSync|spawnSync|execFile)\s*\(",
        r"\bos\s*\.\s*(?:system|popen)\s*\(",
        r"\bsubprocess\s*\.\s*(?:Popen|call|run|check_output)\s*\(",
        r"\bpty\s*\.\s*spawn\s*\(",
        r"\bInvoke-Expression\b|\bIEX\s*\(",
        r"\bStart-Process\b[^\n]*-WindowStyle\s+Hidden",
        r"-EncodedCommand\b",
        r"\b(?:system|exec|spawn)\s*\(\s*(?:params|request|cookies)",
        r"`[^`]*#\{[^}]*\}`",
        r"\bIO\s*\.\s*popen\s*\(",
        r"\bOpen3\s*\.",
        r"\bexec\s*\.\s*Command(?:Context)?\s*\(",
        r"\bsyscall\s*\.\s*Exec\s*\(",
        r"\bProcess\s*\.\s*Start\s*\(",
        r"`[^`]*\$_(?:GET|POST|REQUEST|COOKIE)\b[^`]*`",
        r"\b(?:cmd|powershell)(?:\.exe)?\s+/c\b[^\n]*(?:Request|\$_)",
    ],
    "code_evaluation": [
        r"\beval\s*\(\s*\$",
        r"\bassert\s*\(\s*\$",
        r"\bcreate_function\s*\(",
        r"\bpreg_replace\s*\(\s*[\"'][^\"']*/e[\"']",
        r"\bScriptEngine\b[^\n]*\.\s*eval\s*\(",
        r"\bnew\s+Function\s*\(",
        r"\bvm\s*\.\s*runIn(?:New)?Context\s*\(",
        r"\bExecute(?:Global)?\s*\(\s*(?:Request|Session)",
        r"(?<![\w.])(?:eval|exec|compile)\s*\(\s*(?:request|input|data|code|payload)",
        r"\b__import__\s*\(\s*(?:request|input|data)",
        r"\[ScriptBlock\]\s*::\s*Create\s*\(",
        r"\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(",
        r"\bassert\s*\(\s*(?:base64_decode|str_rot13)\s*\(",
        r"(?<![\w.])(?:eval|exec)\s*\(\s*(?:base64\.b64decode|codecs\.decode|bytes\.fromhex)",
        r"\bnew\s+Function\s*\(\s*(?:atob|Buffer\.from)",
        r"\beval\s*\(\s*atob\s*\(",
        r"\bExecute(?:Global)?\s*\(\s*(?:Decode|Unescape|Chr)",
        r"\bInvoke-Expression\b[^\n]*(?:FromBase64String|DownloadString)",
        r"\bIEX\s*\([^)]*(?:FromBase64String|DownloadString)",
        r"\b(?:eval|instance_eval|class_eval|module_eval)\s*\(\s*(?:params|request)",
        r"\bMarshal\s*\.\s*load\s*\(",
        r"\bYAML\s*\.\s*(?:load|unsafe_load)\s*\(",
        r"\bplugin\s*\.\s*Open\s*\(",
        r"\b(?:pickle|marshal|dill|shelve)\s*\.\s*(?:loads?|Unpickler)\s*\(",
        r"\b(?:eval|assert)\s*\(\s*(?:curl_exec|file_get_contents)\s*\(",
        r"\bEval\s*\(\s*Request\b",
        r"\beval\s*\(\s*(?:decodeURIComponent\s*\()?\s*(?:location|document|window)\b",
        r"\bnew\s+Function\s*\(\s*(?:location|document|window|req)\b",
    ],
    "file_writing": [
        r"\b(?:file_put_contents|move_uploaded_file)\s*\(",
        r"\b(?:fwrite|fopen)\s*\(\s*\$",
        r"\bFileOutputStream\s*\(",
        r"\bFiles\s*\.\s*write\s*\(",
        r"\bScripting\.FileSystemObject\b",
        r"\bCreateTextFile\s*\(",
        r"\bfs\s*\.\s*(?:writeFile|writeFileSync|createWriteStream)\s*\(",
        r"\bopen\s*\([^)]*,\s*[\"'][wa]b?[\"']\s*\)",
        r"\bshutil\s*\.\s*(?:copy|move)\s*\(",
        r"\b(?:Out-File|Set-Content|Add-Content)\b[^\n]*\.(?:php|asp|aspx|jsp|ps1)",
        r"\bFile\s*\.\s*(?:write|open)\s*\([^)]*params",
        r"\bos\s*\.\s*(?:WriteFile|Create)\s*\(",
        r"\bio\s*\.\s*Copy\s*\([^)]*Request",
    ],
    "payload_decoding": [
        r"\b(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(",
        r"\bConvert\s*\.\s*FromBase64String\s*\(",
        r"\bBase64\s*\.\s*getDecoder\s*\(",
        r"\batob\s*\(",
        r"\bBuffer\s*\.\s*from\s*\([^)]*[\"']base64[\"']",
        r"\bbase64\s*\.\s*b64decode\s*\(",
        r"\bcodecs\s*\.\s*decode\s*\([^)]*rot",
        r"\[Convert\]\s*::\s*FromBase64String\s*\(",
        r"\bBase64\s*\.\s*(?:decode64|strict_decode64)\s*\(",
        r"\bencoding/base64\b",
        r"\bbase64\s*\.\s*StdEncoding\s*\.\s*DecodeString\s*\(",
    ],
    "remote_fetch": [
        r"\b(?:curl_exec|curl_init|fsockopen|pfsockopen)\s*\(",
        r"\bfile_get_contents\s*\(\s*[\"']https?://",
        r"\b(?:MSXML2\.XMLHTTP|Server\.XMLHTTP|WinHttp\.WinHttpRequest)\b",
        r"\bHttpURLConnection\b",
        r"\bopenStream\s*\(\s*\)",
        r"\bfetch\s*\(\s*[\"']https?://",
        r"\baxios\s*\.\s*(?:get|post)\s*\(",
        r"\brequests\s*\.\s*(?:get|post)\s*\(\s*[\"']https?://",
        r"\burllib\s*\.\s*request\s*\.\s*urlopen\s*\(",
        r"\b(?:Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile)\b",
        r"\bNet\.WebClient\b",
        r"\bNet::HTTP\s*\.",
        r"\bURI\s*\.\s*open\s*\(",
        r"\bhttp\s*\.\s*(?:Get|Post)\s*\(",
        r"\bnet/http\b",
        r"\bdocument\s*\.\s*write(?:ln)?\s*\([^)]*<script[^>]*src\s*=\s*[\"']https?://",
    ],
    "request_input": [
        r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b",
        r"\bRequest\s*\.\s*(?:Form|QueryString|Cookies|Files)\b",
        r"\brequest\s*\.\s*getParameter\s*\(",
        r"\breq\s*\.\s*(?:query|body|params|headers)\b",
        r"\brequest\s*\.\s*(?:args|form|values|files|json)\b",
        r"\b\$_(?:SERVER)\s*\[\s*[\"']HTTP_",
        r"\bparams\s*\[",
        r"\brequest\s*\.\s*(?:params|cookies|headers)\b",
        r"\br\s*\.\s*(?:URL\.Query|FormValue|Header\.Get)\s*\(",
        r"\bhttp\.Request\b",
        r"\bRequest\s*(?:\(|\[)",
        r"\brequest\s*\.\s*(?:data|get_data|stream)\b",
        r"\blocation\s*\.\s*(?:hash|search)\b",
    ],
    "dynamic_include": [
        r"\b(?:include|include_once|require|require_once)\s*\(?\s*\$",
        r"\bServer\s*\.\s*Execute\s*\(",
        r"<!--\s*#include\s+file\s*=\s*[\"'][^\"']*\$",
        r"<jsp:include\s+page\s*=\s*[\"'][^\"']*\$",
        r"\brequire\s*\(\s*(?:req|request|input|data)",
        r"\bimportlib\s*\.\s*import_module\s*\(\s*(?:request|input|data)",
        r"\b(?:require|load)\s*\(?\s*params",
        r"\bERB\s*\.\s*new\s*\([^)]*params",
    ],
    "htaccess_tampering": [
        r"\bAddHandler\s+application/x-httpd-php\s+\.(?:jpg|png|gif|txt|html)",
        r"\bAddType\s+application/x-httpd-php\s+\.(?:jpg|png|gif|txt|html)",
        r"\bphp_value\s+auto_prepend_file\b",
        r"\bSetHandler\s+application/x-httpd-php\b",
    ],
    "js_injection": [
        r"\bdocument\s*\.\s*write(?:ln)?\s*\([^)]*<script",
        r"\bdocument\s*\.\s*write(?:ln)?\s*\([^)]*(?:location|document\.cookie)",
    ],
    "config_tampering": [
        r"<httpHandlers>[\s\S]{0,400}verb\s*=\s*[\"']\*[\"']",
        r"\btrust\s+level\s*=\s*[\"']Full[\"']",
        r"\bvalidateRequest\s*=\s*[\"']false[\"']",
        r"\benableViewStateMac\s*=\s*[\"']false[\"']",
    ],
}

#: Findings that describe file context rather than file content.  They may
#: raise the score of a file that already has a content indicator, but they
#: must never turn an otherwise clean file into a finding on their own.
CONTEXT_CATEGORIES = frozenset(
    {"hidden_name", "unusual_location", "recently_modified"}
)

#: Plain-language guidance per category: (why it matters, how to fix).
CATEGORY_GUIDANCE = {
    "command_execution": (
        "Code that runs operating-system commands is the core of most web "
        "shells; in a web-accessible file it can give an attacker control "
        "of the server.",
        "Remove the file if it is not part of your application. If the "
        "feature is legitimate, never pass user input to a shell and run "
        "the site with least-privilege permissions.",
    ),
    "code_evaluation": (
        "Evaluating code from a string lets an attacker run arbitrary code "
        "without uploading a new file.",
        "Replace dynamic evaluation with fixed, reviewed logic. Treat any "
        "eval of request data as a compromise indicator.",
    ),
    "file_writing": (
        "Writing files from web code is how shells and backdoors are "
        "planted or updated.",
        "Restrict write access to specific upload folders, block script "
        "execution there, and verify the file belongs to your app.",
    ),
    "encoded_blob": (
        "Long high-entropy encoded text often hides a payload from simple "
        "keyword scanners.",
        "Decode it offline in a safe environment and compare with your "
        "application source; remove unexplained blobs.",
    ),
    "obfuscation": (
        "Obfuscation hides intent from reviewers and scanners and is rare "
        "in legitimate hand-written code.",
        "Review the de-obfuscated logic; replace with readable code or "
        "remove the file.",
    ),
    "payload_decoding": (
        "Decoding routines paired with evaluation or execution are a "
        "classic staged-payload pattern.",
        "Trace what is decoded and where it runs; remove staged loaders "
        "that are not part of your application.",
    ),
    "remote_fetch": (
        "Fetching remote content can pull in a fresh payload or act as a "
        "command-and-control channel.",
        "Allow-list outbound destinations, disable URL fetching where not "
        "needed, and review the remote endpoint.",
    ),
    "request_input": (
        "Request-controlled input is the trigger attackers use to drive a "
        "shell; alone it is normal, combined with execution it is critical.",
        "Validate and allow-list all input; never let it reach shells, "
        "eval, includes, or file paths unsanitized.",
    ),
    "dynamic_include": (
        "Including a file chosen by a variable enables local/remote file "
        "inclusion attacks.",
        "Use a fixed allow-list mapping instead of variable file paths.",
    ),
    "double_extension": (
        "Names like shell.php.jpg or shell.jpg.php trick upload filters "
        "and misconfigured servers into executing the file.",
        "Rename or remove the file and enforce a strict extension "
        "allow-list on uploads.",
    ),
    "htaccess_tampering": (
        "These .htaccess rules make innocent-looking files (images, text) "
        "execute as PHP — a common persistence trick.",
        "Restore .htaccess from a known-good copy and audit who changed "
        "it; block PHP execution in upload folders.",
    ),
    "config_tampering": (
        "Weakened web.config settings disable built-in ASP.NET protections "
        "and can enable shell execution.",
        "Restore hardened settings (request validation on, view-state MAC "
        "on, least trust) and review the change history.",
    ),
    "decoded_payload": (
        "Hidden code was recovered by decoding obfuscated layers "
        "(Base64/hex/ROT13/char-codes/concatenation) and it contains "
        "dangerous patterns. Legitimate code rarely hides executable "
        "logic this way.",
        "Treat as a compromise indicator: remove the file, rotate "
        "credentials, and audit how it was uploaded. Never execute the "
        "decoded content to 'test' it.",
    ),
    "high_entropy": (
        "A long segment with very high Shannon entropy looks packed or "
        "encrypted, which can hide a payload from keyword scanners. On "
        "its own it can also be a legitimate encoded asset.",
        "Compare against your application source and build artifacts; "
        "investigate segments you cannot account for, especially "
        "alongside obfuscation or evaluation patterns.",
    ),
    "taint_flow": (
        "User-controlled input flows directly into a dangerous operation "
        "(eval, shell command, dynamic include or file write) — this is "
        "the exact source-to-sink path a web shell uses.",
        "Never let request data reach eval/shell/include/file-write. "
        "Validate against a fixed allow-list, use parameterized APIs, "
        "and remove the file if it is not part of your application.",
    ),
    "yara_match": (
        "A YARA-style rule matched this file — the rule author marked "
        "this string combination as a shell/malware indicator.",
        "Review the matched strings in context; if the file is not part "
        "of your application, remove it and follow the Remediation Guide.",
    ),
    "wordpress_tampering": (
        "This WordPress core file does not match the official "
        "wordpress.org checksum for the installed version (or is a "
        "script upstream does not ship). Tampered core files are a "
        "classic backdoor hiding place.",
        "Replace the file with a fresh copy from wordpress.org, then "
        "audit how it changed, rotate all passwords/salts, and rescan.",
    ),
    "signature_match": ("This file matches a known web-shell signature/hash in the ShellHunt signature database.","Remove the file, rotate credentials, audit upload path, rescan."),
    "crypto_miner": ("Browser crypto-miner code steals visitor CPU and is usually injected.",
                     "Remove the script, audit plugins/themes, rotate credentials, rescan."),
    "card_skimmer": ("Magecart-style skimmer: payment data harvested and sent off-site.",
                     "Take checkout offline, preserve evidence, notify payment provider, remove and audit."),
    "data_exfiltration": ("User input/cookies are read and sent to an external host.",
                     "Remove the script, audit injection path, force password resets if needed."),
    "js_obfuscation": ("Heavily obfuscated JavaScript hides its real behaviour from review.",
                     "Decode offline and review; replace with readable code you control."),
    "suspicious_redirect": ("Script redirects visitors to an external site.",
                     "Remove if you did not add it; check .htaccess and theme files."),
    "js_injection": ("Script dynamically injects more scripts, bypassing source review.",
                     "Load scripts with normal tags from hosts you control, with SRI."),
    "secret_leak": (
        "A real API key, token, private key or password sits in this file. "
        "Anyone who reads it (repo leak, backup, web exposure) can use your "
        "account, spend your quota, or impersonate your service.",
        "Revoke/rotate the secret NOW at the provider, move it to an "
        "environment variable or secret manager, and purge it from git "
        "history. Never commit secrets again.",
    ),
    "hidden_name": (
        "Dot-files are easy to overlook during manual cleanup.",
        "Confirm the file is expected; hidden scripts in web roots should "
        "be removed.",
    ),
    "unusual_location": (
        "Scripts in upload/cache/temp folders are a strong shell indicator "
        "because those folders should hold data, not code.",
        "Disable script execution in upload/cache folders and remove "
        "unexplained scripts.",
    ),
    "recently_modified": (
        "A recent change can mark the moment of compromise — or a legit "
        "deploy.",
        "Correlate with your deployment log; investigate changes you did "
        "not make.",
    ),
}

#: Synergy bonuses when dangerous categories appear together in one file.
CORRELATION_BONUSES = {
    frozenset({"request_input", "command_execution"}): 20,
    frozenset({"request_input", "code_evaluation"}): 20,
    frozenset({"request_input", "dynamic_include"}): 15,
    frozenset({"payload_decoding", "code_evaluation"}): 15,
    frozenset({"encoded_blob", "code_evaluation"}): 15,
    frozenset({"encoded_blob", "command_execution"}): 15,
    frozenset({"remote_fetch", "file_writing"}): 12,
    frozenset({"remote_fetch", "code_evaluation"}): 15,
    frozenset({"double_extension", "command_execution"}): 10,
    frozenset({"htaccess_tampering", "unusual_location"}): 10,
    frozenset({"decoded_payload", "code_evaluation"}): 18,
    frozenset({"decoded_payload", "request_input"}): 12,
    frozenset({"decoded_payload", "obfuscation"}): 10,
    frozenset({"high_entropy", "obfuscation"}): 10,
    frozenset({"high_entropy", "code_evaluation"}): 12,
    frozenset({"high_entropy", "payload_decoding"}): 10,
    frozenset({"taint_flow", "request_input"}): 10,
    frozenset({"taint_flow", "command_execution"}): 10,
    frozenset({"taint_flow", "code_evaluation"}): 10,
}

BASE64_CANDIDATE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/=_-])"
)
CONCAT_PATTERN = re.compile(
    r"""(?:['"][^'"\n]{1,30}['"]\s*[.+]\s*){2,}['"][^'"\n]{1,30}['"]"""
)
CHARCODE_PATTERN = re.compile(
    r"(?:chr|char)\s*\(\s*\d{1,3}\s*\)"
    r"(?:\s*[.+]\s*(?:chr|char)\s*\(\s*\d{1,3}\s*\)){2,}",
    re.I,
)
JS_CHARCODE_PATTERN = re.compile(
    r"String\s*[.+]\s*fromCharCode\s*\([^)]{8,}\)", re.I
)
_SHA256_HEX = re.compile(r"[0-9a-fA-F]{64}")


@dataclass
class Finding:
    category: str
    description: str
    line: int | None = None
    evidence: str = ""
    why: str = ""
    fix: str = ""
    # Capped decoded-layer evidence (chain, sha256, preview) for
    # decoded_payload findings; empty for other categories.
    decoded_layers: list[dict] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.why or not self.fix:
            why, fix = CATEGORY_GUIDANCE.get(
                self.category,
                (
                    "Heuristic indicator that deserves manual review.",
                    "Review the file in context and remove it if it is "
                    "not part of your application.",
                ),
            )
            self.why = self.why or why
            self.fix = self.fix or fix


@dataclass
class FileResult:
    path: str
    size_bytes: int
    modified_utc: str
    sha256: str = ""
    score: int = 0
    risk: str = "Low"
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    # Allowlist state.  Defaults keep GUI-constructed and older callers
    # working unchanged; evidence and score are preserved when set.
    allowlisted: bool = False
    allowlist_entry: str = ""
    verdict: str = "Clean"
    cms_whitelist: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Allowlist:
    """Parsed allowlist entries: relative POSIX paths and SHA-256 hashes."""

    paths: frozenset[str] = frozenset()
    sha256_hashes: frozenset[str] = frozenset()

    def match(self, result: FileResult) -> str:
        """Return the entry that allowlists *result*, or ``""``."""
        if result.path in self.paths:
            return result.path
        if result.sha256 and result.sha256.lower() in self.sha256_hashes:
            return f"sha256:{result.sha256.lower()}"
        return ""

    @property
    def entries(self) -> list[str]:
        """All entries as written in an allowlist file, sorted."""
        return sorted(self.paths) + [
            f"sha256:{digest}" for digest in sorted(self.sha256_hashes)
        ]

    def with_entry(self, entry: str) -> "Allowlist":
        parsed = parse_allowlist_entry(entry)
        if parsed.startswith("sha256:"):
            return Allowlist(self.paths,
                             self.sha256_hashes | {parsed[7:]})
        return Allowlist(self.paths | {parsed}, self.sha256_hashes)

    def without_entry(self, entry: str) -> "Allowlist":
        parsed = parse_allowlist_entry(entry)
        if parsed.startswith("sha256:"):
            return Allowlist(self.paths,
                             self.sha256_hashes - {parsed[7:]})
        return Allowlist(self.paths - {parsed}, self.sha256_hashes)


def parse_allowlist_entry(entry: str) -> str:
    """Validate/normalize one allowlist entry; raise ValueError if bad."""
    entry = entry.strip()
    if entry.lower().startswith("sha256:"):
        digest = entry.split(":", 1)[1].strip().lower()
        if not _SHA256_HEX.fullmatch(digest):
            raise ValueError(
                "'sha256:' must be followed by 64 hex characters")
        return f"sha256:{digest}"
    normalized = entry.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    parts = normalized.split("/")
    if (not normalized or normalized.startswith("/")
            or re.match(r"^[A-Za-z]:", normalized)
            or ".." in parts or "" in parts):
        raise ValueError(
            f"Invalid allowlist entry {entry!r}: must be a path "
            "relative to the scan root or sha256:<hex>")
    return normalized


def save_allowlist(allowlist: Allowlist, path: Path) -> None:
    """Write *allowlist* to *path* in load_allowlist() format."""
    lines = ["# ShellHunt allowlist — one relative path or "
             "sha256:<hex> per line"]
    lines.extend(allowlist.entries)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def load_allowlist(path: Path) -> Allowlist:
    """Load an allowlist text file.

    Blank lines and ``#`` comments are ignored.  Each remaining line is
    either a path relative to the scan root (POSIX separators) or
    ``sha256:<64 hex characters>``.  Raises :class:`ValueError` for an
    unreadable file or an invalid entry.
    """
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Unable to load allowlist file {path}: {exc}") from exc

    paths: set[str] = set()
    hashes: set[str] = set()
    for number, raw_line in enumerate(lines, 1):
        entry = raw_line.strip()
        if not entry or entry.startswith("#"):
            continue
        try:
            parsed = parse_allowlist_entry(entry)
        except ValueError as exc:
            raise ValueError(
                f"Invalid allowlist entry on line {number}: {exc}"
            ) from exc
        if parsed.startswith("sha256:"):
            hashes.add(parsed[7:])
        else:
            paths.add(parsed)
    return Allowlist(paths=frozenset(paths), sha256_hashes=frozenset(hashes))


def apply_allowlist(results: list[FileResult], allowlist: Allowlist) -> int:
    """Mark allowlisted results in place; return how many matched.

    Findings, scores, and evidence are kept intact so reports can show
    exactly what was suppressed and why.
    """
    matched = 0
    for result in results:
        entry = allowlist.match(result)
        if entry:
            result.allowlisted = True
            result.allowlist_entry = entry
            matched += 1
    return matched


def load_rules(path: Path | None = None) -> dict:
    rules = {
        "extensions": sorted(DEFAULT_EXTENSIONS),
        "watch_directories": sorted(DEFAULT_WATCH_DIRS),
        "weights": dict(DEFAULT_WEIGHTS),
        "patterns": {k: list(v) for k, v in DEFAULT_PATTERNS.items()},
        "base64": {"min_length": 80, "entropy_threshold": 4.2},
    }
    if path is None:
        return rules
    try:
        custom = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Unable to load rules file {path}: {exc}") from exc
    if not isinstance(custom, dict):
        raise ValueError("Rules file must contain a JSON object")
    for key in ("extensions", "watch_directories", "weights", "patterns", "base64"):
        if key in custom:
            rules[key] = custom[key]
    if not isinstance(rules["extensions"], list) or not all(
        isinstance(x, str) and x.startswith(".") for x in rules["extensions"]
    ):
        raise ValueError(
            "rules.extensions must be a list of extensions beginning with '.'"
        )
    if not isinstance(rules["watch_directories"], list) or not all(
        isinstance(x, str) for x in rules["watch_directories"]
    ):
        raise ValueError("rules.watch_directories must be a list of directory names")
    if not isinstance(rules["weights"], dict) or any(
        not isinstance(v, int) or isinstance(v, bool) or v < 0
        for v in rules["weights"].values()
    ):
        raise ValueError(
            "rules.weights must map categories to non-negative integers"
        )
    if not isinstance(rules["patterns"], dict):
        raise ValueError(
            "rules.patterns must be an object mapping categories to regex lists"
        )
    for category, patterns in rules["patterns"].items():
        if (
            not isinstance(category, str)
            or not isinstance(patterns, list)
            or not all(isinstance(p, str) for p in patterns)
        ):
            raise ValueError(
                "Each rules.patterns entry must be a category with a list "
                "of regex strings"
            )
        try:
            for pattern in patterns:
                re.compile(pattern, re.I)
        except re.error as exc:
            raise ValueError(
                f"Invalid regex in category {category}: {exc}"
            ) from exc
    b64 = rules["base64"]
    if (
        not isinstance(b64, dict)
        or not isinstance(b64.get("min_length"), int)
        or isinstance(b64.get("min_length"), bool)
        or b64["min_length"] < 20
    ):
        raise ValueError("rules.base64.min_length must be an integer >= 20")
    if (
        not isinstance(b64.get("entropy_threshold"), (int, float))
        or isinstance(b64.get("entropy_threshold"), bool)
        or not 0 <= b64["entropy_threshold"] <= 8
    ):
        raise ValueError(
            "rules.base64.entropy_threshold must be between 0 and 8"
        )
    return rules


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def _line_number(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def _add_match(
    findings: list[Finding],
    category: str,
    description: str,
    text: str,
    match: re.Match,
) -> None:
    findings.append(
        Finding(
            category,
            description,
            _line_number(text, match.start()),
            " ".join(match.group(0).split())[:140],
        )
    )


#: Categories that make decoded content a payload finding.  Decoding is
#: only reported when the recovered text actually contains one of these,
#: so benign encoded data (images, tokens, hashes) stays clean.
DANGEROUS_DECODED_CATEGORIES = frozenset(
    {
        "command_execution",
        "code_evaluation",
        "request_input",
        "dynamic_include",
        "file_writing",
        "remote_fetch",
    }
)


def _dangerous_categories(text: str, rules: dict) -> set[str]:
    found: set[str] = set()
    for category in DANGEROUS_DECODED_CATEGORIES:
        for pattern in rules["patterns"].get(category, []):
            if re.search(pattern, text, re.I):
                found.add(category)
                break
    return found


def analyze_content(text: str, rules: dict | None = None, filename: str = "", yara_rules: list[YaraRule] | None = None) -> list[Finding]:
    rules = rules or load_rules()
    findings: list[Finding] = []
    for category, patterns in rules["patterns"].items():
        for pattern in patterns:
            for match in re.finditer(pattern, text, re.I):
                _add_match(
                    findings,
                    category,
                    f"Potential {category.replace('_', ' ')} API/pattern",
                    text,
                    match,
                )
    for match in BASE64_CANDIDATE.finditer(text):
        if ";base64," in text[max(0, match.start() - 40):match.start()]:
            continue  # data-URI asset, not a payload blob
        token = match.group(0)
        if len(token) < rules["base64"]["min_length"]:
            continue
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True)
        except (ValueError, base64.binascii.Error):
            continue
        entropy = shannon_entropy(token)
        if len(decoded) >= 20 and entropy >= rules["base64"]["entropy_threshold"]:
            _add_match(
                findings,
                "encoded_blob",
                f"Long Base64-like token (length={len(token)}, "
                f"entropy={entropy:.2f})",
                text,
                match,
            )
    for pattern, description in (
        (CONCAT_PATTERN, "Repeated string concatenation pattern"),
        (CHARCODE_PATTERN, "Character-code chain pattern"),
        (JS_CHARCODE_PATTERN, "String.fromCharCode construction pattern"),
    ):
        for match in pattern.finditer(text):
            _add_match(findings, "obfuscation", description, text, match)
    # Deobfuscation: decode layered payloads as data and scan the
    # recovered text with the same rules.  Decoded code is never run.
    reported: set[tuple[tuple[str, ...], str]] = set()
    decoded_reported = 0
    for layer in decode_layers(text):
        if decoded_reported >= 5:  # cap evidence volume per file
            break
        dangerous = _dangerous_categories(layer.text, rules)
        if not dangerous:
            continue
        key = (layer.chain, layer.text[:80])
        if key in reported:
            continue
        reported.add(key)
        decoded_reported += 1
        chain = " -> ".join(layer.chain)
        snippet = " ".join(layer.text.split())[:500]
        digest = hashlib.sha256(layer.text.encode("utf-8")).hexdigest()
        findings.append(
            Finding(
                "decoded_payload",
                f"Decoded payload ({chain}) contains "
                + ", ".join(sorted(dangerous)).replace("_", " "),
                layer.line,
                f"chain: {chain} | sha256: {digest} | "
                f"decoded[{len(layer.text)} chars, capped]: {snippet}",
                decoded_layers=[{
                    "chain": list(layer.chain),
                    "sha256": digest,
                    "length": len(layer.text),
                    "preview": snippet,
                    "line": layer.line,
                }],
            )
        )
    # AST + taint: user input reaching a dangerous sink, with the
    # source -> variable -> sink path as evidence.
    for flow in analyze_taint(text, filename):
        findings.append(
            Finding(
                "taint_flow",
                f"Taint flow ({flow.language}): {flow.source} reaches "
                f"{flow.sink}",
                flow.line,
                flow.evidence,
            )
        )
    for rule in (default_yara_rules() if yara_rules is None else yara_rules):
        matched = rule.match(text)
        if matched:
            findings.append(
                Finding(
                    "yara_match",
                    f"YARA rule {rule.name} matched"
                    + (f": {rule.description}" if rule.description else ""),
                    None,
                    f"rule: {rule.name} | strings: {', '.join(matched)}"
                    f" | severity: {rule.severity}",
                )
            )
    for line, entropy, evidence in high_entropy_segments(text):
        findings.append(
            Finding(
                "high_entropy",
                f"High-entropy segment (length>=80, "
                f"Shannon entropy={entropy:.2f})",
                line,
                evidence,
            )
        )
    # v5.7 frontend deep scan for JavaScript files.
    if filename.lower().endswith((".js", ".mjs", ".cjs")):
        from shellhunt.frontend import analyze_js
        for ff in analyze_js(text, origin=filename):
            if ff.severity in ("Info", "Low"):
                continue
            findings.append(Finding(ff.category, ff.title, ff.line,
                                    ff.evidence, ff.why, ff.fix))
    # v6.1 SecretLeak: leaked keys/tokens/passwords in scanned files.
    from shellhunt.suite import find_secrets
    for hit in find_secrets(text):
        findings.append(Finding(
            "secret_leak",
            f"Leaked secret: {hit['label']} ({hit['kind']})",
            hit["line"],
            f"masked: {hit['evidence']} (full secret never shown)"))

    return findings


def calculate_score(
    findings: Iterable[Finding], weights: dict | None = None
) -> int:
    """Correlation-aware weighted triage score for a file's findings.

    Context-only categories add weight only when a content indicator is
    present.  Dangerous combinations (e.g. request input driving command
    execution) earn synergy bonuses, while a single weak isolated signal
    is dampened to cut false positives.
    """
    weights = weights or DEFAULT_WEIGHTS
    categories = {finding.category for finding in findings}
    content = categories - CONTEXT_CATEGORIES
    if not content:
        return 0
    score = sum(weights.get(category, 0) for category in categories)
    for combo, bonus in CORRELATION_BONUSES.items():
        if combo <= categories:
            score += bonus
    if len(content) >= 4:
        score += 10
    elif len(content) == 3:
        score += 5
    if len(content) == 1:
        only = next(iter(content))
        if weights.get(only, 0) <= 12:
            score = int(score * 0.6)
    return min(100, score)


def verdict_label(score: int) -> str:
    if score >= 60:
        return "Likely web shell — investigate immediately"
    if score >= 30:
        return "Suspicious — manual review required"
    if score > 0:
        return "Weak indicators — verify in context"
    return "Clean"


def risk_label(score: int) -> str:
    return "High" if score >= 60 else "Medium" if score >= 30 else "Low"


def scan_directory(
    root: Path,
    recent_days: int = 7,
    max_file_size: int = 2_000_000,
    rules: dict | None = None,
    exclude_dirs: set[str] | None = None,
    progress_callback: Callable[[int, int, str], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
    allowlist: Allowlist | None = None,
    yara_rules: list[YaraRule] | None = None,
    workers: int = 1,
    cms_whitelist: bool = False,
    signature_db: dict | None = None,
) -> list[FileResult]:
    root = root.expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Scan root is not an existing directory: {root}")
    if recent_days < 0 or max_file_size <= 0:
        raise ValueError(
            "recent_days must be >= 0 and max_file_size must be > 0"
        )
    rules = rules or load_rules()
    extensions = {x.lower() for x in rules["extensions"]}
    watch_dirs = {x.lower() for x in rules["watch_directories"]}
    excluded = {x.lower() for x in (exclude_dirs or set())}
    now = datetime.now(timezone.utc)
    results: list[FileResult] = []
    candidates = sorted(root.rglob("*"))
    targets = [
        p
        for p in candidates
        if not p.is_symlink()
        and p.is_file()
        and (
            p.suffix.lower() in extensions
            or p.name.lower() in SPECIAL_FILENAMES
            or any(
                suffix.lower() in extensions
                for suffix in p.suffixes[:-1]
            )
        )
        and not any(
            part.lower() in excluded
            for part in p.relative_to(root).parts[:-1]
        )
    ]
    total = len(targets)
    def _process(index_path):
        index, path = index_path
        if cancel_check is not None and cancel_check():
            return None
        if progress_callback is not None:
            progress_callback(
                index, total, path.relative_to(root).as_posix()
            )
        try:
            relative = path.relative_to(root)
            if any(part.lower() in excluded for part in relative.parts[:-1]):
                return None
            if path.is_symlink() or not path.is_file() or (
                path.suffix.lower() not in extensions
                and path.name.lower() not in SPECIAL_FILENAMES
                and not any(
                    suffix.lower() in extensions
                    for suffix in path.suffixes[:-1]
                )
            ):
                return None
            stat = path.stat(follow_symlinks=False)
            modified = datetime.fromtimestamp(stat.st_mtime, timezone.utc)
            result = FileResult(
                relative.as_posix(),
                stat.st_size,
                modified.isoformat(timespec="seconds"),
            )
            if stat.st_size > max_file_size:
                result.error = (
                    f"Skipped: file exceeds size limit "
                    f"({max_file_size} bytes)"
                )
                return result
            try:
                raw = path.read_bytes()
                result.sha256 = hashlib.sha256(raw).hexdigest()
                if b"\x00" in raw:
                    result.error = "Skipped: binary content detected"
                else:
                    content = raw.decode("utf-8", errors="replace")
                    result.findings = analyze_content(content, rules, path.name, yara_rules)
                    for hit in match_signatures(content, result.sha256, signature_db if signature_db is not None else load_signature_db()):
                        result.findings.append(Finding("signature_match", f"Known signature: {hit['name']} ({hit['type']})", None, hit['name']))
                    suffixes = [
                        suffix.lower() for suffix in path.suffixes
                    ]
                    if len(suffixes) >= 2 and any(
                        suffix in extensions for suffix in suffixes[:-1]
                    ) and suffixes[-1] in extensions | {
                        ".jpg", ".jpeg", ".png", ".gif", ".txt", ".html",
                    }:
                        result.findings.append(
                            Finding(
                                "double_extension",
                                "Double-extension filename: "
                                + path.name,
                            )
                        )
                    # Context signals only annotate files that already
                    # have a content indicator; a clean file stays clean
                    # even if it is hidden, in a watched directory, or
                    # recently modified.
                    if result.findings:
                        if path.name.startswith("."):
                            result.findings.append(
                                Finding(
                                    "hidden_name",
                                    "Filename begins with a dot",
                                )
                            )
                        if path.parent.name.lower() in watch_dirs:
                            result.findings.append(
                                Finding(
                                    "unusual_location",
                                    "Located in configured watch "
                                    f"directory: {path.parent.name}",
                                )
                            )
                        if now - modified <= timedelta(days=recent_days):
                            result.findings.append(
                                Finding(
                                    "recently_modified",
                                    "Modified within the last "
                                    f"{recent_days} days",
                                )
                            )
                    result.score = calculate_score(
                        result.findings, rules["weights"]
                    )
                    result.risk = risk_label(result.score)
                    result.verdict = verdict_label(result.score)
            except OSError as exc:
                result.error = f"Read error: {exc}"
            return result
        except OSError:
            return None
        return None
    if workers and workers > 1 and total > 1:
        done = 0
        with ThreadPoolExecutor(max_workers=min(workers, 32)) as pool:
            futures = {pool.submit(_process, (i, pth)): pth for i, pth in enumerate(targets, 1)}
            for fut in as_completed(futures):
                if cancel_check is not None and cancel_check():
                    for f in futures: f.cancel()
                    break
                res = fut.result()
                if res is not None: results.append(res)
                done += 1
                if progress_callback is not None:
                    progress_callback(done, total, futures[fut].relative_to(root).as_posix())
    else:
        for i, pth in enumerate(targets, 1):
            if cancel_check is not None and cancel_check(): break
            res = _process((i, pth))
            if res is not None: results.append(res)
    if progress_callback is not None:
        progress_callback(
            total,
            total,
            "Scan stopped"
            if cancel_check is not None and cancel_check()
            else "Complete",
        )
    if cms_whitelist:
        apply_cms_whitelist(results, root)
    if allowlist is not None:
        apply_allowlist(results, allowlist)
    results.sort(
        key=lambda item: (item.allowlisted, -item.score, item.path.lower())
    )
    return results


def create_baseline(results: list[FileResult], root: Path) -> dict:
    return {
        "tool": "ShellHunt",
        "baseline_version": 1,
        "created_utc": datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        ),
        "scan_root": str(root.resolve()),
        "files": {x.path: x.sha256 for x in results if x.sha256},
    }


def compare_baseline(results: list[FileResult], baseline: dict) -> dict:
    old = baseline.get("files", {})
    current = {x.path: x.sha256 for x in results if x.sha256}
    return {
        "added": sorted(set(current) - set(old)),
        "modified": sorted(
            p for p in set(current) & set(old) if current[p] != old[p]
        ),
        "removed": sorted(set(old) - set(current)),
    }


def apply_wordpress_check(results: list[FileResult], check: dict) -> int:
    """Flag tampered/extra WP core files in *results*; return count.

    Only ``status == "ok"`` checks change anything, so an offline or
    non-WordPress scan is completely unaffected.
    """
    if check.get("status") != "ok":
        return 0
    by_path = {result.path: result for result in results}
    flagged = 0
    for kind in ("modified", "extra_scripts"):
        for relative in check.get(kind, []):
            result = by_path.get(relative)
            if result is None:
                result = FileResult(relative, 0, "")
                results.append(result)
                by_path[relative] = result
            if any(f.category == "wordpress_tampering"
                   for f in result.findings):
                continue
            detail = (
                "does not match the official wordpress.org checksum"
                if kind == "modified" else
                "is a script inside a WordPress core directory that "
                "wordpress.org does not ship")
            result.findings.append(Finding(
                "wordpress_tampering",
                f"WordPress {check.get('version', '')} core file "
                f"{detail}: {relative}",
                None,
                f"wordpress.org checksums v{check.get('version', '')} "
                f"| {kind}: {relative}",
            ))
            result.score = calculate_score(result.findings)
            result.risk = risk_label(result.score)
            result.verdict = verdict_label(result.score)
            flagged += 1
    results.sort(
        key=lambda item: (item.allowlisted, -item.score, item.path.lower()))
    return flagged


#: Known CMS core locations. Files there with only weak/medium signals
#: are marked CMS-whitelisted (evidence kept, excluded from counts like
#: allowlist). High-risk files are never whitelisted.
CMS_CORE_PATTERNS = {
    "wordpress": ("wp-admin/", "wp-includes/"),
    "joomla": ("administrator/components/", "libraries/joomla/", "libraries/src/"),
    "drupal": ("core/lib/", "core/modules/", "core/themes/"),
    "magento": ("vendor/magento/", "app/code/Magento/", "lib/internal/Magento/"),
}
CMS_MARKERS = {
    "wordpress": ("wp-includes/version.php", "wp-config.php"),
    "joomla": ("configuration.php", "administrator/manifests/files/joomla.xml"),
    "drupal": ("core/lib/Drupal.php", "sites/default/settings.php"),
    "magento": ("app/etc/env.php", "bin/magento"),
}

def detect_cms(root: Path) -> list[str]:
    return [name for name, markers in CMS_MARKERS.items()
            if any((root / m).exists() for m in markers)]

def apply_cms_whitelist(results: list[FileResult], root: Path) -> int:
    detected = detect_cms(root)
    if not detected:
        return 0
    count = 0
    for result in results:
        if result.score >= 60 or result.allowlisted:
            continue
        for cms in detected:
            if any(result.path.startswith(pref) for pref in CMS_CORE_PATTERNS[cms]):
                result.cms_whitelist = cms
                result.allowlisted = True
                result.allowlist_entry = f"cms-whitelist:{cms}"
                count += 1
                break
    return count
