# ShellHunt-Pro

**Defensive multi-language web shell detection and web shell scanner (PHP, ASP/ASPX, JSP, Node.js, Python, PowerShell) — static security analysis for Windows, Linux and macOS.**

ShellHunt-Pro is a free, open-source defensive security tool that recursively inspects supported files for suspicious indicators, with a Windows desktop GUI, a CLI with CI `--fail-on` exit codes, SARIF export and allowlist suppression. It is designed for authorized defensive triage: scanned content is read as data and is never executed, edited, deleted or quarantined.

🌐 **Website:** https://zohaibanwar77.github.io/ShellHunt-Pro/

[![Download](https://img.shields.io/badge/Download-Windows%20Installer-blue?logo=windows)](https://github.com/zohaibanwar77/ShellHunt-Pro/releases)
[![Latest Release](https://img.shields.io/github/v/release/zohaibanwar77/ShellHunt-Pro?label=release&color=2563eb)](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/zohaibanwar77/ShellHunt-Pro/total?color=16a34a)](https://github.com/zohaibanwar77/ShellHunt-Pro/releases)
[![Stars](https://img.shields.io/github/stars/zohaibanwar77/ShellHunt-Pro?style=social)](https://github.com/zohaibanwar77/ShellHunt-Pro/stargazers)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)](https://www.python.org/)
[![Tests](https://github.com/zohaibanwar77/ShellHunt-Pro/actions/workflows/tests.yml/badge.svg)](https://github.com/zohaibanwar77/ShellHunt-Pro/actions/workflows/tests.yml)

> **Version note:** **v5.4.0** (responsive GUI layout fix) is in code;
> **v5.1.0** is the latest published release,
> including the Windows installer on the
> [v5.1.0 GitHub Release](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/tag/v5.1.0).
> The v4.1.0–v5.1.0 upgrades are all included in the v5.1.0 installer.
> **Releases policy:** only the latest release and the previous two
> versions are kept on the
> [Releases page](https://github.com/zohaibanwar77/ShellHunt-Pro/releases)
> (currently v5.1.0, v5.0.0 and v4.0.0).

## What's new in v5.4.0

- Quarantine/clean/restore with backup manifest (`--quarantine DIR`, `--restore`, GUI Settings), scheduled scans (`--schedule`), folder watch (`--watch`), Telegram alerts (`--telegram-alert`, token via env only).


- Signature/hash database (bundled, offline) + SHA256-verified auto-update from GitHub Releases (`--update-signatures`, GUI Settings button), `signature_match` findings.


- PDF executive reports (`--pdf`, GUI export), Ruby/Go rules, Urdu GUI toggle (Settings → Language), parallel fast scan (`--workers`), CMS whitelists (`--cms-whitelist`: WordPress/Joomla/Drupal/Magento core below High risk), GUI friendly error handling + responsive all pages, installer clean upgrade/uninstall + shortcuts.


- **Responsive Overview layout:** the dashboard now fits laptop screens
  (1366×768) and large displays (1920×1080) without horizontal overflow —
  all five metric cards, including **High Risk**, stay on-screen, with
  compact sidebar/report actions and wrapping labels. 136 tests passing.

## What's new in v5.1.0

Community feedback release (thanks ZOM on Dev.to):

- **Decoded-layer evidence:** every decoded payload finding now carries
  capped decoded layers (chain, length, 500-char preview) with the
  **SHA-256 of the decoded content** in JSON, TXT, HTML and SARIF
  reports and in the GUI finding details — so nested
  eval/gzinflate/base64 stages can be fingerprinted and shared safely.
- **Header taint seeds + legacy PHP sinks:** taint analysis now seeds
  from `$_SERVER['HTTP_*']`, `getallheaders()`,
  `apache_request_headers()`, `$_COOKIE`, `$_ENV`/`getenv()`, and
  tracks `assert()`, `create_function()` and `preg_replace` `/e` as
  code-execution sinks.
- **Visible allowlist management:** GUI Overview → ✅ Allowlist manager
  (view/add/remove/load/save, add selected finding) and CLI
  `--allowlist-list/--allowlist-add/--allowlist-remove`, so known-good
  phpMyAdmin/WordPress files can be suppressed transparently.
- **WordPress core checksum comparison:** `--wordpress-check` (CLI) or
  Overview → 🌐 WordPress (GUI) compares core files against the
  official wordpress.org checksums for the installed version and flags
  modified core files and extra core scripts. Offline-safe: without
  network it reports `unavailable` and the scan is unaffected.
- **UTF-16LE test:** PowerShell `-EncodedCommand` payloads are covered
  by a regression test. 136 tests passing.

## What's new in v5.0.0

- **YARA-style rules:** built-in rules (request+eval, encoded loader,
  upload shell) plus import of your own `.yar`/`.yara` files via
  `--yara` CLI flag or the GUI Custom Rules picker. Dependency-free
  subset engine (text/nocase, regex and hex strings; `and`/`or`/`not`,
  `any/all/N of them`, `filesize`) so the installer stays
  self-contained — no native yara-python needed. Matches report rule
  name, matched strings and severity with why/fix guidance.
- **Integrity monitoring:** save a SHA-256 baseline from the GUI
  (Overview → Baseline) and compare any later scan (Overview →
  Integrity) for new / modified / deleted file alerts; results are
  included in exported reports. CLI `--save-baseline` /
  `--compare-baseline` already supported and unchanged.

## What's new in v4.4.0

- **AST + taint analysis:** user-controlled input (GET/POST/REQUEST/
  cookie/headers/files/env/argv) is tracked through assignments into
  dangerous sinks — eval/exec, shell commands, dynamic include,
  file write/upload — and reported with the full source -> variable ->
  sink path as evidence. Python uses the real `ast` parser; PHP,
  JavaScript, ASP, JSP and PowerShell use a structural statement
  parser (no native dependencies, installer stays self-contained).
  Sanitizers (intval, htmlspecialchars, escapeshellarg, parseInt,
  int(), shlex.quote, ...) clear taint, and reassignment to a safe
  value clears it too, keeping clean code clean.

## What's new in v4.3.0

- **GUI refresh:** animated count-up metric counters, progress-bar shine,
  High-risk card red glow pulse, clean large risk-donut centre text,
  top-findings row hover with risk pill badges and full-path tooltips,
  sidebar severity dots (High/Medium/Low counts), pulsing-shield empty
  state ("Select a folder to start"), gradient card borders/headings,
  and Scan Activity area-gradient chart with hover file/score tooltips.
  Same GUI source ships in the Windows installer (parity preserved).

## What's new in v4.2.0

- **Remediation & Prevention Guide:** when malicious code is found, the
  tool now tells you exactly how to recover and prevent it happening
  again. High findings get the full incident-response playbook (isolate
  the site, back up evidence, replace infected files from a clean
  source, rotate every password/API key/salt, update CMS/plugins/themes,
  check admin users/cron/.htaccess/uploads, review access logs, rescan
  until clean), Medium findings get review-and-clean steps, and a clean
  scan shows a prevention checklist (least-privilege permissions, no
  script execution in uploads, WAF, 2FA, automatic updates, backups +
  scheduled scans). Available in the GUI (Overview → Remediation Guide)
  and in JSON, TXT, HTML and SARIF reports.

## What's new in v4.1.0

- **Deobfuscation engine:** layered payloads are decoded as data —
  Base64, hex, ROT13, chr()/fromCharCode chains, string concatenation,
  reversed and URL/unicode escapes, including PowerShell
  `-EncodedCommand` (UTF-16LE) — up to 3 layers deep, and the recovered
  code is scanned with the same rules. Findings show the full decoding
  chain (e.g. `base64 -> rot13`) as evidence. Decoded code is never
  executed.
- **Entropy analysis:** long segments with very high Shannon entropy
  are flagged as packed/encrypted-looking, correlated with obfuscation
  and evaluation signals so clean minified/encoded assets and data-URI
  images do not false-positive on entropy alone.
- **Eval-of-decoded detection:** `eval(base64_decode(...))`,
  `exec(base64.b64decode(...))`, `eval(atob(...))` and similar staged
  loader patterns across PHP/Python/Node/ASP/PowerShell.

## What's new in v4.0.0

- **Multi-language rules:** ASP/ASPX, JSP, Node.js, Python and PowerShell
  web-shell/backdoor patterns alongside the existing PHP coverage.
- **Correlation scoring:** dangerous combinations (e.g. request input
  driving command execution) earn synergy bonuses; single weak signals
  are dampened to cut false positives. Every file gets a plain verdict.
- **Per-finding explanations:** each finding explains why it matters and
  how to fix it — in JSON, TXT, HTML and SARIF reports and in the GUI.
- **Tampering checks:** double-extension filenames, suspicious `.htaccess`
  execution rules and weakened `web.config` protections.

## What's new in v3.3.0

- Neon dashboard redesign matched to the ShellHunt reference design:
  gradient Security Overview, icon metric cards with real shares and
  sparklines, Findings badge, honest last-scan status card, smooth
  scan-activity chart with max-score callout, risk donut with percentages,
  timestamped recent activity and a Latest Updates panel. Every number is
  from the real scan — no sample data is shown as results.
- **Quick Scan on Overview:** browse, custom rules, start/stop and progress
  directly on the Overview page (fully synced with File Scanner), plus a
  **full Scan Report panel** — verdict banner, complete statistics grid
  (clean/flagged, total indicators, highest/average score, duration, rules),
  top-5 findings table (click to inspect) and export — not just
  High/Medium/Low counts.
- GUI/installer parity: the Windows EXE is built by PyInstaller from this
  identical `shellhunt_gui.py`, and the EXE/installer icon and wizard
  artwork are generated at build time from the same in-app brand mark
  (`scripts/make_icon.py`). CI fails if the installer version differs from
  the package version.
- Context signals (hidden name, watched directory, recent modification) no
  longer flag an otherwise clean file; they only add weight when a content
  indicator exists.
- HTML reports now show finding line numbers.
- CI support: `--fail-on {none,low,medium,high}` exit codes and
  `--sarif` SARIF 2.1.0 export.
- `--allowlist` suppression by relative path or `sha256:<hex>`, with
  evidence preserved in reports.
- `pyproject.toml` packaging: `pip install .` provides the `shellhunt`
  command; `pip install ".[gui]"` adds the desktop GUI dependency.

## What was new in v3.1.0 (previous release)

- Desktop dashboard now shows Low, Medium and High risk counts.
- Keyboard shortcuts: **Ctrl+O** select folder, **Ctrl+E** export reports, **F1** open the in-app user guide.
- Expanded in-app help with a beginner-friendly scan and review workflow.
- Dedicated installation, user, security and contribution documentation.
- Added colourful risk-distribution and top detection-category charts to the dashboard.
- Added a subtle startup fade-in animation.
- Added Windows PyInstaller and Inno Setup build workflow; Windows installer and portable app are published as a permanent GitHub Release asset.
- Added third-party dependency notices and an installed-package license audit helper.
- CLI, desktop GUI and generated reports shared version **3.1.0** in that release.

## Features

- Desktop GUI built with optional PySide6; CLI remains dependency-light.
- Recursive scan of supported server-side and script files.
- Heuristic indicators for command execution, code evaluation, file writing, payload decoding, remote fetch/network access, request-controlled input, dynamic inclusion, Base64-like blobs and obfuscation.
- Line-numbered evidence snippets and SHA-256 fingerprints.
- Weighted triage score with Low / Medium / High labels.
- Search and severity filtering in the GUI.
- Background scanning, per-file progress and cooperative Stop scan.
- User-editable JSON rules with validation.
- JSON, TXT, standalone HTML (with finding line numbers) and SARIF 2.1.0 reports.
- Baseline creation and comparison in the CLI.
- Allowlist suppression by relative path or SHA-256, and CI exit codes with `--fail-on`.
- Read-only scanning; files are never run or modified.

## Download ShellHunt Desktop (v5.1.0)

**Windows users:** download [`ShellHunt-Setup-5.1.0-Windows-x64.exe`](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/download/v5.1.0/ShellHunt-Setup-5.1.0-Windows-x64.exe) from the [v5.1.0 GitHub Release](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/tag/v5.1.0), or visit the [professional Download page](DOWNLOAD.md). Download the `.exe` asset from the release Assets section; source-code ZIPs and Actions artifacts are not the installed application.

[![Get Windows Installer](https://img.shields.io/badge/Get%20Windows%20Installer-GitHub%20Releases-2563eb?style=for-the-badge&logo=windows)](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/latest)

## Desktop preview

![ShellHunt Desktop v3.3 dashboard — real screenshot, lab scan](docs/images/shellhunt-dashboard-v3.3.png)

*Real screenshot of the v3.3.0 desktop GUI after scanning the
included `lab_webroot` fixtures. Counts, percentages and times are the actual
scan results. The Windows installer EXE bundles this identical GUI source, so
the installed interface matches the source GUI exactly.*

## Requirements

| Component | Requirement |
|---|---|
| Operating system | Windows 10/11, modern Linux (including Kali), or macOS |
| Python | Python 3.10 or newer |
| CLI | Python standard library only; no third-party packages |
| Desktop GUI | PySide6, installed from `requirements-gui.txt` |
| Disk/network | Internet connection for the first GUI dependency installation; enough disk space for Python and PySide6 |

Use a 64-bit Python installation where available. On Windows, install Python from [python.org](https://www.python.org/downloads/) and enable **Add Python to PATH** in the installer. On Linux, use the distribution's Python 3 and venv packages.

## Quick installation — Windows

**Recommended — Windows installer:** Download [`ShellHunt-Setup-5.1.0-Windows-x64.exe`](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/download/v5.1.0/ShellHunt-Setup-5.1.0-Windows-x64.exe) from the [v5.1.0 GitHub Release](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/tag/v5.1.0). Run the setup wizard; it installs for the current user, adds a Start Menu entry, offers an optional Desktop shortcut, and registers an uninstaller. The bundled desktop application does not require a separate Python installation.

**Run from source instead:**
1. Download or clone this repository and extract it to a normal folder, for example `C:\Tools\ShellHunt-Pro`.
2. Open the extracted folder.
3. Double-click `launch_shellhunt_gui.bat`; it checks for PySide6 and installs the optional GUI dependency if needed.

Manual installation from PowerShell in the project folder:

```powershell
py --version
py -m pip install -r requirements-gui.txt
py shellhunt_gui.py
```

If the `py` command is unavailable, use `python` instead. For CLI-only use, no PySide6 installation is required.

## Quick installation — Linux / Kali

```bash
git clone https://github.com/zohaibanwar77/ShellHunt-Pro.git
cd ShellHunt-Pro
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-gui.txt
bash launch_shellhunt_gui.sh
```

If venv support is missing, install your distribution's Python venv package first. For CLI-only use, skip the PySide6 installation and run `python3 shellhunt.py --help`.

## How to use the desktop GUI

1. **Overview:** use **Quick Scan** to browse and start a scan without leaving the dashboard; the full **Scan Report** result (verdict, statistics, top findings) appears on the same page.
2. **File Scanner:** choose **Browse folder** and select a web root, project directory or test folder you own or are authorized to assess.
3. **Custom rules (optional):** select **Load custom rules** and choose a valid JSON rules file. Built-in rules work without custom rules.
4. **Start scan:** press **Start scan**. Progress is shown while scanning runs in the background. **Stop scan** safely requests cancellation between file operations; completed partial results remain reviewable.
5. **Findings:** inspect the file path, risk label, score, indicators and SHA-256 prefix. Use the risk dropdown and search box to filter. Double-click a row to view line numbers and evidence.
6. **Export:** choose **Export reports** to save JSON, TXT and HTML report files.

Keyboard shortcuts: **Ctrl+O** select a folder, **Ctrl+E** export reports, **F1** open the quick guide. The in-app Help menu also contains About.

### Understanding risk scores

- **High (60–100):** prioritize manual review.
- **Medium (30–59):** investigate the file and its application context.
- **Low (1–29):** lower-priority indicator; review when relevant.
- **Zero:** no configured content indicator was found by this scan. Context signals alone (hidden filename, watched directory such as `uploads/`, recent modification) never raise a clean file above zero; they only add weight when a content indicator already exists.

These are heuristic triage priorities, not malware probabilities. A high score is not proof of compromise, and a zero score does not prove a file is safe. Legitimate applications can use APIs that also appear in malicious scripts.

## CLI usage

The CLI uses only the Python standard library.

```powershell
py shellhunt.py --help
py shellhunt.py --root .\lab_webroot --out .\reports\sample
```

Linux/macOS:

```bash
python3 shellhunt.py --help
python3 shellhunt.py --root ./lab_webroot --out ./reports/sample
```

The output prefix generates JSON, TXT and HTML reports (unless HTML is disabled). Use `--help` for all available options, including custom rules, exclusions, file-size limits and baseline workflows.

### Install from source with pip

```bash
git clone https://github.com/zohaibanwar77/ShellHunt-Pro.git
cd ShellHunt-Pro
python3 -m pip install .          # CLI only; provides the `shellhunt` command
python3 -m pip install ".[gui]"   # CLI + PySide6 desktop GUI dependency
shellhunt --help
```

### CI usage: exit codes, SARIF and allowlists

```bash
# Fail the CI job when a non-allowlisted Medium-or-higher file is found,
# and also write a SARIF 2.1.0 report (reports/sample.sarif) for
# GitHub code scanning or other SARIF consumers:
python3 shellhunt.py --root ./lab_webroot --out ./reports/sample \
  --sarif --fail-on medium
echo "exit code: $?"   # 1 when the threshold is met, otherwise 0
```

`--fail-on` accepts `none` (default; always exit 0 after a completed scan),
`low` (any content indicator), `medium` (score ≥ 30) and `high`
(score ≥ 60). Reports are always written before the exit code is decided.

Reviewed false positives can be suppressed with an allowlist file:

```text
# allowlist.txt — blank lines and # comments are ignored
uploads/known-fixture.php
sha256:<64-hex-character SHA-256 of a reviewed file>
```

```bash
python3 shellhunt.py --root ./webroot --allowlist allowlist.txt --fail-on high
```

Allowlisted files stay in the reports with their evidence and an
"allowlisted" marking (SARIF results are marked as externally suppressed),
but they are excluded from indicator counts and from `--fail-on`.

## Detection coverage

| Indicator family | Examples of patterns |
|---|---|
| Command execution | shell / process execution APIs |
| Code evaluation | eval-like dynamic evaluation |
| File writing | write and upload APIs |
| Payload decoding | Base64 / compression / string decoding functions |
| Remote fetch | cURL, socket and remote URL fetch patterns |
| Request input | PHP superglobals, ASP Request, JSP getParameter, Express/Flask request objects |
| Tampering | double extensions, .htaccess execution rules, weakened web.config |
| Dynamic inclusion | variable-based include / require |
| Obfuscation | encoded blobs, concatenation and character-code chains |
| Context signals | hidden names, watched directories, recent modification |

Detection is pattern-based and limited to configured extensions. It does not emulate a runtime, unpack every payload, or replace endpoint protection, malware analysis or incident response.

## Supported file extensions

The built-in scanner inspects PHP, ASP/ASPX, JSP, JavaScript (`.js`/`.mjs`/`.cjs`), Python, Perl, shell and PowerShell files, plus `.htaccess` and `web.config`. Custom rules can change the extension list.

## Packaging and dependency licensing

- Build tools: `python -m pip install -r requirements-gui.txt -r requirements-build.txt`.
- License metadata audit: `python scripts/audit_licenses.py`. The audit reports installed distribution metadata; it does not replace manual license review.
- Third-party notices: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Windows build workflow: [windows-build.yml](.github/workflows/windows-build.yml).
- Inno Setup definition: [installer/ShellHunt.iss](installer/ShellHunt.iss).

## Documentation

- [Installation guide](INSTALL.md)
- [Full user guide](USER_GUIDE.md)
- [Security policy and safe-use notes](SECURITY.md)
- [Contributing guide](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [GitHub discoverability checklist](docs/GITHUB_RANKING.md)
- [Code signing policy](docs/CODE_SIGNING.md)

## Tests

```bash
python -m unittest discover -s tests -v
```

GitHub Actions runs the core test suite across Python 3.10–3.13 and performs an offscreen GUI startup smoke test.

## Responsible use

Use ShellHunt only on systems and directories you own or have explicit permission to assess. Scan reports can contain sensitive paths and code snippets; protect them accordingly. ShellHunt is a defensive triage aid and is provided without a guarantee that every malicious file will be detected.

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

- **What is signed:** the Windows installer (`ShellHunt-Setup-*-Windows-x64.exe`) and the packaged desktop application executable inside it, built by GitHub Actions from tagged releases of this public repository only. Locally built binaries are never signed and never distributed as official releases.
- **Roles:** Author, Reviewer and Approver — Zohaib Anwar ([@zohaibanwar77](https://github.com/zohaibanwar77)), the project maintainer and repository owner. Multi-factor authentication (MFA) is enabled on the maintainer's GitHub account.
- **Defensive purpose:** ShellHunt-Pro is a defensive, read-only static-analysis tool. It never executes, edits, deletes or exploits the files it scans, and it contains no offensive or hacking functionality.
- **Privacy:** ShellHunt-Pro collects no telemetry and sends no data anywhere; scans and reports stay on the user's machine.

Full policy and signing setup: [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md).

## License

ShellHunt-Pro is licensed under the **MIT License**. Copyright © 2026 Zohaib Anwar. You may use, copy, modify, distribute, sublicense and sell copies of the project, provided that the copyright and permission notice are included with substantial copies or portions. The software is provided “AS IS”, without warranty. See the [LICENSE](LICENSE) file for the complete terms.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Third-party dependency:** The optional desktop GUI uses PySide6, which is distributed under its own Qt for Python licensing terms. The MIT license in this repository applies to ShellHunt-Pro project code; it does not replace or relicense PySide6 or other third-party components. Review dependency terms before redistributing a bundled application.
## FAQ — web shell scanner questions

**What is a web shell?** A malicious script hidden in website files that gives an attacker remote control through the browser. ShellHunt-Pro is a defensive **web shell scanner** and **malware detection** tool that finds these files by static analysis — scanned code is never executed.

**Which languages are scanned?** PHP, ASP/ASPX, JSP, Node.js/JavaScript, Python and PowerShell, with multi-language rules, correlation scoring, a deobfuscation engine (Base64/hex/ROT13 layers), entropy analysis, **AST + taint analysis** (user input traced to dangerous sinks), **YARA-style rules** you can import, and SHA-256 **file integrity monitoring**.

**Is it free?** Yes — free and open source (MIT), Windows GUI + CLI, JSON/TXT/HTML/SARIF reports, CI `--fail-on` exit codes.

**Keywords:** web shell detection, webshell scanner, malware scanner, backdoor detection, PHP security, YARA, taint analysis, static analysis, incident response, blue team, defensive security.

## Community

⭐ Star the repo if it helps you, join [Discussions](https://github.com/zohaibanwar77/ShellHunt-Pro/discussions) to vote on the next feature, and pick a [`good first issue`](https://github.com/zohaibanwar77/ShellHunt-Pro/labels/good%20first%20issue) to contribute — docs, Urdu translation and new language rules are especially welcome.

## Windows Defender false positives

ShellHunt-Pro is a defensive scanner, so its detection rules and test
fixtures contain web-shell *pattern strings*. Antivirus software can
occasionally mistake those patterns for malware, especially in the
unsigned Windows installer or older source archives. Test fixtures are
excluded from GitHub source archives via `.gitattributes`
(`export-ignore`), and lab samples are stored encoded/inert.

If Defender flags a download: only use files from this official
repository, verify the installer's SHA-256 against the checksum on the
release page (`Get-FileHash .\ShellHunt-Setup-*.exe`), and report the
false positive to Microsoft as a software developer at
https://www.microsoft.com/en-us/wdsi/filesubmission . Code signing is
planned to reduce SmartScreen/Defender warnings.
