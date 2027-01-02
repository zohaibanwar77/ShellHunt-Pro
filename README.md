# ShellHunt-Pro

<p align="center"><img src="assets/shellhunt-pro-mark.svg" width="120" alt="ShellHunt-Pro logo"></p>

**Defensive multi-language web shell scanner (PHP, ASP/ASPX, JSP, Node.js, Python, PowerShell, Ruby, Go) — static security analysis for Windows, Linux and macOS.**

ShellHunt-Pro is a free, open-source defensive security tool that recursively inspects supported files for suspicious indicators, with a Windows & Linux/Kali desktop GUI (English/Urdu), a CLI with CI `--fail-on` exit codes, PDF/HTML/JSON/TXT/SARIF reports, signature database with verified auto-update, and optional quarantine with restore. Scanning is read-only: scanned content is read as data and never executed; files are only moved if you explicitly run quarantine.

🌐 **Website:** https://zohaibanwar77.github.io/ShellHunt-Pro/

[![Download](https://img.shields.io/badge/Download-v6.3.1%20Windows%20Installer-blue?logo=windows)](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/download/v6.3.1/ShellHunt-Setup-6.3.1-Windows-x64.exe)
[![Latest Release](https://img.shields.io/github/v/release/zohaibanwar77/ShellHunt-Pro?label=release&color=2563eb)](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/zohaibanwar77/ShellHunt-Pro/total?color=16a34a)](https://github.com/zohaibanwar77/ShellHunt-Pro/releases)
[![Stars](https://img.shields.io/github/stars/zohaibanwar77/ShellHunt-Pro?style=social)](https://github.com/zohaibanwar77/ShellHunt-Pro/stargazers)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)](https://www.python.org/)
[![Tests](https://github.com/zohaibanwar77/ShellHunt-Pro/actions/workflows/tests.yml/badge.svg)](https://github.com/zohaibanwar77/ShellHunt-Pro/actions/workflows/tests.yml)

> **Current version: v6.3.1** — the latest published release, with the Windows installer on the
> [v6.3.1 GitHub Release](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/tag/v6.3.1)
> (**371 tests passing**). Only the latest release and the previous two versions are kept on the
> [Releases page](https://github.com/zohaibanwar77/ShellHunt-Pro/releases).
> Full version history: [CHANGELOG.md](CHANGELOG.md).

## Current release — v6.3.1 highlights
- **Pro-level 1-10:** Microsoft Store MSIX assets ready, WordPress vuln DB auto-fresh via the signed rules feed, false-positive clean corpus in CI, **Real-time Watch** (on-write scan + alert), **Persistence Audit** (cron/systemd/startup/.htaccess backdoors), signed feed manifest + CycloneDX SBOM, **Agency Dashboard** (many sites, worst first), independent benchmark protocol, Search Console prep, Hack Cleanup Service (price on request).
- **Linux/Kali GUI:** `bash install-linux.sh` creates a **ShellHunt-Pro desktop icon + app-menu entry** and opens the GUI when it finishes — no command line needed after install. Later, just click the icon (or run `shellhunt-gui`, or `python3 shellhunt.py --gui`).
- CLI: `--watch-realtime`, `--persistence-audit`, `--agency sites.json`. Web agency board: https://zohaibanwar77.github.io/ShellHunt-Pro/agency.html

- **🧩 WordPress vulnerability matching (NEW):** installed core,
  plugin and theme versions are matched against a curated **offline**
  CVE database (11 sourced entries at launch — File Manager RCE,
  Bricks RCE, LiteSpeed privilege escalation and more), in the CLI
  (`--wordpress-vulns`, CI exit code), the Security Suite **WP Vulns**
  tab, the Monitor page and the WordPress deep scan. No network and
  no commercial vulnerability API is used; every match shows damage,
  possible attacks, how to defend, benefit, CVSS and the public
  advisory source. Honest limit: a small curated set, not a complete
  feed — no match is not a guarantee (see `docs/WORDPRESS_VULNS.md`).
- **Signing prep:** updated SignPath Foundation reapplication pack
  (`docs/SIGNPATH_REAPPLY.md`) plus Microsoft Store / MSIX prep files
  (`packaging/msix/`, `docs/MSIX_MICROSOFT_STORE.md`) for a
  trusted-publisher Store install. Releases remain unsigned until
  approval — verify downloads against `SHA256SUMS.txt`.
- **🧰 Security Suite (Ctrl+9) — six tools merged in one:**
  **ScamShield** message/link phishing check with Urdu/English verdict
  (Easypaisa/JazzCash/bank impersonation, OTP scams — `--scam-check`);
  **SecretLeak** detection inside every file scan (AWS/GitHub/OpenAI/
  Google/Slack keys, private keys, hard-coded passwords — masked
  evidence, rotate-now guidance); **SiteGuard** uptime + SSL + domain
  expiry watch on the Monitor page (`--siteguard`); **Log Analyzer**
  plain-language brute-force/probe summary (`--log-file`);
  **Backup + ransomware canary** verified ZIP backup with SHA-256
  manifest (`--backup`, `--canary`); **Network Doctor** LAN devices,
  risky open ports, DNS health (`--network-doctor`).
- **📱 Phone app (PWA, free):** installable web app at
  https://zohaibanwar77.github.io/ShellHunt-Pro/app/ — ScamShield
  check, website scan, AI assistant and SiteGuard alerts on your
  phone, no Play Store needed (APK direct download later).
- **Floating AI bubble** on every page (Ctrl+J): chat panel reads your
  backend file scan **and** frontend website scan directly, worst
  first — "sab se pehle ye karo" with damage and benefit.

- **WordPress deep scan:** plugin/theme inventory with versions,
  executable scripts flagged inside uploads/cache, recently modified
  extension files, wp-config hardening checks, plus a database-dump
  scan for injected scripts, eval payloads, suspicious cron hooks,
  rogue-admin grants and SEO spam (`--wordpress-deep`, `--db-dump`).
- **Integrity monitor + multi-channel alerts:** SHA-256 baseline of
  your site folder; any added/changed/deleted file alerts via
  Telegram, email, Discord/Slack webhook or log file
  (`--integrity-baseline`, `--integrity-check`).
- **Monitor & AI page (GUI, Ctrl+8):** scheduled daily scans, free
  24/7 cloud monitor registration (periodic free-tier checks, honest
  limits, no subscription to start), Incident Response Kit checklist,
  and the scan-aware AI assistant — "sab se pehle ye karo" first,
  works offline, optional own free API key.
- **Fix inside the tool:** remove injected lines with your permission
  only, verified backup + manifest first, one-click undo (`--fix`).
- **Complete Urdu** interface strings, GUI + installer parity,
  371 tests passing. Backend + frontend scanning stays ultra strong:
  AST/taint, YARA-style rules, deobfuscation, frontend URL/JS scan,
  card reports (damage / attacks / defend / benefit), in-app update.

**Frontend security — backend AND frontend, ultra level:**

- **Remote URL scan** (`--url` CLI + 🌐 Frontend Scan page in the GUI,
  reachable from Overview): fetches a page safely (timeout, size cap, no
  JavaScript execution, redirect chain recorded) and checks HTTP status,
  suspicious redirects, security headers (HSTS, CSP, clickjacking,
  nosniff, Referrer/Permissions-Policy) with fix guidance, TLS
  certificate expiry/issuer/protocol, cookie flags
  (Secure/HttpOnly/SameSite), mixed content, hidden spam/SEO injection,
  defacement indicators and the external script/iframe inventory.
- **JavaScript deep scan** for local `.js` files and inline/external
  scripts from the URL scan: obfuscation (eval/atob/packed/entropy),
  crypto miners (CoinHive-style, WASM miners, pool endpoints), card
  skimmers / Magecart (payment-field harvesting + exfiltration),
  keyloggers, cookie/data exfiltration and suspicious redirects.
  High severity needs combination signals, so benign libraries stay quiet.
- **Full guidance on every finding:** each vulnerability explains its
  damage/risk, possible attacks, how to defend/fix it, and the benefit
  of fixing — in the CLI/GUI text report and the online scan demo.
- Honest limitation: blocklist lookups need API keys and are not
  included; the report says so instead of faking results.
- Plus the responsive GUI/installer layout for any screen/DPI, and
  also included: command palette, themes, quarantine,
  signature database, AST + taint, YARA-style rules, deobfuscation,
  WordPress checks, PDF/SARIF reports. 371 tests passing.

## Features

- Desktop GUI built with optional PySide6; CLI remains dependency-light.
- **Frontend URL scan** (`--url https://example.com`): headers, TLS, cookies, redirects, hidden spam, defacement, external script inventory + deep JavaScript analysis (miners, skimmers, obfuscation, exfiltration).
- Recursive scan of supported server-side and script files.
- Heuristic indicators for command execution, code evaluation, file writing, payload decoding, remote fetch/network access, request-controlled input, dynamic inclusion, Base64-like blobs and obfuscation.
- Line-numbered evidence snippets and SHA-256 fingerprints.
- Weighted triage score with Low / Medium / High labels.
- Search and severity filtering in the GUI.
- Background scanning, per-file progress and cooperative Stop scan.
- User-editable JSON rules with validation.
- PDF, JSON, TXT, standalone HTML (with finding line numbers) and SARIF 2.1.0 reports.
- AST + taint analysis, YARA-style rules, deobfuscation + entropy, correlation scoring, decoded-layer SHA-256 evidence.
- Signature/hash database with SHA256-verified auto-update, WordPress core checksum comparison, CMS whitelists.
- Integrity monitoring, remediation & prevention guide, allowlist manager (GUI + CLI).
- Optional quarantine/clean/restore with backup manifest, scheduled scans, folder watch, Telegram alerts.
- Parallel fast scan (`--workers`), English/Urdu GUI, responsive layout for laptop and large screens.
- Ctrl+K command palette, drag & drop scanning, recent folders/scans, dark/light themes + accents, code preview, right-click finding actions, toasts, welcome tour, auto-update check, Explorer context-menu scan.
- Baseline creation and comparison in the CLI.
- Allowlist suppression by relative path or SHA-256, and CI exit codes with `--fail-on`.
- Read-only scanning; files are never executed, and only moved on explicit quarantine.

## Download ShellHunt Desktop (v6.3.1)

**Windows users:** download [`ShellHunt-Setup-6.3.1-Windows-x64.exe`](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/download/v6.3.1/ShellHunt-Setup-6.3.1-Windows-x64.exe) from the [v6.3.1 GitHub Release](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/tag/v6.3.1), or visit the [professional Download page](DOWNLOAD.md). Download the `.exe` asset from the release Assets section; source-code ZIPs and Actions artifacts are not the installed application.

[![Get Windows Installer](https://img.shields.io/badge/Get%20Windows%20Installer-GitHub%20Releases-2563eb?style=for-the-badge&logo=windows)](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/latest)

## Desktop preview

![ShellHunt-Pro v6.3.1 dashboard — populated sample scan, backend + frontend findings](docs/images/shellhunt-dashboard-v6.3.1.svg)

*ShellHunt-Pro v6.3.1 dashboard preview with a populated sample scan
(sample data shown for illustration): backend web-shell findings and frontend
URL/JS findings together, with every finding explained — damage, attacks,
defense, benefit. The Windows installer EXE bundles the identical GUI source,
so the installed interface matches the source GUI exactly.*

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

**Recommended — Windows installer:** Download [`ShellHunt-Setup-6.3.1-Windows-x64.exe`](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/download/v6.3.1/ShellHunt-Setup-6.3.1-Windows-x64.exe) from the [v6.3.1 GitHub Release](https://github.com/zohaibanwar77/ShellHunt-Pro/releases/tag/v6.3.1). Run the setup wizard; it installs for the current user, adds a Start Menu entry, offers an optional Desktop shortcut, and registers an uninstaller. The bundled desktop application does not require a separate Python installation.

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
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip libegl1 libgl1 libxkbcommon-x11-0 libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 libxcb-shape0 libxcb-xinerama0 libdbus-1-3 libfontconfig1
git clone https://github.com/zohaibanwar77/ShellHunt-Pro.git
cd ShellHunt-Pro
bash install-linux.sh
```

The apt line installs Python, venv support and the Qt/XCB system
libraries PySide6 needs on Kali/Debian (without them the GUI can fail
with `libxcb`/`libEGL` load errors). Settings live in `~/.shellhunt`.
To update a Linux/Kali source install later: `git pull` in the
ShellHunt-Pro folder, then restart — in-app update never downloads the
Windows installer on Linux. For CLI-only use, skip PySide6 entirely:
`python3 shellhunt.py --help` (standard library only).

The installer creates a **ShellHunt-Pro desktop icon + app-menu entry**
and opens the GUI when it finishes — no command line needed after
install. Later, just click the icon (or run `shellhunt-gui`, or
`python3 shellhunt.py --gui`). Note: on Kali/Debian, pip is
"externally managed" — use `install-linux.sh` (it creates a venv)
instead of a system-wide `pip install`.



## How to use the desktop GUI

1. **Overview:** use **Quick Scan** to browse and start a scan without leaving the dashboard; the full **Scan Report** result (verdict, statistics, top findings) appears on the same page.
2. **File Scanner:** choose **Browse folder** and select a web root, project directory or test folder you own or are authorized to assess.
3. **Custom rules (optional):** select **Load custom rules** and choose a valid JSON rules file. Built-in rules work without custom rules.
4. **Start scan:** press **Start scan**. Progress is shown while scanning runs in the background. **Stop scan** safely requests cancellation between file operations; completed partial results remain reviewable.
5. **Findings:** backend file + frontend URL findings together — source, origin (File/URL), risk, score, indicators, SHA-256/host identifier. Use the risk dropdown and search box to filter. Double-click a row to view line numbers and evidence.
6. **Export:** choose **Export reports** to save JSON, TXT and HTML report files.

Navigation: top **← Back / → Forward** buttons (**Alt+Left/Right**) move through page history. Keyboard shortcuts: **Ctrl+1–7** Overview/File Scanner/Findings/Reports/Custom Rules/Settings/Help, **Ctrl+O** select a folder, **Ctrl+Enter** start scan, **Esc** stop scan, **Ctrl+E** export reports, **F1** open the quick guide. The Windows installer bundles this identical GUI, so navigation and shortcuts match. The in-app Help menu also contains About.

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

## Detection benchmark

Honest, reproducible numbers — not marketing. `python scripts/benchmark.py`
generates a labelled synthetic corpus (39 malicious-like +
36 clean inert samples, never executed), scans it with the real
scanner, and writes [docs/benchmark.html](docs/benchmark.html) +
[docs/benchmark-results.json](docs/benchmark-results.json).

Latest run (v6.3.0, 2027-01-02): at the Suspicious threshold
(score >= 30) recall 100.0% (39/39), precision
100.0%, 0 false positives, ~596 files/sec.
Public page: https://zohaibanwar77.github.io/ShellHunt-Pro/benchmark.html

Limitations, stated plainly: the corpus is synthetic and written by the tool
author, so this measures pattern/taint detection on known shapes — it is not
an independent real-world malware evaluation and does not guarantee detection
of novel shells.

## Tests

```bash
python -m unittest discover -s tests -v
```

GitHub Actions runs the core test suite across Python 3.10–3.13 and performs an offscreen GUI startup smoke test.

## Responsible use

Use ShellHunt only on systems and directories you own or have explicit permission to assess. Scan reports can contain sensitive paths and code snippets; protect them accordingly. ShellHunt is a defensive triage aid and is provided without a guarantee that every malicious file will be detected.

## Code signing policy

Code signing is planned through [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/), once the project is approved. **Current releases are unsigned** — Windows SmartScreen may warn on first run (More info → Run anyway); only download from this official repository.

- **What will be signed:** the Windows installer (`ShellHunt-Setup-*-Windows-x64.exe`) and the packaged desktop application executable inside it, built by GitHub Actions from tagged releases of this public repository only. Locally built binaries are never signed and never distributed as official releases.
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

**Which languages are scanned?** PHP, ASP/ASPX, JSP, Node.js/JavaScript, Python, PowerShell, Ruby and Go, with multi-language rules, correlation scoring, a deobfuscation engine (Base64/hex/ROT13 layers), entropy analysis, **AST + taint analysis** (user input traced to dangerous sinks), **YARA-style rules** you can import, and SHA-256 **file integrity monitoring**.

**Is it free?** Yes — free and open source (MIT), Windows GUI + CLI, JSON/TXT/HTML/SARIF reports, CI `--fail-on` exit codes.

**Keywords:** web shell detection, webshell scanner, malware scanner, backdoor detection, PHP security, YARA, taint analysis, static analysis, incident response, blue team, defensive security.

## Community

▶️ Watch the ShellHunt-Pro v6.1.0 demo on YouTube: **[Zohaib Anwar (@zohaibanwar77)](https://www.youtube.com/watch?v=iF_ZLfqbu4A)** · Channel: [https://www.youtube.com/@zohaibanwar77](https://www.youtube.com/@zohaibanwar77)

🎵 Watch daily networking & ethical hacking videos, tool demos and security tips on TikTok: **[HackNet Hub (@hacknet.hub)](https://www.tiktok.com/@hacknet.hub)**

🔗 **Zohaib Anwar:** [Portfolio](https://zohaibanwar77.github.io/) · [LinkedIn](https://www.linkedin.com/in/zohaibanwar77/) · [Telegram — Ethical Hacking & Networking Hub](https://t.me/ethicalhackingnetworkinghub) · [Dev.to](https://dev.to/zohaibanwar77)

⭐ **Honest ask:** if ShellHunt-Pro genuinely helped you, a GitHub star helps other defenders find it — and a short honest review (what worked, what didn't) in [Discussions](https://github.com/zohaibanwar77/ShellHunt-Pro/discussions) helps us fix real problems. No fake reviews, no paid stars — ever; if it didn't help, tell us why instead. Join [Discussions](https://github.com/zohaibanwar77/ShellHunt-Pro/discussions) to vote on the next feature, and pick a [`good first issue`](https://github.com/zohaibanwar77/ShellHunt-Pro/labels/good%20first%20issue) to contribute — docs, Urdu translation and new language rules are especially welcome.

## Windows Defender false positives

ShellHunt-Pro is a defensive scanner, so its detection rules and test
fixtures contain web-shell *pattern strings*. Antivirus software can
occasionally mistake those patterns for malware, especially in the
unsigned Windows installer or older source archives. Test fixtures are
excluded from GitHub source archives via `.gitattributes`
(`export-ignore`), and lab samples are stored encoded/inert.

If Defender flags a download: only use files from this official
repository, verify the installer's SHA-256 against `SHA256SUMS.txt` on the
release page (`Get-FileHash .\ShellHunt-Setup-*.exe`, see
[docs/CODE_SIGNING.md](docs/CODE_SIGNING.md)), and report the
false positive to Microsoft as a software developer at
https://www.microsoft.com/en-us/wdsi/filesubmission . Code signing is
planned to reduce SmartScreen/Defender warnings.
