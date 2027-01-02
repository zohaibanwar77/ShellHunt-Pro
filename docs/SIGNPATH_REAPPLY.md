# SignPath Foundation — reapplication pack (updated 2027-01-02)

Apply at <https://signpath.org/apply.html>. Submit with the maintainer's
own name/email. This pack replaces the December 2026 application data
(which was declined for insufficient visibility — since then the project
has grown; reapplying with current, honest numbers).

## Project

- **Name:** ShellHunt-Pro
- **Repository:** https://github.com/zohaibanwar77/ShellHunt-Pro
- **Website:** https://zohaibanwar77.github.io/ShellHunt-Pro/
- **License:** MIT (OSI-approved, no dual-licensing)
- **Latest release:** v6.3.0 —
  https://github.com/zohaibanwar77/ShellHunt-Pro/releases/tag/v6.3.0
  (only the latest release + previous two are kept visible)
- **Windows installer:**
  https://github.com/zohaibanwar77/ShellHunt-Pro/releases/download/v6.3.0/ShellHunt-Setup-6.3.0-Windows-x64.exe

## Description (copy-paste)

ShellHunt-Pro is a free, open-source DEFENSIVE security suite for website
owners and defenders: multi-language web-shell static analysis (PHP,
ASP/ASPX, JSP, Node.js, Python, PowerShell), frontend/URL scanning,
WordPress checks including known-vulnerable version matching against a curated offline CVE database, SARIF 2.1.0 export, and a 6-tool suite (ScamShield
message/link checker, SiteGuard uptime/SSL/domain watch, SecretLeak,
Log Analyzer, Backup + ransomware canary, Network Doctor). Scanned files
are never executed; remediation is opt-in with backup. Windows desktop
GUI (PySide6) + CLI for Linux/macOS/CI. 364 automated tests. No
telemetry; scanning is local. Signature/rule updates are SHA-256
verified before applying, and every release ships SHA256SUMS.txt.

## Growth since the first application (honest, verifiable)

- Continuous releases through v6.3.0 (WordPress vulnerability matching, MSIX/Microsoft Store prep files in packaging/msix/) with automated GitHub Actions builds
  (PyInstaller + Inno Setup) from tagged releases only.
- Public presence: project website + PWA, Dev.to articles, Product Hunt
  launch, community channels (Telegram/WhatsApp/LinkedIn/TikTok).
- External contributions merged; community discussion polls for roadmap.
- Code-signing policy published: docs/CODE_SIGNING.md, README and website
  footer, with the required SignPath attribution.

## Artifacts to sign

1. `ShellHunt-Setup-<version>-Windows-x64.exe` (installer)
2. Packaged desktop executable inside the installer

Only artifacts built by GitHub Actions from tagged releases of this
public repository. Locally built binaries are never submitted.

## Maintainer / roles

Zohaib Anwar — Author, Reviewer, Approver.
GitHub: https://github.com/zohaibanwar77 (repository owner, MFA enabled;
MFA will be enabled on the SignPath account too).

## Eligibility checklist

- [x] No malware / no potentially unwanted programs — defensive only
- [x] OSI-approved license (MIT), no dual-licensing
- [x] Only this repo's source is signed; dependencies keep their licenses
- [x] Actively maintained (regular commits/releases, public roadmap)
- [x] Already released in signable form (v6.3.0 Windows installer)
- [x] Documented on website + README + download page
- [x] MFA enabled (GitHub; SignPath on signup)
- [x] Code-signing policy published with required attribution
- [x] Privacy: no telemetry, local scanning

## After approval

Follow the maintainer steps in docs/CODE_SIGNING.md (GitHub App, project
slug `shellhunt-pro`, artifact configuration `windows-installer`,
signing policy `release-signing`, secrets, workflow step, per-release
approval, verify publisher "SignPath Foundation").
