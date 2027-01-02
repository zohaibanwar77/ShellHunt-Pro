# Changelog

## v6.3.1 — SiteGuard crash fix + Network Doctor honesty
- Fixed: clicking SiteGuard check (e.g. thehaxornews.com) closed the whole tool. Cause: the background result handler ran in the worker thread and touched widgets there, which aborts on Windows. Results are now delivered on the GUI thread; every background feature (SiteGuard, WP vulns, watch, agency, rules update) is covered, with a double-click guard on SiteGuard.
- Network Doctor: duplicate multicast ARP rows (224.0.0.x / 239.x) removed — only real LAN devices listed. Firewall-aware port report: a listening port with no enabled inbound allow rule (e.g. SMB 445 with SMB-In disabled) is reported firewall-blocked and safe instead of a false risky warning; allowed-through-firewall still warns.
- GUI + installer parity v6.3.1, 371 tests passing.

## v6.3.0 — Pro-level 1-10 (trust, real-time, agency)
- Microsoft Store: MSIX assets generated (StoreLogo, Square44/150/310, Wide310x150, SplashScreen), listing v6.3.0, prep check passes; Partner Center account + name reservation remain the maintainer step (Microsoft signs Store packages, no SmartScreen warning for Store installs).
- WordPress vuln DB auto-fresh: `wp-vuln-db.json` now travels in the signed rules feed and is preferred over the bundled DB after SHA-256 verification.
- False-positive corpus CI: 16 clean real-world patterns (validated upload, prepared statements, safe DOM, frameworks) must never score >= 30; fixed a validated-upload false positive (variable allow-list) the corpus exposed, 72 -> 22, malicious upload still 72.
- Real-time on-write watch: CLI `--watch-realtime`, GUI Real-time Watch tab — changed script files scanned immediately with alerts.
- Persistence audit: CLI `--persistence-audit`, GUI Persistence tab — cron/systemd/startup/.htaccess auto-prepend backdoors, read-only, damage/attacks/defend/benefit.
- Signed rules feed + SBOM: manifest integrity digest (`manifest_sha256`) verified before applying updates; CycloneDX SBOM at `docs/sbom.cdx.json` (`scripts/make_sbom.py`).
- Agency dashboard: GUI Agency tab, CLI `--agency sites.json`, web board `docs/agency.html` — many client sites, worst first.
- Independent benchmark prep: protocol `docs/INDEPENDENT_BENCHMARK.md` + `scripts/independent_benchmark.py` for reviewer-supplied corpora (no invented numbers).
- Search Console prep complete (sitemap/robots/canonical/JSON-LD; submit needs maintainer Google login) and Hack Cleanup Service price-on-request page (no invented price).
- GUI + installer parity v6.3.0, 364 tests passing.

## Unreleased — detection benchmark + gap fixes
- Detection benchmark (`scripts/benchmark.py`): labelled synthetic inert corpus (39 malicious-like + 36 clean), honest recall/precision/false-positive/speed numbers, public page `docs/benchmark.html` + raw `docs/benchmark-results.json`, limitations stated. First run: 82.0% recall, 1 false positive; after fixes below: 100% recall, 0 false positives at score >= 30 on this synthetic corpus (not an independent real-world evaluation).
- Fixes the benchmark exposed: ASPX `Process.Start` + `Request[...]` and Python `pickle.loads(request.data)` were undetected; PHP backtick execution and `eval(curl_exec(...))` scored too low; ASP `Eval(Request(...))`, JS `eval(location.hash)` and external `document.write` script injection were weak; `.jsx`/`.tsx`/`.html`/`.htm` were not scanned. All now detected at Suspicious or above.
- False-positive fix: a validated upload (extension allow-list + random rename) scored 100/High via the upload signature + taint. Validated uploads (extension/MIME checks) no longer match the upload-shell signature or taint sink.
- Test fix: Android APK workflow test skips when the workflow file is absent (it cannot be pushed by the GitHub App integration; see docs/ANDROID_APK.md) instead of erroring on a fresh clone.

## v6.2.0 — WordPress vulnerability matching + signing prep
- WordPress known-vulnerable version matching: installed core/plugin/theme versions matched against a curated offline CVE database (11 sourced entries; no network, no WPScan/commercial API — see docs/WORDPRESS_VULNS.md). CLI `--wordpress-vulns` (exit 1 on critical/high, JSON report), Security Suite **WP Vulns** tab, Monitor **WordPress vuln check** button, and included in the WordPress deep scan. Every match: damage, possible attacks, how to defend, benefit, CVSS, advisory source. English default, Roman Urdu only on selection.
- Signing prep: SignPath Foundation reapplication pack updated to v6.2.0; Microsoft Store / MSIX prep added (`packaging/msix/AppxManifest.xml`, `store-listing.json`, `docs/MSIX_MICROSOFT_STORE.md`, `scripts/check_msix_prep.py`). Releases remain unsigned until approval; SHA256SUMS verification unchanged.
- Fixes: English-default test now strips Roman Urdu `ur:{...}` dictionaries correctly (site default was already English); website AI-chips marker updated to the current `sh-chips` class; GUI smoke test page count corrected to 7 (Security Suite page). Test-count honesty: v6.1.0 claimed 334 while 337 tests were discoverable with GUI dependencies (309 without, 4 GUI modules skipped) and 3 were failing — v6.2.0 count below is the full discoverable suite.
- GUI + installer parity v6.2.0, 353 tests passing.

## Unreleased — rules feed, SiteGuard cloud, trust, APK prep
- Versioned signature/rule feed (`docs/rules-feed.json`): daily background auto-check in GUI (Settings toggle + status), CLI `--update-rules`/`--rules-status`, SHA-256 verified atomic apply to `~/.shellhunt`, offline-safe.
- SiteGuard: GUI check now runs in background; backend uptime+SSL+domain endpoints with scheduled run-due + alert text + honest free-tier limits (docs/SITEGUARD.md).
- Trust: SignPath reapplication pack refreshed (docs/SIGNPATH_REAPPLY.md), SHA256SUMS generation/verification (`scripts/make_sha256sums.py`), honest star/review ask in README + website.
- Android: Bubblewrap/TWA config, assetlinks template, manual APK workflow prep, PWA manifest id/lang (docs/ANDROID_APK.md). Direct APK free; Play Store later.
- 334 tests passing.

## v6.1.0 — Security Suite merge + phone app (PWA)
- Six tools merged into ShellHunt-Pro: ScamShield scam/phishing check (Urdu/English, Easypaisa/JazzCash/bank impersonation), SecretLeak detection in file scans (masked evidence), SiteGuard uptime+SSL+domain watch in Monitor, Log Analyzer, Backup + ransomware canary (verified ZIP, SHA-256 manifest), Network Doctor (LAN devices, risky ports, DNS).
- New Security Suite page (Ctrl+9) with tabs; CLI: --scam-check, --siteguard, --log-file, --network-doctor, --canary, --backup, --language.
- Installable phone PWA at docs/app (ScamShield, website scan, AI assistant, SiteGuard alerts, offline shell, install prompt) — free, no Play Store; APK direct download later.
- GUI + installer parity v6.1.0, 334 tests passing.

## v6.0.4 — Typed AI questions answered, bubble UX
- Typed questions get specific answers: "how i defend" / "how to protect" give ordered defend/protect steps; damage/attacks/benefit questions answered directly.
- Shared scan context: bubble and Monitor Ask both use the frontend scan — "Fix first?" no longer says "No scan yet" after a frontend scan (clean scans included).
- Quick chips jump straight to their result card (highlighted); clicking empty area outside the AI panel closes it.
- Same cute mascot logo on bubble, panel, Ask buttons and Ask search inputs.
- 302 tests passing.

## v6.0.3 — Optional free API key, cute AI mascot, AI cards
- Settings → AI Assistant: step-by-step free API key (openrouter.ai), Save/Test/Remove, masked display, key stays only on this computer; never required, built-in offline AI is the fallback.
- Cute professional shield+robot AI mascot logo on the floating bubble, chat panel and installer wizard artwork (one shared drawing).
- Supersedes unreleased v6.0.2 AI language/cards work below.
- AI language follows Settings: English by default, Roman Urdu only when Urdu is selected.
- No API key demanded: built-in assistant answers fully offline; optional free key only enriches.
- AI answers the actual question (frontend/backend/first fix/how-to) with severity cards: damage, attacks, defend, benefit.
- How-to guidance inside the AI panel; HTML escaping fixed in chat.


## v6.0.1 — Floating AI bubble, frontend-aware AI

- Cute floating AI bubble (bottom-right, every page) opens a chat
  panel like website widgets; Ctrl+J and command-palette entry.
- AI now reads the frontend website scan directly (URL, severity,
  evidence, damage/attacks/defend/benefit) together with the backend
  file scan, worst first: "sab se pehle ye karo" with damage+benefit.
- Quick-prompt chips, bubble notification after scans, scan-context
  line showing exactly what the AI can see.
- Fixes from user screenshot: sidebar "Monitor _AI" label (ampersand
  mnemonic), status-bar text cut off at the right edge, small AI text,
  missing nav tooltips, schedule status wording.
- 7 new tests; 281 tests passing.

## v6.0.0 — Monitor, AI assistant, WordPress deep scan

- WordPress plugin/theme inventory + uploads/cache script detection,
  recently-modified extension files, wp-config hardening, and SQL
  database-dump backdoor scan.
- Integrity monitor (SHA-256 baseline) with Telegram/email/webhook/
  log multi-channel alerts; scheduled-scan GUI; free 24/7 cloud
  monitor registration with honest free-tier limits.
- In-tool AI assistant (scan-aware, offline built-in guidance,
  optional own free API key), Incident Response Kit, fix-with-backup
  remediation (permission-gated, undo), complete Urdu strings.
- 11 new tests; 274 tests passing.

## v5.7.9 — Video-review polish

- Page switching no longer ghosts: the opacity effect over scrollable
  pages made Qt repaint stale pixels, overlapping old page text on the
  new page. Switching is now clean and instant with a forced repaint.
- File Scanner page filled professionally: "What gets scanned" and
  "Recent folders" panels replace the huge empty space.
- Overview Scan Activity labels by origin: "Finding 1/2" for URL
  findings, "File 1/2" for backend files (was always File).
- Toasts stack upward above the status bar instead of covering the
  Latest Updates card / each other.
- Report cards rebuilt as table cells: Qt painted div backgrounds only
  behind text lines, leaving dark bands; cards now paint cleanly.
- In-app changelog updated to current versions. 8 new regression
  tests; 263 tests discovered/passing.

## v5.7.8 — Unified Findings

- Frontend/URL scan findings now appear in the Findings table unified
  with backend file findings (origin File/URL, host identifier for URL
  rows, SHA-256 for files). Before, Findings only listed backend
  results, so a frontend scan showed sidebar counts but an empty table.
- Search and risk filter (now incl. Critical/Info) work across both
  origins; sidebar badge/dots match the table; double-click a URL row
  opens the card detail (damage, attacks, defense, benefit + domain/SSL
  expiry); right-click actions are origin-appropriate (no quarantine
  for URL rows); Overview top-findings lists frontend findings;
  export (JSON/TXT/HTML/PDF) includes the frontend scan, and export
  works after a frontend-only scan. Professional empty state.
- Honest test count: 76 plain-function tests were written but silently
  skipped by `unittest discover` in CI (168 ran vs 244 claimed). A
  wrapper now runs every one: 255 tests discovered/passing in CI.
- Kali/Linux audit: exact apt setup (python3-venv + Qt/XCB libraries),
  launcher prefers `.venv` automatically, source-run update dialog now
  says `git pull` and never offers the Windows installer on Linux.
- 11 new regression tests.

## v5.7.7 — Flawless polish fixes

- Help/About Quick User Guide is now a scrollable, screen-fitted dialog
  with an always-visible Close button (was taller than the screen, OK
  off-screen). Update-available and Integrity Monitoring dialogs use
  the same scrollable pattern; allowlist intro wraps.
- Fixed "Internal C++ object (Toast) already deleted" error when
  changing Settings: expired toasts delete themselves, and the next
  toast touched the dead wrapper. Stored toasts are now guarded with
  shiboken6.isValid and forgotten on destroyed; dismiss is idempotent.
- New red-blue neon logo now actually ships in the installer/sidebar:
  the v5.7.6 release assets were built before the logo merge landed,
  so the published app still drew the old plain shield. v5.7.7 is
  built from the merged logo code, and the release workflow now
  re-uploads assets instead of skipping when a release already exists.
- Brand/title gradient is theme-aware: readable navy-blue on the light
  theme (was white-on-light), white-cyan on dark.
- Frontend report summary is now professional fact cards: 📅 domain
  registration expiry (RDAP, registrar + days left), 🔒 SSL/TLS expiry
  (days left, warning under 30 days), 🌐 HTTP status + server — with
  properly spaced severity pills (Qt rich text jammed the old spans).
- Overview reflects frontend scans: real finding counts on the cards,
  risk donut/legend, scan activity and recent activity (domain/SSL
  expiry events) instead of "No scan yet" placeholders; donut centre
  label shrinks to fit. Free Scan website report shows the same
  expiry fact cards.
- 244 tests passing (15 new regression tests).

## v5.7.6 — In-app update

- Update from inside the tool: on startup and via Settings/Help
  "Check for updates", a new release shows a professional dialog
  (current → new version, release highlights, Update Now / Later).
- Update Now downloads the installer in-app with progress + cancel,
  verifies size and GitHub SHA-256 digest, then launches it and closes
  the app so the existing install upgrades in place (same AppId) —
  no uninstall, no manual re-download; settings/shortcuts kept.
  Portable copies download the new portable zip to Downloads instead.
  Offline/cancel/failure paths are graceful and change nothing.
- New ultra-professional logo: dark rounded tile, red-blue neon rim,
  bold gradient shield with red accent, hooded analyst, thick white
  magnifier — crisp 16px taskbar to large installer artwork, applied
  to app/installer/wizard/shortcuts/website/README/portfolio.
- 229 tests passing (10 new regression tests).

## v5.7.5 — Professional card scan report

- Scan reports redesigned: summary header with severity pills, each
  finding its own severity-colored card (title, evidence, why) with
  clear icon sections — 🔥 Damage / Risk, 🎯 Possible Attacks,
  🛡️ How to Defend / Fix, ✅ Benefit of Fixing — in the Frontend Scan
  page and backend finding-details dialog. No more plain-text wall.
- Fixed sidebar still saying "No scan yet" after a completed frontend
  scan (only backend scans updated the shared status before).
- 219 tests passing (6 new regression tests).

## v5.7.4 — Error-free install: every task pre-ticked + full audit

- Installer: ALL additional tasks are now ticked by default — desktop
  shortcut, Start Menu shortcuts, folder right-click "Scan with
  ShellHunt", and "Offer ShellHunt in 'Open with' for script files"
  (previously the last one shipped unticked and had to be ticked by
  hand during setup).
- Full error audit: hardened the frontend URL scan thread lifecycle
  (references now clear only when the QThread has fully finished, and
  a second scan cannot start while one is running — same crash class
  as the v5.7.3 auto-update thread fix).
- Installer script re-audited: every constant valid, settings
  backup/restore defensive, profile paths with spaces handled.
- 213 tests passing (6 new regression tests).

## v5.7.3 — Bug-fix release: installer + startup crash

- Fixed install AND uninstall aborting with Inno Setup
  `Runtime error: Unknown constant "userprofile"`: the settings
  backup/restore code now uses the valid `{%USERPROFILE}` constant and
  is wrapped so a settings-copy failure can never abort setup or
  uninstall again.
- Fixed the app closing 4-5 seconds after opening: the auto-update
  check dropped its QThread reference while the thread was still
  running, which Qt treats as fatal. References are now cleared only
  when the thread has fully finished.
- `~/.shellhunt` is created safely on first run (profile paths with
  spaces handled), and unhandled errors are written to
  `~/.shellhunt/shellhunt.log` with a user-visible dialog instead of
  the app vanishing silently.
- The broken v5.7.2 release was removed; install v5.7.3 over it and
  both the app and the uninstaller are replaced in place.
- 207 tests passing (6 new regression tests).

## v5.7.2 — Scan report guidance: damage, attacks, defense, benefit

- Every frontend-scan finding now explains, in plain language: the
  damage/risk of the vulnerability, the possible attacks on it, how to
  defend/fix it, and the benefit of fixing — across all finding types
  (security headers incl. CSP unsafe-inline, TLS, cookies, redirects,
  mixed content, hidden spam/iframes, defacement, external scripts,
  JS obfuscation, crypto miners, card skimmers, keyloggers, data
  exfiltration, suspicious redirects), with a generic fallback so no
  finding ships without the four sections.
- Guidance appears in the CLI/GUI text report (`format_frontend_text`)
  and matches the online Free Scan demo report cards.
- 201 tests passing (4 new guidance tests).

## v5.7.1 — Responsive GUI + installer (any screen / DPI)

- Fixed layout bugs found by rendering the GUI at multiple sizes: a label
  size policy inflated the status/history bars and squeezed every page;
  the sidebar logo, brand text and system card overlapped on shorter
  windows; Quick Scan and Scan Report buttons clipped at laptop widths.
- Window now fits 1024x600 and 125%/150% DPI logical sizes (minimum
  760x480, initial size clamped to the screen); sidebar, logo and nav
  density adapt to width and height; Scanner/Settings/Frontend pages
  scroll instead of clipping; dialogs and toasts fit the screen;
  findings table columns resize sensibly; high-DPI rounding policy set.
- Installer wizard is resizable and DPI-aware (WizardStyle=modern dynamic).
- 197 tests passing (7 new responsive regression tests).

## v5.7.0 — Frontend security (v5.6 + v5.7 combined)

### v5.6 Frontend basic — Remote URL scan
- New `--url` CLI mode and 🌐 Frontend Scan GUI page (from Overview):
  safe fetch (timeout, 2 MB cap, no JS execution, redirect chain),
  HTTP status, suspicious redirect patterns, security headers with
  severity + fix guidance, TLS expiry/issuer/protocol, cookie flags,
  mixed content, hidden spam/SEO injection, defacement indicators,
  external script/iframe inventory.
- Blocklist checks are not included (they require API keys); reports
  state this limitation explicitly.

### v5.7 Frontend deep — JavaScript analysis
- Deep static JS scan for local `.js/.mjs/.cjs` files and inline/external
  scripts from the URL scan: obfuscation (eval, atob+eval, packed code,
  escape density, entropy), crypto miners (CoinHive-style, WASM, pools),
  card skimmers/Magecart, keyloggers, cookie/data exfiltration,
  suspicious redirects, document.write script injection.
- Combination signals required for high severity; benign-JS fixtures in
  tests. 35 new tests, 190 passing total.


All notable changes to ShellHunt-Pro are documented here. The latest
published release is **5.5.0**, with a Windows installer
published on the GitHub Release. Only the latest release and the
previous two versions are kept on the Releases page.

## [5.5.0] - 2026-12-28

- All 15 GUI + installer improvements (GUI/installer parity):
  Ctrl+K command palette; drag & drop folder scanning; recent
  folders/scans menu; dark/light themes + 5 accent colors (persisted);
  live progress with current file, speed and ETA; finding code preview
  with highlighted evidence line; right-click finding menu (quarantine /
  allowlist / copy path / open folder); toast notifications; first-run
  welcome tour; auto-update check with download offer.
- Installer: finish-page + Start Menu update-check shortcut; Explorer
  "Scan with ShellHunt" folder context menu; optional script-file
  "Open with" association; Desktop/Start Menu shortcut choices;
  portable zip builder (scripts/make_portable.py); settings backed up
  on uninstall and restored on reinstall.
- 17 new tests (155 total). Package and installer version 5.5.0.

## [5.4.1] - 2026-12-28

- GUI back/forward navigation: top ← → buttons with page-history stack,
  disabled states and tooltips; Alt+Left/Right.
- Keyboard shortcuts: Ctrl+1-7 (Overview/File Scanner/Findings/Reports/
  Custom Rules/Settings/Help), Ctrl+O folder, Ctrl+Enter start scan,
  Esc stop scan, Ctrl+E export, F1 help; View menu + nav tooltips.
- Installer parity: identical GUI, AppVersion 5.4.1, Start Menu user-guide
  shortcut mentioning keyboard shortcuts.
- 2 new navigation/shortcut tests (138 total).

## [5.4.0] - 2026-12-28

- PDF reports, Ruby/Go rules, Urdu GUI, parallel scan, CMS whitelists,
  GUI/installer polish, responsive layout.
- Signature/hash database with SHA256-verified auto-update.
- Quarantine/clean/restore, scheduled scans, folder watch, Telegram alerts.
- 136 tests passing. Package and installer version 5.4.0.

## [5.1.1]

### Fixed

- GUI Overview horizontal overflow on laptop screens: responsive layout
  fits 1366×768 and 1920×1080, all metric cards (including High Risk)
  visible, compact sidebar and report action row, wrapping labels.
- 1 new GUI layout regression test (117 total). Package and installer
  version 5.1.1.

## [5.1.0] - 2026-12-27

### Added

- Decoded-layer reporting: capped previews + SHA-256 of decoded
  content in JSON/TXT/HTML/SARIF and GUI evidence.
- Taint: `$_SERVER['HTTP_*']`, `getallheaders()`,
  `apache_request_headers()`, `$_ENV`/`getenv()` seeds; `assert`,
  `create_function`, `preg_replace /e` sinks.
- Visible allowlist management: GUI manager dialog + CLI
  `--allowlist-list/add/remove`.
- WordPress core checksum comparison vs wordpress.org
  (`shellhunt/wordpress.py`, CLI `--wordpress-check`, GUI button),
  offline-safe; `wordpress_tampering` category (weight 25).
- UTF-16LE PowerShell `-EncodedCommand` regression test.
- 13 new tests (116 total). Package and installer version 5.1.0.

## [5.0.0] - 2026-12-27

### Added

- YARA-style rules (`shellhunt/yara_rules.py`): dependency-free subset
  engine, 3 built-in rules, custom `.yar` import via CLI `--yara` and
  GUI Custom Rules; `yara_match` category (weight 30) with guidance.
- GUI integrity monitoring: save SHA-256 baseline + compare scans for
  new/modified/deleted alerts, included in exported reports.
- 8 new tests. Package and installer version 5.0.0 (parity preserved).

## [4.4.0] - Included in v5.1.0 installer

### Added

- AST + taint analysis (`shellhunt/taint.py`): source->sink tracking
  for Python (real `ast`), PHP, JavaScript, ASP, JSP and PowerShell;
  evidence shows the full taint path; sanitizers/reassignment clear
  taint. New `taint_flow` category (weight 35) with why/fix guidance
  and correlation bonuses. 8 new tests.
- Package and installer version bumped to 4.4.0 (parity preserved).

## [4.3.0] - Included in v5.1.0 installer

### Changed

- GUI refresh: count-up counters, progress shine, High-risk glow pulse,
  donut centre fix, findings hover/risk pills/full-path tooltips,
  sidebar severity dots, empty-state shield guidance, gradient
  borders/headings, Scan Activity hover tooltips. Package and installer
  version bumped to 4.3.0 (parity preserved). No release/tag yet.

## [4.2.0] - Included in v5.1.0 installer

### Added

- Remediation & Prevention Guide (`shellhunt/remediation.py`):
  severity-aware incident-response playbook — High findings get the full
  cleanup steps (isolate, evidence backup, clean-source replacement,
  rotate all passwords/keys/salts, update/remove add-ons, persistence
  checks, log review, rescan until clean) plus hardening checklist;
  Medium gets review steps; clean scans get the prevention checklist.
  Surfaced in the GUI Scan Report (Remediation Guide button + dialog),
  finding details, and JSON/TXT/HTML/SARIF reports.
- 5 new v4.2 tests (73 passed, 1 skipped).

### Changed

- Package and installer version bumped to 4.2.0 (parity preserved). Included in the v5.1.0 installer.

## [4.1.0] - Included in v5.1.0 installer

### Added

- Deobfuscation engine (`shellhunt/deobfuscate.py`): recursively decodes
  Base64, hex, ROT13, chr()/String.fromCharCode chains, string
  concatenation, reversed, URL-encoded and unicode-escape payloads (up
  to 3 layers, incl. PowerShell `-EncodedCommand` UTF-16LE) as data and
  scans the recovered text with the existing rules. Findings carry the
  decoding chain as evidence; decoded code is never executed.
- Entropy analysis: high-Shannon-entropy segments flagged as
  packed/encrypted-looking, correlated with obfuscation/evaluation so
  clean minified assets and data-URI images stay clean.
- Eval-of-decoded staged-loader patterns and PHP variable-function
  calls driven by request input.
- 18 new v4.1 tests (69 total).

### Changed

- Package and installer version bumped to 4.1.0 (parity preserved). Included in the v5.1.0 installer.

## [4.0.0] - 2026-12-26

### Added

- Multi-language detection rules for ASP/ASPX, JSP, Node.js, Python and
  PowerShell web shells/backdoors, in the existing rules architecture
  (`rules.json` regenerated from the built-in defaults).
- Correlation scoring: synergy bonuses for dangerous category
  combinations, dampening of single weak signals, and a plain-language
  per-file verdict.
- Per-finding why/fix explanations in JSON, TXT, HTML and SARIF reports
  and in the GUI finding-details dialog.
- Double-extension filename detection, suspicious `.htaccess` execution
  rules and weakened `web.config` protection checks; `.htaccess` and
  `web.config` are now scanned by name.
- 12 new v4 tests (51 total).

### Changed

- Package and installer version bumped to 4.0.0 (parity preserved). The
  published download remains v3.3.0 until the signed v4 release ships.

## [3.3.0] - 2026-12-25

### Added

- Reference-matched neon dashboard: gradient title/brand, icon metric cards
  with real shares and per-file sparklines, Findings count badge, honest
  last-scan status card (no absolute "secure" claim), smooth scan-activity
  chart with axis and max-score callout, donut percentages, timestamped
  recent activity, Latest Updates panel and Ready-for-Scan status bar.
  All values come from the real scan; empty states show before scanning.
- Quick Scan panel on Overview (browse/custom rules/start/stop/progress,
  synced with File Scanner) and a full Scan Report panel: verdict banner,
  statistics grid (clean/flagged, total indicators, highest/average score,
  real duration, rules used, folder and times), clickable top-5 findings
  table, Export Reports and View Findings actions.
- GUI/installer parity: shared brand-mark drawing for sidebar, window icon,
  EXE icon and Inno Setup wizard artwork (`scripts/make_icon.py`, generated
  in CI); windows-build workflow verifies installer AppVersion matches
  `shellhunt/_version.py` and builds the EXE with the generated icon.
- Fixed GUI crashes from stale references (`dashboard_path`, `risk_bars`)
  left over from the previous dashboard layout.
- Custom ShellHunt shield mark and branded sidebar title.
- Per-file risk score line chart based on the latest scan results.
- Workspace settings for motion effects and accent color.
- Animated page transitions and feedback for setting changes.
- Reworked desktop workspace with a refined dark visual system, clearer
  navigation states, a workspace header and consistent controls. The
  PyInstaller Windows desktop build packages this same GUI source, so a
  installed EXE uses the redesigned interface.
- CLI `--fail-on {none,low,medium,high}` for CI exit codes (default
  `none` preserves the previous always-exit-0 behavior).
- CLI `--sarif` export of a SARIF 2.1.0 report (`<out>.sarif`) with rule
  metadata, locations/line numbers and risk-mapped levels.
- CLI `--allowlist` suppression by scan-root-relative path or
  `sha256:<hex>`; allowlisted files keep their evidence in reports but
  are excluded from indicator counts and `--fail-on`.
- `pyproject.toml` packaging with a `shellhunt` console script and an
  optional `gui` extra (`pip install ".[gui]"`).
- Issue/PR templates, Dependabot configuration and a CodeQL workflow.

### Changed

- Windows build artifact and installer version updated to 3.3.0 and
  published as the v3.3.0 GitHub Release.
- HTML reports now include finding line numbers.

### Fixed

- Context signals (hidden filename, watched directory, recent
  modification) no longer flag an otherwise clean file; they only add
  weight when a content indicator exists.
- Removed literal `\n` sequences from the README and clarified the
  published version/installer wording for the v3.3.0 release.


## 3.1.0
- Added colorful risk-distribution and top-detection-category charts to the desktop overview.
- Added a subtle fade-in animation when the desktop application opens.
- Added a Windows PyInstaller build and Inno Setup installer workflow for distributable desktop setup packages.
- Added third-party dependency license notices and a machine-readable environment license audit helper.
- Added a professional desktop dashboard preview image to the repository.
- Synchronized GUI, package and report version strings to 3.1.0.


## 3.0.0
- Promoted the project to the v3 release with synchronized package, desktop GUI and report version numbers.
- Added a Low-risk dashboard metric so all triage bands are visible at a glance.
- Added keyboard shortcuts: Ctrl+O to select a scan folder, Ctrl+E to export reports, and F1 for the in-app quick guide.
- Expanded the in-app user guide with an end-to-end workflow, safe-use notes, and risk-score interpretation.
- Added dedicated installation, user, security and contribution documentation.


## 2.0.0
- Added validated external JSON rules loading.
- Added SHA-256 file fingerprints and baseline create/compare workflows.
- Added standalone HTML reporting alongside JSON and TXT.
- Added exclusion-directory support and stricter CLI validation.
- Corrected binary detection to check for actual NUL bytes.
- Expanded tests for custom rules, baselines, binary content and HTML escaping.
- Kept scanning read-only and non-executing.

## 1.0.0
- Recursive scanning of supported web/script files.
- Dangerous-function, encoded-blob and obfuscation indicators.
- File-level signals and weighted risk scoring.
- Ranked TXT and JSON reports.
- Harmless lab fixtures and unit tests.
- Read-only scanning; no file execution or modification.


## GUI usability and scan control
- Added per-file scan progress reporting to the scanner API.
- Added cooperative cancellation checks that stop safely between files.
- Added a Stop scan control and partial-results review to the desktop GUI.
- Added regression tests for progress callbacks and cancellation.


## 2.2.0
- Added defensive web-shell indicators for payload decoding, remote fetch APIs, request-controlled input and dynamic includes.
- Added Windows and Linux launchers with dependency checks and visible startup errors.
- Added clearer missing-PySide6 guidance and synchronized project, GUI and report version numbers.
- Added GUI startup smoke-test workflow coverage.
