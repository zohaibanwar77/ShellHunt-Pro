"""Command-line interface for ShellHunt."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import __version__
from .reporting import (
    build_report,
    write_html_report,
    write_json_report,
    write_pdf_report,
    write_sarif_report,
    write_text_report,
)
from .yara_rules import default_yara_rules, load_yara_rules
from .scanner import (
    Allowlist,
    FileResult,
    apply_wordpress_check,
    compare_baseline,
    create_baseline,
    load_allowlist,
    load_rules,
    save_allowlist,
    scan_directory,
)
from .wordpress import check_wordpress

#: Minimum score that triggers each ``--fail-on`` level.  "low" means any
#: file with a content indicator (score above zero); a clean file is
#: labelled Low risk with score 0 and never triggers a failure.
FAIL_ON_THRESHOLDS = {"low": 1, "medium": 30, "high": 60}


def fail_on_triggered(results: list[FileResult], level: str) -> bool:
    """Return True when a non-allowlisted result meets the threshold."""
    if level == "none":
        return False
    threshold = FAIL_ON_THRESHOLDS[level]
    return any(
        result.score >= threshold and not result.allowlisted
        for result in results
    )


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shellhunt",
        description=(
            "Defensive static-analysis scanner. Scanned files are never "
            "executed or modified."
        ),
    )
    parser.add_argument("--root", help="Directory to scan (not needed for allowlist management)")
    parser.add_argument("--url", help="Frontend scan: fetch this URL (no JS execution) and check headers, TLS, cookies, redirects, hidden spam and scripts (v5.6/v5.7)")
    parser.add_argument("--no-external-scripts", action="store_true",
                        help="With --url: do not fetch external scripts for deep JS analysis")
    parser.add_argument(
        "--out",
        default="reports/shellhunt-report",
        help="Output report path prefix",
    )
    parser.add_argument("--rules", help="Optional custom JSON rules file")
    parser.add_argument(
        "--yara",
        help="Optional YARA-style rules file (.yar/.yara) added to the "
             "built-in rules",
    )
    parser.add_argument(
        "--allowlist",
        help=(
            "Optional allowlist text file: one scan-root-relative path "
            "or sha256:<hex> entry per line; blank lines and # comments "
            "are ignored"
        ),
    )
    parser.add_argument(
        "--allowlist-list", action="store_true",
        help="List entries in --allowlist file and exit (no scan)")
    parser.add_argument(
        "--allowlist-add", action="append", default=[], metavar="ENTRY",
        help="Add a relative path or sha256:<hex> to --allowlist and exit; repeatable")
    parser.add_argument(
        "--allowlist-remove", action="append", default=[], metavar="ENTRY",
        help="Remove an entry from --allowlist and exit; repeatable")
    parser.add_argument(
        "--wordpress-check", action="store_true",
        help="Compare WordPress core files with official wordpress.org "
             "checksums (offline-safe; skipped gracefully without network)")
    parser.add_argument(
        "--recent-days",
        type=int,
        default=7,
        help="Recent-modification signal window",
    )
    parser.add_argument(
        "--max-file-size",
        type=int,
        default=2_000_000,
        help="Maximum file size in bytes",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name to exclude; may be repeated",
    )
    parser.add_argument(
        "--save-baseline", help="Write a SHA-256 baseline JSON file"
    )
    parser.add_argument(
        "--compare-baseline",
        help="Compare this scan with an existing baseline JSON file",
    )
    parser.add_argument(
        "--no-html", action="store_true", help="Do not write the HTML report"
    )
    parser.add_argument("--signatures",help="Signature DB JSON path (default bundled/local)")
    parser.add_argument("--update-signatures",action="store_true",help="Download SHA256-verified signature DB from GitHub Releases and exit")
    parser.add_argument("--update-rules",action="store_true",help="Check the versioned rules feed now and apply SHA256-verified signature/rule updates, then exit")
    parser.add_argument("--rules-status",action="store_true",help="Show installed signature/rule versions and last feed check, then exit")
    parser.add_argument("--no-signatures",action="store_true",help="Disable signature matching")
    parser.add_argument("--quarantine",metavar="DIR",help="Quarantine High-risk files to DIR with backup manifest (opt-in)")
    parser.add_argument("--restore",metavar="RELATIVE",help="Restore quarantined file (needs --root and --quarantine)")
    parser.add_argument("--watch",type=int,metavar="SECONDS",help="Watch folder for changes for N seconds then scan")
    parser.add_argument("--schedule",type=int,metavar="MINUTES",help="Print scheduled-scan cron/Windows Task command and exit")
    parser.add_argument("--telegram-alert",action="store_true",help="Send Telegram alert on High findings (env SHELLHUNT_TELEGRAM_BOT_TOKEN/CHAT_ID)")
    parser.add_argument("--pdf",action="store_true",help="Also write executive PDF report (<out>.pdf)")
    parser.add_argument("--workers",type=int,default=4,help="Parallel scan workers (default 4, 1=serial)")
    parser.add_argument("--cms-whitelist",action="store_true",help="Whitelist known CMS core files (WP/Joomla/Drupal/Magento) below High risk")
    parser.add_argument(
        "--sarif",
        action="store_true",
        help="Also write a SARIF 2.1.0 report (<out>.sarif) for CI tooling",
    )
    parser.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high"],
        default="none",
        help=(
            "Exit with status 1 when a non-allowlisted file reaches this "
            "risk level (default: none, always exit 0 after a scan)"
        ),
    )
    parser.add_argument("--wordpress-deep",action="store_true",help="v6: WordPress plugin/theme inventory + uploads/config deep scan (includes v6.2 known-vulnerable version matching)")
    parser.add_argument("--wordpress-vulns",action="store_true",help="v6.2: match installed WordPress core/plugin/theme versions against the curated offline vulnerability DB (no network/API); exit 1 on critical/high match")
    parser.add_argument("--db-dump",metavar="FILE",help="v6: scan an exported SQL dump for database backdoors")
    parser.add_argument("--integrity-baseline",metavar="FILE",help="v6: create integrity baseline JSON for --root")
    parser.add_argument("--integrity-check",metavar="FILE",help="v6: check --root against integrity baseline; alert if changed")
    parser.add_argument("--alert-webhook",metavar="URL",help="v6: webhook (Discord/Slack) for integrity alerts")
    parser.add_argument("--fix",metavar="FILE",help="v6: remove injected lines from FILE (backup first; needs --yes)")
    parser.add_argument("--yes",action="store_true",help="Confirm a modifying action (--fix)")
    parser.add_argument("--ask",metavar="QUESTION",help="v6: ask the scan-aware AI assistant")
    parser.add_argument("--incident-kit",action="store_true",help="v6: print Incident Response checklist for --root scan findings")
    parser.add_argument("--cloud-register",metavar="URL",help="v6: register site URL with free 24/7 cloud monitor")
    parser.add_argument("--scam-check",metavar="TEXT",help="v6.1 ScamShield: check a message/link for phishing/scam signs")
    parser.add_argument("--siteguard",metavar="URL",help="v6.1 SiteGuard: uptime + SSL + domain expiry watch check")
    parser.add_argument("--log-file",metavar="FILE",help="v6.1 Log Analyzer: summarise a log file in plain language")
    parser.add_argument("--network-doctor",action="store_true",help="v6.1 Network Doctor: LAN devices, risky open ports, DNS health")
    parser.add_argument("--canary",metavar="DIR",help="v6.1 plant ransomware canary files in DIR (use --yes to plant, else check)")
    parser.add_argument("--backup",metavar="ZIP",help="v6.1 verified backup of --root into ZIP (SHA-256 manifest)")
    parser.add_argument("--language",default="en",choices=["en","ur"],help="Suite output language: en or ur (Roman Urdu)")
    parser.add_argument("--watch-realtime",type=int,metavar="SECONDS",help="v6.3 real-time on-write watch of --root: scan each changed script file immediately and alert")
    parser.add_argument("--persistence-audit",action="store_true",help="v6.3 audit cron/systemd/startup/.htaccess persistence backdoors (read-only); exit 1 on findings")
    parser.add_argument("--agency",metavar="FILE",help="v6.3 agency dashboard: JSON file of client sites [{name,url}] checked worst-first")
    parser.add_argument("--gui",action="store_true",help="Open the ShellHunt-Pro desktop GUI (Linux/Kali/Windows) and exit when it closes")
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = make_parser()
    args = parser.parse_args(argv)
    if args.gui:
        import subprocess, sys
        gui = Path(__file__).resolve().parent.parent / "shellhunt_gui.py"
        if not gui.exists():
            print("GUI file not found. On Linux/Kali run: bash install-linux.sh", file=sys.stderr)
            return 1
        return subprocess.call([sys.executable, str(gui)])
    if args.recent_days < 0 or args.max_file_size <= 0:
        parser.error(
            "--recent-days must be >= 0 and --max-file-size must be > 0"
        )
    # Visible allowlist management: list/add/remove without scanning.
    if args.allowlist_list or args.allowlist_add or args.allowlist_remove:
        if not args.allowlist:
            parser.error("--allowlist FILE is required for allowlist management")
        allowlist_path = Path(args.allowlist)
        try:
            current = (load_allowlist(allowlist_path)
                       if allowlist_path.exists() else Allowlist())
            for entry in args.allowlist_add:
                current = current.with_entry(entry)
            for entry in args.allowlist_remove:
                current = current.without_entry(entry)
            if args.allowlist_add or args.allowlist_remove:
                save_allowlist(current, allowlist_path)
        except (ValueError, OSError) as exc:
            parser.error(str(exc))
        print(f"Allowlist: {allowlist_path} ({len(current.entries)} entries)")
        for entry in current.entries:
            print(f"  {entry}")
        return 0
    # --- v6.1 suite early-exit commands ---
    if args.scam_check:
        from .suite import scam_check
        r = scam_check(args.scam_check, args.language)
        print(r["headline"]); print(f"Score: {r['score']}/100  Verdict: {r['verdict']}")
        for reason in r["reasons"]: print(f"• {reason}")
        for action in r["actions"]: print(f"→ {action}")
        return 1 if r["verdict"] == "scam" else 0
    if args.siteguard:
        from .suite import siteguard_alert_text, siteguard_check
        r = siteguard_check(args.siteguard)
        print(siteguard_alert_text(r))
        return 1 if r["level"] == "critical" else 0
    if args.log_file:
        from .suite import analyze_log, log_report_text
        r = analyze_log(Path(args.log_file).read_text(encoding="utf-8", errors="replace"))
        print(log_report_text(r, args.language))
        return 1 if r["level"] == "critical" else 0
    if args.network_doctor:
        from .suite import network_doctor, network_report_text
        print(network_report_text(network_doctor(), args.language)); return 0
    if args.canary:
        from .suite import check_canaries, plant_canaries
        if args.yes:
            planted = plant_canaries(args.canary)
            print(f"Canary files planted: {len(planted)}"); return 0
        r = check_canaries(args.canary); print(r["message"])
        return 1 if r["alert"] else 0
    if args.backup:
        if not args.root: parser.error("--root is required for --backup")
        from .suite import create_backup, verify_backup
        print(json.dumps(create_backup(args.root, args.backup), indent=2))
        print(verify_backup(args.backup)["message"]); return 0
    # --- v6.3 pro-level: watch / persistence / agency ---
    if args.watch_realtime:
        if not args.root: parser.error("--root is required for --watch-realtime")
        from .watch import format_watch_text, watch_realtime
        print(f"Watching {args.root} for {args.watch_realtime}s — changed script files are scanned immediately…")
        events = watch_realtime(args.root, seconds=args.watch_realtime,
                                on_event=lambda e: print(format_watch_text([e], args.language)))
        print(format_watch_text(events, args.language))
        return 1 if any(e["alert"] for e in events) else 0
    if args.persistence_audit:
        from .persistence import audit_persistence, format_persistence_text
        result = audit_persistence(web_root=args.root)
        print(format_persistence_text(result, args.language))
        return 1 if result["findings"] else 0
    if args.agency:
        from .agency import agency_report, format_agency_text
        sites = json.loads(Path(args.agency).read_text(encoding="utf-8"))
        report = agency_report(sites, language=args.language)
        print(format_agency_text(report, args.language))
        return 1 if report["counts"]["critical"] else 0
    # --- v6.2 WordPress vulnerability matching (offline, curated DB) ---
    if args.wordpress_vulns:
        if not args.root: parser.error("--root is required for --wordpress-vulns")
        from .wp_vulns import format_wp_vuln_text, scan_wordpress_vulns
        result = scan_wordpress_vulns(Path(args.root))
        print(format_wp_vuln_text(result, args.language))
        prefix = Path(args.out)
        prefix.parent.mkdir(parents=True, exist_ok=True)
        json_path = prefix.with_suffix(".json")
        json_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"\nJSON report: {json_path}")
        if result["status"] != "ok":
            return 2
        return 1 if any(f["severity"] in ("critical", "high")
                        for f in result["findings"]) else 0
    # --- v6.0 early-exit commands ---
    if args.db_dump:
        from .wordpress_deep import scan_database_dump
        print(json.dumps(scan_database_dump(Path(args.db_dump)), indent=2)); return 0
    if args.fix:
        from .fix import apply_fix, plan_fix
        if not args.yes:
            print(json.dumps(plan_fix(Path(args.fix)), indent=2))
            print("Dry run only. Re-run with --yes to fix (verified backup first)."); return 0
        print(json.dumps(apply_fix(Path(args.fix), Path("reports/fix-backups"), confirmed=True), indent=2)); return 0
    if args.cloud_register:
        from .scheduler import register_cloud_monitor
        print(json.dumps(register_cloud_monitor(args.cloud_register, ""), indent=2)); return 0
    if args.integrity_baseline or args.integrity_check:
        if not args.root: parser.error("--root is required for integrity commands")
        from .integrity import (check_integrity, create_integrity_baseline,
                                format_alert, load_baseline, save_baseline,
                                send_alerts)
        if args.integrity_baseline:
            base = create_integrity_baseline(Path(args.root))
            save_baseline(base, Path(args.integrity_baseline))
            print(f"Integrity baseline: {base['count']} files -> {args.integrity_baseline}"); return 0
        diff = check_integrity(Path(args.root), load_baseline(Path(args.integrity_check)))
        print(json.dumps(diff, indent=2))
        if not diff["clean"]:
            channels = {"webhook_url": args.alert_webhook or ""}
            print("Alerts:", send_alerts(format_alert(args.root, diff), channels))
            return 1
        return 0
    if args.schedule:
        from .monitor import schedule_config; import json as _j; print(_j.dumps(schedule_config(args.root or '.',args.schedule,args.out),indent=2)); return 0
    if args.restore:
        from .quarantine import restore_file; print(restore_file(args.quarantine,args.restore,args.root)); return 0
    if args.update_signatures:
        from .signatures import update_signatures
        print(update_signatures()); return 0
    if args.update_rules:
        from .rules_feed import check_and_update, status_text
        result = check_and_update(force=True)
        print(status_text(result)); print(result)
        return 0 if result["status"] in ("updated", "current") else 1
    if args.rules_status:
        from .rules_feed import load_state, local_versions, status_text
        state = load_state()
        print(status_text({"status": "current",
                           "versions": local_versions()}))
        print({"last_check": state.get("last_check"),
               "last_result": state.get("last_result"),
               "feed_version": state.get("feed_version")})
        return 0
    if args.url:
        from .frontend import format_frontend_text, scan_url
        try:
            report = scan_url(args.url,
                              fetch_external_scripts=not args.no_external_scripts)
        except Exception as exc:
            parser.error(f"Frontend scan failed: {exc}")
        prefix = Path(args.out)
        prefix.parent.mkdir(parents=True, exist_ok=True)
        json_path = prefix.with_suffix(".json")
        text_path = prefix.with_suffix(".txt")
        json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        text_path.write_text(format_frontend_text(report), encoding="utf-8")
        print(format_frontend_text(report))
        print(f"JSON report: {json_path}\nText report: {text_path}")
        sev = report["summary"]
        if args.fail_on == "high" and (sev["high"] or sev["critical"]):
            return 1
        if args.fail_on == "medium" and (sev["medium"] or sev["high"] or sev["critical"]):
            return 1
        if args.fail_on == "low" and any(sev[k] for k in ("low", "medium", "high", "critical")):
            return 1
        return 0
    if not args.root:
        parser.error("--root is required to scan (or use --url for a frontend scan)")
    root = Path(args.root)
    wordpress = None
    try:
        if args.rules:
            rules = load_rules(Path(args.rules))
        else:
            from .rules_feed import user_rules_path
            updated_rules = user_rules_path()
            rules = load_rules(updated_rules) if updated_rules else load_rules()
        allowlist = (
            load_allowlist(Path(args.allowlist)) if args.allowlist else None
        )
        if args.watch:
            from .monitor import watch_folder; print("Watching, changes:", watch_folder(root, seconds=args.watch))
        results = scan_directory(
            root,
            args.recent_days,
            args.max_file_size,
            rules,
            set(args.exclude_dir),
            allowlist=allowlist, workers=max(1,args.workers), cms_whitelist=args.cms_whitelist, signature_db=({} if args.no_signatures else __import__('shellhunt.signatures',fromlist=['load_signature_db']).load_signature_db(args.signatures)),
            yara_rules=(default_yara_rules() + load_yara_rules(Path(args.yara)))
            if args.yara else None,
        )
        changes = None
        if args.compare_baseline:
            baseline = json.loads(
                Path(args.compare_baseline).read_text(encoding="utf-8")
            )
            if baseline.get("tool") != "ShellHunt" or not isinstance(
                baseline.get("files"), dict
            ):
                raise ValueError("Invalid ShellHunt baseline file")
            changes = compare_baseline(results, baseline)
        if args.wordpress_check:
            wordpress = check_wordpress(root)
            apply_wordpress_check(results, wordpress)
            if allowlist is not None:
                from .scanner import apply_allowlist
                apply_allowlist(results, allowlist)
        if args.save_baseline:
            target = Path(args.save_baseline)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                json.dumps(create_baseline(results, root), indent=2),
                encoding="utf-8",
            )
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        parser.error(str(exc))

    prefix = Path(args.out)
    report = build_report(root, results, changes, wordpress)
    json_path = prefix.with_suffix(".json")
    text_path = prefix.with_suffix(".txt")
    html_path = prefix.with_suffix(".html")
    sarif_path = prefix.with_suffix(".sarif")
    try:
        write_json_report(report, json_path)
        write_text_report(report, text_path)
        if not args.no_html:
            write_html_report(report, html_path)
        if args.sarif:
            write_sarif_report(report, sarif_path)
        if args.pdf:
            write_pdf_report(report, prefix.with_suffix(".pdf"))
    except OSError as exc:
        parser.error(f"Unable to write report: {exc}")

    if args.quarantine:
        from .quarantine import quarantine_high
        print("Quarantined:", quarantine_high(results, root, args.quarantine))
    if args.telegram_alert and any(r.score>=60 and not r.allowlisted for r in results):
        from .monitor import telegram_alert
        print("Telegram:", telegram_alert(f"ShellHunt-Pro: High-risk findings in {root} — check report {prefix}.pdf"))
    if args.wordpress_deep:
        from .wordpress_deep import scan_wordpress_deep
        deep = scan_wordpress_deep(root)
        print(f"WordPress deep: {deep['status']}, {len(deep['plugins'])} plugins, "
              f"{len(deep['themes'])} themes, {len(deep['findings'])} findings")
        for f in deep["findings"]:
            print(f"  [{f['severity']}] {f['title']} — {f['path']}")
    if args.ask or args.incident_kit:
        findings = [{"severity": ("high" if r.score >= 60 else "medium" if r.score >= 30 else "low"),
                     "title": r.path, "defend": "Quarantine or clean this file, then re-scan."}
                    for r in results if r.score > 0 and not r.allowlisted]
        if args.wordpress_deep:
            findings = deep["findings"] + findings
        if args.ask:
            from .assistant import answer
            print(answer(args.ask, findings)["text"])
        if args.incident_kit:
            from .incident import build_ir_checklist, checklist_markdown
            print(checklist_markdown(build_ir_checklist(findings, str(root))))
    summary = report["summary"]
    print("\nSHELLHUNT SCAN COMPLETE\n" + "=" * 48)
    print(
        f"Files scanned:          {summary['files_scanned']}\n"
        f"Files with indicators:  {summary['files_with_indicators']}\n"
        f"High / Medium / Low:    {summary['high']} / "
        f"{summary['medium']} / {summary['low']}\n"
        f"Allowlisted files:      {summary['allowlisted_files']}"
    )
    print(f"JSON report:            {json_path}\nText report:            {text_path}")
    if not args.no_html:
        print(f"HTML report:            {html_path}")
    if args.sarif:
        print(f"SARIF report:           {sarif_path}")
    if args.pdf:
        print(f"PDF report:             {prefix.with_suffix('.pdf')}")
    if wordpress is not None:
        print(f"WordPress check:        {wordpress['status']}"
              + (f" (v{wordpress['version']}, "
                 f"{len(wordpress['modified'])} modified, "
                 f"{len(wordpress['extra_scripts'])} extra scripts)"
                 if wordpress["status"] == "ok" else ""))
    if changes is not None:
        print(
            f"Baseline: +{len(changes['added'])} added, "
            f"~{len(changes['modified'])} modified, "
            f"-{len(changes['removed'])} removed"
        )
    print(
        "\nReminder: findings are heuristic indicators, not proof of "
        "compromise."
    )
    if fail_on_triggered(results, args.fail_on):
        print(
            f"Fail-on threshold met: non-allowlisted findings at or above "
            f"'{args.fail_on}' risk."
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
