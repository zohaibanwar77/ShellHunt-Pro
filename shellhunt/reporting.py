"""Report builders and writers: JSON, TXT, HTML, and SARIF 2.1.0."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .remediation import build_remediation_guide, guide_to_text
from .scanner import DEFAULT_WEIGHTS, FileResult

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
REPOSITORY_URL = "https://github.com/zohaibanwar77/ShellHunt-Pro"

_CATEGORY_DESCRIPTIONS = {
    "command_execution": "Shell or process command execution API/pattern.",
    "code_evaluation": "Dynamic code evaluation API/pattern.",
    "file_writing": "File writing or upload handling API/pattern.",
    "encoded_blob": "Long high-entropy Base64-like encoded blob.",
    "obfuscation": "String concatenation or character-code obfuscation.",
    "payload_decoding": "Payload decoding/decompression API/pattern.",
    "remote_fetch": "Remote fetch or network access API/pattern.",
    "request_input": "Request-controlled input source.",
    "dynamic_include": "Variable-based include/require.",
    "hidden_name": "Filename begins with a dot (context signal).",
    "unusual_location": "Located in a watched directory (context signal).",
    "recently_modified": "Recently modified file (context signal).",
    "double_extension": "Double-extension filename trick.",
    "htaccess_tampering": "Suspicious .htaccess execution rule.",
    "config_tampering": "Weakened ASP.NET web.config protection.",
    "decoded_payload": "Dangerous code recovered from obfuscated layers.",
    "taint_flow": "User input flows into a dangerous sink.",
    "yara_match": "YARA-style rule match.",
    "high_entropy": "High-entropy packed/encrypted segment.",
    "wordpress_tampering": "WordPress core file differs from wordpress.org checksum.",
}


def build_report(
    root: Path | None, results: list[FileResult], changes: dict | None = None,
    wordpress: dict | None = None, frontend: dict | None = None,
) -> dict:
    # Allowlisted files keep their evidence in "results" but are excluded
    # from every indicator count.
    suspects = [x for x in results if x.score > 0 and not x.allowlisted]
    allowlisted = [x for x in results if x.allowlisted]
    return {
        "tool": "ShellHunt",
        "version": __version__,
        "generated_utc": datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        ),
        "scan_root": str(root.resolve()) if root else (frontend or {}).get("final_url", ""),
        "summary": {
            "files_scanned": len(results),
            "files_with_indicators": len(suspects),
            "high": sum(x.risk == "High" for x in suspects),
            "medium": sum(x.risk == "Medium" for x in suspects),
            "low": sum(x.risk == "Low" for x in suspects),
            "allowlisted_files": len(allowlisted),
            "allowlisted_with_indicators": sum(
                x.score > 0 for x in allowlisted
            ),
            "read_or_skip_errors": sum(
                x.error is not None for x in results
            ),
            "frontend_findings": len((frontend or {}).get("findings", [])),
            "frontend_url": (frontend or {}).get("final_url", ""),
        },
        "remediation_guide": build_remediation_guide(
            sum(x.risk == "High" for x in suspects),
            sum(x.risk == "Medium" for x in suspects),
            sum(x.risk == "Low" for x in suspects),
        ),
        "frontend_scan": frontend,
        "baseline_changes": changes,
        "wordpress_check": wordpress,
        "results": [x.to_dict() for x in results],
        "notice": (
            "Indicators are heuristic evidence, not proof of compromise. "
            "Review findings manually."
        ),
    }


def _write_text(destination: Path, text: str) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(text, encoding="utf-8")


def write_json_report(report: dict, destination: Path) -> None:
    _write_text(destination, json.dumps(report, indent=2))


def write_text_report(report: dict, destination: Path) -> None:
    lines = [
        "SHELLHUNT REPORT",
        "=" * 72,
        f"Version: {report['version']}",
        f"Generated (UTC): {report['generated_utc']}",
        f"Scan root: {report['scan_root']}",
        "",
        "SUMMARY",
        "-" * 72,
    ]
    lines.extend(
        f"{k.replace('_', ' ').title()}: {v}"
        for k, v in report["summary"].items()
    )
    changes = report.get("baseline_changes")
    if changes is not None:
        lines += ["", "BASELINE COMPARISON", "-" * 72]
        lines.extend(
            f"{k.title()}: {', '.join(v) if v else 'None'}"
            for k, v in changes.items()
        )
    lines += ["", "RANKED FILE RESULTS", "-" * 72]
    if not report["results"]:
        lines.append("No scannable files found.")
    for item in report["results"]:
        marker = " [ALLOWLISTED]" if item.get("allowlisted") else ""
        lines += [
            f"[{item['risk'].upper()}] Score {item['score']:>3}/100  "
            f"{item['path']}{marker}",
            f"  Verdict: {item.get('verdict', '')}",
            f"  Size: {item['size_bytes']} bytes | "
            f"Modified: {item['modified_utc']}",
        ]
        if item["sha256"]:
            lines.append(f"  SHA-256: {item['sha256']}")
        if item.get("allowlisted"):
            lines.append(
                f"  Allowlist match: {item.get('allowlist_entry', '')} "
                "(excluded from indicator counts)"
            )
        if item["error"]:
            lines.append(f"  Note: {item['error']}")
        for finding in item["findings"]:
            location = f" line {finding['line']}" if finding["line"] else ""
            lines.append(
                f"  - {finding['category']}{location}: "
                f"{finding['description']}"
            )
            if finding["evidence"]:
                lines.append(f"    Evidence: {finding['evidence']}")
            for layer in finding.get("decoded_layers") or []:
                lines.append(
                    f"    Decoded layer ({' -> '.join(layer['chain'])}) "
                    f"sha256={layer['sha256']} "
                    f"length={layer['length']}: {layer['preview']}")
            if finding.get("why"):
                lines.append(f"    Why it matters: {finding['why']}")
            if finding.get("fix"):
                lines.append(f"    How to fix: {finding['fix']}")
        if not item["findings"] and not item["error"]:
            lines.append("  No configured indicators found.")
        lines.append("")
    fe = report.get("frontend_scan")
    if fe:
        lines += ["FRONTEND / URL SCAN", "-" * 72,
                  f"URL: {fe.get('final_url')}  HTTP {fe.get('status')}"]
        for label, info in (("Domain expiry", fe.get("domain")),
                            ("SSL expiry", fe.get("tls"))):
            if info:
                lines.append(f"{label}: {info.get('expires')} "
                             f"({info.get('days_left')} days left)")
        for f in fe.get("findings", []):
            lines.append(f"[{str(f.get('severity','')).upper()}] {f.get('title')}")
            if f.get("evidence"):
                lines.append(f"  Evidence: {f['evidence']}")
            for key, label in (("impact", "Damage"), ("defense", "Defend"),
                               ("benefit", "Benefit")):
                if f.get(key) or (key == "defense" and f.get("fix")):
                    lines.append(f"  {label}: {f.get(key) or f.get('fix')}")
            for a in f.get("attacks") or []:
                lines.append(f"  Possible attack: {a}")
        lines.append("")
    wp = report.get("wordpress_check")
    if wp:
        lines += ["WORDPRESS CORE CHECKSUM CHECK", "-" * 72,
                  f"Status: {wp.get('status')} | Version: {wp.get('version')}"]
        if wp.get("reason"):
            lines.append(f"Reason: {wp['reason']}")
        for key in ("modified", "missing", "extra_scripts"):
            lines.append(f"{key.replace('_', ' ').title()}: "
                         f"{', '.join(wp.get(key) or []) or 'None'}")
        lines.append("")
    guide = report.get("remediation_guide")
    if guide:
        lines += ["REMEDIATION & PREVENTION GUIDE", "-" * 72,
                  guide_to_text(guide), ""]
    lines += ["NOTICE", "-" * 72, report["notice"], ""]
    _write_text(destination, "\n".join(lines))


def write_html_report(report: dict, destination: Path) -> None:
    summary = report["summary"]
    cards = "".join(
        "<div class='card'><b>{}</b><strong>{}</strong></div>".format(
            html.escape(k.replace("_", " ").title()), v
        )
        for k, v in summary.items()
    )
    rows = []
    for item in report["results"]:
        if item["findings"]:
            findings = "<ul>" + "".join(
                "<li><b>{}</b>{}: {}<pre>{}</pre>"
                "<br><i>Why:</i> {}<br><i>Fix:</i> {}</li>".format(
                    html.escape(f["category"]),
                    f" (line {f['line']})" if f.get("line") else "",
                    html.escape(f["description"]),
                    html.escape(f["evidence"]),
                    html.escape(f.get("why", "")),
                    html.escape(f.get("fix", "")),
                )
                for f in item["findings"]
            ) + "".join(
                "<li>Decoded layer ({}) sha256=<code>{}</code> "
                "length={}<pre>{}</pre></li>".format(
                    html.escape(" -> ".join(layer["chain"])),
                    html.escape(layer["sha256"]), layer["length"],
                    html.escape(layer["preview"]))
                for f in item["findings"]
                for layer in (f.get("decoded_layers") or [])
            ) + "</ul>"
        else:
            findings = "—"
        notes = item["error"] or ""
        if item.get("allowlisted"):
            allowlist_note = (
                f"Allowlisted ({item.get('allowlist_entry', '')}); "
                "excluded from indicator counts."
            )
            notes = f"{notes} {allowlist_note}".strip()
        risk = item["risk"] + (
            " (allowlisted)" if item.get("allowlisted") else ""
        )
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}/100</td><td>{}</td>"
            "<td><code>{}</code></td><td>{}</td><td>{}</td></tr>".format(
                html.escape(item["path"]),
                html.escape(risk),
                item["score"],
                item["size_bytes"],
                html.escape(item["sha256"][:16]),
                findings,
                html.escape(notes),
            )
        )
    guide = report.get("remediation_guide") or {}
    guide_steps = "".join(
        f"<li><b>{html.escape(st['title'])}</b> — {html.escape(st['detail'])}</li>"
        for st in guide.get("steps", [])
    )
    guide_prev = "".join(
        f"<li><b>{html.escape(it['title'])}</b> — {html.escape(it['detail'])}</li>"
        for it in guide.get("prevention", [])
    )
    guide_html = (
        "<section style='margin-top:28px;background:#121d30;border:1px solid #26364e;"
        "border-radius:12px;padding:20px'>"
        f"<h2>{html.escape(guide.get('title', 'Remediation & Prevention Guide'))}</h2>"
        f"<p>{html.escape(guide.get('intro', ''))}</p>"
        + (f"<ol>{guide_steps}</ol>" if guide_steps else "")
        + "<h3>Prevention — stop it happening again</h3>"
        f"<ul>{guide_prev}</ul></section>"
    ) if guide else ""
    fe = report.get("frontend_scan")
    fe_html = ""
    if fe:
        fe_rows = "".join(
            "<tr><td>URL</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                html.escape(str(f.get("severity", ""))),
                html.escape(str(f.get("title", ""))),
                html.escape(str(f.get("evidence", ""))))
            for f in fe.get("findings", []))
        fe_html = (f"<section><h2>Frontend / URL Scan — "
                   f"{html.escape(str(fe.get('final_url', '')))}</h2>"
                   f"<table><thead><tr><th>Origin</th><th>Risk</th>"
                   f"<th>Finding</th><th>Evidence</th></tr></thead>"
                   f"<tbody>{fe_rows}</tbody></table></section>")
    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ShellHunt Report</title><style>body{{font:15px system-ui;background:#0b1220;color:#e8eef8;margin:0;padding:24px}}main{{max-width:1400px;margin:auto}}.cards{{display:flex;flex-wrap:wrap;gap:12px}}.card{{background:#121d30;padding:16px;border:1px solid #26364e;border-radius:10px}}table{{border-collapse:collapse;width:100%;margin-top:20px}}td,th{{padding:10px;border-bottom:1px solid #26364e;text-align:left;vertical-align:top}}pre{{white-space:pre-wrap;overflow-wrap:anywhere}}</style></head><body><main><h1>ShellHunt Security Scan</h1><p>Version {html.escape(report['version'])} · {html.escape(report['generated_utc'])}</p><div class="cards">{cards}</div><table><thead><tr><th>File</th><th>Risk</th><th>Score</th><th>Bytes</th><th>SHA-256</th><th>Evidence</th><th>Notes</th></tr></thead><tbody>{''.join(rows)}</tbody></table>{fe_html}{guide_html}<p>{html.escape(report['notice'])}</p></main></body></html>"""
    _write_text(destination, doc)


def _sarif_level(risk: str) -> str:
    return {"High": "error", "Medium": "warning"}.get(risk, "note")


def _rule_level(category: str) -> str:
    weight = DEFAULT_WEIGHTS.get(category, 10)
    if weight >= 20:
        return "error"
    if weight >= 12:
        return "warning"
    return "note"


def build_sarif_report(report: dict) -> dict:
    """Build a SARIF 2.1.0 log from a ShellHunt report dict.

    One SARIF result is emitted per finding in files with a score above
    zero.  Allowlisted findings are kept as externally suppressed results
    so the evidence stays visible without counting as active alerts.
    """
    categories: list[str] = []
    results = []
    for item in report["results"]:
        if item["score"] <= 0:
            continue
        for finding in item["findings"]:
            category = finding["category"]
            if category not in categories:
                categories.append(category)
            physical: dict = {
                "artifactLocation": {"uri": item["path"]},
            }
            if finding.get("line"):
                physical["region"] = {"startLine": finding["line"]}
            message = finding["description"]
            if finding.get("why"):
                message = f"{message} Why: {finding['why']}"
            if finding.get("fix"):
                message = f"{message} Fix: {finding['fix']}"
            if finding.get("evidence"):
                message = f"{message} Evidence: {finding['evidence']}"
            result = {
                "ruleId": category,
                "level": _sarif_level(item["risk"]),
                "message": {"text": message},
                "locations": [{"physicalLocation": physical}],
                "properties": {
                    "score": item["score"],
                    "risk": item["risk"],
                    "sha256": item["sha256"],
                    "allowlisted": bool(item.get("allowlisted")),
                    "decoded_layers": finding.get("decoded_layers") or [],
                },
            }
            if item.get("allowlisted"):
                result["suppressions"] = [
                    {
                        "kind": "external",
                        "justification": (
                            "Allowlisted by ShellHunt entry: "
                            f"{item.get('allowlist_entry', '')}"
                        ),
                    }
                ]
            results.append(result)

    rules = []
    for category in categories:
        description = _CATEGORY_DESCRIPTIONS.get(
            category,
            f"Potential {category.replace('_', ' ')} indicator.",
        )
        rules.append(
            {
                "id": category,
                "name": "".join(
                    part.capitalize() for part in category.split("_")
                ),
                "shortDescription": {"text": description},
                "fullDescription": {
                    "text": (
                        f"{description} Heuristic triage indicator; "
                        "not proof of compromise."
                    )
                },
                "help": {
                    "text": (
                        "Review the file in its application context. "
                        "Legitimate code can use the same APIs as "
                        "malicious scripts."
                    )
                },
                "defaultConfiguration": {"level": _rule_level(category)},
                "properties": {"tags": ["security", "web-shell", "triage"]},
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ShellHunt",
                        "version": report["version"],
                        "semanticVersion": report["version"],
                        "informationUri": REPOSITORY_URL,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "generated_utc": report["generated_utc"],
                    "summary": report["summary"],
                    "notice": report["notice"],
                    "remediation_guide": report.get("remediation_guide"),
                    "wordpress_check": report.get("wordpress_check"),
                },
            }
        ],
    }


def write_sarif_report(report: dict, destination: Path) -> None:
    _write_text(destination, json.dumps(build_sarif_report(report), indent=2))

def _pdf_escape(s:str)->str:
    return s.replace("\\","\\\\").replace("(","\\(").replace(")","\\)")
def write_pdf_report(report: dict, destination: Path) -> None:
    """Dependency-free executive PDF report (v5.2)."""
    lines=[f"ShellHunt-Pro v{report['version']} — Scan Report",f"Generated (UTC): {report['generated_utc']}",f"Scan root: {report['scan_root']}",""]
    lines += [f"{k.replace('_',' ').title()}: {v}" for k,v in report["summary"].items()]+["","Top findings:"]
    for item in report["results"][:50]:
        if item.get("score",0)>0:
            lines.append(f"[{item['risk']}] {item['score']}/100 {item['path']} — {item.get('verdict','')}")
            for f in item.get("findings",[])[:5]:
                lines.append(f"  - {f['category']} line {f.get('line') or '-'}: {f['description']}")
    fe=report.get("frontend_scan")
    if fe:
        lines += ["",f"Frontend scan: {fe.get('final_url')} HTTP {fe.get('status')}"]
        for f in fe.get("findings",[])[:50]:
            lines.append(f"[{f.get('severity')}] {f.get('title')}")
    lines += ["",report.get("notice","")]
    # paginate 48 lines/page, Helvetica, latin-1 safe
    pages=[lines[i:i+48] for i in range(0,len(lines),48)] or [[ ]]
    objects=[]; page_ids=[]
    # 1 catalog 2 pages 3 font, then page/content pairs
    next_id=4; contents=[]
    for pg in pages:
        stream="BT /F1 11 Tf 50 800 Td 14 TL\n"+"\n".join(f"({_pdf_escape(l.encode('latin-1','replace').decode('latin-1')[:110])}) Tj T*" for l in pg)+"\nET"
        contents.append((next_id,next_id+1,stream)); page_ids.append(next_id); next_id+=2
    objs={1:"<< /Type /Catalog /Pages 2 0 R >>",2:f"<< /Type /Pages /Kids [{' '.join(f'{i} 0 R' for i in page_ids)}] /Count {len(page_ids)} >>",3:"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"}
    for pid,cid,stream in contents:
        objs[pid]=f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents {cid} 0 R /Resources << /Font << /F1 3 0 R >> >> >>"
        objs[cid]=f"<< /Length {len(stream.encode('latin-1'))} >>\nstream\n{stream}\nendstream"
    out=bytearray(b"%PDF-1.4\n"); offsets={}
    for oid in sorted(objs):
        offsets[oid]=len(out); out+=f"{oid} 0 obj\n{objs[oid]}\nendobj\n".encode('latin-1')
    xref=len(out); n=max(objs)+1
    out+=f"xref\n0 {n}\n0000000000 65535 f \n".encode()
    for oid in range(1,n): out+=f"{offsets[oid]:010d} 00000 n \n".encode()
    out+=f"trailer\n<< /Size {n} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    destination.parent.mkdir(parents=True,exist_ok=True); destination.write_bytes(bytes(out))
