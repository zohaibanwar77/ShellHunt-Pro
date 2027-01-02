"""ShellHunt-Pro Security Suite modules (v6.3.1).

Six tools merged into one suite, all defensive and free-first:
ScamShield check, SecretLeak detection, SiteGuard watch,
Log Analyzer, Backup + ransomware canary, Network Doctor.
Pure/stdlib only; network checks are injectable for offline tests.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

# ---------------------------------------------------------------- ScamShield
_BRANDS = {
    "easypaisa": ("easypaisa.com.pk",), "jazzcash": ("jazzcash.com.pk",),
    "meezan": ("meezanbank.com",), "hbl": ("hbl.com",),
    "ubl": ("ubldigital.com", "ubl.com.pk"), "mcb": ("mcb.com.pk",),
    "fbr": ("fbr.gov.pk",), "nadra": ("nadra.gov.pk",),
    "paypal": ("paypal.com",), "binance": ("binance.com",),
    "whatsapp": ("whatsapp.com", "whatsapp.net"),
    "facebook": ("facebook.com", "fb.com"), "instagram": ("instagram.com",),
    "google": ("google.com",), "microsoft": ("microsoft.com",),
    "amazon": ("amazon.com",), "netflix": ("netflix.com",),
    "pakistanpost": ("pakpost.gov.pk",), "tcs": ("tcsexpress.com",),
}
_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy",
               "shorturl.at", "is.gd", "cutt.ly", "s.id", "rebrand.ly"}
_RISKY_TLD = {".xyz", ".top", ".click", ".buzz", ".work", ".loan",
              ".win", ".gq", ".ml", ".cf", ".tk", ".zip", ".mov"}
_SCAM_PHRASES = [
    (r"\botp\b|one[- ]time (?:password|code)|verification code", 30,
     "Asks for an OTP / verification code — real banks and wallets NEVER ask for this."),
    (r"account (?:will be |is )?(?:blocked|suspended|closed|frozen)|band ho jaye|block ho jaye", 25,
     "Threatens account blocking to create panic."),
    (r"you (?:have )?won|prize|lottery|inaam|mubarak.*jeet|free (?:iphone|gift|money)", 25,
     "Prize / free-money lure — classic scam hook."),
    (r"urgent|immediately|within \d+ (?:hours?|minutes?)|foran|abhi (?:click|karo|bhejo)", 15,
     "Creates false urgency so you act without thinking."),
    (r"send (?:money|payment|rs\.?|pkr)|paisay bhejo|payment karo|advance (?:fee|payment)", 25,
     "Asks you to send money / pay an advance fee."),
    (r"pin (?:code|number)?\b|cvv|card number|password (?:batao|share|send)", 30,
     "Asks for PIN / CVV / password — never share these with anyone."),
    (r"verify your (?:account|identity)|account verify|kyc (?:update|verify)", 15,
     "Fake verification request — verify only inside the official app."),
    (r"double your money|guaranteed profit|investment.*profit|paisa double", 25,
     "Guaranteed-profit / money-doubling promise."),
    (r"job offer.*(?:fee|deposit)|work from home.*earn", 15,
     "Too-good job offer pattern."),
    (r"click (?:here|the link)|link par click", 10,
     "Pushes you to click a link."),
]
_URL_RE = re.compile(r"https?://[^\s<>\"')]+|www\.[^\s<>\"')]+", re.I)


def _host(url: str) -> str:
    if not re.match(r"https?://", url, re.I):
        url = "http://" + url
    return (urlparse(url).hostname or "").lower()


def analyze_url(url: str) -> list[tuple[int, str]]:
    """Return (points, reason) phishing signals for one URL."""
    out: list[tuple[int, str]] = []
    host = _host(url)
    if not host:
        return [(20, "Link has no readable website name.")]
    if "@" in url.split("://", 1)[-1].split("/", 1)[0]:
        out.append((35, "Link hides the real site behind an '@' — the part after @ is where you really go."))
    try:
        ipaddress.ip_address(host)
        out.append((35, "Link uses a raw IP address instead of a company website name."))
    except ValueError:
        pass
    if host in _SHORTENERS:
        out.append((20, "Shortened link hides the real destination — expand it before trusting."))
    if "xn--" in host:
        out.append((30, "Punycode domain (xn--) can imitate a real brand name with look-alike letters."))
    for tld in _RISKY_TLD:
        if host.endswith(tld):
            out.append((15, f"Unusual domain ending '{tld}' is heavily used by scam sites."))
            break
    if host.count("-") >= 3:
        out.append((10, "Many hyphens in the domain — a common fake-site pattern."))
    if len(host) > 35:
        out.append((10, "Very long domain name, often used to bury a fake brand name."))
    if not url.lower().startswith("https://"):
        out.append((10, "Link is not HTTPS — no encryption, never enter passwords or OTP here."))
    flat = host.replace("-", "").replace(".", "")
    for brand, official in _BRANDS.items():
        if brand in flat and not any(host == d or host.endswith("." + d)
                                     for d in official):
            out.append((40, f"Imitates '{brand}' but the real site is "
                            f"{official[0]} — this is a look-alike fake."))
            break
    if re.search(r"(login|verify|secure|update|confirm|wallet|account)[-.]", host):
        out.append((10, "Domain itself contains login/verify wording — real brands don't need that."))
    return out


def scam_check(text: str, language: str = "en") -> dict:
    """ScamShield verdict for a message and/or link (Urdu or English)."""
    text = (text or "").strip()
    urdu = str(language).lower().startswith("ur")
    if not text:
        return {"verdict": "empty", "score": 0, "reasons": [],
                "actions": [], "urls": []}
    score, reasons = 0, []
    low = text.lower()
    for pattern, points, reason in _SCAM_PHRASES:
        if re.search(pattern, low):
            score += points
            reasons.append(reason)
    urls = _URL_RE.findall(text)
    for url in urls[:5]:
        for points, reason in analyze_url(url):
            score += points
            reasons.append(reason)
    if urdu:
        _ur = [
            ("Asks for an OTP", "OTP / verification code mang raha hai — bank/wallet kabhi nahi mangta."),
            ("Threatens account", "Account band hone ki dhamki de kar daraya ja raha hai."),
            ("Prize", "Inaam / muft paisay ka lalach — classic scam chaal hai."),
            ("Creates false urgency", "Jaldi macha raha hai taake sochne ka time na mile."),
            ("Asks you to send money", "Paisay bhejne / advance fee mang raha hai."),
            ("Asks for PIN", "PIN / CVV / password mang raha hai — kabhi share mat karo."),
            ("Fake verification", "Jhooti verification hai — sirf official app mein check karo."),
            ("Guaranteed-profit", "Paisa double / guaranteed profit ka jhoota wada hai."),
            ("Too-good job", "Bohat achi job offer wala pattern hai."),
            ("Pushes you to click", "Link par click karne par zor de raha hai."),
            ("Link has no readable", "Link ka website naam samajh nahi aa raha."),
            ("hides the real site behind", "Link '@' ke peeche asal site chhupa raha hai."),
            ("raw IP address", "Link company naam ki jagah raw IP address use kar raha hai."),
            ("Shortened link", "Chhota link asal jagah chhupa raha hai."),
            ("Punycode", "Punycode domain asal brand jaisa dikhne ki koshish hai."),
            ("Unusual domain ending", "Domain ka ajeeb ending scam sites mein aam hai."),
            ("Many hyphens", "Domain mein bohat hyphens — fake site ki nishani hai."),
            ("Very long domain", "Bohat lamba domain — fake brand chhupane ke liye hota hai."),
            ("not HTTPS", "Link HTTPS nahi — password/OTP bilkul mat dalo."),
            ("Imitates", "Ye asal brand ki nakal hai — look-alike fake site hai."),
            ("login/verify wording", "Domain mein hi login/verify likha hai — asal brand aisa nahi karta."),
        ]
        reasons = [next((u for k, u in _ur if r.startswith(k) or k in r), r)
                   for r in reasons]
    score = min(100, score)
    if score >= 50:
        verdict = "scam"
    elif score >= 25:
        verdict = "suspicious"
    else:
        verdict = "looks_ok"
    if urdu:
        head = {"scam": "🚨 Ye SCAM lag raha hai — click mat karo, OTP/PIN bilkul mat do!",
                "suspicious": "⚠️ Ye mashkook (suspicious) hai — pehle official app se confirm karo.",
                "looks_ok": "✅ Koi wazeh scam nishani nahi mili — phir bhi OTP/PIN kabhi share mat karo."}[verdict]
        actions = ["OTP, PIN, CVV ya password kisi ko mat do — bank/wallet kabhi nahi mangta.",
                   "Link par click mat karo; official app khud khol kar check karo.",
                   "Number ko block + report karo, ghar walon ko bhi bata do."]
    else:
        head = {"scam": "🚨 This looks like a SCAM — do not click, never share OTP/PIN!",
                "suspicious": "⚠️ This looks suspicious — confirm inside the official app first.",
                "looks_ok": "✅ No clear scam signs found — still, never share OTP/PIN with anyone."}[verdict]
        actions = ["Never share OTP, PIN, CVV or password — banks/wallets never ask.",
                   "Do not click the link; open the official app yourself to check.",
                   "Block and report the sender, and warn your family."]
    return {"verdict": verdict, "score": score, "headline": head,
            "reasons": reasons, "actions": actions, "urls": urls}


# ---------------------------------------------------------------- SecretLeak
_SECRET_PATTERNS = [
    ("aws_access_key", r"\bAKIA[0-9A-Z]{16}\b", "AWS access key ID"),
    ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", "GitHub token"),
    ("openai_key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b", "OpenAI-style API key"),
    ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b", "Google API key"),
    ("slack_token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", "Slack token"),
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
     "Private key block"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
     "JWT token"),
    ("generic_secret",
     r"(?i)\b(?:api[_-]?key|secret|password|passwd|auth[_-]?token)\b\s*[:=]\s*['\"][^'\"\s]{12,}['\"]",
     "Hard-coded secret/password in code"),
]
_PLACEHOLDER = re.compile(
    r"(?i)example|placeholder|your[_-]|xxxx|changeme|dummy|sample|test[_-]?key|"
    r"\$\{|os\.environ|getenv|process\.env")


def find_secrets(text: str) -> list[dict]:
    """Leaked-secret hits with masked evidence (never echo the secret)."""
    hits = []
    for kind, pattern, label in _SECRET_PATTERNS:
        for m in re.finditer(pattern, text or ""):
            snippet = m.group(0)
            if _PLACEHOLDER.search(snippet):
                continue
            line = (text or "")[:m.start()].count("\n") + 1
            masked = snippet[:4] + "••••" + snippet[-2:] if len(snippet) > 8 else "••••"
            hits.append({"kind": kind, "label": label, "line": line,
                         "evidence": masked})
    return hits


# ---------------------------------------------------------------- SiteGuard
def _ssl_days_left(host: str, port: int = 443, timeout: float = 8.0):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
    expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
    expires = expires.replace(tzinfo=timezone.utc)
    return expires, (expires - datetime.now(timezone.utc)).days


def _domain_expiry(host: str, timeout: float = 8.0):
    """RDAP lookup for registration expiry; None when unavailable."""
    parts = host.split(".")
    domain = ".".join(parts[-2:]) if len(parts) >= 2 else host
    req = urllib.request.Request(
        f"https://rdap.org/domain/{domain}",
        headers={"User-Agent": "ShellHunt-Pro SiteGuard"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    for event in data.get("events", []):
        if event.get("eventAction") == "expiration":
            when = datetime.fromisoformat(
                event["eventDate"].replace("Z", "+00:00"))
            return when, (when - datetime.now(timezone.utc)).days
    return None


def siteguard_check(url: str, *, fetch=None, ssl_check=None,
                    domain_check=None) -> dict:
    """Uptime + SSL + domain-expiry watch result with alert level."""
    if not re.match(r"https?://", url or "", re.I):
        url = "https://" + (url or "").strip()
    host = _host(url)
    result = {"url": url, "host": host, "up": False, "status": None,
              "response_ms": None, "ssl_days_left": None,
              "domain_days_left": None, "alerts": [], "level": "ok"}
    started = time.time()
    try:
        if fetch is not None:
            status = fetch(url)
        else:
            req = urllib.request.Request(
                url, headers={"User-Agent": "ShellHunt-Pro SiteGuard"})
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    status = resp.status
            except urllib.error.HTTPError as exc:
                status = exc.code
        result["status"] = status
        result["up"] = bool(status and status < 500)
        result["response_ms"] = int((time.time() - started) * 1000)
        if not result["up"]:
            result["alerts"].append(f"Site returned HTTP {status} — it may be down.")
    except Exception as exc:  # noqa: BLE001 - report, never crash the watch
        result["alerts"].append(f"Site unreachable: {exc}")
    try:
        _, days = (ssl_check or _ssl_days_left)(host)
        result["ssl_days_left"] = days
        if days < 0:
            result["alerts"].append("SSL certificate has EXPIRED — visitors see a security warning.")
        elif days <= 14:
            result["alerts"].append(f"SSL certificate expires in {days} days — renew now.")
        elif days <= 30:
            result["alerts"].append(f"SSL certificate expires in {days} days — plan renewal.")
    except Exception as exc:  # noqa: BLE001
        result["alerts"].append(f"SSL check failed: {exc}")
    try:
        found = (domain_check or _domain_expiry)(host)
        if found:
            _, days = found
            result["domain_days_left"] = days
            if days <= 30:
                result["alerts"].append(
                    f"Domain registration expires in {days} days — renew or anyone can take it.")
    except Exception:  # noqa: BLE001 - RDAP is best-effort
        pass
    if not result["up"] or (result["ssl_days_left"] is not None
                            and result["ssl_days_left"] < 0):
        result["level"] = "critical"
    elif result["alerts"]:
        result["level"] = "warning"
    return result


def siteguard_alert_text(result: dict) -> str:
    icon = {"critical": "🚨", "warning": "⚠️", "ok": "✅"}[result["level"]]
    lines = [f"{icon} SiteGuard — {result['host']}",
             f"Status: {'UP' if result['up'] else 'DOWN'}"
             + (f" (HTTP {result['status']}, {result['response_ms']} ms)"
                if result["status"] else "")]
    if result["ssl_days_left"] is not None:
        lines.append(f"SSL: {result['ssl_days_left']} days left")
    if result["domain_days_left"] is not None:
        lines.append(f"Domain: {result['domain_days_left']} days left")
    lines += [f"• {a}" for a in result["alerts"]] or ["• All checks passed."]
    return "\n".join(lines)


# ---------------------------------------------------------------- Log Analyzer
_LOG_RULES = [
    ("failed_login", re.compile(
        r"failed password|authentication failure|login failed|"
        r"invalid user|failed login|4625", re.I),
     "Failed login attempt"),
    ("success_login", re.compile(
        r"accepted password|accepted publickey|session opened|"
        r"successful logon|4624", re.I), "Successful login"),
    ("new_user", re.compile(r"useradd|new user|account created|4720", re.I),
     "New user account created"),
    ("privilege", re.compile(r"sudo:|privilege|added to (?:sudo|admin)|4732", re.I),
     "Privilege escalation / sudo use"),
    ("web_probe", re.compile(
        r'"(?:GET|POST) [^"]*(?:\.env|wp-admin|phpmyadmin|\.git|shell|'
        r'union\s+select|\.\./)[^"]*" \d{3}', re.I),
     "Web attack probe (scanner/exploit path)"),
    ("web_404", re.compile(r'"(?:GET|POST) [^"]*" 404\b'), "Web 404 (recon)"),
    ("malware", re.compile(r"malware|virus detected|trojan|ransom", re.I),
     "Malware/ransomware mention"),
]
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def analyze_log(text: str) -> dict:
    """Plain-language log summary: brute force, probes, key events."""
    lines = (text or "").splitlines()
    counts: Counter = Counter()
    labels: dict[str, str] = {}
    failed_ips: Counter = Counter()
    examples: dict[str, str] = {}
    for line in lines:
        for kind, pattern, label in _LOG_RULES:
            if pattern.search(line):
                counts[kind] += 1
                labels[kind] = label
                examples.setdefault(kind, line.strip()[:200])
                if kind == "failed_login":
                    for ip in _IP_RE.findall(line):
                        failed_ips[ip] += 1
    alerts = []
    for ip, n in failed_ips.most_common(5):
        if n >= 5:
            alerts.append(f"🔥 Brute force: {n} failed logins from {ip} — "
                          "block this IP and enable key-only login + fail2ban.")
    if counts["success_login"] and counts["failed_login"] >= 5:
        alerts.append("⚠️ Successful login after many failures — verify it was you; "
                      "rotate the password if unsure.")
    if counts["new_user"]:
        alerts.append("⚠️ New user account created — confirm you created it.")
    if counts["web_probe"]:
        alerts.append(f"🎯 {counts['web_probe']} web attack probe(s) — keep CMS/plugins "
                      "updated and block repeat offenders.")
    if counts["malware"]:
        alerts.append("🚨 Malware/ransomware mentioned in logs — isolate and run ShellHunt scan.")
    level = ("critical" if counts["malware"] or any(
        n >= 20 for n in failed_ips.values())
        else "warning" if alerts else "ok")
    return {"lines": len(lines), "counts": dict(counts), "labels": labels,
            "top_failed_ips": failed_ips.most_common(5),
            "examples": examples, "alerts": alerts, "level": level}


def log_report_text(result: dict, language: str = "en") -> str:
    urdu = str(language).lower().startswith("ur")
    head = (f"📜 Log Analyzer — {result['lines']} lines parhi gayin"
            if urdu else f"📜 Log Analyzer — {result['lines']} lines read")
    lines = [head]
    if not result["counts"]:
        lines.append("✅ Koi khatarnak event nahi mila." if urdu
                     else "✅ No dangerous events found.")
    for kind, n in sorted(result["counts"].items(), key=lambda kv: -kv[1]):
        lines.append(f"• {result['labels'][kind]}: {n}")
        if kind in result["examples"]:
            lines.append(f"    e.g. {result['examples'][kind]}")
    lines += result["alerts"]
    return "\n".join(lines)


# ---------------------------------------------------------------- Backup+Canary
CANARY_NAME = ".shellhunt-canary.txt"
_CANARY_BODY = ("ShellHunt-Pro ransomware canary — do not edit. "
                "If this file changes, something encrypted/tampered "
                "with this folder.\n")


def plant_canaries(folder: str | Path, subdirs: bool = True) -> list[str]:
    root = Path(folder)
    targets = [root]
    if subdirs:
        targets += [p for p in sorted(root.iterdir()) if p.is_dir()][:20]
    planted = []
    for target in targets:
        canary = target / CANARY_NAME
        canary.write_text(_CANARY_BODY, encoding="utf-8")
        planted.append(str(canary))
    return planted


def check_canaries(folder: str | Path) -> dict:
    root = Path(folder)
    found = list(root.rglob(CANARY_NAME))
    changed = [str(p) for p in found
               if p.read_text(encoding="utf-8", errors="replace") != _CANARY_BODY]
    return {"found": len(found), "changed": changed,
            "alert": bool(changed),
            "message": ("🚨 Canary file changed — possible ransomware/tampering! "
                        "Disconnect from network and restore from backup."
                        if changed else
                        "✅ Canary files intact — no tampering detected."
                        if found else
                        "No canary files yet — plant them first.")}


def create_backup(folder: str | Path, dest_zip: str | Path) -> dict:
    """Zip a folder with a SHA-256 manifest inside (verified backup)."""
    root, dest = Path(folder), Path(dest_zip)
    dest.parent.mkdir(parents=True, exist_ok=True)
    manifest = {}
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(root.rglob("*")):
            if path.is_file() and path.resolve() != dest.resolve():
                rel = path.relative_to(root).as_posix()
                manifest[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
                zf.write(path, rel)
        zf.writestr("shellhunt-backup-manifest.json",
                    json.dumps({"created": datetime.now(timezone.utc).isoformat(),
                                "files": manifest}, indent=2))
    return {"backup": str(dest), "files": len(manifest),
            "size_bytes": dest.stat().st_size}


def verify_backup(zip_path: str | Path) -> dict:
    with zipfile.ZipFile(zip_path) as zf:
        manifest = json.loads(
            zf.read("shellhunt-backup-manifest.json").decode("utf-8"))
        bad = []
        for rel, digest in manifest["files"].items():
            try:
                actual = hashlib.sha256(zf.read(rel)).hexdigest()
            except KeyError:
                actual = ""
            if actual != digest:
                bad.append(rel)
    return {"ok": not bad, "files": len(manifest["files"]), "bad": bad,
            "message": ("✅ Backup verified — every file matches its SHA-256."
                        if not bad else
                        f"🚨 Backup damaged: {len(bad)} file(s) mismatch.")}


# ---------------------------------------------------------------- Network Doctor
_COMMON_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
                 53: "DNS", 80: "HTTP", 110: "POP3", 135: "RPC",
                 139: "NetBIOS", 443: "HTTPS", 445: "SMB",
                 3306: "MySQL", 3389: "RDP", 8080: "HTTP-alt"}


def parse_arp_table(text: str) -> list[dict]:
    """Real LAN devices only: deduped, multicast/broadcast entries removed.

    Windows repeats the same multicast rows (224.0.0.x / 239.x with
    01:00:5e:* MACs) once per interface; those are system group
    addresses, not devices, and must never flood the report.
    """
    devices, seen = [], set()
    for line in (text or "").splitlines():
        m = re.search(r"((?:\d{1,3}\.){3}\d{1,3})\D+"
                      r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", line)
        if not m:
            continue
        ip = m.group(1)
        mac = m.group(2).replace("-", ":").lower()
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if (addr.is_multicast or addr.is_unspecified
                or ip.endswith((".0", ".255"))
                or mac.startswith(("01:00:5e:", "33:33:", "ff:ff:ff:"))):
            continue
        if (ip, mac) in seen:
            continue
        seen.add((ip, mac))
        devices.append({"ip": ip, "mac": mac})
    return devices


def _windows_firewall_allowed_ports() -> set | None:
    """Local ports with an enabled inbound Allow rule, or None if unknown.

    Listening on this PC is not the same as reachable: with the SMB-In
    rule disabled (the Windows default on many PCs) port 445 listens
    locally but the firewall blocks everyone else. Reporting that as
    "risky open" is a false alarm, so Network Doctor checks the
    firewall before warning. "Any" in the result means an enabled
    allow rule covers every local port.
    """
    script = (
        "Get-NetFirewallRule -Enabled True -Direction Inbound "
        "-Action Allow -ErrorAction Stop | Get-NetFirewallPortFilter | "
        "ForEach-Object { $_.LocalPort }")
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive",
             "-Command", script],
            capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return None
    ports: set = set()
    for token in re.split(r"[\s,;]+", out.stdout or ""):
        token = token.strip()
        if not token:
            continue
        if token.lower() == "any":
            ports.add("Any")
        elif token.isdigit():
            ports.add(int(token))
        elif "-" in token:
            lo, _, hi = token.partition("-")
            if lo.isdigit() and hi.isdigit():
                ports.update(range(int(lo), min(int(hi), 65535) + 1))
    return ports


def local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def network_doctor(*, arp_text: str | None = None,
                   port_probe=None, dns_probe=None,
                   firewall_probe=None) -> dict:
    """LAN snapshot: my IP, known devices, risky open ports, DNS health.

    Each listening port also gets a firewall verdict: "blocked" (no
    enabled inbound allow rule - listening locally but unreachable,
    safe), "allowed" (firewall lets others in), or "unknown".
    """
    if arp_text is None:
        try:
            arp_text = subprocess.run(
                ["arp", "-a"], capture_output=True, text=True,
                timeout=10).stdout
        except (OSError, subprocess.TimeoutExpired):
            arp_text = ""
    devices = parse_arp_table(arp_text)
    if firewall_probe is None and sys.platform.startswith("win"):
        allowed = _windows_firewall_allowed_ports()
        if allowed is not None:
            firewall_probe = lambda port: (  # noqa: E731
                "Any" in allowed or port in allowed)
    open_ports = []
    for port, name in _COMMON_PORTS.items():
        if port_probe is not None:
            is_open = bool(port_probe(port))
        else:
            with socket.socket() as sock:
                sock.settimeout(0.25)
                is_open = sock.connect_ex(("127.0.0.1", port)) == 0
        if not is_open:
            continue
        if firewall_probe is None:
            firewall = "unknown"
        else:
            try:
                firewall = "allowed" if firewall_probe(port) else "blocked"
            except Exception:  # noqa: BLE001 - verdict is best-effort
                firewall = "unknown"
        open_ports.append({"port": port, "service": name,
                           "risky": port in (21, 23, 135, 139, 445, 3389),
                           "firewall": firewall})
    try:
        resolved = (dns_probe or socket.gethostbyname)("example.com")
        dns_ok = bool(resolved)
    except OSError:
        dns_ok = False
    alerts = []
    for p in open_ports:
        if not p["risky"]:
            continue
        if p["firewall"] == "blocked":
            alerts.append(
                f"✅ {p['service']} (port {p['port']}) is listening on "
                "this PC, but the firewall blocks inbound access to it "
                "(no enabled allow rule) — safe, no action needed.")
        elif p["firewall"] == "allowed":
            alerts.append(
                f"⚠️ Risky service open AND allowed through the "
                f"firewall: {p['service']} (port {p['port']}) — other "
                "devices can reach it. Close it if you don't use it.")
        else:
            alerts.append(
                f"⚠️ Risky service open on this PC: {p['service']} "
                f"(port {p['port']}) — firewall state could not be "
                "checked; close it if you don't use it.")
    if not dns_ok:
        alerts.append("⚠️ DNS lookup failed — internet name resolution problem.")
    return {"my_ip": local_ip(), "devices": devices,
            "open_ports": open_ports, "dns_ok": dns_ok, "alerts": alerts,
            "platform": sys.platform}


def network_report_text(result: dict, language: str = "en") -> str:
    urdu = str(language).lower().startswith("ur")
    lines = [f"🩺 Network Doctor — {'meri IP' if urdu else 'my IP'}: "
             f"{result['my_ip']}  •  DNS: {'OK' if result['dns_ok'] else 'FAIL'}",
             (f"LAN devices ({len(result['devices'])}):" if not urdu
              else f"LAN par devices ({len(result['devices'])}):")]
    lines += [f"• {d['ip']}  ({d['mac']})" for d in result["devices"][:30]] \
        or ["• (none seen yet — browse/open devices first, then re-check)"]
    lines.append("Open ports on this PC: " + (
        ", ".join(f"{p['port']}/{p['service']}"
                  + (" (firewall-blocked, safe)"
                     if p.get("firewall") == "blocked" else
                     " (firewall-allowed)"
                     if p.get("firewall") == "allowed" else "")
                  for p in result["open_ports"])
        or "none of the common risky set"))
    lines += result["alerts"] or ["✅ No risky open services found."]
    return "\n".join(lines)
