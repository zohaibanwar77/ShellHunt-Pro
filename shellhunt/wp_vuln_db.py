"""Curated offline WordPress vulnerability database (v6.2.0).

Hand-curated by the ShellHunt-Pro maintainer from public advisories.
Every entry names its public source; nothing here is copied from the
WPScan vulnerability database or any commercial feed, and no WPScan
API (or any other API) is called at runtime — matching is fully
offline against the versions found on disk.

Curation rules (see docs/WORDPRESS_VULNS.md):
- Only widely-installed core/plugin/theme components with a public CVE.
- ``affected_from`` is the first vulnerable version when the advisory
  states one, else ``None`` (all versions before ``fixed_in``).
- ``fixed_in`` is the first fixed version named by the advisory.
- ``caveat`` records branch backports so a patched older branch is
  not misreported as a confirmed compromise — a version match is a
  "check and update" signal, never proof of exploitation.
- Entries are added/removed only with a source URL a reviewer can open.

This is a small curated starter set, NOT a complete vulnerability
feed: no match does not mean a site is safe. Always update WordPress,
plugins and themes to the latest release.
"""

DB_VERSION = "2027.01.02"
DB_CURATED = "2027-01-02"

ENTRIES = [
    {
        "kind": "core", "slug": "wordpress", "name": "WordPress core",
        "cve": "CVE-2022-21661", "severity": "high", "cvss": 8.0,
        "title": "SQL injection via WP_Query (through plugins/themes)",
        "affected_from": "3.7", "fixed_in": "5.8.3",
        "damage": "A plugin or theme using WP_Query in a certain way can "
                  "be turned into SQL injection against the site database.",
        "attacks": "Database data theft, admin account creation, full "
                   "site takeover through a vulnerable extension.",
        "caveat": "Security backports fixed older branches too "
                  "(5.7.5, 5.6.7, ... 3.7.37); if you are on a patched "
                  "branch release, update to the latest core anyway.",
        "source": "https://avd.aquasec.com/nvd/2022/cve-2022-21661/",
    },
    {
        "kind": "plugin", "slug": "wp-file-manager", "name": "File Manager",
        "cve": "CVE-2020-25213", "severity": "critical", "cvss": 9.8,
        "title": "Unauthenticated arbitrary file upload / remote code execution",
        "affected_from": "6.0", "fixed_in": "6.9",
        "damage": "Anyone on the internet could upload a PHP web shell "
                  "without logging in — complete server compromise. "
                  "Mass-exploited in 2020 (CISA KEV listed).",
        "attacks": "Web shell upload, remote code execution, data theft, "
                   "ransomware staging.",
        "caveat": "Deactivating is not enough: the vulnerable connector "
                  "file stays reachable until the plugin is updated or "
                  "deleted.",
        "source": "https://www.sentinelone.com/vulnerability-database/cve-2020-25213/",
    },
    {
        "kind": "theme", "slug": "bricks", "name": "Bricks Builder theme",
        "cve": "CVE-2024-25600", "severity": "critical", "cvss": 9.8,
        "title": "Unauthenticated remote code execution",
        "affected_from": None, "fixed_in": "1.9.6.1",
        "damage": "An unauthenticated visitor could execute arbitrary PHP "
                  "code through the theme's query handling — full site "
                  "takeover, actively exploited in February 2024.",
        "attacks": "Remote code execution, web shell, security-plugin "
                   "disabling, data theft.",
        "caveat": "",
        "source": "https://patchstack.com/articles/critical-rce-patched-in-bricks-builder-theme/",
    },
    {
        "kind": "plugin", "slug": "litespeed-cache", "name": "LiteSpeed Cache",
        "cve": "CVE-2024-28000", "severity": "critical", "cvss": 9.8,
        "title": "Unauthenticated privilege escalation to administrator",
        "affected_from": "1.9", "fixed_in": "6.4",
        "damage": "A weak security hash let an unauthenticated visitor act "
                  "as an administrator and take over the site.",
        "attacks": "Admin account takeover, plugin/theme code editing, "
                   "full compromise.",
        "caveat": "",
        "source": "https://phpwarden.io/advisories/CVE-2024-28000",
    },
    {
        "kind": "plugin", "slug": "elementor", "name": "Elementor Website Builder",
        "cve": "CVE-2022-1329", "severity": "critical", "cvss": 8.8,
        "title": "Authenticated (subscriber+) remote code execution",
        "affected_from": "3.6.0", "fixed_in": "3.6.3",
        "damage": "Any logged-in user, even a subscriber, could upload a "
                  "malicious plugin archive and execute PHP code.",
        "attacks": "Remote code execution by low-privileged accounts, "
                   "site takeover.",
        "caveat": "Only versions 3.6.0-3.6.2 are affected; earlier and "
                  "later versions are not vulnerable to this CVE.",
        "source": "https://patchstack.com/articles/critical-vulnerability-fixed-in-elementor-plugin/",
    },
    {
        "kind": "plugin", "slug": "contact-form-7", "name": "Contact Form 7",
        "cve": "CVE-2020-35489", "severity": "critical", "cvss": 10.0,
        "title": "Unauthenticated unrestricted file upload",
        "affected_from": None, "fixed_in": "5.3.2",
        "damage": "Special characters in an uploaded filename bypassed "
                  "file-type checks, allowing a web shell upload with no "
                  "login.",
        "attacks": "Web shell upload, remote code execution, defacement, "
                   "spam/SEO injection.",
        "caveat": "",
        "source": "https://osv.dev/vulnerability/CVE-2020-35489",
    },
    {
        "kind": "plugin", "slug": "duplicator", "name": "Duplicator",
        "cve": "CVE-2020-11738", "severity": "high", "cvss": 7.5,
        "title": "Unauthenticated arbitrary file download (path traversal)",
        "affected_from": None, "fixed_in": "1.3.28",
        "damage": "Anyone could download arbitrary server files, including "
                  "wp-config.php with database credentials. "
                  "Mass-exploited in 2020 (CISA KEV listed).",
        "attacks": "Database credential theft, backup theft, full "
                   "compromise chain.",
        "caveat": "Duplicator Pro was fixed separately in 3.8.7.1.",
        "source": "https://www.cvebeacon.com/blog/cve-2020-11738",
    },
    {
        "kind": "plugin", "slug": "woocommerce", "name": "WooCommerce",
        "cve": "CVE-2021-32789", "severity": "high", "cvss": 7.5,
        "title": "Unauthenticated SQL injection in the Store API",
        "affected_from": "3.3", "fixed_in": "5.5.1",
        "damage": "An unauthenticated visitor could run read-only SQL "
                  "queries against the store database — orders, customers "
                  "and admin data exposed.",
        "attacks": "Customer/order data theft, credential hash theft, "
                   "store takeover chain.",
        "caveat": "Every affected branch got its own patch release "
                  "(5.4.2, 4.9.3, 3.3.6, ...). If you run a patched "
                  "branch build, still update to the latest WooCommerce.",
        "source": "https://security.snyk.io/vuln/SNYK-PHP-WOOCOMMERCEWOOCOMMERCEBLOCKS-1533591",
    },
    {
        "kind": "plugin", "slug": "updraftplus", "name": "UpdraftPlus",
        "cve": "CVE-2022-0633", "severity": "high", "cvss": 8.5,
        "title": "Authenticated (subscriber+) backup download",
        "affected_from": "1.16.7", "fixed_in": "1.22.3",
        "damage": "Any logged-in user, even a subscriber, could download "
                  "the latest site/database backup — credentials and "
                  "personal data included.",
        "attacks": "Backup theft, credential theft, site cloning and "
                   "takeover.",
        "caveat": "UpdraftPlus Premium was fixed separately in 2.22.3.",
        "source": "https://jetpack.com/resources/severe-vulnerability-fixed-in-updraftplus-1-22-3/",
    },
    {
        "kind": "plugin", "slug": "essential-addons-for-elementor-lite",
        "name": "Essential Addons for Elementor",
        "cve": "CVE-2023-32243", "severity": "critical", "cvss": 9.8,
        "title": "Unauthenticated privilege escalation (password reset)",
        "affected_from": "5.4.0", "fixed_in": "5.7.2",
        "damage": "The password-reset function did not validate the reset "
                  "key, so anyone who knew a username could reset that "
                  "user's password — including an administrator's.",
        "attacks": "Admin account takeover, full site compromise.",
        "caveat": "Actively exploited in May 2023; check admin users and "
                  "passwords after updating.",
        "source": "https://patchstack.com/articles/critical-privilege-escalation-in-essential-addons-for-elementor-plugin-affecting-1-million-sites/",
    },
    {
        "kind": "plugin", "slug": "all-in-one-seo-pack", "name": "All in One SEO",
        "cve": "CVE-2021-25036", "severity": "high", "cvss": 8.8,
        "title": "Authenticated privilege escalation via REST API",
        "affected_from": "4.0.0", "fixed_in": "4.1.5.3",
        "damage": "A case-sensitivity bug in REST API permission checks let "
                  "low-privileged users reach protected endpoints, "
                  "potentially leading to remote code execution.",
        "attacks": "Privilege escalation, settings takeover, remote code "
                   "execution chain.",
        "caveat": "",
        "source": "https://nvd.nist.gov/vuln/detail/cve-2021-25036",
    },
]


def export_db() -> dict:
    """JSON-serialisable DB for the signed rules feed (auto-fresh)."""
    return {"version": DB_VERSION, "curated": DB_CURATED,
            "entries": ENTRIES}
