# WordPress vulnerability matching (v6.2.0)

ShellHunt-Pro matches the WordPress core, plugin and theme versions
found in a site folder against a **curated, offline** database of
known-vulnerable versions (`shellhunt/wp_vuln_db.py`).

## How to run it

- CLI: `shellhunt --root /path/to/wordpress --wordpress-vulns`
  (exit code 1 when a critical/high match is found, 2 when the folder
  is not WordPress; a JSON report is written next to `--out`).
- GUI: Security Suite → **🧩 WP Vulns** tab, or Monitor & AI →
  **🧩 WordPress vuln check**. The WordPress deep scan includes these
  findings automatically.
- Language: English by default; Roman Urdu only when selected in
  Settings (GUI) or with `--language ur` (CLI).

Every match explains the **damage**, **possible attacks**, **how to
defend** (update to the fixed version or later, then check for
compromise) and the **benefit** of fixing, with the CVE id, CVSS
score and a public advisory source link.

## Curation and licensing — read this before adding entries

- The database is **hand-curated from public advisories** (Patchstack,
  Jetpack, NVD, OSV and similar public write-ups). Each entry names
  its source URL so a reviewer can verify the affected/fixed versions.
- It is **not** copied from the WPScan vulnerability database, and
  ShellHunt-Pro does **not** call the WPScan API or any other
  vulnerability API at runtime. WPScan's data/API terms do not permit
  free commercial reuse, so this project deliberately does not use it.
- Only widely-installed components with a public CVE are included.
  `affected_from` is set only when the advisory states a first
  vulnerable version; branch backports are recorded as a `caveat`.
- To add an entry: verify slug, affected range and fixed version in
  the advisory, add the source URL, and run
  `python -m unittest tests.test_v620_wp_vulns` (the DB validator
  rejects malformed or unsourced entries).

## Honest limits

- This is a **small curated starter set** (11 entries at v6.2.0), not
  a complete feed like WPScan/Wordfence. **No match does not mean a
  site is safe** — keep WordPress, plugins and themes updated to the
  latest release regardless.
- A match means the installed version is in a known-vulnerable range:
  update now and check admin users, modified files and logs. It is
  not proof the site was exploited.
- Matching uses version headers on disk (including inactive
  plugins/themes, whose files can still be reachable). If a version
  header cannot be read, the component is listed for manual checking
  instead of being guessed.
