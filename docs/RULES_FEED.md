# Signature & rule auto-update (rules feed)

ShellHunt-Pro keeps its detection data fresh without a full app update:

- **Feed manifest:** `docs/rules-feed.json` in this repo (served from
  GitHub) lists each data file with its **version, HTTPS URL, size and
  SHA-256**.
- **Files:** `signatures.json` (signature/hash database) and
  `rules.json` (detection weights/patterns) and `wp-vuln-db.json` (WordPress vulnerability database, auto-fresh). Data only — nothing
  downloaded is ever executed.
- **Verification:** a file is applied only when the downloaded bytes
  hash to the manifest SHA-256 and parse as a JSON object. Writes are
  atomic (`.part` → rename), so a failed or tampered download can never
  corrupt the working database; the old database keeps working offline.
- **Where it lands:** `~/.shellhunt/signatures.json` and
  `~/.shellhunt/rules.json`, which the scanner prefers over the bundled
  copies. Your settings are untouched.
- **Schedule:** the GUI checks in the background at most **once a day**
  (Settings → "Auto-update signatures & rules daily", on by default,
  English status line shows installed versions). Manual check anytime:
  Settings → "Update signatures & rules now", or CLI
  `shellhunt --update-rules` / `shellhunt --rules-status`.

## Maintainer: publishing new detection data

1. Edit `shellhunt/signatures.json` and/or `rules.json`.
2. Bump that file's `"version"` field (date-style, e.g. `2027.01.15`).
3. Run `python scripts/make_rules_feed.py` to regenerate the manifest
   with fresh SHA-256 pins.
4. Commit all three files together. Installed copies pick the update up
   on their next daily check — no new release needed.

The manifest carries a `manifest_sha256` integrity digest over the file list; the app verifies it before applying anything, so a tampered manifest is rejected whole. A CycloneDX SBOM (`docs/sbom.cdx.json`, regenerate with `scripts/make_sbom.py`) lists components and data-file hashes for supply-chain review.
