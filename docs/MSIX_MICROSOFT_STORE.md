# MSIX / Microsoft Store preparation (v6.2.0)

Status: **prep files ready, not yet submitted.** Nothing here claims
the app is in the Store. The goal is a trusted-publisher Windows
install for free: Microsoft re-signs Store packages, so Store users
get no SmartScreen "unknown publisher" warning, while the GitHub
Inno Setup installer remains the direct-download channel until
SignPath signing is approved (see `docs/CODE_SIGNING.md` and
`docs/SIGNPATH_REAPPLY.md`).

## Prep files in this repo

| File | Purpose |
|---|---|
| `packaging/msix/AppxManifest.xml` | Package manifest; identity placeholders must be replaced with Partner Center values |
| `packaging/msix/store-listing.json` | Store listing text, features, keywords, certification notes |
| `scripts/check_msix_prep.py` | Validates manifest/listing and version parity before packaging |

## Maintainer steps (in order)

1. **Partner Center account** — register as an individual developer
   at <https://partner.microsoft.com/dashboard> (free for
   individuals; identity verification required). Use the maintainer
   email `khattaksadam77@gmail.com`.
2. **Reserve the app name** `ShellHunt-Pro` (Apps and games → New
   product → MSIX or PWA app). If the exact name is taken, reserve
   `ShellHunt-Pro Security Suite` and update `store-listing.json`.
3. **Copy product identity** — from Product management → Product
   identity, copy *Package/Identity/Name*, *Package/Identity/Publisher*
   and *Publisher display name* into `packaging/msix/AppxManifest.xml`,
   replacing the `REPLACE_WITH_PARTNER_CENTER_*` placeholders.
4. **Generate assets** — export the brand mark
   (`assets/shellhunt-pro-mark.svg`, same artwork as
   `scripts/make_icon.py`) at the sizes listed in
   `store-listing.json` (`assets_needed`) into `packaging/msix/Assets/`.
5. **Build the package** — from the same PyInstaller output the Inno
   installer uses (`dist/ShellHunt/`), with the Windows SDK tools:
   `makeappx pack /d <staging-dir> /p ShellHunt-Pro.msix`, where the
   staging dir contains `ShellHunt.exe`, its `_internal/` folder,
   `AppxManifest.xml` and `Assets/`. Alternatively use the MSIX
   Packaging Tool / PWABuilder. Run `python scripts/check_msix_prep.py`
   first; it must pass with no placeholders left.
6. **Submit** — upload the `.msix` in Partner Center, paste the
   listing from `store-listing.json`, add a populated-dashboard
   screenshot, set price Free, and include the certification notes
   (defensive read-only scanner; signatures are detection patterns,
   not malware).
7. **After certification** — add the Store badge/link to README,
   website and DOWNLOAD.md; keep GitHub Releases as the direct
   channel. Each new version: bump `Identity/@Version` in the
   manifest with `shellhunt/_version.py` and re-submit.

## Honest limits

- Store signing covers Store installs only; the GitHub `.exe`
  installer stays unsigned until SignPath (or a paid certificate).
- Full-trust conversion keeps the current PyInstaller behaviour,
  including writing settings under `%USERPROFILE%\.shellhunt`.
- Review can take days and may ask questions about a security tool;
  the certification notes in `store-listing.json` answer the usual
  ones in advance.
