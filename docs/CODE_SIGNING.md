# Code signing policy

Code signing is planned through [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/), once the project is approved by the SignPath Foundation program.

**Current ShellHunt-Pro releases are unsigned**, so Windows SmartScreen may
show an "unknown publisher" warning on first run (More info → Run anyway).
Only download ShellHunt-Pro from the official GitHub repository. Once
signing is approved, Windows binaries will be code-signed so users can
verify the publisher. In parallel, Microsoft Store / MSIX preparation
files live in `packaging/msix/` (see `docs/MSIX_MICROSOFT_STORE.md`):
Store packages are re-signed by Microsoft, giving Store installs a
trusted publisher; the GitHub installer remains unsigned until
SignPath approval. Neither route is live yet — this page will say so
plainly when that changes.

## What will be signed

- The Windows installer: `ShellHunt-Setup-<version>-Windows-x64.exe`
- The packaged desktop application executable inside the installer

Only artifacts built by **GitHub Actions from tagged releases of this public
repository** ([zohaibanwar77/ShellHunt-Pro](https://github.com/zohaibanwar77/ShellHunt-Pro))
will be submitted for signing. Locally built binaries are never signed and are
never distributed as official releases. The build is fully automated and
transparent: PyInstaller packages the Python/PySide6 application and Inno
Setup builds the installer, all inside the release workflow.

## Team roles

| Role     | Person       | GitHub                                           |
|----------|--------------|--------------------------------------------------|
| Author   | Zohaib Anwar | [@zohaibanwar77](https://github.com/zohaibanwar77) |
| Reviewer | Zohaib Anwar | [@zohaibanwar77](https://github.com/zohaibanwar77) |
| Approver | Zohaib Anwar | [@zohaibanwar77](https://github.com/zohaibanwar77) |

Zohaib Anwar is the project maintainer and repository owner. Multi-factor
authentication (MFA) is enabled on the maintainer's GitHub account, and MFA
is required for the SignPath account as well.

## Defensive purpose

ShellHunt-Pro is a **defensive, read-only static-analysis tool** for detecting
PHP web shells and suspicious code in website files. It never executes, edits,
deletes or exploits the files it scans, and it contains no offensive or
hacking functionality. It is intended for defenders triaging their own
systems or systems they are authorized to assess.

## Privacy

ShellHunt-Pro collects **no telemetry** and sends no data anywhere. Scans run
locally and reports are written only to locations the user chooses.

## License

ShellHunt-Pro is open source under the OSI-approved
[MIT License](../LICENSE). All components to be signed are built from this
repository's own source code; third-party dependencies keep their own licenses
(see the dependency license audit attached to each release).

---

## SignPath setup (maintainer notes)

One-time setup after the SignPath Foundation application is approved:

1. **Install the SignPath GitHub App** on `zohaibanwar77/ShellHunt-Pro`
   (SignPath dashboard → GitHub integration). This lets SignPath verify that
   submitted artifacts were built by this repository's GitHub Actions.
2. **Create the SignPath project** in the Foundation organization:
   - Project slug: `shellhunt-pro`
   - Artifact configuration slug: `windows-installer`
     (Authenticode-sign the installer `.exe`; sign the packaged application
     `.exe` before Inno Setup packages it, or use a nested artifact
     configuration if signing both in one submission)
   - Signing policy slug: `release-signing`
     (certificate: SignPath Foundation; approval: maintainer approves each
     signing request manually)
   - Trusted build system: GitHub Actions, this repository, release workflow
3. **Add GitHub repository secrets/variables** (Settings → Secrets and
   variables → Actions):
   - Secret `SIGNPATH_API_TOKEN` — API token of a SignPath user with
     submitter rights for the project
   - Variable `SIGNPATH_ORGANIZATION_ID` — Foundation organization ID from
     the SignPath dashboard
4. **Wire the release workflow**: after the installer is built and uploaded
   as a workflow artifact, submit it for signing and download the signed
   artifact before creating the GitHub Release. Sketch using
   [`signpath/github-action-submit-signing-request`](https://github.com/signpath/github-action-submit-signing-request)
   (verify exact inputs against the action's current README before use):

   ```yaml
   - name: Sign installer with SignPath
     if: vars.SIGNPATH_ORGANIZATION_ID != ''
     uses: signpath/github-action-submit-signing-request@v1
     with:
       api-token: ${{ secrets.SIGNPATH_API_TOKEN }}
       organization-id: ${{ vars.SIGNPATH_ORGANIZATION_ID }}
       project-slug: shellhunt-pro
       signing-policy-slug: release-signing
       artifact-configuration-slug: windows-installer
       github-artifact-id: ${{ steps.upload-unsigned.outputs.artifact-id }}
       wait-for-completion: true
       output-artifact-directory: signed
   ```

   Then attach `signed/ShellHunt-Setup-<version>-Windows-x64.exe` to the
   release instead of the unsigned build. Gating on
   `vars.SIGNPATH_ORGANIZATION_ID` keeps releases working (unsigned) until
   approval is complete.

   > Note: workflow files (`.github/workflows/*`) cannot be pushed by the
   > GitHub App integration used for this repository's automation; the
   > maintainer must apply the workflow change through the GitHub web editor
   > or a local clone with workflow permission.

5. **Approve each signing request** in the SignPath dashboard when a release
   is built (Approver role), then verify the published installer shows
   publisher "SignPath Foundation" in Windows file properties → Digital
   Signatures, and that SmartScreen no longer warns.

## Verify your download today (SHA256SUMS)

Until signing is approved, every release also ships `SHA256SUMS.txt`.
Verify before running anything:

- **Windows (PowerShell):**
  `Get-FileHash .\ShellHunt-Setup-<version>-Windows-x64.exe -Algorithm SHA256`
  and compare with the line in `SHA256SUMS.txt` from the same release.
- **Linux/macOS:** `sha256sum -c SHA256SUMS.txt` in the download folder.
- **From source:** `python scripts/make_sha256sums.py --verify SHA256SUMS.txt`

If the hash does not match, delete the file and re-download only from the
official GitHub release. A hash match proves the file is byte-identical
to the GitHub Actions build; it is not a publisher signature — that is
exactly what the SignPath application (docs/SIGNPATH_REAPPLY.md) is for.
