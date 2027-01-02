# Android APK (direct download first, Play Store later)

The ShellHunt-Pro web app is already an installable PWA
(`docs/app/`: manifest + service worker + 192/512 icons). The Android APK
is a **Trusted Web Activity (TWA)** wrapping that PWA with
[Bubblewrap](https://github.com/GoogleChromeLabs/bubblewrap) — one
codebase, no separate Android app to maintain.

**Cost honesty:** direct APK download from GitHub Releases is free.
Google Play needs a one-time **$25** developer account — later, only
when Zohaib decides. Nothing here spends money.

## What's prepared in this repo

- `android/twa-manifest.json` — Bubblewrap config
  (package `io.github.zohaibanwar77.shellhunt`, host
  `zohaibanwar77.github.io`, start URL `/ShellHunt-Pro/app/index.html`,
  theme/background matching the PWA, versionName 6.3.1 / code 631).
- `docs/.well-known/assetlinks.json` — template (fingerprint placeholder).
- `.github/workflows/android-apk.yml` — manual (`workflow_dispatch`)
  signed APK + AAB build with SHA256SUMS. Note: workflow files cannot be
  pushed by the GitHub App integration; the maintainer applies it via the
  GitHub web editor or a local clone with workflow permission.
- PWA manifest verified: `id`, `lang: en`, `dir: ltr`, standalone,
  192×192 + 512×512 maskable icons present at the declared sizes.

## One-time maintainer steps

1. Create the release keystore (keep it backed up privately — losing it
   means users cannot upgrade the APK):
   `keytool -genkeypair -v -keystore android.keystore -alias shellhunt -keyalg RSA -keysize 2048 -validity 9125`
2. Add GitHub secrets: `ANDROID_KEYSTORE_BASE64`
   (`base64 -w0 android.keystore`), `ANDROID_KEYSTORE_PASSWORD`,
   `ANDROID_KEY_PASSWORD`. Never commit the keystore.
3. Run the **Android APK** workflow manually; download the artifact.
4. Get the signing fingerprint:
   `keytool -list -v -keystore android.keystore -alias shellhunt`
   (SHA-256 line) and replace the placeholder in `assetlinks.json`.
5. **Domain-root requirement:** Android verifies
   `https://zohaibanwar77.github.io/.well-known/assetlinks.json` — the
   domain root, not `/ShellHunt-Pro/.well-known/`. So the finished file
   must also be published in the `zohaibanwar77.github.io` user-site
   repo at `.well-known/assetlinks.json` (or on a custom domain root).
   Until then the APK still installs and runs, but shows a browser URL
   bar (Custom Tab fallback) instead of full-screen TWA.
6. Attach `app-release-signed.apk` + `SHA256SUMS-android.txt` to the
   GitHub release (latest + previous two policy still applies) and link
   it from the website/README download sections.

## Local build (optional)

```bash
npm install -g @bubblewrap/cli
cd android
bubblewrap update --skipVersionUpgrade
bubblewrap build --skipPwaValidation   # prompts for keystore passwords
```

Bump `appVersionName`/`appVersionCode` in `android/twa-manifest.json`
with each app release (code must always increase).
