"""In-app update engine (v5.7.6): download + verify + launch installer.

Pure-stdlib and Qt-free so every path (asset selection, integrity check,
cancel, offline failure) is unit-testable. The GUI wraps this in a worker
thread with a progress dialog; nothing here ever raises to the caller
except DownloadCancelled, which the GUI treats as a clean user choice.

Flow for an installed copy: check GitHub latest release -> download the
installer asset to a temp folder with progress -> verify size and, when
GitHub provides it, the SHA-256 digest -> launch the installer -> the app
closes itself so Inno Setup (same AppId, CloseApplications=yes) upgrades
the existing install in place. No uninstall, no manual re-download;
settings in ~/.shellhunt are untouched by the upgrade.
"""
from __future__ import annotations

import hashlib
import os
import sys
import urllib.request
from pathlib import Path

CHUNK = 256 * 1024


class DownloadCancelled(Exception):
    """User pressed Cancel during the update download."""


class UpdateError(Exception):
    """Download finished but failed verification, or never started."""


def select_assets(release: dict) -> dict:
    """Pick installer + portable assets from a GitHub release payload."""
    installer = portable = None
    for asset in release.get("assets") or []:
        name = str(asset.get("name", ""))
        entry = {
            "name": name,
            "url": asset.get("browser_download_url", ""),
            "size": int(asset.get("size") or 0),
            "digest": str(asset.get("digest") or ""),
        }
        if name.startswith("ShellHunt-Setup-") and name.endswith(".exe"):
            installer = entry
        elif name.startswith("ShellHunt-Portable-") and name.endswith(".zip"):
            portable = entry
    return {"installer": installer, "portable": portable}


def release_highlights(body: str, limit: int = 6) -> list[str]:
    """First bullet lines of the release notes, for the update dialog."""
    out = []
    for line in str(body or "").splitlines():
        text = line.strip()
        if text.startswith(("- ", "* ")):
            out.append(text[2:].strip())
            if len(out) >= limit:
                break
    return out


def install_kind(executable: str | None = None,
                 frozen: bool | None = None,
                 platform: str | None = None) -> str:
    """'installed' | 'portable' | 'source'.

    An Inno Setup install always has its uninstaller (unins000.exe) next
    to ShellHunt.exe; the portable zip never does. Source runs (python
    shellhunt_gui.py) update through git / the download page instead.
    """
    is_frozen = bool(getattr(sys, "frozen", False)) if frozen is None else frozen
    if not is_frozen or not (platform or sys.platform).startswith("win"):
        # Linux/macOS source runs update via git pull, never by
        # downloading the Windows installer/portable zip.
        return "source"
    exe = Path(executable or sys.executable)
    for candidate in exe.parent.glob("unins*.exe"):
        if candidate.is_file():
            return "installed"
    return "portable"


def verify_file(path: Path, size: int = 0, digest: str = "") -> None:
    """Raise UpdateError unless size (and sha256 digest, if given) match."""
    actual_size = path.stat().st_size
    if size and actual_size != size:
        raise UpdateError(
            f"Download incomplete ({actual_size} of {size} bytes). "
            "Please try again.")
    if digest.startswith("sha256:"):
        expected = digest.split(":", 1)[1].strip().lower()
        hasher = hashlib.sha256()
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(CHUNK), b""):
                hasher.update(block)
        if hasher.hexdigest() != expected:
            raise UpdateError(
                "Downloaded file failed its SHA-256 integrity check, "
                "so it was not run. Please try again.")


def download_asset(asset: dict, dest_dir: Path, progress=None,
                   cancel_event=None, opener=None,
                   timeout: float = 30.0) -> Path:
    """Download one release asset with progress + cancel + verification.

    Writes to ``<name>.part`` first and only renames after verification,
    so a cancelled/failed download can never be launched by mistake.
    ``progress(done_bytes, total_bytes)`` is called per chunk.
    """
    url = asset.get("url", "")
    name = Path(asset.get("name", "")).name
    if not url or not name:
        raise UpdateError("Update download link is missing.")
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    part = dest_dir / (name + ".part")
    final = dest_dir / name
    request = urllib.request.Request(
        url, headers={"User-Agent": "ShellHunt-Pro-Updater"})
    open_fn = opener or urllib.request.urlopen
    total = int(asset.get("size") or 0)
    done = 0
    try:
        with open_fn(request, timeout=timeout) as response, \
                part.open("wb") as handle:
            if not total:
                total = int(response.headers.get("Content-Length") or 0)
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise DownloadCancelled()
                block = response.read(CHUNK)
                if not block:
                    break
                handle.write(block)
                done += len(block)
                if progress is not None:
                    progress(done, total)
    except DownloadCancelled:
        part.unlink(missing_ok=True)
        raise
    except Exception as exc:
        part.unlink(missing_ok=True)
        raise UpdateError(f"Download failed: {exc}") from exc
    try:
        verify_file(part, size=int(asset.get("size") or 0),
                    digest=str(asset.get("digest") or ""))
    except UpdateError:
        part.unlink(missing_ok=True)
        raise
    os.replace(part, final)
    return final


def update_download_dir() -> Path:
    """Where update downloads land (temp, per-user, space-safe)."""
    import tempfile
    return Path(tempfile.gettempdir()) / "ShellHunt-Update"
