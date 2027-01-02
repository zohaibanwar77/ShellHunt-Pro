#!/usr/bin/env python3
"""Generate Microsoft Store MSIX assets from the brand icon.

Writes packaging/msix/Assets/*.png at Store sizes. Run before packaging
the .msix; assets are generated (not hand-edited) so they always match
the current brand mark.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def make_assets(out_dir=None) -> list:
    from PIL import Image
    src = Image.open(ROOT / "docs/app/icon-512.png").convert("RGBA")
    out = Path(out_dir) if out_dir else ROOT / "packaging/msix/Assets"
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for name, size in (("StoreLogo.png", (50, 50)),
                       ("Square44x44Logo.png", (44, 44)),
                       ("Square150x150Logo.png", (150, 150)),
                       ("Square310x310Logo.png", (310, 310))):
        src.resize(size, Image.LANCZOS).save(out / name)
        written.append(name)
    for name, (w, h) in (("Wide310x150Logo.png", (310, 150)),
                         ("SplashScreen.png", (620, 300))):
        canvas = Image.new("RGBA", (w, h), (8, 15, 30, 255))
        icon = src.resize((h - 20, h - 20), Image.LANCZOS)
        canvas.alpha_composite(icon, ((w - icon.width) // 2, 10))
        canvas.save(out / name)
        written.append(name)
    return written


def main() -> int:
    for name in make_assets():
        print(f"wrote packaging/msix/Assets/{name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
