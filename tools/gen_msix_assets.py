#!/usr/bin/env python3
"""Generate the MSIX visual assets for osb-bridge.

Reads the committed 2048x2048 render of the Open Source Box logo
(packaging/msix/logo-master.png, rendered from assets/favicon.svg), then writes
every scale and target-size variant that the package manifest
(packaging/msix/AppxManifest.xml) and Windows look for, into
packaging/msix/Assets/. Only the Python standard library and Pillow are used.

Usage:
  python3 tools/gen_msix_assets.py            # write the assets
  python3 tools/gen_msix_assets.py --check    # verify committed assets are current
  python3 tools/gen_msix_assets.py --store-tile OUT.png   # 300x300 Store listing icon

If assets/favicon.svg changes, re-render it at 2048x2048 on a transparent
background and save it as packaging/msix/logo-master.png, then run this script.
"""
import argparse
import io
import math
import os
import sys

from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MASTER_PNG = os.path.join(ROOT, "packaging", "msix", "logo-master.png")
OUT = os.path.join(ROOT, "packaging", "msix", "Assets")
MASTER = 2048

SCALES = {100: 1.0, 125: 1.25, 150: 1.5, 200: 2.0, 400: 4.0}
SQUARE = {"Square44x44Logo": 44, "Square71x71Logo": 71, "Square150x150Logo": 150,
          "Square310x310Logo": 310, "StoreLogo": 50}
TARGET_SIZES = [16, 20, 24, 30, 32, 36, 40, 44, 48, 60, 64, 72, 80, 96, 256]
WIDE = (310, 150)


def render_master():
    im = Image.open(MASTER_PNG).convert("RGBA")
    if im.size != (MASTER, MASTER):
        sys.exit("logo-master.png must be %dx%d" % (MASTER, MASTER))
    return im


def square(master, size):
    return master.resize((size, size), Image.LANCZOS)


def wide(master, w, h):
    canvas = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    side = int(math.floor(h * 0.8 + 0.5))
    icon = square(master, side)
    canvas.paste(icon, ((w - side) // 2, (h - side) // 2), icon)
    return canvas


def png_bytes(im):
    b = io.BytesIO()
    im.save(b, format="PNG", optimize=False, compress_level=9)
    return b.getvalue()


def build_all():
    master = render_master()
    files = {}
    for base, px in SQUARE.items():
        files[base + ".png"] = png_bytes(square(master, px))
        for s, f in SCALES.items():
            files["%s.scale-%d.png" % (base, s)] = png_bytes(square(master, int(math.floor(px * f + 0.5))))
    for t in TARGET_SIZES:
        img = png_bytes(square(master, t))
        files["Square44x44Logo.targetsize-%d.png" % t] = img
        files["Square44x44Logo.targetsize-%d_altform-unplated.png" % t] = img
        files["Square44x44Logo.targetsize-%d_altform-lightunplated.png" % t] = img
    files["Wide310x150Logo.png"] = png_bytes(wide(master, *WIDE))
    for s, f in SCALES.items():
        files["Wide310x150Logo.scale-%d.png" % s] = png_bytes(wide(master, int(math.floor(WIDE[0] * f + 0.5)), int(math.floor(WIDE[1] * f + 0.5))))
    files["StoreTile300x300.png"] = png_bytes(square(master, 300))
    files["StoreLogo300x300.png"] = files["StoreTile300x300.png"]
    return files


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--store-tile")
    args = ap.parse_args()
    files = build_all()
    if args.store_tile:
        with open(args.store_tile, "wb") as f:
            f.write(files["StoreTile300x300.png"])
        return
    if args.check:
        bad = []
        for name, data in sorted(files.items()):
            p = os.path.join(OUT, name)
            if not os.path.exists(p):
                bad.append("missing " + name)
            else:
                # Compare decoded pixels and size, not PNG bytes: different Pillow
                # or zlib versions can encode the same image differently.
                try:
                    have = Image.open(p).convert("RGBA")
                    want = Image.open(io.BytesIO(data)).convert("RGBA")
                    if have.size != want.size or have.tobytes() != want.tobytes():
                        bad.append("differs %s (committed %s, regenerated %s)" % (name, have.size, want.size))
                except Exception as e:  # unreadable file
                    bad.append("unreadable %s (%s)" % (name, e))
        extra = sorted(set(os.listdir(OUT)) - set(files)) if os.path.isdir(OUT) else []
        bad += ["unexpected " + e for e in extra]
        if bad:
            print("\n".join(bad))
            sys.exit(1)
        print("MSIX assets up to date (%d files)" % len(files))
        return
    os.makedirs(OUT, exist_ok=True)
    for name in os.listdir(OUT):
        if name not in files:
            os.remove(os.path.join(OUT, name))
    for name, data in files.items():
        with open(os.path.join(OUT, name), "wb") as f:
            f.write(data)
    print("wrote %d files to %s" % (len(files), OUT))


if __name__ == "__main__":
    main()
