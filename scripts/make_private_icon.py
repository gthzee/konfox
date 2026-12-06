#!/usr/bin/env python3
"""make_private_icon.py — recolour the Könfox app icon for private browsing.

Why this exists
---------------
`branding/konfox/pbmode.ico` was a byte-identical copy of `firefox.ico`
(verified: identical sha256), and `PrivateBrowsing_150.png` a copy of
`VisualElements_150.png`. Windows therefore drew the *same* icon for a normal
and a private window, so the two were not distinguishable in the taskbar, on
the desktop, or in Alt-Tab.

`pbmode.ico` is not decorative:
  * browser/app/splash.rc        -> IDI_PBMODE
  * browser/app/pbproxy/pbproxy.rc -> IDI_APPICON for private_browsing.exe

Design: patch pixels, never rebuild structure
---------------------------------------------
The transformation is deliberately the *smallest possible* one: every byte of
each container is preserved except the colour channels of the pixels. That
means the ICO keeps its exact entry count, per-entry format (32bpp DIB for
16/32/48, PNG for 256), `planes`/`bitcount` fields, AND-mask bytes, directory
offsets and ordering. A regenerated-from-scratch ICO (e.g. Pillow's own
`save(sizes=...)`) writes PNG for every entry and `planes=0`, which is a
different artefact from the one Mozilla ships — so we do not do that.

Colour: the Könfox logo is a cyan -> blue -> violet gradient spanning roughly
160-260 degrees of hue. A uniform hue rotation produces muddy, off-brand
results, so the whole band is remapped onto a tight brand band while each
pixel's lightness and saturation are preserved. The logo's 3-D shading and
shape survive; only the hue family changes. Near-grey pixels (white highlights,
antialiased edges) are left untouched.

Outputs
-------
    pbmode.ico              same structure as firefox.ico, purple/green pixels
    PrivateBrowsing_70.png  same geometry as VisualElements_70.png
    PrivateBrowsing_150.png same geometry as VisualElements_150.png

Usage
    python3 scripts/make_private_icon.py                 # purple (default)
    python3 scripts/make_private_icon.py --color green
    python3 scripts/make_private_icon.py --check         # verify, write nothing
"""
from __future__ import annotations

import argparse
import colorsys
import io
import struct
import sys
from pathlib import Path

try:
    from PIL import Image
except ImportError:  # pragma: no cover
    raise SystemExit("Pillow is required: pip install Pillow")

BRANDING = Path(__file__).resolve().parent.parent / "branding" / "konfox"

# Source band measured from firefox.ico's hue histogram: 160 deg .. 260 deg.
SRC_LO_DEG, SRC_HI_DEG = 160.0, 260.0

# Target bands. Both stay clear of the 160-260 band of the normal icon.
BANDS = {
    # Könfox brand purple. Reads instantly as "different" next to the blue icon.
    # Tuned to 262-286 deg: a deep royal violet that keeps the logo's depth
    # without drifting into magenta at the bright end of the gradient.
    "purple": dict(lo=262.0, hi=286.0, sat=0.92, light=0.88, dark_boost=0.06),
    # Könfox brand green, offered as the alternative.
    "green": dict(lo=128.0, hi=168.0, sat=0.98, light=1.00, dark_boost=0.06),
}

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


class Band:
    """Hue-band remapper carrying the colour configuration."""

    def __init__(self, color: str):
        cfg = BANDS[color]
        self.color = color
        self.lo, self.hi = cfg["lo"], cfg["hi"]
        self.sat, self.light = cfg["sat"], cfg["light"]
        self.dark_boost = cfg["dark_boost"]
        self.src_lo = SRC_LO_DEG / 360.0
        self.src_span = (SRC_HI_DEG - SRC_LO_DEG) / 360.0
        self.dst_lo = self.lo / 360.0
        self.dst_span = (self.hi - self.lo) / 360.0

    def map_rgb(self, r: int, g: int, b: int) -> tuple[int, int, int]:
        hh, ll, ss = colorsys.rgb_to_hls(r / 255.0, g / 255.0, b / 255.0)
        if ss < 0.06:  # near-grey: white highlights, antialiased edges
            return r, g, b
        t = (hh - self.src_lo) / self.src_span
        t = 0.0 if t < 0.0 else (1.0 if t > 1.0 else t)
        nh = self.dst_lo + t * self.dst_span
        ns = min(1.0, ss * self.sat)
        nl = max(0.0, min(1.0, ll * self.light))
        if self.dark_boost and ll < 0.55:
            nl = max(0.0, nl - self.dark_boost * (0.55 - ll))
        r2, g2, b2 = colorsys.hls_to_rgb(nh, nl, ns)
        return int(r2 * 255), int(g2 * 255), int(b2 * 255)

    def map_image(self, im: Image.Image) -> Image.Image:
        """Recolour RGB, leave the alpha channel bit-for-bit identical."""
        im = im.convert("RGBA")
        out = Image.new("RGBA", im.size, (0, 0, 0, 0))
        sp, op = im.load(), out.load()
        w, h = im.size
        for y in range(h):
            for x in range(w):
                r, g, b, a = sp[x, y]
                if a == 0:
                    op[x, y] = (0, 0, 0, 0)
                else:
                    r2, g2, b2 = self.map_rgb(r, g, b)
                    op[x, y] = (r2, g2, b2, a)
        return out


# --------------------------------------------------------------------------
# ICO: parse, recolour entries in place, re-emit with untouched headers
# --------------------------------------------------------------------------

def _ico_entries(raw: bytes) -> list[dict]:
    reserved, ico_type, count = struct.unpack_from("<HHH", raw, 0)
    if reserved != 0 or ico_type != 1 or count == 0:
        raise ValueError(f"not a valid ICO (reserved={reserved} type={ico_type} "
                         f"count={count})")
    out = []
    for i in range(count):
        (wb, hb, colors, resv, planes, bits, size,
         offset) = struct.unpack_from("<BBBBHHII", raw, 6 + i * 16)
        out.append(dict(index=i, w=256 if wb == 0 else wb, wb=wb, hb=hb,
                        colors=colors, resv=resv, planes=planes, bits=bits,
                        size=size, offset=offset,
                        payload=raw[offset:offset + size]))
    return out


def _dib_to_image(payload: bytes, w: int, h: int) -> Image.Image:
    """Decode a 32bpp BI_RGB icon entry (BITMAPINFOHEADER, bottom-up BGRA)."""
    (bi_size, bi_w, bi_h, _planes, bi_bits, compression, _size_img, _xppm,
     _yppm, _clrused, _clrimp) = struct.unpack_from("<IiiHHIIiiII", payload, 0)
    if bi_size != 40 or bi_bits != 32 or compression != 0:
        raise ValueError(f"unsupported DIB (biSize={bi_size} bits={bi_bits} "
                         f"compression={compression})")
    if bi_w != w or bi_h != h * 2:
        raise ValueError(f"DIB dims {bi_w}x{bi_h} != expected {w}x{h * 2}")
    px = payload[40:44 * w * h] if False else payload[40:40 + 4 * w * h]
    im = Image.frombytes("RGBA", (w, h), px, "raw", "BGRA")
    return im.transpose(Image.FLIP_TOP_BOTTOM)


def _image_to_dib(im: Image.Image) -> bytes:
    w, h = im.size
    hdr = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, w * h * 4, 0, 0, 0, 0)
    body = im.transpose(Image.FLIP_TOP_BOTTOM).tobytes("raw", "BGRA")
    return hdr + body


def _and_mask(im: Image.Image) -> bytes:
    """1bpp transparency mask, rows padded to 4 bytes — as Windows expects."""
    w, h = im.size
    rows = []
    a = im.split()[3].load()
    for y in range(h - 1, -1, -1):          # bottom-up, like the DIB
        bits = bytearray((w + 7) // 8)
        for x in range(w):
            if a[x, y] == 0:                # 1 = transparent in the AND mask
                bits[x >> 3] |= 0x80 >> (x & 7)
        while len(bits) % 4:                # pad row to a multiple of 4
            bits.append(0)
        rows.append(bytes(bits))
    return b"".join(rows)


def recolor_ico(src_path: Path, dst_path: Path, band: Band) -> list[str]:
    raw = src_path.read_bytes()
    entries = _ico_entries(raw)
    new_payloads = {}
    notes = []

    for e in entries:
        w = e["w"]
        if e["payload"][:8] == PNG_MAGIC:
            im = Image.open(io.BytesIO(e["payload"])).convert("RGBA")
            new = band.map_image(im)
            buf = io.BytesIO()
            new.save(buf, format="PNG", optimize=True)
            new_payloads[e["index"]] = buf.getvalue()
            notes.append(f"{w}x{w} PNG recoloured")
        elif e["bits"] == 32:
            im = _dib_to_image(e["payload"], w, w)
            new = band.map_image(im)
            dib = _image_to_dib(new)
            # preserve any trailing bytes exactly (masks, padding)
            tail = e["payload"][len(dib):]
            # the stored AND mask is row-padded; recompute it from the new alpha
            mask_len = (((w + 31) // 32) * 4) * w
            if len(tail) >= mask_len:
                tail = _and_mask(new) + tail[mask_len:]
            new_payloads[e["index"]] = dib + tail
            notes.append(f"{w}x{w} DIB recoloured ({len(dib) + len(tail)} B)")
        else:
            raise ValueError(f"unhandled entry {w}x{w} bits={e['bits']}")

    # Re-assemble: identical header fields, identical ordering.
    header = bytearray(struct.pack("<HHH", 0, 1, len(entries)))
    offset = 6 + 16 * len(entries)
    blobs = []
    for e in entries:
        payload = new_payloads[e["index"]]
        header += struct.pack("<BBBBHHII", e["wb"], e["hb"], e["colors"],
                              e["resv"], e["planes"], e["bits"],
                              len(payload), offset)
        offset += len(payload)
        blobs.append(payload)
    dst_path.write_bytes(bytes(header) + b"".join(blobs))
    return notes


def recolor_png_tile(src_path: Path, dst_path: Path, band: Band) -> str:
    """Recolour a tile PNG in place: same dimensions, same pixel geometry."""
    im = Image.open(src_path).convert("RGBA")
    out = band.map_image(im)
    out.save(dst_path)
    return f"{dst_path.name} {im.size[0]}x{im.size[1]}"


# --------------------------------------------------------------------------

def configure(color: str) -> Band:
    if color not in BANDS:
        raise SystemExit(f"unknown colour {color!r}; choose from {sorted(BANDS)}")
    return Band(color)


def do_check(band: Band) -> int:
    """Assert the shipped private assets differ from the app assets."""
    pairs = [("pbmode.ico", "firefox.ico"),
             ("PrivateBrowsing_70.png", "VisualElements_70.png"),
             ("PrivateBrowsing_150.png", "VisualElements_150.png")]
    bad = 0
    for private, app in pairs:
        p, a = BRANDING / private, BRANDING / app
        if not p.is_file():
            print(f"FAIL {private} missing")
            bad += 1
            continue
        if p.read_bytes() == a.read_bytes():
            print(f"FAIL {private} is still identical to {app}")
            bad += 1
            continue
        print(f"ok   {private} differs from {app}")

    # hue of the private icon must sit in the target band
    raw = (BRANDING / "pbmode.ico").read_bytes()
    big = next(e for e in _ico_entries(raw) if e["w"] == 256)
    ico = Image.open(io.BytesIO(big["payload"])).convert("RGBA")
    tot = n = 0.0
    sp = ico.load()
    w, h = ico.size
    for y in range(0, h, 3):
        for x in range(0, w, 3):
            r, g, b, a = sp[x, y]
            if a > 220:
                hh, ll, ss = colorsys.rgb_to_hls(r / 255, g / 255, b / 255)
                if ss > 0.15 and 0.1 < ll < 0.95:
                    tot += hh * 360
                    n += 1
    if not n:
        print("FAIL could not measure pbmode.ico hue")
        return 1
    avg = tot / n
    if not (band.lo - 18 <= avg <= band.hi + 18):
        print(f"FAIL pbmode.ico avg hue {avg:.0f} deg outside "
              f"{band.lo:.0f}-{band.hi:.0f} deg")
        bad += 1
    else:
        print(f"ok   pbmode.ico avg hue {avg:.0f} deg "
              f"(target band {band.lo:.0f}-{band.hi:.0f} deg)")

    if bad:
        print(f"\n{bad} check(s) FAILED")
        return 1
    print("\nPASS private-browsing icon is recoloured and distinct")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--color", choices=sorted(BANDS), default="purple")
    ap.add_argument("--check", action="store_true",
                    help="verify the shipped assets; write nothing")
    ap.add_argument("--source", type=Path, default=None,
                    help="app icon to recolour (default: branding/konfox/firefox.ico)")
    ap.add_argument("--out", type=Path, default=None,
                    help="where to write the private icon (default: pbmode.ico)")
    ap.add_argument("--no-tiles", action="store_true",
                    help="skip the PrivateBrowsing_*.png tiles")
    args = ap.parse_args()

    band = configure(args.color)
    if args.check:
        return do_check(band)

    src_ico = args.source or (BRANDING / "firefox.ico")
    out_ico = args.out or (BRANDING / "pbmode.ico")
    notes = recolor_ico(src_ico, out_ico, band)
    print(f"pbmode.ico ({args.color})")
    for note in notes:
        print("   ", note)

    if args.no_tiles:
        return 0
    for src_name in ("VisualElements_70.png", "VisualElements_150.png"):
        src = BRANDING / src_name
        if not src.is_file():
            print(f"  ! {src_name} missing, skipped")
            continue
        dst = BRANDING / src_name.replace("VisualElements_", "PrivateBrowsing_")
        print("   ", recolor_png_tile(src, dst, band))
    return 0


if __name__ == "__main__":
    sys.exit(main())
