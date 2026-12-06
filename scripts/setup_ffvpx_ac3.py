#!/usr/bin/env python3
"""
Stage the C-only AC-3 / E-AC-3 decoder sources from FFmpeg n9.0.1 into
`media/ffvpx/libavcodec/` and `media/ffvpx/libavutil/` for Könfox's built-in
Dolby Digital (AC-3) / Dolby Digital Plus (E-AC-3) audio decoder.

Why this is self-contained (no network download at build time):
  * The exact FFmpeg n9.0.1 translation units are vendored under
    `scripts/ffvpx_ac3_sources/` (34 files, ~360 KB). They are the same
    revision Mozilla's ffvpx already tracks (libavcodec 63.1.101 /
    libavutil 61.1.101), so they share ffvpx's existing config headers,
    TX framework (av_tx_*), crc, frame, mem and channel_layout code.
  * The four x86-asm DSP init calls (ac3dsp / fmtconvert / bswapdsp) are
    already neutralized in the vendored copies, because ffvpx sets
    HAVE_X86ASM=1 but Könfox ships no x86 assembly for these DSPs. The
    decoders therefore use the portable C fallbacks on every CPU.
  * AC-3 / E-AC-3 decoders are LGPL-2.1+ (no GPL components), matching
    ffvpx's license. The float decoder uses av_tx (AV_TX_FLOAT_MDCT),
    which ffvpx already builds and exports.

The companion `patch_ac3_eac3_audio_decoder()` step in apply_win7_patches.py
wires these sources into moz.build, config_override.h, codec_list.c,
parser_list.c, avutil.symbols and the Gecko media pipeline.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
from pathlib import Path

FFMPEG_VERSION = "9.0.1"

# Vendored translation units, relative to scripts/ffvpx_ac3_sources/.
# NOTE: ac3dec.c and eac3dec.c are #include'd by the unity wrapper
# ac3dec_float.c, so they are shipped on disk but NOT listed in moz.build
# SOURCES (listing them would duplicate ff_ac3_decoder / ff_eac3_decoder).
LIBAVCODEC_FILES = [
    "aac_ac3_parser.c",
    "aac_ac3_parser.h",
    "ac3.c",
    "ac3.h",
    "ac3_channel_layout_tab.c",
    "ac3_channel_layout_tab.h",
    "ac3_parser.c",
    "ac3_parser.h",
    "ac3_parser_internal.h",
    "ac3dec.c",
    "ac3dec.h",
    "ac3dec_data.c",
    "ac3dec_data.h",
    "ac3dec_float.c",
    "ac3defs.h",
    "ac3dsp.c",
    "ac3dsp.h",
    "ac3tab.c",
    "ac3tab.h",
    "bswapdsp.c",
    "bswapdsp.h",
    "eac3_data.c",
    "eac3_data.h",
    "eac3dec.c",
    "fmtconvert.c",
    "fmtconvert.h",
    "kbdwin.c",
    "kbdwin.h",
]

LIBAVUTIL_FILES = [
    "downmix_info.c",
    "downmix_info.h",
    "lfg.c",
    "lfg.h",
    "md5.c",
    "md5.h",
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _source_root() -> Path:
    return Path(__file__).resolve().parent / "ffvpx_ac3_sources"


def _manifest() -> list[tuple[str, Path]]:
    """(relative target path under media/ffvpx, absolute source path)."""
    root = _source_root()
    out: list[tuple[str, Path]] = []
    for name in LIBAVCODEC_FILES:
        out.append((f"libavcodec/{name}", root / "libavcodec" / name))
    for name in LIBAVUTIL_FILES:
        out.append((f"libavutil/{name}", root / "libavutil" / name))
    return out


def _version_tag() -> str:
    """Stable hash over every vendored file's content (order-independent)."""
    h = hashlib.sha256()
    for rel, src in sorted(_manifest()):
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(_sha256_file(src).encode("ascii"))
        h.update(b"\0")
    return f"{FFMPEG_VERSION}:{h.hexdigest()}"


def setup_ffvpx_ac3(firefox_dir: Path, dry_run: bool = False) -> list[str]:
    """Copy vendored AC-3/E-AC-3 sources into media/ffvpx. Idempotent."""
    ffvpx_dir = firefox_dir / "media" / "ffvpx"
    if not ffvpx_dir.is_dir():
        return []

    root = _source_root()
    if not root.is_dir():
        raise FileNotFoundError(
            f"Vendored AC-3 sources missing: {root}. "
            "Expected scripts/ffvpx_ac3_sources/ alongside this script."
        )

    manifest = _manifest()
    for rel, src in manifest:
        if not src.is_file():
            raise FileNotFoundError(f"Vendored AC-3 source missing: {src}")

    sentinel = ffvpx_dir / ".konfox-ffvpx-ac3-version"
    tag = _version_tag()

    # Fast path: sentinel matches and every target file is byte-identical.
    if sentinel.is_file() and sentinel.read_text(encoding="utf-8").strip() == tag:
        all_match = True
        for rel, src in manifest:
            dst = ffvpx_dir / rel
            if not dst.is_file() or dst.read_bytes() != src.read_bytes():
                all_match = False
                break
        if all_match:
            return []

    if dry_run:
        return [f"media/ffvpx/libavcodec + libavutil ({len(manifest)} AC-3/E-AC-3 sources)"]

    copied = 0
    for rel, src in manifest:
        dst = ffvpx_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not dst.is_file() or dst.read_bytes() != src.read_bytes():
            shutil.copyfile(src, dst)
            copied += 1

    sentinel.write_text(tag + "\n", encoding="utf-8")
    return [f"media/ffvpx/libavcodec + libavutil ({copied} AC-3/E-AC-3 sources staged)"]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Stage FFmpeg n9.0.1 AC-3/E-AC-3 decoder sources into media/ffvpx."
    )
    parser.add_argument("firefox_dir", type=Path, help="Path to Firefox source checkout")
    parser.add_argument("--dry-run", action="store_true", help="Check only; do not write files")
    args = parser.parse_args()
    touched = setup_ffvpx_ac3(args.firefox_dir, dry_run=args.dry_run)
    if touched:
        for t in touched:
            print(f"[konfox-ac3] Staged {t}")
    else:
        print("[konfox-ac3] AC-3/E-AC-3 sources already staged and up to date.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
