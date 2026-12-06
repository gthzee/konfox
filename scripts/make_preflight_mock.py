#!/usr/bin/env python3
"""Build a minimal-but-faithful Firefox checkout mock for Könfox pre-flight tests.

    python3 make_preflight_mock.py <dest> [--anchors /path/to/ff-src] [--upstream /path/to/mkv/src]

Every file is a *pristine upstream* copy, so the patcher's anchors are exercised
against real Mozilla source, not hand-written stubs. Then run:

    python3 scripts/apply_win7_patches.py <dest>          # or the individual steps
    python3 scripts/preflight_check.py <dest>
"""
from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

# ff-src anchor file -> path inside the Firefox tree
ANCHOR_MAP = {
    "config_override.h": "media/ffvpx/config_override.h",
    "config_components.h": "media/ffvpx/config_components.h",
    "avcodec_moz.build": "media/ffvpx/libavcodec/moz.build",
    "avutil_moz.build": "media/ffvpx/libavutil/moz.build",
    "ffvpx_moz.build": "media/ffvpx/moz.build",
    "codec_list.c": "media/ffvpx/libavcodec/codec_list.c",
    "parser_list.c": "media/ffvpx/libavcodec/parser_list.c",
    "avutil.symbols": "media/ffvpx/libavutil/avutil.symbols",
    "avcodec.symbols": "media/ffvpx/libavcodec/avcodec.symbols",
    "DecoderData.cpp": "dom/media/mp4/DecoderData.cpp",
    "MP4Decoder.cpp": "dom/media/mp4/MP4Decoder.cpp",
    "FFmpegAudioDecoder.cpp": "dom/media/platforms/ffmpeg/FFmpegAudioDecoder.cpp",
    "platforms_moz.build": "dom/media/platforms/moz.build",
    "mp4parse.rs": "third_party/rust/mp4parse/src/lib.rs",
    "boxes.rs": "third_party/rust/mp4parse/src/boxes.rs",
    "macros.rs": "third_party/rust/mp4parse/src/macros.rs",
    "unstable.rs": "third_party/rust/mp4parse/src/unstable.rs",
    "capi_lib.rs": "third_party/rust/mp4parse_capi/src/lib.rs",
}

# Matroska/nestegg files fetched from mozilla-firefox/firefox
UPSTREAM_MAP = {
    "nestegg.h": "media/libnestegg/include/nestegg/nestegg.h",
    "nestegg.c": "media/libnestegg/src/nestegg.c",
    "MatroskaDemuxer.cpp": "dom/media/webm/MatroskaDemuxer.cpp",
    "MatroskaDecoder.cpp": "dom/media/webm/MatroskaDecoder.cpp",
    "WebMDemuxer.cpp": "dom/media/webm/WebMDemuxer.cpp",
    "WebMDecoder.cpp": "dom/media/webm/WebMDecoder.cpp",
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("dest", type=Path)
    ap.add_argument("--anchors", type=Path,
                    default=Path("/home/user/konfox-test/ff-src"))
    ap.add_argument("--upstream", type=Path,
                    default=Path("/var/tmp/k35/src"))
    ap.add_argument("--nsis-ref", type=Path,
                    default=Path("/var/tmp/k35/nsis"),
                    help="NSIS reference cache from scripts/fetch_nsis_refs.py")
    args = ap.parse_args()
    F = args.dest
    F.mkdir(parents=True, exist_ok=True)
    (F / "mach").write_text("#!/usr/bin/env python3\n", encoding="utf-8")

    n = 0
    for src, rel in ANCHOR_MAP.items():
        s = args.anchors / src
        if not s.is_file():
            print(f"  ! anchor missing: {s}")
            continue
        d = F / rel
        d.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(s, d)
        n += 1
    for src, rel in UPSTREAM_MAP.items():
        s = args.upstream / src
        if not s.is_file():
            print(f"  ! upstream missing: {s}")
            continue
        d = F / rel
        d.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(s, d)
        n += 1

    # NSIS uninstaller sources (step 35). Real upstream copies, so the patch
    # anchors and the pre-flight wiring checks are exercised against Mozilla's
    # actual uninstaller.nsi rather than a stub.
    nsis_map = {
        "uninstaller.nsi": "browser/installer/windows/nsis/uninstaller.nsi",
        "installer.nsi": "browser/installer/windows/nsis/installer.nsi",
        "shared.nsh": "browser/installer/windows/nsis/shared.nsh",
        "uninstaller_helpers.nsh": "browser/installer/windows/nsis/uninstaller_helpers.nsh",
        "installer_helpers.nsh": "browser/installer/windows/nsis/installer_helpers.nsh",
        "telemetry.nsh": "browser/installer/windows/nsis/telemetry.nsh",
        "stub.nsh": "browser/installer/windows/nsis/stub.nsh",
        "defines.nsi.in": "browser/installer/windows/nsis/defines.nsi.in",
        "toolkit/common.nsh": "toolkit/mozapps/installer/windows/nsis/common.nsh",
        "custom.ftl": "browser/locales/en-US/installer/custom.ftl",
        "nsis.py": "python/mozbuild/mozbuild/nsis.py",
    }
    ident = args.nsis_ref.parent / "ident"
    ident_map = (
        ("WindowsDefaultBrowser.cpp", "browser/components/shell/WindowsDefaultBrowser.cpp"),
        ("nsWindowsShellService.cpp", "browser/components/shell/nsWindowsShellService.cpp"),
        ("WinTaskbar.cpp", "widget/windows/WinTaskbar.cpp"),
        ("ReinstallCheck.sys.mjs", "browser/components/ReinstallCheck.sys.mjs"),
        ("InstallerPrefs.sys.mjs", "browser/components/installerprefs/InstallerPrefs.sys.mjs"),
        ("WindowsInstallsInfo.sys.mjs", "toolkit/components/utils/WindowsInstallsInfo.sys.mjs"),
        ("pathhash.cpp", "toolkit/mozapps/update/common/pathhash.cpp"),
        ("commonupdatedir.cpp", "toolkit/mozapps/update/common/commonupdatedir.cpp"),
        ("updatehelper.h", "toolkit/mozapps/update/common/updatehelper.h"),
        ("UpdateService.sys.mjs", "toolkit/mozapps/update/UpdateService.sys.mjs"),
        ("UpdateTelemetry.sys.mjs", "toolkit/mozapps/update/UpdateTelemetry.sys.mjs"),
        ("moz.configure", "browser/moz.configure"),
    )
    for src, rel in ident_map:
        s = ident / src
        if s.is_file():
            d = F / rel
            d.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(s, d)
            n += 1
    # Step 38: AppMenu mobile promo + private-browsing icon recolour.
    ui = args.nsis_ref.parent / "ui"
    ui_map = (
        ("appmenu-viewcache.inc.xhtml",
         "browser/base/content/appmenu-viewcache.inc.xhtml"),
        ("indicator-private-browsing.svg",
         "toolkit/themes/shared/icons/indicator-private-browsing.svg"),
        ("pbm-logo.svg", "browser/themes/shared/privatebrowsing/pbm-logo.svg"),
    )
    for src, rel in ui_map:
        s = ui / src
        if s.is_file():
            d = F / rel
            d.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(s, d)
            n += 1
    if not (args.nsis_ref / "uninstaller.nsi").is_file():
        print(f"  ! NSIS refs missing in {args.nsis_ref}; "
              f"run scripts/fetch_nsis_refs.py to exercise step 35")
    for src, rel in nsis_map.items():
        s = args.nsis_ref / src
        if not s.is_file():
            continue
        d = F / rel
        d.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(s, d)
        n += 1

    # cargo checksum manifests, computed from the pristine copies
    for crate in ("mp4parse", "mp4parse_capi"):
        c = F / "third_party/rust" / crate
        if not c.is_dir():
            continue
        import hashlib
        files = {}
        for p in sorted((c / "src").rglob("*")):
            if p.is_file():
                files[p.relative_to(c).as_posix()] = hashlib.sha256(
                    p.read_bytes()).hexdigest()
        (c / ".cargo-checksum.json").write_text(
            json.dumps({"files": files, "package": None}), encoding="utf-8")
        (c / "Cargo.toml").write_text(
            f'[package]\nname = "{crate}"\nversion = "0.0.0"\n', encoding="utf-8")
        n += 1

    print(f"mock ready: {F} ({n} pristine files staged)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
