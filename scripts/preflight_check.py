#!/usr/bin/env python3
"""
Könfox AC-3/E-AC-3 pre-flight checker.

Run this AFTER apply_win7_patches.py and BEFORE `./mach build`. It catches the
failure modes that otherwise only surface deep into a Firefox configure/build:

  1. moz.build list ordering — Mozilla's exact StrictOrderingOnAppendList rule
     (case-insensitive sort, enforced per `+=` block). This is what produces
     `UnsortedError: ... we expected "avsscanf.c" but got "downmix_info.c"`.
  2. Every source/header referenced by the AC-3 blocks actually exists.
  3. No duplicate entries in SOURCES / SOURCE_HEADERS.
  4. The unity-wrapper trap: ac3dec.c / eac3dec.c must be on disk but NOT listed
     in SOURCES (ac3dec_float.c #includes them).
  5. ffvpx config switches, codec/parser registration, libavutil symbol exports.
  6. Gecko pipeline wiring (DecoderData / FFmpegAudioDecoder / MP4Decoder).
  7. Rust demuxer patches applied and .cargo-checksum.json consistent.

Usage:  python3 preflight_check.py /path/to/firefox [--konfox /path/to/konfox]
Exit 0 = safe to build; exit 1 = problems found (listed).
"""
from __future__ import annotations

import argparse
import subprocess
import ast
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

SORTED_VARS = {
    "SOURCES", "UNIFIED_SOURCES", "HOST_SOURCES", "GENERATED_SOURCES",
    "GENERATED_UNIFIED_SOURCES", "SOURCE_HEADERS", "LOCAL_INCLUDES", "EXPORTS",
}

AC3_CODEC_SOURCES = [
    "aac_ac3_parser.c", "ac3.c", "ac3_channel_layout_tab.c", "ac3_parser.c",
    "ac3dec_data.c", "ac3dec_float.c", "ac3dsp.c", "ac3tab.c", "bswapdsp.c",
    "eac3_data.c", "fmtconvert.c", "kbdwin.c",
]
AC3_CODEC_HEADERS = [
    "aac_ac3_parser.h", "ac3.h", "ac3_channel_layout_tab.h", "ac3_parser.h",
    "ac3_parser_internal.h", "ac3dec.h", "ac3dec_data.h", "ac3defs.h",
    "ac3dsp.h", "ac3tab.h", "bswapdsp.h", "eac3_data.h", "fmtconvert.h", "kbdwin.h",
]
AC3_UTIL_SOURCES = ["downmix_info.c", "lfg.c", "md5.c"]
AC3_UTIL_HEADERS = ["downmix_info.h", "lfg.h", "md5.h"]
NEW_SYMBOLS = [
    "av_bessel_i0", "av_channel_layout_index_from_channel",
    "av_downmix_info_update_side_data", "av_lfg_init", "av_lfg_init_from_data",
]

problems: list[str] = []
notes: list[str] = []


def bad(msg: str) -> None:
    problems.append(msg)


def ok(msg: str) -> None:
    notes.append("  OK  " + msg)


def target_root(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return target_root(node.value)
    if isinstance(node, ast.Subscript):
        return target_root(node.value)
    return None


def list_strings(node: ast.AST) -> list[str] | None:
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    out = []
    for el in node.elts:
        if isinstance(el, ast.Constant) and isinstance(el.value, str):
            out.append(el.value)
        else:
            return None
    return out


def check_ordering(path: Path) -> None:
    """Replicates mozbuild util.StrictOrderingOnAppendList.ensure_sorted."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except SyntaxError as e:
        bad(f"{path}: moz.build syntax error line {e.lineno}: {e.msg}")
        return
    blocks = 0
    for node in ast.walk(tree):
        if not (isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add)):
            continue
        name = target_root(node.target)
        if name not in SORTED_VARS:
            continue
        items = list_strings(node.value)
        if not items or len(items) < 2:
            continue
        blocks += 1
        srtd = sorted(items, key=lambda x: x.lower())
        if srtd != items:
            for i, orig in enumerate(items):
                if orig != srtd[i]:
                    bad(
                        f'{path}:{node.lineno}: UnsortedError in {name} += [...] '
                        f'at element {i}: expected "{srtd[i]}" but got "{orig}"'
                    )
                    break
    ok(f"{path.name}: {blocks} ordering-checked blocks sorted")


def check_lists_exist_and_unique(mb: Path, subdir: Path, var: str, added: list[str]) -> None:
    tree = ast.parse(mb.read_text(encoding="utf-8", errors="replace"))
    seen: dict[str, int] = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add)):
            continue
        if target_root(node.target) != var:
            continue
        items = list_strings(node.value)
        if items is None:
            continue
        for f in items:
            seen[f] = seen.get(f, 0) + 1
    dups = {f: c for f, c in seen.items() if c > 1}
    if dups:
        bad(f"{mb}: duplicate {var} entries: {dups}")
    for f in added:
        if f not in seen:
            bad(f"{mb}: expected {var} entry missing: {f}")
        if not (subdir / f).is_file():
            bad(f"{subdir}/{f}: referenced by {var} but file does not exist")
    if not dups:
        ok(f"{subdir.name}/{var}: {len(added)} AC-3 entries present, unique, files exist")


def contains(path: Path, needles: list[str], label: str) -> None:
    if not path.is_file():
        bad(f"{path}: missing")
        return
    t = path.read_text(encoding="utf-8", errors="replace")
    miss = [n for n in needles if n not in t]
    if miss:
        bad(f"{path}: {label} missing {miss}")
    else:
        ok(f"{path.name}: {label}")


def strip_c_comments_and_literals(t: str) -> str:
    """Remove //, /* */ comments and "..." / '...' literals so brace counting
    and case-label scans are not fooled by text inside strings."""
    out = []
    i, n = 0, len(t)
    while i < n:
        c = t[i]
        if c == '/' and i + 1 < n and t[i + 1] == '/':
            j = t.find('\n', i)
            i = n if j < 0 else j
        elif c == '/' and i + 1 < n and t[i + 1] == '*':
            j = t.find('*/', i + 2)
            i = n if j < 0 else j + 2
        elif c in '"\'':
            q = c
            i += 1
            while i < n:
                if t[i] == '\\':
                    i += 2
                    continue
                if t[i] == q:
                    i += 1
                    break
                i += 1
        else:
            out.append(c)
            i += 1
    return ''.join(out)


def check_braces_balance(path: Path) -> None:
    if not path.is_file():
        bad(f"{path}: missing")
        return
    code = strip_c_comments_and_literals(path.read_text(encoding="utf-8", errors="replace"))
    for open_c, close_c, label in (('{', '}', "braces"), ('(', ')', "parens")):
        delta = code.count(open_c) - code.count(close_c)
        if delta != 0:
            bad(f"{path}: unbalanced {label} ({delta:+d}) — patch broke the file")
    else:
        ok(f"{path.name}: braces/parens balanced")


def check_matroska_wiring(F: Path) -> None:
    """Step 34 — AC-3/E-AC-3 must survive the Matroska (.mkv/.mka) path too.

    The MP4 wiring alone is not enough: .mkv goes through libnestegg +
    MatroskaDemuxer, and an unknown codec there is *silently* dropped.
    """
    nh = F / "media/libnestegg/include/nestegg/nestegg.h"
    nc = F / "media/libnestegg/src/nestegg.c"
    md = F / "dom/media/webm/MatroskaDemuxer.cpp"
    mdec = F / "dom/media/webm/MatroskaDecoder.cpp"

    contains(nh, ["#define NESTEGG_CODEC_AC3", "#define NESTEGG_CODEC_EAC3"],
             "libnestegg public codec ids")
    if nh.is_file():
        t = nh.read_text(encoding="utf-8", errors="replace")
        # strip the trailing /**< ... */ doc comments before matching
        code = strip_c_comments_and_literals(t)
        vals = re.findall(r"^#define\s+NESTEGG_CODEC_(\w+)\s+(\d+)\b", code, re.M)
        nums = [int(v) for _, v in vals]
        if not vals:
            bad(f"{nh}: no NESTEGG_CODEC_* numeric ids parsed")
        elif len(nums) != len(set(nums)):
            bad(f"{nh}: duplicate NESTEGG_CODEC_* numeric values {vals}")
        else:
            ok(f"nestegg.h: {len(nums)} codec ids, all values unique")
        ids = dict(vals)
        if "AC3" in ids and "EAC3" in ids and ids["AC3"] == ids["EAC3"]:
            bad(f"{nh}: AC3 and EAC3 share a codec id")

    contains(nc, ['#define TRACK_ID_AC3                "A_AC3"',
                  '#define TRACK_ID_EAC3               "A_EAC3"',
                  "return NESTEGG_CODEC_AC3;", "return NESTEGG_CODEC_EAC3;"],
             "Matroska CodecID strings + mapping")
    if nc.is_file():
        t = nc.read_text(encoding="utf-8", errors="replace")
        i = t.find("nestegg_track_codec_data_count(nestegg")
        j = t.find("\n}\n", i)
        body = t[i:j] if i >= 0 and j > i else ""
        if not body:
            bad(f"{nc}: nestegg_track_codec_data_count() not found")
        elif "NESTEGG_CODEC_AC3" not in body or "NESTEGG_CODEC_EAC3" not in body:
            bad(f"{nc}: AC3/EAC3 not in the zero-CodecPrivate group — "
                "nestegg_track_codec_data_count() returns -1 and the audio "
                "track is dropped")
        else:
            ok("nestegg.c: AC3/EAC3 report zero CodecPrivate headers")

    contains(md, ["case NESTEGG_CODEC_AC3:", "case NESTEGG_CODEC_EAC3:",
                  '"audio/ac3"', '"audio/eac3"'],
             "MatroskaDemuxer codec -> MIME")
    if md.is_file():
        t = strip_c_comments_and_literals(md.read_text(encoding="utf-8", errors="replace"))
        i = t.find("MatroskaDemuxer::SetContainerAudioCodecInfo")
        j = t.find("\n}\n", i)
        body = t[i:j] if i >= 0 and j > i else ""
        if not body:
            bad(f"{md}: SetContainerAudioCodecInfo() not found")
        else:
            cases = re.findall(r"case\s+(NESTEGG_CODEC_\w+)\s*:", body)
            dupes = {c for c in cases if cases.count(c) > 1}
            if dupes:
                bad(f"{md}: duplicate case labels {sorted(dupes)} (compile error)")
            else:
                ok(f"MatroskaDemuxer: {len(cases)} unique audio case labels")

    contains(mdec, ['"ac-3"', '"ec-3"', '"audio/ac3"_ns', '"audio/eac3"_ns'],
             "MatroskaDecoder codec strings + MIME")

    for p in (nh, nc, md, mdec):
        check_braces_balance(p)

    # Cross-file consistency: the MIME the demuxer emits must be the MIME the
    # FFmpeg audio decoder maps to a codec id, or playback stays silent.
    fad = F / "dom/media/platforms/ffmpeg/FFmpegAudioDecoder.cpp"
    if md.is_file() and fad.is_file():
        a = md.read_text(encoding="utf-8", errors="replace")
        b = fad.read_text(encoding="utf-8", errors="replace")
        for mime, cid in (('"audio/ac3"', "AV_CODEC_ID_AC3"),
                          ('"audio/eac3"', "AV_CODEC_ID_EAC3")):
            if mime in a and cid not in b:
                bad(f"{fad}: {mime} is emitted by MatroskaDemuxer but {cid} "
                    "is not mapped — no decoder would be created")
        ok("Matroska MIME types match FFmpegAudioDecoder codec ids")


def check_nsis_uninstall_options(F: Path, konfox: Path | None) -> None:
    """Step 35 must be complete, or makensis fails / the page never appears."""
    nsi = F / "browser/installer/windows/nsis/uninstaller.nsi"
    inc = F / "browser/installer/windows/nsis/konfox-uninstall-data.nsh"
    ftl = F / "browser/locales/en-US/installer/custom.ftl"
    staging = F / "python/mozbuild/mozbuild/nsis.py"

    if not nsi.is_file():
        return  # not a browser checkout; nothing to check
    if not inc.is_file():
        bad("NSIS uninstall options: konfox-uninstall-data.nsh was not staged")
        return
    ok("NSIS uninstall options: include staged")

    wiring = [
        "!include konfox-uninstall-data.nsh",
        "UninstPage custom un.preRemoveData un.leaveRemoveData",
        'InitInstallOptionsFile "unremovedata.ini"',
        "Call un.KonfoxInitRemovalOptions",
        "Call un.KonfoxParseRemovalArgs",
        "Call un.KonfoxRemoveSelectedData",
    ]
    contains(nsi, wiring, "NSIS uninstall options wiring")

    t = nsi.read_text(encoding="utf-8", errors="replace")
    i_confirm = t.find("UninstPage custom un.preConfirm")
    i_new = t.find("UninstPage custom un.preRemoveData")
    i_files = t.find("MUI_UNPAGE_INSTFILES")
    if not (0 < i_confirm < i_new < i_files):
        bad("NSIS uninstall options: page must sit between un.preConfirm and INSTFILES")
    else:
        ok("NSIS uninstall options: page order correct")

    # Without this the staging step never copies the include and makensis dies
    # with "!include: could not find".
    if staging.is_file():
        if '"nsis/konfox-uninstall-data.nsh"' in staging.read_text(encoding="utf-8", errors="replace"):
            ok("NSIS uninstall options: registered in _INSTALLER_BASE_FILES")
        else:
            bad("NSIS uninstall options: missing from nsis.py _INSTALLER_BASE_FILES "
                "(makensis would not find the include)")

    # Every $(KONFOX_*) LangString must exist in custom.ftl, or preprocess-locale
    # emits nothing for it and the page shows a literal $(...) token.
    used = set(re.findall(r"\$\((KONFOX_[A-Z0-9_]+)\)", inc.read_text(encoding="utf-8", errors="replace")))
    if ftl.is_file():
        defined = {m.upper().replace("-", "_")
                   for m in re.findall(r"^([a-z0-9-]+)\s*=", ftl.read_text(encoding="utf-8", errors="replace"), re.MULTILINE)}
        missing = sorted(used - defined)
        if missing:
            bad(f"NSIS uninstall options: LangStrings missing from custom.ftl: {missing}")
        else:
            ok(f"NSIS uninstall options: all {len(used)} LangStrings defined")
    else:
        bad("NSIS uninstall options: browser/locales/en-US/installer/custom.ftl missing")

    # Run the dedicated safety auditor on the staged include.
    checker = None
    for cand in ([konfox] if konfox else []) + [Path(__file__).resolve().parent.parent]:
        c = cand / "scripts/check_uninstall_data_safety.py"
        if c.is_file():
            checker = c
            break
    if checker is None:
        notes.append("  ..  NSIS uninstall options: safety auditor not found; skipped")
    else:
        r = subprocess.run([sys.executable, str(checker), str(inc), str(nsi)],
                           capture_output=True, text=True)
        if r.returncode != 0:
            bad("NSIS uninstall options: safety audit FAILED\n" + r.stdout.strip())
        else:
            ok("NSIS uninstall options: safety audit passed")


def check_app_identity(F: Path, konfox: Path | None) -> None:
    """Step 36 must rename both the NSIS and the runtime side, or they disagree."""
    defines = F / "browser/installer/windows/nsis/defines.nsi.in"
    if not defines.is_file():
        return
    t = defines.read_text(encoding="utf-8", errors="replace")
    for name in ("AppName", "AppRegName", "DDEApplication", "BrandProductName"):
        m = re.search(rf'!define\s+{name}\s+"([^"]*)"', t)
        if not m:
            bad(f"app identity: defines.nsi.in {name} not found")
        elif m.group(1) != "Konfox":
            bad(f"app identity: {name} is {m.group(1)!r}, expected 'Konfox' "
                f"(shares registry/ProgIDs with a real Firefox install)")
        else:
            ok(f"app identity: {name} = Konfox")

    checker = None
    for cand in ([konfox] if konfox else []) + [Path(__file__).resolve().parent.parent]:
        c = cand / "scripts/check_app_identity.py"
        if c.is_file():
            checker = c
            break
    if checker is None:
        notes.append("  ..  app identity: checker not found; skipped")
        return
    r = subprocess.run([sys.executable, str(checker), str(F)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        bad("app identity: consistency check FAILED\n" + r.stdout.strip())
    else:
        ok("app identity: NSIS and runtime agree, no Firefox identity left")

    # Step 37: the registry vendor root, spelled out so a build log shows it.
    un = F / "browser/installer/windows/nsis/uninstaller.nsi"
    if un.is_file():
        ut = un.read_text(encoding="utf-8")
        m = re.search(r'WriteRegStr HKCU "([^"]+)" "Uninstalled-\$\{UpdateChannel\}"', ut)
        if not m:
            bad("registry root: no Uninstalled-${UpdateChannel} marker write found")
        elif m.group(1) != r"Software\Konfox\Konfox":
            bad(f"registry root: reinstall marker goes to {m.group(1)!r}, "
                r"expected Software\Konfox\Konfox")
        else:
            ok(r"registry root: Software\Konfox\Konfox (vendor\app), marker included")
        if re.search(r"Software\\Mozilla|Software\\mozilla\.org", ut):
            bad("registry root: uninstaller.nsi still references a Mozilla registry root")
        else:
            ok("registry root: no Mozilla-rooted registry path in uninstaller.nsi")

    # 9c-ter. step-38 UI changes (HTTP/3, mobile promo, private-browsing colour).
    import subprocess as _sp2
    _uigate = Path(__file__).resolve().parent / "check_ui_changes.py"
    _args = ["python3", str(_uigate), str(F)]
    if konfox:
        _args.append(str(konfox))
    _r2 = _sp2.run(_args, capture_output=True, text=True)
    if _r2.returncode != 0:
        bad("UI changes: " + "; ".join(
            l.strip()[5:] for l in _r2.stdout.splitlines() if "FAIL" in l))
    else:
        ok("UI changes: HTTP/3 on, mobile promo hidden, private browsing distinct")

    # 9c-bis. no branding pref may be able to take the browser offline.
    if konfox:
        import subprocess as _sp
        _gate = Path(__file__).resolve().parent / "check_branding_prefs.py"
        _r = _sp.run(["python3", str(_gate), str(konfox)],
                     capture_output=True, text=True)
        if _r.returncode != 0:
            bad("branding prefs: a pref can disconnect the browser\n" +
                "\n".join("      " + l for l in _r.stdout.splitlines()
                           if l.strip().startswith("FAIL")))
        else:
            ok("branding prefs: no pref can disconnect the browser")

    # 9d. no patch may reference a macro its translation unit may not receive.
    # This is the class that broke the build: WinTaskbar.cpp used MOZ_APP_VENDOR,
    # but widget/windows/moz.build never adds that DEFINES entry (only
    # mozglue/misc, toolkit/xre, backgroundtasks and defaultagent do), and it is
    # absent from mozilla-config.h.in.
    #
    # MOZ_APP_BASENAME is deliberately NOT banned: it is an upstream use in
    # toolkit/mozapps/update/common/commonupdatedir.cpp:580, defined by that
    # directory's own moz.build:93. Only MOZ_APP_VENDOR / MOZ_APP_NAME /
    # MOZ_APP_DISPLAYNAME are per-directory defines that a patch must not add.
    PER_DIR_ONLY = ("MOZ_APP_VENDOR", "MOZ_APP_NAME", "MOZ_APP_DISPLAYNAME")
    for rel in ("widget/windows/WinTaskbar.cpp",
                "toolkit/mozapps/update/common/pathhash.cpp",
                "toolkit/mozapps/update/common/commonupdatedir.cpp",
                "toolkit/mozapps/update/common/updatehelper.h",
                "toolkit/mozapps/update/common/updatecommon.cpp"):
        f = F / rel
        if not f.is_file():
            continue
        txt = f.read_text(encoding="utf-8")
        # In JS these names are AppConstants.<NAME> properties, not macros.
        if rel.endswith((".mjs", ".js")):
            continue
        bad_macros = [m for m in PER_DIR_ONLY if m in txt]
        if bad_macros:
            bad(f"{rel}: references {bad_macros}; that per-directory DEFINES "
                "entry is not guaranteed here and the TU may not compile")
        else:
            ok(f"{rel}: no per-directory-only MOZ_APP_* macro referenced")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("firefox_dir", type=Path)
    ap.add_argument("--konfox", type=Path, default=None,
                    help="konfox tree (to locate the ordering checker); optional")
    ap.add_argument("--skip-rust", action="store_true")
    args = ap.parse_args()
    F = args.firefox_dir
    if not (F / "mach").is_file():
        print(f"ERROR: {F} is not a Firefox checkout (no mach)")
        return 2

    ffvpx = F / "media/ffvpx"
    codec_mb = ffvpx / "libavcodec/moz.build"
    util_mb = ffvpx / "libavutil/moz.build"

    # 1. ordering — the configure-time killer
    for mb in (codec_mb, util_mb):
        if mb.is_file():
            check_ordering(mb)
        else:
            bad(f"{mb}: missing")
    # also sweep the other moz.build files Könfox modifies
    for rel in ("dom/media/platforms/moz.build", "widget/windows/moz.build",
                "mozglue/misc/moz.build", "browser/app/winlauncher/moz.build",
                "toolkit/mozapps/update/common/moz.build"):
        p = F / rel
        if p.is_file():
            check_ordering(p)

    # 2/3/4. existence, uniqueness, unity trap
    if codec_mb.is_file():
        check_lists_exist_and_unique(codec_mb, ffvpx / "libavcodec", "SOURCES", AC3_CODEC_SOURCES)
        check_lists_exist_and_unique(codec_mb, ffvpx / "libavcodec", "SOURCE_HEADERS", AC3_CODEC_HEADERS)
        mbtext = codec_mb.read_text()
        for f in ("ac3dec.c", "eac3dec.c"):
            if not (ffvpx / "libavcodec" / f).is_file():
                bad(f"{ffvpx/'libavcodec'/f}: unity include not staged")
            if f"'{f}'" in mbtext or f'"{f}"' in mbtext:
                bad(f"{codec_mb}: {f} must NOT be listed (unity-included by ac3dec_float.c)")
        ok("unity wrapper: ac3dec.c/eac3dec.c staged but not listed")
    if util_mb.is_file():
        check_lists_exist_and_unique(util_mb, ffvpx / "libavutil", "SOURCES", AC3_UTIL_SOURCES)
        check_lists_exist_and_unique(util_mb, ffvpx / "libavutil", "SOURCE_HEADERS", AC3_UTIL_HEADERS)

    # 5. ffvpx registration
    contains(ffvpx / "config_override.h",
             ["#define CONFIG_AC3_DECODER 1", "#define CONFIG_EAC3_DECODER 1",
              "#define CONFIG_AC3_PARSER 1"], "AC-3/E-AC-3 config switches")
    contains(ffvpx / "libavcodec/codec_list.c",
             ["&ff_ac3_decoder,", "&ff_eac3_decoder,"], "decoder registration")
    contains(ffvpx / "libavcodec/parser_list.c", ["&ff_ac3_parser,"], "parser registration")
    contains(ffvpx / "libavutil/avutil.symbols", NEW_SYMBOLS, "5 new libavutil exports")

    # 6. Gecko wiring
    contains(F / "dom/media/mp4/DecoderData.cpp",
             ["MP4PARSE_CODEC_AC3", '"audio/ac3"_ns', "MP4PARSE_CODEC_EC3", '"audio/eac3"_ns'],
             "AC-3/E-AC-3 MIME mapping")
    contains(F / "dom/media/platforms/ffmpeg/FFmpegAudioDecoder.cpp",
             ["AV_CODEC_ID_AC3", "AV_CODEC_ID_EAC3"], "codec-id mapping")
    contains(F / "dom/media/mp4/MP4Decoder.cpp", ['"ac-3"', '"ec-3"'], "codec strings")

    # 7. Rust demuxer + checksums
    if not args.skip_rust:
        for crate, rels in (("mp4parse", ["src/boxes.rs", "src/lib.rs"]),
                            ("mp4parse_capi", ["src/lib.rs"])):
            c = F / "third_party/rust" / crate
            cs = c / ".cargo-checksum.json"
            if not cs.is_file():
                bad(f"{cs}: missing")
                continue
            data = json.loads(cs.read_text())
            files = data.get("files", {})
            for rel in rels:
                p = c / rel
                if not p.is_file():
                    bad(f"{p}: missing"); continue
                actual = hashlib.sha256(p.read_bytes()).hexdigest()
                if rel in files and files[rel] != actual:
                    bad(f"{cs}: stale checksum for {rel} (cargo will refuse to build)")
                else:
                    ok(f"{crate}/{rel}: checksum consistent")
        contains(F / "third_party/rust/mp4parse/src/lib.rs",
                 ["fn read_dac3", "fn read_dec3", "AC3_ACMOD_CHANNELS"], "dac3/dec3 parsers")
        contains(F / "third_party/rust/mp4parse_capi/src/lib.rs",
                 ["Mp4parseCodec::Ac3", "Mp4parseCodec::Ec3"], "AC-3/E-AC-3 codec mapping")

    # 8. Matroska (.mkv/.mka) path — libnestegg + MatroskaDemuxer/Decoder
    check_matroska_wiring(F)

    # 9. NSIS uninstaller data-removal options (step 35)
    check_nsis_uninstall_options(F, args.konfox)

    # 10. Könfox application identity (step 36)
    check_app_identity(F, args.konfox)

    print("\n".join(notes))
    if problems:
        print("\n" + "=" * 70)
        print(f"FAIL — {len(problems)} problem(s) found BEFORE building:\n")
        for p in problems:
            print("  ✗ " + p)
        return 1
    print("\n" + "=" * 70)
    print("PASS — pre-flight clean. Safe to run ./mach build")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
