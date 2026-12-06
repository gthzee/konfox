#!/usr/bin/env python3
r"""Gate: no patch may introduce a *macro-like* identifier the pristine file lacks.

Class closed
------------
The WinTaskbar.cpp build failure happened because the patch inserted
`MOZ_APP_VENDOR` - a per-directory `moz.build` DEFINES entry - into a
translation unit that does not receive it. Nothing detected it, because every
gate was string-level.

A C++ identifier that a TU cannot resolve is almost always a MACRO, and macro
names are conventionally SCREAMING_SNAKE_CASE. Function, type and variable
names that a patch adds are normal-looking; the failure mode is a macro that
some *other* moz.build happens to define. So this gate enforces:

    A patch may not introduce a SCREAMING_SNAKE_CASE identifier unless the
    pristine file already contains it, or the editing patch records why it is
    safe in ADJUDICATED below.

String literals and comments are ignored, so pure text changes (including all
of the NSIS root renames) never trigger it.

Every exemption below was verified against upstream source rather than assumed;
the comment records the evidence.
"""
import re
import sys
from pathlib import Path

# file -> {identifier: justification}. Evidence, not optimism.
ADJUDICATED: dict[str, dict[str, str]] = {
    "browser/components/shell/nsWindowsShellService.cpp": {
        "E_NOTIMPL": "<windows.h> is included at line 71; E_NOTIMPL is a Win32 "
                     "HRESULT macro from winerror.h, pulled in by windows.h",
    },
    "dom/media/mp4/DecoderData.cpp": {
        "MP4PARSE_CODEC_AC3": "mp4parse_capi Mp4parseCodec is #[repr(C)] with "
                              "Ac3/Ec3 variants (patched in); cbindgen.toml sets "
                              "rename_variants = QualifiedScreamingSnakeCase, so "
                              "Ac3 -> MP4PARSE_CODEC_AC3 in the generated "
                              "mp4parse_rust_mp4parse.h. codecType is declared as "
                              "Mp4parseCodec at lines 102/145.",
        "MP4PARSE_CODEC_EC3": "same enum, Ec3 variant",
    },
    "dom/media/platforms/ffmpeg/FFmpegAudioDecoder.cpp": {
        "AV_CODEC_ID_AC3": "bundled FFmpeg headers already provide AV_CODEC_ID_* "
                           "to this TU (AV_CODEC_ID_OPUS etc. are used in the "
                           "same file); AC3/EAC3 are standard libavcodec ids",
        "AV_CODEC_ID_EAC3": "same",
    },
    "media/ffvpx/config_override.h": {
        "CONFIG_AC3_DECODER": "this file *defines* them; it is #include'd by "
                              "config.h:69 and config_components.h:29",
        "CONFIG_EAC3_DECODER": "same",
        "CONFIG_AC3_PARSER": "same",
    },
    "media/ffvpx/libavcodec/codec_list.c": {
        "CONFIG_AC3_DECODER": "provided by config_components.h -> config_override.h",
        "CONFIG_EAC3_DECODER": "same",
        "ff_ac3_decoder": "codec_list.c is #included by allcodecs.c:941, after "
                          "codec_internal.h declares every FFCodec",
        "ff_eac3_decoder": "same",
    },
    "media/ffvpx/libavcodec/parser_list.c": {
        "CONFIG_AC3_PARSER": "provided by config_components.h -> config_override.h",
        "ff_ac3_parser": "parser_list.c is #included by parsers.c:93, and "
                         "parsers.c:26 has `extern const FFCodecParser "
                         "ff_ac3_parser;`",
    },
    "third_party/rust/mp4parse/src/lib.rs": {
        "AC3": "Rust enum variant added by this patch",
        "EC3": "Rust enum variant added by this patch",
        "AC3_ACMOD_CHANNELS": "Rust const defined by this patch",
    },
}

MACRO_RE = re.compile(r"\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\b")
SCAN = re.compile(
    r"/\*.*?\*/|//[^\n]*|R\"[^(\n]*\(.*?\)[^\"]*\"|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'",
    re.S,
)
TEXT_EXTS = {".cpp", ".cc", ".c", ".h", ".hpp", ".rs", ".nsi", ".nsh", ".in"}
SKIP_DIR_PARTS = ("media/ffvpx/libavcodec/", "media/ffvpx/libavutil/",
                  "security/sandbox/")


def code_only(text: str) -> str:
    return SCAN.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def macros(text: str, rel: str) -> set[str]:
    found = set(MACRO_RE.findall(code_only(text)))
    # NSIS ${Define} references are not C macros
    if rel.endswith((".nsi", ".nsh")):
        found -= set(re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", text))
    return found


def main() -> int:
    if len(sys.argv) < 3:
        raise SystemExit("usage: check_patch_only_strings.py <pristine> <patched>")
    pristine, patched = Path(sys.argv[1]), Path(sys.argv[2])

    checked = failures = exemptions_used = 0
    for p in sorted(patched.rglob("*")):
        if not p.is_file():
            continue
        rel_path = p.relative_to(patched)
        rel = rel_path.as_posix()
        o = pristine / rel_path
        if not o.is_file() or p.suffix.lower() not in TEXT_EXTS:
            continue
        try:
            new, old = p.read_text(encoding="utf-8"), o.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if new == old:
            continue
        checked += 1
        introduced = sorted(macros(new, rel) - macros(old, rel))
        if not introduced:
            print(f"  ok   {rel}")
            continue
        allowed = ADJUDICATED.get(rel, {})
        unexplained = []
        for ident in introduced:
            if ident in allowed:
                exemptions_used += 1
                print(f"  ok   {rel}: {ident} (adjudicated: {allowed[ident][:72]}...)")
            else:
                unexplained.append(ident)
        if unexplained:
            failures += 1
            for ident in unexplained:
                where = ""
                for n, line in enumerate(new.splitlines(), 1):
                    if re.search(rf"\b{re.escape(ident)}\b", line):
                        where = f" line {n}: {line.strip()[:90]}"
                        break
                print(f"  FAIL {rel}: introduces macro-like identifier "
                      f"{ident!r}{where}")
            print(f"       -> a macro this TU may not receive (this is exactly how "
                  f"MOZ_APP_VENDOR broke the build). Use a literal, or add a "
                  f"verified entry to ADJUDICATED.")

    print()
    print(f"{checked} patched text file(s) compared, {exemptions_used} adjudicated "
          f"identifier(s), {failures} unexplained")
    if failures:
        print("FAIL - a patch introduces a macro-like identifier with no verified "
              "resolution path.")
        return 1
    print("PASS - every macro-like identifier a patch introduces has a verified "
          "resolution path.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
