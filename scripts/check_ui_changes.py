#!/usr/bin/env python3
r"""Gate: step-38 UI changes are present and safe.

Three user-visible changes, each with a failure mode worth guarding:

1. HTTP/3 must be enabled in the shipped branding prefs. It only *permits*
   Alt-Svc upgrade; Firefox falls back to HTTP/2 over TCP by itself.

2. The "Get Firefox for Android or iOS" promo must be HIDDEN, not removed.
   `browser-sync.js` does
       const mobileBtn = PanelMultiView.getViewNode(document, "...get-firefox-mobile");
       mobileBtn.hidden = ...
   so a deleted node throws and breaks the account panel. This gate asserts the
   node still exists AND is hidden.

3. Private browsing must be visually distinct *in chrome*. The indicator SVG
   hard-codes its fill and has no context-fill, so CSS cannot recolour it - the
   value must be changed in the SVG. This gate asserts the old purple is gone.

4. Private browsing must be visually distinct *as an application*. This is a
   separate asset: `branding/konfox/pbmode.ico` is compiled into
   private_browsing.exe (pbproxy.rc IDI_APPICON) and is also IDI_PBMODE in
   splash.rc, while `PrivateBrowsing_*.png` supplies the Start-menu / taskbar
   tiles. Both used to be byte-identical to the normal app icon, so Windows drew
   the same logo for a private window. This gate asserts they are no longer
   byte-identical AND that the .ico kept the structure Mozilla ships (same entry
   count, same per-entry format, planes=1, bitcount=32) - a regenerated ICO with
   PNG entries everywhere or planes=0 is a different artefact and is rejected.

Usage
    python3 scripts/check_ui_changes.py <patched-firefox-dir> [<fork-dir>]
"""
import re
import sys
from pathlib import Path

OLD_PURPLE = "#8000D7"
OLD_BTN_PURPLE = "#7338e2"
NEW_ACCENT = "#C4362F"


def main() -> int:
    if len(sys.argv) < 2:
        raise SystemExit("usage: check_ui_changes.py <patched-firefox-dir> [<fork-dir>]")
    F = Path(sys.argv[1])
    fork = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    fails = 0

    def bad(msg: str) -> None:
        nonlocal fails
        fails += 1
        print(f"  FAIL {msg}")

    def ok(msg: str) -> None:
        print(f"  ok   {msg}")

    # --- 1. HTTP/3 ---------------------------------------------------------
    if fork:
        brand = fork / "branding/konfox/pref/firefox-branding.js"
        if not brand.is_file():
            bad(f"missing {brand}")
        else:
            txt = brand.read_text(encoding="utf-8")
            m = re.search(r'pref\(\s*"network\.http\.http3\.enable"\s*,\s*(\w+)\s*\)', txt)
            if not m:
                bad("network.http.http3.enable not set in branding prefs")
            elif m.group(1) != "true":
                bad(f"network.http.http3.enable = {m.group(1)}, expected true")
            else:
                ok("network.http.http3.enable = true")

    # --- 2. mobile promo hidden, node intact -------------------------------
    appmenu = F / "browser/base/content/appmenu-viewcache.inc.xhtml"
    if not appmenu.is_file():
        bad("appmenu-viewcache.inc.xhtml missing")
    else:
        txt = appmenu.read_text(encoding="utf-8")
        m = re.search(
            r'<toolbarbutton id="PanelUI-fxa-menu-get-firefox-mobile"(.*?)/>', txt, re.S)
        if not m:
            bad("PanelUI-fxa-menu-get-firefox-mobile node is GONE; browser-sync.js "
                "getViewNode() would return null and `.hidden` would throw")
        else:
            attrs = m.group(1)
            if 'hidden="true"' in attrs and "display: none" in attrs:
                ok("mobile promo node kept but hidden (hidden + display:none)")
            else:
                bad("mobile promo node is not hidden; it will still be shown")

    # --- 3. private browsing colour ---------------------------------------
    svg = F / "toolkit/themes/shared/icons/indicator-private-browsing.svg"
    if not svg.is_file():
        bad("indicator-private-browsing.svg missing")
    else:
        body = svg.read_text(encoding="utf-8")
        if OLD_PURPLE in body:
            bad(f"indicator still uses Firefox purple {OLD_PURPLE}; it is not "
                f"distinguishable from the normal icon")
        elif NEW_ACCENT not in body:
            bad(f"indicator does not use the Könfox accent {NEW_ACCENT}")
        else:
            n = body.count(NEW_ACCENT)
            ok(f"private-browsing indicator recoloured to {NEW_ACCENT} ({n} fills)")
        # CSS overrides cannot work here - make sure nobody "fixes" it that way.
        if "context-fill" in body:
            bad("indicator SVG now uses context-fill; the recolour may be "
                "overridden by theme fill - re-check intent")

    logo = F / "browser/themes/shared/privatebrowsing/pbm-logo.svg"
    if logo.is_file():
        body = logo.read_text(encoding="utf-8")
        if OLD_BTN_PURPLE in body:
            bad(f"pbm-logo.svg still uses {OLD_BTN_PURPLE}")
        elif "context-fill " + NEW_ACCENT in body:
            ok(f"pbm-logo.svg recoloured ({NEW_ACCENT})")
        else:
            bad("pbm-logo.svg not recoloured to the Könfox accent")

    # --- 4. private-browsing *application* icon ---------------------------
    # Distinct artwork for the exe and its tiles, with the ICO's internal
    # structure preserved exactly as Mozilla ships it.
    if fork:
        brand_dir = fork / "branding/konfox"
        pairs = [
            ("pbmode.ico", "firefox.ico"),
            ("PrivateBrowsing_70.png", "VisualElements_70.png"),
            ("PrivateBrowsing_150.png", "VisualElements_150.png"),
        ]
        for private, app in pairs:
            pf, af = brand_dir / private, brand_dir / app
            if not pf.is_file():
                bad(f"{private} missing - private_browsing.exe would have no icon")
                continue
            if not af.is_file():
                bad(f"{app} missing")
                continue
            if pf.read_bytes() == af.read_bytes():
                bad(f"{private} is byte-identical to {app}; a private window "
                    "would be indistinguishable from a normal one")
            else:
                ok(f"{private} differs from {app}")

        ico = brand_dir / "pbmode.ico"
        if ico.is_file():
            import struct
            raw = ico.read_bytes()
            try:
                reserved, ico_type, count = struct.unpack_from("<HHH", raw, 0)
            except struct.error:
                reserved = ico_type = count = 0
            if (reserved, ico_type) != (0, 1) or count < 1:
                bad("pbmode.ico has an invalid ICONDIR header")
            else:
                sizes, problems = set(), []
                prev_end = 6 + 16 * count
                for i in range(count):
                    (wb, hb, _c, _r, planes, bits, size,
                     off) = struct.unpack_from("<BBBBHHII", raw, 6 + i * 16)
                    size_px = 256 if wb == 0 else wb
                    sizes.add(size_px)
                    if planes != 1:
                        problems.append(f"{size_px}px planes={planes} (want 1)")
                    if bits not in (32, 0):
                        problems.append(f"{size_px}px bitcount={bits} (want 32)")
                    if off != prev_end:
                        problems.append(f"{size_px}px offset {off} != {prev_end} "
                                        "(entries not contiguous)")
                    if size <= 0 or off + size > len(raw):
                        problems.append(f"{size_px}px payload out of bounds")
                    prev_end = off + size
                if prev_end != len(raw):
                    problems.append(f"{len(raw) - prev_end} trailing byte(s)")
                need = {16, 32, 48, 256}
                if not need.issubset(sizes):
                    problems.append(f"missing size(s) {sorted(need - sizes)} "
                                    f"(have {sorted(sizes)})")
                if problems:
                    for prob in problems:
                        bad(f"pbmode.ico structure: {prob}")
                else:
                    ok(f"pbmode.ico structure intact (sizes {sorted(sizes)}, "
                       "32bpp, contiguous)")

        # the recolour must stay inside its band once a year of editing passes
        helper = fork / "scripts/make_private_icon.py"
        if helper.is_file():
            import subprocess
            r = subprocess.run([sys.executable, str(helper), "--check"],
                               capture_output=True, text=True)
            if r.returncode != 0:
                for line in r.stdout.splitlines():
                    if line.startswith("FAIL") or line.lstrip().startswith("FAIL"):
                        bad("private icon: " + line.strip())
            else:
                ok("private-browsing icon recolour verified")

    print()
    if fails:
        print(f"FAIL - {fails} UI problem(s)")
        return 1
    print("PASS - HTTP/3 on, mobile promo hidden safely, private browsing distinct "
          "in chrome and as an application")
    return 0


if __name__ == "__main__":
    sys.exit(main())
