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

3. Private browsing must be visually distinct. The indicator SVG hard-codes its
   fill and has no context-fill, so CSS cannot recolour it - the value must be
   changed in the SVG. This gate asserts the old purple is gone.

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

    print()
    if fails:
        print(f"FAIL - {fails} UI problem(s)")
        return 1
    print("PASS - HTTP/3 on, mobile promo hidden safely, private browsing distinct")
    return 0


if __name__ == "__main__":
    sys.exit(main())
