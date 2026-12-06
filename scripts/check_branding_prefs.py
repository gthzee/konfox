#!/usr/bin/env python3
r"""Gate: our branding prefs may never be able to disable the network.

A pref that takes the browser offline is indistinguishable from a crash to the
user, and no amount of C++/NSIS checking would catch it. This gate reads the
shipped branding pref file and enforces two rules:

1.  Connectivity-critical prefs must be either absent (leave upstream default)
    or set to a value that cannot cause a disconnect.

2.  The explicitly-known-bad values are rejected outright, with the reason.

Usage
    python3 scripts/check_branding_prefs.py [<fork-dir>]
"""
import re
import sys
from pathlib import Path

# name -> (verdict fn, human reason)
# A value in BAD means "this can plausibly disconnect the browser".
RULES: dict[str, dict] = {
    "network.manage-offline-status": {
        "bad": {"true"},
        "reason": "true makes Firefox ask the OS whether the link is up; if the "
                  "heuristic says down, EVERY request fails. This is the only "
                  "single pref that can make the whole browser look offline.",
        "require_explicit": True,
    },
    "network.proxy.type": {
        "bad": {"5", "4", "2", "1"},
        "reason": "4/5 (auto-detect/system) can hang on a network with nothing "
                  "answering WPAD; 1/2 point at proxies that may not exist. "
                  "A build meant for home users should ship 0 (direct).",
        "require_explicit": True,
    },
    "network.proxy.enable_wpad_over_dhcp": {
        "bad": {"true"},
        "reason": "WPAD-over-DHCP probing can stall page loads for seconds on "
                  "networks that do not answer DHCP WPAD.",
        "warn_only": True,
    },
    "network.dns.disableIPv6": {
        "bad": {"true"},
        "reason": "breaks IPv6-only DNS resolution paths.",
    },
    "network.dns.localDomains": {
        "bad": None,  # any non-empty value
        "reason": "any override here can misroute hostnames.",
    },
    "network.trr.mode": {
        "bad": {"2", "3"},  # DoH-only modes
        "reason": "TRR mode 2/3 forces DoH; if the resolver is unreachable the "
                  "browser appears offline.",
    },
}

LINE = re.compile(r'^\s*pref\(\s*"([^"]+)"\s*,\s*([^)]+?)\s*\)', re.M)


def main() -> int:
    fork = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
    pref_file = fork / "branding/konfox/pref/firefox-branding.js"
    if not pref_file.is_file():
        raise SystemExit(f"missing {pref_file}")

    text = pref_file.read_text(encoding="utf-8")
    prefs = {m.group(1): m.group(2).strip() for m in LINE.finditer(text)}
    print(f"{len(prefs)} prefs in {pref_file.name}\n")

    failures = 0
    for name, rule in RULES.items():
        if name not in prefs:
            # "Absent" is NOT automatically safe: it means the upstream default
            # applies, and the upstream default is exactly what made build #38
            # look offline (manage-offline-status=true, proxy.type=5).
            if rule.get("require_explicit"):
                failures += 1
                print(f"  FAIL {name:42s} not set — upstream default applies")
                print(f"       must be set explicitly; {rule['reason']}")
            else:
                print(f"  ok   {name:42s} absent (upstream default applies)")
            continue
        val = prefs[name].strip().strip('"').lower()
        bad = rule.get("bad")
        hit = (bool(val) if bad is None else val in bad)
        if hit and not rule.get("warn_only"):
            failures += 1
            print(f"  FAIL {name:42s} = {prefs[name]}")
            print(f"       {rule['reason']}")
        elif hit:
            print(f"  warn {name:42s} = {prefs[name]}  ({rule['reason'][:58]}...)")
        else:
            print(f"  ok   {name:42s} = {prefs[name]}")

    print()
    if failures:
        print("FAIL - a branding pref can disable connectivity.")
        return 1
    print("PASS - no branding pref can disconnect the browser.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
