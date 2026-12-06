#!/usr/bin/env python3
"""Fetch the upstream NSIS references needed by verify_nsis_compile.py.

The Könfox tree only carries the fork's own files, so validating the uninstaller
against a real makensis needs the upstream installer sources, Mozilla's installer
staging manifests, its locale generator, its preprocessor, and the vendored plugin
DLLs. This downloads exactly those, into a cache directory, over raw.githubusercontent
(the contents API is rate-limited).

Usage:
    python3 scripts/fetch_nsis_refs.py [--ref /var/tmp/k35/nsis] [--repo mozilla-firefox/firefox] [--rev HEAD]
"""
import argparse
import urllib.request
from pathlib import Path

NSIS_DIR = "browser/installer/windows/nsis"
TOOLKIT_DIR = "toolkit/mozapps/installer/windows/nsis"

INSTALLER_FILES = [
    "uninstaller.nsi", "uninstaller_helpers.nsh", "installer.nsi", "installer_helpers.nsh",
    "shared.nsh", "control_utils.nsh", "postupdate_helper.nsh", "telemetry.nsh",
    "desktop_launcher_helpers.nsh", "install_dir_helpers.nsh", "stub_shared_defs.nsh",
    "stub.nsi", "stub.nsh", "stub_helpers.nsh", "maintenanceservice_installer.nsi",
    "defines.nsi.in", "extensionsLocale.nsh",
]
TOOLKIT_FILES = [
    "common.nsh", "overrides.nsh", "locales.nsi", "locale.nlf", "locale-rtl.nlf",
    "locale-fonts.nsh", "preprocess-locale.py", "makensis.mk",
]
LOCALE_FILES = ["custom.ftl", "mui.ftl", "override.ftl", "nsisstrings.ftl"]
PLUGINS = [
    "AccessControl", "AppAssocReg", "ApplicationID", "BitsUtils", "CertCheck",
    "CityHash", "ExecInExplorer", "HttpPostFile", "InetBgDL", "InvokeShellVerb",
    "PinToTaskbar", "ServicesHelper", "ShellLink", "UAC", "WebBrowser",
    "liteFirewallW", "nsJSON",
]
# Runtime counterparts of the NSIS identity / registry root. Kept as basenames
# in <ref>/../ident, which is where make_preflight_mock.py and
# verify_nsis_compile.py look for them.
IDENT_FILES = {
    "WindowsDefaultBrowser.cpp": "browser/components/shell/WindowsDefaultBrowser.cpp",
    "nsWindowsShellService.cpp": "browser/components/shell/nsWindowsShellService.cpp",
    "WinTaskbar.cpp": "widget/windows/WinTaskbar.cpp",
    "ReinstallCheck.sys.mjs": "browser/components/ReinstallCheck.sys.mjs",
    "InstallerPrefs.sys.mjs": "browser/components/installerprefs/InstallerPrefs.sys.mjs",
    "WindowsInstallsInfo.sys.mjs": "toolkit/components/utils/WindowsInstallsInfo.sys.mjs",
    "pathhash.cpp": "toolkit/mozapps/update/common/pathhash.cpp",
    "commonupdatedir.cpp": "toolkit/mozapps/update/common/commonupdatedir.cpp",
    "updatehelper.h": "toolkit/mozapps/update/common/updatehelper.h",
    "UpdateService.sys.mjs": "toolkit/mozapps/update/UpdateService.sys.mjs",
    "UpdateTelemetry.sys.mjs": "toolkit/mozapps/update/UpdateTelemetry.sys.mjs",
    "moz.configure": "browser/moz.configure",
}
# Step 38: AppMenu mobile promo + private-browsing icon colour.
UIFILES = {
    "appmenu-viewcache.inc.xhtml": "browser/base/content/appmenu-viewcache.inc.xhtml",
    "indicator-private-browsing.svg":
        "toolkit/themes/shared/icons/indicator-private-browsing.svg",
    "pbm-logo.svg": "browser/themes/shared/privatebrowsing/pbm-logo.svg",
}
PY_FILES = {
    "nsis.py": "python/mozbuild/mozbuild/nsis.py",
    "preprocessor.py": "python/mozbuild/mozbuild/preprocessor.py",
    "pymoz/mozbuild/preprocessor.py": "python/mozbuild/mozbuild/preprocessor.py",
    "pymoz/mozbuild/makeutil.py": "python/mozbuild/mozbuild/makeutil.py",
    "pymoz/mozpack/path.py": "python/mozbuild/mozpack/path.py",
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref", type=Path, default=Path("/var/tmp/k35/nsis"))
    ap.add_argument("--repo", default="mozilla-firefox/firefox")
    ap.add_argument("--rev", default="HEAD")
    args = ap.parse_args()

    base = f"https://raw.githubusercontent.com/{args.repo}/{args.rev}"
    ref = args.ref
    jobs = []
    jobs += [(f"{NSIS_DIR}/{n}", ref / n) for n in INSTALLER_FILES]
    jobs += [(f"{TOOLKIT_DIR}/{n}", ref / "toolkit" / n) for n in TOOLKIT_FILES]
    jobs += [(f"browser/locales/en-US/installer/{n}", ref / n) for n in LOCALE_FILES]
    jobs += [(f"other-licenses/nsis/Plugins/{n}.dll", ref / "plugins" / f"{n}.dll")
             for n in PLUGINS]
    jobs += [(remote, ref / local) for local, remote in PY_FILES.items()]
    jobs += [("browser/installer/windows/Makefile.in", ref / "Makefile.in")]
    jobs += [(remote, ref.parent / "ident" / local)
             for local, remote in IDENT_FILES.items()]
    jobs += [(remote, ref.parent / "ui" / local)
             for local, remote in UIFILES.items()]

    failed = []
    for remote, local in jobs:
        local.parent.mkdir(parents=True, exist_ok=True)
        url = f"{base}/{remote}"
        try:
            with urllib.request.urlopen(url, timeout=90) as r:
                data = r.read()
        except Exception as e:
            failed.append(f"{remote}: {e}")
            print(f"  MISS {remote}")
            continue
        if not data:
            failed.append(f"{remote}: empty response")
            print(f"  EMPTY {remote}")
            continue
        local.write_bytes(data)
        print(f"  {local}  {len(data)} B")

    # Package markers so the vendored preprocessor imports cleanly.
    for pkg in ("pymoz/mozbuild", "pymoz/mozpack"):
        (ref / pkg / "__init__.py").touch()
    # verify_nsis_compile.py reads common.nsh from the toolkit dir.
    (ref / "common.nsh").write_bytes((ref / "toolkit/common.nsh").read_bytes())

    if failed:
        print(f"\nFAIL - {len(failed)} file(s) not fetched:")
        for f in failed:
            print("  x " + f)
        return 1
    print(f"\nPASS - {len(jobs)} reference files cached in {ref}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
