#!/usr/bin/env python3
r"""Negative tests: prove check_app_identity.py rejects a half-done rename.

The dangerous failure mode for step 36 is renaming *one* side: NSIS writes
KonfoxHTML-<aumid> while the runtime still checks FirefoxHTML-<aumid>, so
default-browser detection silently reports "not default" forever. Step 37 adds
the same hazard for the registry root: NSIS writes Software\Konfox\Konfox while
the runtime reads Software\Mozilla\..., so installer prefs and the reinstall
marker are silently lost. Each case below reintroduces one of those
inconsistencies, or widens the legacy cleanup's blast radius, and asserts the
checker fails.

Usage:
    python3 scripts/test_app_identity.py [patched-tree]
"""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECKER = HERE / "check_app_identity.py"


def find_tree() -> Path:
    if len(sys.argv) > 1:
        return Path(sys.argv[1])
    cands = list(Path("/var/tmp/k35").glob("*/patched-all/src"))
    if not cands:
        raise SystemExit("no staged tree; run scripts/verify_nsis_compile.py first")
    return max(cands, key=lambda p: p.stat().st_mtime)


DEF = "browser/installer/windows/nsis/defines.nsi.in"
UNINST = "browser/installer/windows/nsis/uninstaller.nsi"
INST = "browser/installer/windows/nsis/installer.nsi"
SHARED = "browser/installer/windows/nsis/shared.nsh"
WDB = "browser/components/shell/WindowsDefaultBrowser.cpp"
SHELL = "browser/components/shell/nsWindowsShellService.cpp"
LEGACY = "browser/installer/windows/nsis/konfox-legacy-identity.nsh"
COMMON = "toolkit/mozapps/installer/windows/nsis/common.nsh"
STAGING = "python/mozbuild/mozbuild/nsis.py"
TASKBAR = "widget/windows/WinTaskbar.cpp"
REINSTALL = "browser/components/ReinstallCheck.sys.mjs"
INSTALLERPREFS = "browser/components/installerprefs/InstallerPrefs.sys.mjs"
INSTALLSINFO = "toolkit/components/utils/WindowsInstallsInfo.sys.mjs"
MOZCONFIG = "browser/moz.configure"

# (name, relative file, old, new)
CASES = [
    ("AppRegName left as Firefox", DEF,
     '!define AppRegName            "Konfox"', '!define AppRegName            "Firefox"'),
    ("AppName left as Firefox", DEF,
     '!define AppName               "Konfox"', '!define AppName               "Firefox"'),
    ("runtime APP_REG_NAME_BASE not renamed", WDB,
     '#define APP_REG_NAME_BASE L"Konfox-"', '#define APP_REG_NAME_BASE L"Firefox-"'),
    ("runtime ProgID base not renamed (silent default-browser breakage)", SHELL,
     'FormatProgID(L"KonfoxURL"', 'FormatProgID(L"FirefoxURL"'),
    ("NSIS ProgID reverted but runtime renamed", INST,
     '"KonfoxHTML-$AppUserModelID"', '"FirefoxHTML-$AppUserModelID"'),
    ("uninstaller ProgID reverted", UNINST,
     '"KonfoxURL-$AppUserModelID"', '"FirefoxURL-$AppUserModelID"'),
    ("shared.nsh association reverted", SHARED,
     '"KonfoxHTML$5"', '"FirefoxHTML$5"'),
    ("default install path reverted to the umlaut display name", INST,
     r'InstallDir "$PROGRAMFILES64\${BrandFullNameInternal}\"',
     r'InstallDir "$PROGRAMFILES64\${BrandFullName}\"'),
    ("profile lookup points at Firefox again", COMMON,
     r"$APPDATA\Konfox\installs.ini", r"$APPDATA\Mozilla\Firefox\installs.ini"),
    ("data dir wrongly nested under Mozilla", COMMON,
     r"$APPDATA\Konfox\installs.ini", r"$APPDATA\Mozilla\Konfox\installs.ini"),
    ("legacy cleanup not called by the uninstaller", UNINST,
     '!insertmacro KonfoxCleanLegacyIdentity "un."', ''),
    ("legacy cleanup not called by the installer", SHARED,
     '!insertmacro KonfoxCleanLegacyIdentity ""', ''),
    ("legacy include not staged", LEGACY, None, None),
    ("legacy include not in the staging manifest", STAGING,
     '    "nsis/konfox-legacy-identity.nsh",\n', ''),
    ("legacy cleanup deletes an unscoped shared key", LEGACY,
     'DeleteRegKey HKCU "Software\\Classes\\*\\shell\\Firefox-$AppUserModelID"',
     'DeleteRegKey HKCU "Software\\Mozilla\\Firefox"'),

    # --- step 37: registry root ------------------------------------------
    ("NSIS TaskBarIDs root reverted to Mozilla", SHARED,
     r'"Software\Konfox\${AppName}\TaskBarIDs"',
     r'"Software\Mozilla\${AppName}\TaskBarIDs"'),
    ("taskbar runtime root reverted to Mozilla", TASKBAR,
     r'regKey.AssignLiteral("Software\\Konfox\\");',
     r'regKey.AssignLiteral("Software\\Mozilla\\");'),
    ("taskbar runtime root points at a third vendor", TASKBAR,
     r'regKey.AssignLiteral("Software\\Konfox\\");',
     r'regKey.AssignLiteral("Software\\SomeoneElse\\");'),
    # Regression guard for an actual reported build failure: MOZ_APP_VENDOR is
    # not a define in widget/windows, so this form yields "error: expected ')'".
    ("taskbar root uses the undeclared MOZ_APP_VENDOR macro", TASKBAR,
     r'regKey.AssignLiteral("Software\\Konfox\\");',
     r'regKey.AssignLiteral("Software\\" MOZ_APP_VENDOR "\\");'),
    ("MOZ_APP_VENDOR reverted, so the derived root no longer matches NSIS", MOZCONFIG,
     'imply_option("MOZ_APP_VENDOR", "Konfox")',
     'imply_option("MOZ_APP_VENDOR", "Mozilla")'),
    ("reinstall-marker reader still reads Firefox's key", REINSTALL,
     r"`Software\\${Services.appinfo.vendor}\\${AppConstants.MOZ_APP_NAME}`",
     r"`Software\\Mozilla\\Firefox`"),
    ("reinstall marker read and cleared from different keys", REINSTALL,
     "      regPath,\n", '      "Software\\\\Konfox\\\\Other",\n'),
    ("NSIS writes the reinstall marker back into the Mozilla root", UNINST,
     r'WriteRegStr HKCU "Software\Konfox\Konfox" "Uninstalled-${UpdateChannel}"',
     r'WriteRegStr HKCU "Software\Mozilla\Firefox" "Uninstalled-${UpdateChannel}"'),
    ("uninstall-ping TaskBarIDs reader reverted", INSTALLSINFO,
     r"`Software\\${Services.appinfo.vendor}\\${Services.appinfo.name}\\TaskBarIDs`",
     r"`Software\\Mozilla\\${Services.appinfo.name}\\TaskBarIDs`"),
    ("installer-prefs key shape changed under us", INSTALLERPREFS,
     r"Software\\${vendor}\\${app}\\Installer\\${installHash}",
     r"Software\\Mozilla\\${app}\\Installer\\${installHash}"),
    ("maintenance-service no-op guard removed", UNINST,
     "  ; otherwise touch a service that belongs to a Mozilla product.\n  Return\n",
     "  ; otherwise touch a service that belongs to a Mozilla product.\n"),

    # --- step 37: legacy-cleanup blast radius ----------------------------
    ("Firefox reinstall marker deleted without the foreign-Firefox guard", LEGACY,
     '  ${If} $KonfoxForeignFirefox != "1"\n'
     '    DeleteRegValue HKCU "Software\\Mozilla\\Firefox" "Uninstalled-${UpdateChannel}"\n'
     '  ${EndIf}\n',
     '  DeleteRegValue HKCU "Software\\Mozilla\\Firefox" "Uninstalled-${UpdateChannel}"\n'),
    ("foreign-Firefox guard inverted (deletes only when Firefox IS installed)", LEGACY,
     '${If} $KonfoxForeignFirefox != "1"', '${If} $KonfoxForeignFirefox == "1"'),
    ("foreign-Firefox probe reads Könfox's own key instead of a real Firefox key", LEGACY,
     '"Software\\Mozilla\\Mozilla Firefox" "CurrentVersion"',
     '"Software\\Mozilla\\Konfox" "CurrentVersion"'),
    ("legacy cleanup deletes a real Firefox product key", LEGACY,
     'DeleteRegKey HKCU "Software\\Mozilla\\${AppName}"',
     'DeleteRegKey HKCU "Software\\Mozilla\\Mozilla Firefox"'),
    ("legacy cleanup deletes the shared vendor root without /ifempty", LEGACY,
     'DeleteRegKey /ifempty HKCU "Software\\Mozilla"',
     'DeleteRegKey HKCU "Software\\Mozilla"'),
]


def run(tree: Path) -> int:
    return subprocess.run([sys.executable, str(CHECKER), str(tree)],
                          capture_output=True, text=True).returncode


def main() -> int:
    src = find_tree()
    print(f"tree: {src}")
    failures = []
    with tempfile.TemporaryDirectory() as td:
        base = Path(td) / "clean"
        shutil.copytree(src, base)
        if run(base) != 0:
            print("FAIL: checker rejects the unmutated tree; fix the checker first")
            return 1
        print("baseline: checker PASSES the real patched tree\n")

        for name, rel, old, new in CASES:
            work = Path(td) / "mutant"
            if work.exists():
                shutil.rmtree(work)
            shutil.copytree(src, work)
            target = work / rel
            if old is None:
                target.unlink()
            else:
                t = target.read_text(encoding="utf-8")
                if old not in t:
                    failures.append(f"{name}: anchor not found in {rel}")
                    print(f"  SKIP-BROKEN  {name}")
                    continue
                target.write_text(t.replace(old, new, 1), encoding="utf-8")
            if run(work) == 0:
                failures.append(f"{name}: checker did NOT catch it")
                print(f"  MISS  {name}")
            else:
                print(f"  caught  {name}")

    total = len(CASES)
    print(f"\n{total - len(failures)}/{total} inconsistent renames correctly rejected")
    if failures:
        print("\nFAIL:")
        for f in failures:
            print("  x " + f)
        return 1
    print("PASS - the identity checker rejects every half-done rename.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
