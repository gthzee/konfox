#!/usr/bin/env python3
r"""Verify the Könfox application identity is complete and self-consistent.

Step 36 renames the inherited "Firefox" identity; step 37 moves every registry
location from the Mozilla vendor root to Software\\Konfox\\Konfox (vendor\\app).
Both are only correct if the NSIS installer/uninstaller and the runtime agree,
because the runtime delegates default-browser registration to helper.exe and
then *checks* the ProgIDs and keys that NSIS wrote. This checker enforces that
coupling and asserts no functional Firefox or Mozilla identity token survives.
It also asserts the default install directory uses the ASCII
${BrandFullNameInternal} instead of the non-ASCII display name (step 36e).

Coupling checked:
  defines.nsi.in AppRegName        <-> WindowsDefaultBrowser.cpp APP_REG_NAME_BASE
  NSIS <Base>HTML/PDF/URL ProgIDs  <-> nsWindowsShellService.cpp FormatProgID bases
  NSIS Software\\Konfox\\${AppName} <-> WinTaskbar.cpp literal "Software\\Konfox\\"
  NSIS Uninstalled-<channel> key   <-> ReinstallCheck.sys.mjs Software\\<vendor>\\<app>
  NSIS TaskBarIDs key              <-> WindowsInstallsInfo.sys.mjs
  NSIS data dirs                   <-> %APPDATA%\\Konfox / %LOCALAPPDATA%\\Konfox

Usage:
    python3 scripts/check_app_identity.py <firefox-dir>
"""
import re
import sys
from pathlib import Path

problems: list[str] = []
notes: list[str] = []

NSIS_FILES = [
    "browser/installer/windows/nsis/defines.nsi.in",
    "browser/installer/windows/nsis/installer.nsi",
    "browser/installer/windows/nsis/uninstaller.nsi",
    "browser/installer/windows/nsis/shared.nsh",
    "browser/installer/windows/nsis/uninstaller_helpers.nsh",
    "browser/installer/windows/nsis/stub.nsh",
    "toolkit/mozapps/installer/windows/nsis/common.nsh",
]
# Tokens that form a runtime identity. The legacy-cleanup include is exempt: its
# whole purpose is to name the old Firefox entries so it can delete them.
IDENTITY_TOKENS = ["FirefoxHTML", "FirefoxPDF", "FirefoxURL", "Firefox.URL",
                   "LpacFirefoxInstallFilesSid"]
LEGACY_INCLUDE = "browser/installer/windows/nsis/konfox-legacy-identity.nsh"


def bad(m):
    problems.append(m)


def ok(m):
    notes.append("  ok  " + m)


# --- legacy-cleanup deletion policy -----------------------------------------
# A deletion in konfox-legacy-identity.nsh is acceptable only if it falls into
# one of four categories. Anything else could touch a co-installed real Firefox.
#   scoped     - the instruction itself names $AppUserModelID or $INSTDIR
#   ifempty    - DeleteRegKey /ifempty, which cannot remove a non-empty key
#   exclusive  - the target path contains a Könfox-only name. ${AppName} is
#                "Konfox" (asserted in part 1) and ${BrandFullNameInternal} is
#                "Konfox Nightly"; no Mozilla product uses either.
#   guarded    - an enclosing ${If} tests the foreign-Firefox probe, an
#                $INSTDIR/$AppUserModelID comparison, or a Könfox-only name
SCOPED_TOKENS = ("$AppUserModelID", "$INSTDIR")
EXCLUSIVE_TOKENS = ("${AppName}", "${BrandFullNameInternal}", r"\Konfox",
                    r"Software\Konfox")
GUARD_TOKENS = SCOPED_TOKENS + EXCLUSIVE_TOKENS + ("$KonfoxForeignFirefox",)
DESTRUCTIVE_RE = re.compile(r"(?i)^(DeleteRegKey|DeleteRegValue|RMDir|Delete)\b")


def audit_legacy_deletions(lt: str) -> list[str]:
    """Guard-aware scan; a bare per-line rule cannot see ${If} protection."""
    out: list[str] = []
    guards: list[bool] = []
    for i, line in enumerate(lt.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith(";"):
            continue
        if s.startswith("${If}"):
            guards.append(any(tok in s for tok in GUARD_TOKENS))
            continue
        if s.startswith("${AndIf}") or s.startswith("${OrIf}"):
            if guards:
                guards[-1] = guards[-1] or any(tok in s for tok in GUARD_TOKENS)
            continue
        if s.startswith("${Else}"):
            if guards:
                guards[-1] = False
            continue
        if s.startswith("${EndIf}"):
            if guards:
                guards.pop()
            continue
        if not DESTRUCTIVE_RE.match(s):
            continue
        if any(tok in s for tok in SCOPED_TOKENS) or "/ifempty" in s:
            continue
        if any(tok in s for tok in EXCLUSIVE_TOKENS):
            continue
        if any(guards):
            continue
        out.append(f"legacy include:{i}: unscoped deletion: {s[:100]}")
    return out


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    F = Path(sys.argv[1])

    # --- 1. the four defines -----------------------------------------------
    d = F / "browser/installer/windows/nsis/defines.nsi.in"
    if not d.is_file():
        print(f"FAIL: {d} missing")
        return 1
    dt = d.read_text(encoding="utf-8")
    vals = {}
    for name in ("AppName", "AppRegName", "DDEApplication", "BrandProductName"):
        m = re.search(rf'!define\s+{name}\s+"([^"]*)"', dt)
        if not m:
            bad(f"defines.nsi.in: {name} not found")
            continue
        vals[name] = m.group(1)
        if m.group(1) != "Konfox":
            bad(f"defines.nsi.in: {name} is {m.group(1)!r}, expected 'Konfox'")
    if len(vals) == 4 and all(v == "Konfox" for v in vals.values()):
        ok("defines.nsi.in: AppName / AppRegName / DDEApplication / BrandProductName = Konfox")

    # --- 2. no functional Firefox identity token left ----------------------
    for rel in NSIS_FILES:
        p = F / rel
        if not p.is_file():
            continue
        t = p.read_text(encoding="utf-8")
        hits = []
        for i, line in enumerate(t.splitlines(), 1):
            if any(tok in line for tok in IDENTITY_TOKENS):
                hits.append(f"{i}: {line.strip()[:90]}")
        # Data-dir and registry paths must not point at Firefox or at the
        # Mozilla vendor root either (step 37).
        for i, line in enumerate(t.splitlines(), 1):
            if re.search(r"Mozilla\\Firefox|Software\\Mozilla|Software\\mozilla\.org"
                         r"|MozillaMaintenanceService|Mozilla-\$\{AppName\}", line):
                hits.append(f"{i}: {line.strip()[:90]}")
        if hits:
            bad(f"{rel}: {len(hits)} Firefox identity reference(s) remain:\n      "
                + "\n      ".join(hits[:6]))
        else:
            ok(f"{rel}: no Firefox identity references")

    # --- 2b. default install directory: ASCII internal identity ------------
    # installer.nsi and stub.nsh shape the default install folder from
    # ${BrandFullName} ("Könfox Nightly"), which would put a non-ASCII
    # character directly in C:\Program Files\. Step 36e retargets every
    # default-path string to ${BrandFullNameInternal}; finding the
    # un-retargeted form here means the tree predates 36e or missed a line.
    install_dir_rules = [
        ("browser/installer/windows/nsis/installer.nsi", (
            r'InstallDir "$PROGRAMFILES64\${BrandFullName}\"',
            r'InstallDir "$PROGRAMFILES32\${BrandFullName}\"',
        )),
        ("browser/installer/windows/nsis/stub.nsh", (
            r'!define DefaultInstDir32bit "$PROGRAMFILES32\${BrandFullName}"',
            r'!define DefaultInstDir64bit "$PROGRAMFILES64\${BrandFullName}"',
            r'StrCpy $INSTDIR "$0\${BrandFullName}\"',
        )),
    ]
    for rel, needles in install_dir_rules:
        p = F / rel
        if not p.is_file():
            continue
        body = p.read_text(encoding="utf-8")
        hits = [n for n in needles if n in body]
        if hits:
            bad(f"{rel}: default install path uses the non-ASCII display name:\n      "
                + "\n      ".join(hits))
        else:
            ok(f"{rel}: default install path uses ${'{BrandFullNameInternal}'}")

    # --- 3. runtime: APP_REG_NAME_BASE must match AppRegName ---------------
    p = F / "browser/components/shell/WindowsDefaultBrowser.cpp"
    if p.is_file():
        t = p.read_text(encoding="utf-8")
        m = re.search(r'#define\s+APP_REG_NAME_BASE\s+L"([^"]*)"', t)
        if not m:
            bad("WindowsDefaultBrowser.cpp: APP_REG_NAME_BASE not found")
        else:
            want = vals.get("AppRegName", "Konfox") + "-"
            if m.group(1) != want:
                bad(f"WindowsDefaultBrowser.cpp: APP_REG_NAME_BASE is {m.group(1)!r}, "
                    f"must be {want!r} to match NSIS ${{AppRegName}}-$AppUserModelID")
            else:
                ok(f"APP_REG_NAME_BASE {m.group(1)!r} matches NSIS AppRegName")
    else:
        bad("WindowsDefaultBrowser.cpp missing")

    # --- 4. runtime ProgID bases must match the NSIS ProgIDs ---------------
    p = F / "browser/components/shell/nsWindowsShellService.cpp"
    if p.is_file():
        t = p.read_text(encoding="utf-8")
        bases = set(re.findall(r'FormatProgID\(L"([A-Za-z]+)"', t))
        if not bases:
            bad("nsWindowsShellService.cpp: no FormatProgID bases found")
        else:
            expected = {"KonfoxURL", "KonfoxHTML", "KonfoxPDF"}
            if bases != expected:
                bad(f"nsWindowsShellService.cpp: FormatProgID bases {sorted(bases)} "
                    f"!= {sorted(expected)}")
            else:
                ok("FormatProgID bases = KonfoxURL / KonfoxHTML / KonfoxPDF")
            # Each must actually be registered by the NSIS side.
            inst = F / "browser/installer/windows/nsis/installer.nsi"
            shared = F / "browser/installer/windows/nsis/shared.nsh"
            reg_text = ""
            for q in (inst, shared):
                if q.is_file():
                    reg_text += q.read_text(encoding="utf-8")
            for b in sorted(bases):
                if f"{b}-$AppUserModelID" not in reg_text and f"{b}$5" not in reg_text:
                    bad(f"ProgID base {b} is checked at runtime but never registered by NSIS")
            if all(f"{b}-$AppUserModelID" in reg_text or f"{b}$5" in reg_text
                   for b in bases):
                ok("every runtime-checked ProgID is registered by NSIS")
    else:
        bad("nsWindowsShellService.cpp missing")

    # --- 5. data dirs must be the real Könfox ones -------------------------
    # nsXREDirProvider::AppendProfilePath appends MOZ_APP_PROFILE ("Konfox") as a
    # single component, so %APPDATA%\Konfox - not %APPDATA%\Mozilla\Konfox.
    for rel in ("toolkit/mozapps/installer/windows/nsis/common.nsh",
                "browser/installer/windows/nsis/stub.nsh",
                "browser/installer/windows/nsis/uninstaller_helpers.nsh"):
        p = F / rel
        if not p.is_file():
            continue
        t = p.read_text(encoding="utf-8")
        if re.search(r"\$APPDATA\\Mozilla\\Konfox|\$0\\Mozilla\\Konfox", t):
            bad(f"{rel}: data dir must be Konfox, not Mozilla\\Konfox "
                f"(MOZ_APP_PROFILE is a single path component)")
        else:
            ok(f"{rel}: data dirs use the single-component Konfox root")

    # --- 6. legacy cleanup present, staged and wired both sides ------------
    inc = F / LEGACY_INCLUDE
    if not inc.is_file():
        bad(f"{LEGACY_INCLUDE} not staged")
    else:
        lt = inc.read_text(encoding="utf-8")
        if "!macro KonfoxCleanLegacyIdentity" not in lt:
            bad("legacy include: KonfoxCleanLegacyIdentity macro missing")
        for msg in audit_legacy_deletions(lt):
            bad(msg)
        if not problems:
            ok("legacy include: every deletion is scoped, exclusive-named, "
               "/ifempty or foreign-Firefox-guarded")
        # The shared Firefox marker may only be removed behind the probe guard.
        if 'StrCpy $KonfoxForeignFirefox ""' not in lt:
            bad("legacy include: foreign-Firefox probe is never reset")
        if "Var KonfoxForeignFirefox" not in lt:
            bad("legacy include: Var KonfoxForeignFirefox not declared")
        marker_del = ('DeleteRegValue HKCU "Software\\Mozilla\\Firefox" '
                      '"Uninstalled-${UpdateChannel}"')
        if marker_del in lt:
            guard = '${If} $KonfoxForeignFirefox != "1"'
            gi = lt.find(guard)
            di = lt.find(marker_del)
            if gi == -1 or gi > di:
                bad("legacy include: the Firefox Uninstalled-<channel> marker is "
                    "deleted without a preceding '$KonfoxForeignFirefox != \"1\"' guard")
            else:
                ok("Firefox reinstall marker deleted only when no real Firefox is registered")
        else:
            ok("legacy include leaves Firefox's reinstall marker alone")
        # The probe must look for real Firefox product names, not Könfox's.
        for name in ("Mozilla Firefox", "Nightly", "Firefox Developer Edition"):
            if f'"Software\\Mozilla\\{name}" "CurrentVersion"' not in lt:
                bad(f"legacy include: foreign-Firefox probe does not check {name!r}")
        if 'ReadRegStr $2 ${HIVE} "Software\\Mozilla\\Konfox"' in lt:
            bad("legacy include: probe reads Könfox's own key, not a real Firefox key")
        shared = F / "browser/installer/windows/nsis/shared.nsh"
        uninst = F / "browser/installer/windows/nsis/uninstaller.nsi"
        if shared.is_file():
            st = shared.read_text(encoding="utf-8")
            if "!include konfox-legacy-identity.nsh" not in st:
                bad("shared.nsh does not include konfox-legacy-identity.nsh")
            if 'KonfoxCleanLegacyIdentity ""' not in st:
                bad("installer path: RemoveDeprecatedKeys does not call the legacy cleanup")
            else:
                ok("installer / post-update path calls the legacy cleanup")
        if uninst.is_file():
            ut = uninst.read_text(encoding="utf-8")
            if 'KonfoxCleanLegacyIdentity "un."' not in ut:
                bad("uninstaller does not call the legacy cleanup")
            else:
                ok("uninstaller calls the legacy cleanup")
        staging = F / "python/mozbuild/mozbuild/nsis.py"
        if staging.is_file():
            if '"nsis/konfox-legacy-identity.nsh"' not in staging.read_text(encoding="utf-8"):
                bad("legacy include not registered in nsis.py _INSTALLER_BASE_FILES")
            else:
                ok("legacy include registered in the staging manifest")

    # --- 7. registry root: Software\Konfox\Konfox, NSIS <-> runtime ----------
    ROOT = r"Software\Konfox"
    nsis_text = ""
    for rel in NSIS_FILES:
        q = F / rel
        if q.is_file():
            nsis_text += q.read_text(encoding="utf-8")
    if nsis_text:
        if ROOT + r"\${AppName}\TaskBarIDs" not in nsis_text:
            bad(r"NSIS: TaskBarIDs must live under Software\Konfox\${AppName}")
        else:
            ok(r"NSIS TaskBarIDs root = Software\Konfox\${AppName}")
        if ROOT + r"\${AppName}\Installer\$AppUserModelID" not in nsis_text:
            bad(r"NSIS: per-install prefs must live under Software\Konfox\${AppName}\Installer")
        else:
            ok(r"NSIS installer-prefs root matches InstallerPrefs.sys.mjs")
        # The reinstall marker must be written to the same root the runtime reads.
        m = re.search(r'WriteRegStr HKCU "([^"]+)" "Uninstalled-\$\{UpdateChannel\}"',
                      nsis_text)
        if not m:
            bad("NSIS: no Uninstalled-${UpdateChannel} marker write found")
        elif m.group(1) != ROOT + r"\Konfox" and m.group(1) != ROOT + r"\${AppName}":
            bad(f"NSIS: reinstall marker written to {m.group(1)!r}, "
                r"expected Software\Konfox\Konfox")
        else:
            ok(f"NSIS reinstall marker -> {m.group(1)}")

    # WinTaskbar must use the Konfox root as a LITERAL.
    # MOZ_APP_VENDOR is not usable here: it is only a per-directory DEFINES
    # entry (mozglue/misc, toolkit/xre, backgroundtasks, defaultagent) and is
    # absent from mozilla-config.h.in, so widget/windows cannot see it and the
    # build fails with "error: expected ')'". Assert the literal *and* reject
    # the macro form, so this can never regress into an uncompilable tree.
    p = F / "widget/windows/WinTaskbar.cpp"
    if p.is_file():
        wt = p.read_text(encoding="utf-8")
        if "MOZ_APP_VENDOR" in wt:
            bad("WinTaskbar.cpp references MOZ_APP_VENDOR; widget/windows/moz.build "
                "does not define it, so this does not compile")
        elif r'regKey.AssignLiteral("Software\\Konfox\\");' in wt:
            ok("WinTaskbar.cpp uses the literal Konfox registry root")
        else:
            bad("WinTaskbar.cpp: TaskBarIDs root is not Software\\Konfox\\ "
                "(NSIS and the taskbar AUMID lookup would disagree)")

    # The literal above is only correct while configure agrees.
    p = F / "browser/moz.configure"
    if p.is_file():
        ct = p.read_text(encoding="utf-8")
        if 'imply_option("MOZ_APP_VENDOR", "Konfox")' in ct:
            ok('MOZ_APP_VENDOR = "Konfox" (so vendor\\app = Software\\Konfox\\konfox)')
        else:
            bad('browser/moz.configure: MOZ_APP_VENDOR is not "Konfox"; '
                "the runtime-derived registry root would not match NSIS")

    # ReinstallCheck must read our root, not Firefox's.
    p = F / "browser/components/ReinstallCheck.sys.mjs"
    if p.is_file():
        rt = p.read_text(encoding="utf-8")
        if re.search(r"Mozilla\\\\Firefox", rt):
            bad("ReinstallCheck.sys.mjs still reads Software\\Mozilla\\Firefox")
        elif r"`Software\\${Services.appinfo.vendor}\\${AppConstants.MOZ_APP_NAME}`" in rt:
            ok("ReinstallCheck.sys.mjs reads Software\\<vendor>\\<app>")
        elif r"`Software\\Konfox\\Konfox`" in rt:
            ok("ReinstallCheck.sys.mjs reads the literal Konfox root")
        else:
            bad("ReinstallCheck.sys.mjs: reinstall-marker key is not the Könfox root")
        if rt.count("regPath,") == 2:
            ok("ReinstallCheck.sys.mjs reads and clears the same key")
        elif "regPath" in rt:
            bad("ReinstallCheck.sys.mjs: read and clear must use the same regPath")
    else:
        bad("browser/components/ReinstallCheck.sys.mjs missing")

    # InstallerPrefs is upstream-correct already; verify the shape is unchanged.
    p = F / "browser/components/installerprefs/InstallerPrefs.sys.mjs"
    if p.is_file():
        it = p.read_text(encoding="utf-8")
        if r"Software\\${vendor}\\${app}\\Installer\\${installHash}" in it:
            ok("InstallerPrefs.sys.mjs derives Software\\<vendor>\\<app>\\Installer (unchanged)")
        else:
            bad("InstallerPrefs.sys.mjs: installer-prefs key shape changed; "
                "re-check the NSIS coupling")

    # TaskBarIDs consumer used by the uninstall ping.
    p = F / "toolkit/components/utils/WindowsInstallsInfo.sys.mjs"
    if p.is_file():
        wt2 = p.read_text(encoding="utf-8")
        if re.search(r"Mozilla\\\\", wt2):
            bad("WindowsInstallsInfo.sys.mjs still uses a Mozilla registry root")
        else:
            ok("WindowsInstallsInfo.sys.mjs uses the Könfox registry root")

    # The maintenance service belongs to Mozilla; Könfox must never run its
    # uninstaller. Redirecting only the enum root would do exactly that.
    p = F / "browser/installer/windows/nsis/uninstaller.nsi"
    if p.is_file():
        ut2 = p.read_text(encoding="utf-8")
        if "Function un.UninstallServiceIfNotUsed" in ut2:
            body = ut2.split("Function un.UninstallServiceIfNotUsed", 1)[1]
            body = body.split("FunctionEnd", 1)[0]
            first = [l.strip() for l in body.splitlines()
                     if l.strip() and not l.strip().startswith(";")]
            if not first or first[0] != "Return":
                bad("un.UninstallServiceIfNotUsed must return immediately: Könfox "
                    "installs no maintenance service and must not uninstall Mozilla's")
            else:
                ok("un.UninstallServiceIfNotUsed is a no-op (Könfox has no service)")

    print("\n".join(notes))
    if problems:
        print("\n" + "=" * 70)
        print(f"FAIL - {len(problems)} identity problem(s):\n")
        for p in problems:
            print("  x " + p)
        return 1
    print("\nPASS - Könfox identity complete and NSIS/runtime agree.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
