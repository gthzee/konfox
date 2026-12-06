#!/usr/bin/env python3
"""Negative tests: prove check_uninstall_data_safety.py rejects unsafe edits.

Each case mutates the real include (or the patched uninstaller.nsi) in a way that
would be dangerous or would break the "keep by default" contract, and asserts the
auditor exits non-zero. A clean run of the auditor on the unmutated source is
asserted first, so a pass here cannot be caused by the auditor failing everything.
"""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
NSH = HERE / "nsis_sources" / "konfox-uninstall-data.nsh"
CHECKER = HERE / "check_uninstall_data_safety.py"
def _find_patched_nsi() -> Path:
    """Newest staged patched uninstaller from verify_nsis_compile.py, if any."""
    if len(sys.argv) > 1:
        return Path(sys.argv[1])
    cands = []
    for pat in ("*/patched-all/cfg/uninstaller.nsi", "*/patched/cfg/uninstaller.nsi"):
        cands += list(Path("/var/tmp/k35").glob(pat))
    if not cands:
        return Path("/var/tmp/k35/verify/patched/cfg/uninstaller.nsi")
    return max(cands, key=lambda p: p.stat().st_mtime)


PATCHED_NSI = _find_patched_nsi()

CASES = [
    ("delete real Firefox profile",
     lambda t: t.replace('    RMDir /r "$APPDATA\\Konfox"',
                         '    RMDir /r "$APPDATA\\Konfox"\n'
                         '    RMDir /r "$APPDATA\\Mozilla\\Firefox"', 1)),
    ("delete shared Mozilla\\Firefox registry key",
     lambda t: t.replace('    DeleteRegKey HKCU "Software\\${BrandFullNameInternal}"',
                         '    DeleteRegKey HKCU "Software\\Mozilla\\Firefox"\n'
                         '    DeleteRegKey HKCU "Software\\${BrandFullNameInternal}"', 1)),
    ("delete the whole roaming AppData tree",
     lambda t: t.replace('    RMDir /r "$APPDATA\\Konfox"',
                         '    RMDir /r "$APPDATA"', 1)),
    ("delete the whole Mozilla vendor tree",
     lambda t: t.replace('    RMDir /r "$APPDATA\\Mozilla\\konfox"',
                         '    RMDir /r "$APPDATA\\Mozilla"', 1)),
    # --- step 37 registry root -------------------------------------------
    ("delete a real Firefox product registration key",
     lambda t: t.replace('    DeleteRegKey HKCU "Software\\Konfox\\${BrandFullNameInternal}"',
                         '    DeleteRegKey HKCU "Software\\Mozilla\\Mozilla Firefox"', 1)),
    ("touch Mozilla's maintenance-service key",
     lambda t: t.replace('    DeleteRegKey HKCU "Software\\Konfox\\${BrandFullNameInternal}"',
                         '    DeleteRegKey HKCU "Software\\Mozilla\\MaintenanceService"', 1)),
    ("wipe the whole Konfox root, taking another install's state with it",
     lambda t: t.replace('    DeleteRegKey /ifempty HKCU "Software\\Konfox"',
                         '    DeleteRegKey HKCU "Software\\Konfox"', 1)),
    ("HKLM macro wipes the shared Mozilla vendor root",
     lambda t: t.replace('  DeleteRegKey HKLM "Software\\Konfox\\${BrandFullNameInternal}"',
                         '  DeleteRegKey HKLM "Software\\Mozilla"', 1)),
    ("profile checkbox defaults to checked",
     lambda t: t.replace('"Field 3" State  "0"', '"Field 3" State  "1"', 1)),
    ("master checkbox defaults to checked",
     lambda t: t.replace('"Field 2" State  "0"', '"Field 2" State  "1"', 1)),
    ("recursive $INSTDIR delete loses its safety guard",
     lambda t: t.replace('  ${AndIf} $KonfoxInstDirSafe == "1"\n', '', 1)),
    ("recursive $INSTDIR delete loses /REBOOTOK",
     lambda t: t.replace('RMDir /r /REBOOTOK "$INSTDIR"', 'RMDir /r "$INSTDIR"', 1)),
    ("ungated profile deletion",
     lambda t: t.replace('  ; $APPDATA / $DESKTOP must resolve to the invoking user, not "all users".\n'
                         '  SetShellVarContext current\n',
                         '  ; $APPDATA / $DESKTOP must resolve to the invoking user, not "all users".\n'
                         '  SetShellVarContext current\n'
                         '  RMDir /r "$APPDATA\\Konfox"\n', 1)),
    ("deletion smuggled into the page function",
     lambda t: t.replace('  !insertmacro MUI_HEADER_TEXT "$(KONFOX_REMOVE_DATA_TITLE)" ""',
                         '  RMDir /r "$APPDATA\\Konfox"\n'
                         '  !insertmacro MUI_HEADER_TEXT "$(KONFOX_REMOVE_DATA_TITLE)" ""', 1)),
    ("confirmation defaults to Yes",
     lambda t: t.replace("|MB_DEFBUTTON2", "", 1)),
    ("confirmation removed entirely",
     lambda t: t.replace('MessageBox MB_YESNO|MB_ICONEXCLAMATION|MB_DEFBUTTON2 "$(KONFOX_REMOVE_CONFIRM)" \\\n'
                         '        IDYES konfox_removal_confirmed',
                         'Goto konfox_removal_confirmed', 1)),
    ("/PURGE no longer requires =1",
     lambda t: t.replace('${AndIf} $R1 == "1"\n    StrCpy $KonfoxRmProfile "1"\n'
                         '    StrCpy $KonfoxRmLocal "1"\n    StrCpy $KonfoxRmReg "1"',
                         'StrCpy $KonfoxRmProfile "1"\n'
                         '    StrCpy $KonfoxRmLocal "1"\n    StrCpy $KonfoxRmReg "1"', 1)),
    ("undefined LangString",
     lambda t: t.replace("$(KONFOX_REMOVE_WARNING)", "$(KONFOX_NOT_DEFINED)", 1)),
    ("SetShellVarContext all before profile deletion",
     lambda t: t.replace('  SetShellVarContext current\n\n  ${If} $KonfoxRmProfile == "1"',
                         '  SetShellVarContext all\n\n  ${If} $KonfoxRmProfile == "1"', 1)),
]

NSI_CASES = [
    ("removal call moved before the maintenance-service block",
     lambda t: t.replace("  Call un.KonfoxRemoveSelectedData\n", "")
                .replace("  Call un.UninstallServiceIfNotUsed",
                         "  Call un.KonfoxRemoveSelectedData\n"
                         "  Call un.UninstallServiceIfNotUsed", 1)),
    ("new page placed after the files-removal page",
     lambda t: t.replace("UninstPage custom un.preRemoveData un.leaveRemoveData\n", "")
                .replace("!insertmacro MUI_UNPAGE_INSTFILES",
                         "!insertmacro MUI_UNPAGE_INSTFILES\n"
                         "UninstPage custom un.preRemoveData un.leaveRemoveData", 1)),
    ("removal call dropped from the Uninstall section",
     lambda t: t.replace("  Call un.KonfoxRemoveSelectedData\n", "", 1)),
]


def run(nsh: Path, nsi: Path | None):
    cmd = [sys.executable, str(CHECKER), str(nsh)]
    if nsi:
        cmd.append(str(nsi))
    return subprocess.run(cmd, capture_output=True, text=True).returncode


def main() -> int:
    base = NSH.read_text(encoding="utf-8")
    nsi_available = PATCHED_NSI.is_file()
    failures = []

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        clean = tmp / "clean.nsh"
        clean.write_text(base, encoding="utf-8")
        nsi_copy = None
        if nsi_available:
            nsi_copy = tmp / "uninstaller.nsi"
            shutil.copy(PATCHED_NSI, nsi_copy)
        rc = run(clean, nsi_copy)
        if rc != 0:
            print("FAIL: auditor rejects the unmutated source; fix the auditor first")
            return 1
        print("baseline: auditor PASSES the real source (as expected)\n")

        for name, mutate in CASES:
            mutated = mutate(base)
            if mutated == base:
                failures.append(f"{name}: mutation did not apply (anchor drifted)")
                print(f"  SKIP-BROKEN  {name}")
                continue
            f = tmp / "mutant.nsh"
            f.write_text(mutated, encoding="utf-8")
            rc = run(f, nsi_copy)
            if rc == 0:
                failures.append(f"{name}: auditor did NOT catch it")
                print(f"  MISS  {name}")
            else:
                print(f"  caught  {name}")

        if nsi_available:
            orig_nsi = PATCHED_NSI.read_text(encoding="utf-8")
            for name, mutate in NSI_CASES:
                mutated = mutate(orig_nsi)
                if mutated == orig_nsi:
                    failures.append(f"{name}: mutation did not apply (anchor drifted)")
                    print(f"  SKIP-BROKEN  {name}")
                    continue
                f = tmp / "mutant.nsi"
                f.write_text(mutated, encoding="utf-8")
                rc = run(clean, f)
                if rc == 0:
                    failures.append(f"{name}: auditor did NOT catch it")
                    print(f"  MISS  {name}")
                else:
                    print(f"  caught  {name}")
        else:
            print("\n  note: patched uninstaller.nsi not staged; "
                  "run scripts/verify_nsis_compile.py first for wiring tests")

    total = len(CASES) + (len(NSI_CASES) if nsi_available else 0)
    print(f"\n{total - len(failures)}/{total} unsafe edits correctly rejected")
    if failures:
        print("\nFAIL:")
        for f in failures:
            print("  x " + f)
        return 1
    print("PASS - the safety auditor rejects every unsafe mutation.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
