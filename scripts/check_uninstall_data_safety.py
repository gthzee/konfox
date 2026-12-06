#!/usr/bin/env python3
r"""Static safety audit of the Könfox uninstaller data-removal code.

The uninstaller gained the ability to recursively delete directories and registry
keys. Step 36 renamed AppName / AppRegName to "Konfox" and step 37 moved the
registry vendor root to Software\Konfox, but a real Mozilla Firefox installation
may still be present on the machine, so its profile and registration must stay
untouchable. This auditor parses the actual NSIS source
that gets compiled and enforces the policy, so a future edit cannot silently
widen the blast radius.

Checks:
  1. Every destructive instruction is gated on a KonfoxRm* option variable.
  2. No destructive instruction targets a location shared with Mozilla Firefox.
  3. Recursive $INSTDIR deletion requires the $KonfoxInstDirSafe guard.
  4. Every checkbox defaults to unchecked (keep).
  5. Silent-mode opt-ins require an explicit "=1".
  6. A confirmation with an Abort path exists before anything is deleted.
  7. Every $(KONFOX_*) string used is defined in the Fluent source.
  8. Profile deletion runs with SetShellVarContext current.
  9. The patched uninstaller.nsi wires the page, the init calls and the removal.

Usage:
    python3 scripts/check_uninstall_data_safety.py [path-to-include.nsh]
"""
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_NSH = HERE / "nsis_sources" / "konfox-uninstall-data.nsh"
DEFAULT_FTL = HERE / "nsis_sources" / "konfox-uninstall-strings.ftl"

# Locations that belong to a real Mozilla Firefox install. After step 36
# (${AppName}/${AppRegName} = "Konfox") and step 37 (vendor root Software\Konfox)
# Könfox owns none of these, so *any* reference is a bug.
SHARED_SUBSTRINGS = (
    r"Mozilla\Firefox",
    r"Classes\FirefoxHTML",
    r"Classes\FirefoxURL",
    r"Software\Mozilla\Mozilla Firefox",
    r"Software\Mozilla\Nightly",
    r"Software\Mozilla\Firefox Developer Edition",
    r"Software\Mozilla\MaintenanceService",
    r"Software\mozilla.org",
)
# Whole keys/dirs that another product may legitimately still own. Removing one
# of these requires /ifempty. Note what is NOT here any more:
#   Software\Konfox, Software\Konfox\${AppName}, Software\Mozilla\${AppName}
#   and Software\Mozilla\${BrandFullNameInternal} are Könfox-exclusive names
#   ("Konfox" / "Konfox Nightly"), so a whole-key delete of them is attributable.
#   check_app_identity.py is what guarantees ${AppName} == "Konfox".
SHARED_WHOLE_KEYS = (
    r"Software\Mozilla",
    r"Software\Konfox",
    r"Software\Clients\StartMenuInternet\${AppRegName}",
    r"Software\RegisteredApplications",
    r"$APPDATA\Mozilla",
    r"$LOCALAPPDATA\Mozilla",
    r"$APPDATA",
    r"$LOCALAPPDATA",
)

DESTRUCTIVE = re.compile(
    r"^\s*(RMDir\s+/r[^\n]*|Delete\s+[^\n]*|DeleteRegKey\s+[^\n]*|DeleteRegValue\s+[^\n]*)$",
    re.IGNORECASE,
)
OPTION_GATE = re.compile(r"\$KonfoxRm(Profile|Local|Reg|Shortcuts|InstDir)\s*==\s*\"1\"")

problems: list[str] = []
notes: list[str] = []


def bad(m):
    problems.append(m)


def ok(m):
    notes.append("  ok  " + m)


def function_body(text: str, name: str) -> str:
    m = re.search(rf"^Function {re.escape(name)}\s*$(.*?)^FunctionEnd\s*$",
                  text, re.MULTILINE | re.DOTALL)
    return m.group(1) if m else ""


def audit_gates(body: str, label: str):
    """Walk the removal function, tracking the innermost option gate."""
    gate_stack: list[str | None] = []
    inst_dir_guarded = False
    count = 0
    for raw in body.splitlines():
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        if re.match(r"\$\{If\}|\$\{AndIf\}|\$\{OrIf\}", line):
            g = OPTION_GATE.search(line)
            if re.match(r"\$\{If\}", line):
                gate_stack.append(g.group(0) if g else None)
            elif g and gate_stack:
                gate_stack[-1] = g.group(0)
            if "$KonfoxInstDirSafe" in line:
                inst_dir_guarded = True
            continue
        if line.startswith("${Else}"):
            if gate_stack:
                gate_stack[-1] = None
            continue
        if line.startswith("${EndIf}"):
            if gate_stack:
                gate_stack.pop()
            continue
        m = DESTRUCTIVE.match(raw)
        if not m:
            continue
        instr = m.group(1).strip()
        count += 1
        gate = next((g for g in reversed(gate_stack) if g), None)
        if gate is None:
            bad(f"{label}: destructive instruction is NOT gated on an option: {instr}")
        # Shared-location policy.
        for s in SHARED_SUBSTRINGS:
            if s in instr:
                bad(f"{label}: touches a location shared with Mozilla Firefox: {instr}")
        if re.match(r"(?i)DeleteRegKey", instr) or re.match(r"(?i)RMDir\s+/r", instr):
            # Extract the quoted target.
            tm = re.search(r'"([^"]*)"', instr)
            target = tm.group(1) if tm else ""
            norm = target.rstrip("\\")
            # /ifempty only removes a key that has nothing left in it, so it is
            # safe even on a key another installation may share.
            if_empty = bool(re.match(r"(?i)DeleteRegKey\s+/ifempty", instr))
            for k in SHARED_WHOLE_KEYS:
                if norm == k and not if_empty:
                    bad(f"{label}: would delete a whole shared key/dir "
                        f"(use /ifempty): {instr}")
            if re.match(r"(?i)RMDir\s+/r", instr) and norm == "$INSTDIR":
                if not inst_dir_guarded:
                    bad(f"{label}: recursive $INSTDIR delete without $KonfoxInstDirSafe: {instr}")
                elif "/REBOOTOK" not in instr.upper():
                    bad(f"{label}: recursive $INSTDIR delete should use /REBOOTOK "
                        f"(helper.exe is locked while running): {instr}")
                else:
                    ok("recursive $INSTDIR delete is guarded and uses /REBOOTOK")
    if count == 0:
        bad(f"{label}: no destructive instructions found - parser out of date?")
    else:
        ok(f"{label}: {count} destructive instructions, all option-gated")
    return count


def main() -> int:
    nsh = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_NSH
    if not nsh.is_file():
        print(f"FAIL: {nsh} not found")
        return 1
    text = nsh.read_text(encoding="utf-8")

    # 1-3, 8: gated destructive operations.
    removal = function_body(text, "un.KonfoxRemoveSelectedData")
    if not removal:
        bad("un.KonfoxRemoveSelectedData not found")
    else:
        audit_gates(removal, "un.KonfoxRemoveSelectedData")
        first_del = removal.find("RMDir /r")
        ctx = removal.find("SetShellVarContext current")
        if ctx == -1 or (first_del != -1 and ctx > first_del):
            bad("SetShellVarContext current must precede profile deletion")
        else:
            ok("SetShellVarContext current precedes profile deletion")
        # The HKLM macro is expanded inside the removal function; audit it too.
        mac = re.search(r"^!macro un\.KonfoxDeleteHKLMKeys\s*$(.*?)^!macroend\s*$",
                        text, re.MULTILINE | re.DOTALL)
        if not mac:
            bad("un.KonfoxDeleteHKLMKeys macro not found")
        else:
            for raw in mac.group(1).splitlines():
                m = DESTRUCTIVE.match(raw)
                if not m:
                    continue
                instr = m.group(1).strip()
                tm = re.search(r'"([^"]*)"', instr)
                target = (tm.group(1) if tm else "").rstrip("\\")
                if re.match(r"(?i)DeleteRegKey", instr):
                    for k in SHARED_WHOLE_KEYS:
                        if target == k:
                            bad(f"HKLM macro deletes a whole shared key: {instr}")
                for s in SHARED_SUBSTRINGS:
                    if s in instr:
                        bad(f"HKLM macro touches a shared location: {instr}")
            ok("HKLM macro only removes Könfox keys / install-specific values")

    # 3b: no other function may delete user data. Page/init/leave code must be
    # side-effect free apart from its own $PLUGINSDIR scratch files.
    for fname in re.findall(r"^Function (un\.[A-Za-z0-9_]+)\s*$", text, re.MULTILINE):
        if fname == "un.KonfoxRemoveSelectedData":
            continue
        body = function_body(text, fname)
        for raw in body.splitlines():
            m = DESTRUCTIVE.match(raw)
            if not m:
                continue
            instr = m.group(1).strip()
            if re.match(r"(?i)Delete\s", instr) and "$PLUGINSDIR" in instr:
                continue  # scratch file for the page's own header bitmap
            bad(f"{fname}: destructive instruction outside the removal function: {instr}")
    ok("no data deletion outside un.KonfoxRemoveSelectedData")

    # 4: every checkbox defaults to unchecked.
    page = function_body(text, "un.preRemoveData")
    states = re.findall(r'"Field (\d+)"\s+State\s+"([^"]*)"', page)
    types = dict(re.findall(r'"Field (\d+)"\s+Type\s+"([^"]*)"', page))
    boxes = [f for f, t in types.items() if t == "checkbox"]
    if not boxes:
        bad("no checkboxes found on the page")
    for f in boxes:
        st = dict(states).get(f)
        if st != "0":
            bad(f"checkbox field {f} defaults to {st!r}, must be \"0\" (keep)")
    if boxes and all(dict(states).get(f) == "0" for f in boxes):
        ok(f"all {len(boxes)} checkboxes default to unchecked (keep)")

    # 5: silent opt-ins require =1.
    args = function_body(text, "un.KonfoxParseRemovalArgs")
    for opt in ("/PURGE=", "/REMOVEPROFILE="):
        if opt not in args:
            bad(f"missing silent-mode option {opt}")
    if args.count('${AndIf} $R1 == "1"') < 2:
        bad("silent-mode options must require an explicit =1")
    else:
        ok("silent-mode options require an explicit =1")

    # 6: confirmation with Abort.
    leave = function_body(text, "un.leaveRemoveData")
    if "MessageBox" not in leave or "MB_YESNO" not in leave:
        bad("no yes/no confirmation before deletion")
    elif "Abort" not in leave:
        bad("confirmation has no Abort path")
    else:
        ok("yes/no confirmation with Abort present")
    if "MB_DEFBUTTON2" not in leave:
        bad("confirmation should default to No (MB_DEFBUTTON2)")
    else:
        ok("confirmation defaults to No")

    # 7: every $(KONFOX_*) string is defined.
    used = set(re.findall(r"\$\((KONFOX_[A-Z0-9_]+)\)", text))
    if DEFAULT_FTL.is_file():
        ftl = DEFAULT_FTL.read_text(encoding="utf-8")
        defined = {m.upper().replace("-", "_")
                   for m in re.findall(r"^([a-z0-9-]+)\s*=", ftl, re.MULTILINE)}
        missing = sorted(used - defined)
        if missing:
            bad(f"LangStrings used but not defined in Fluent: {missing}")
        else:
            ok(f"all {len(used)} LangStrings defined in Fluent")
    else:
        bad(f"{DEFAULT_FTL} not found")

    # 9: wiring, if a patched tree is available.
    if len(sys.argv) > 2:
        nsi = Path(sys.argv[2])
        if nsi.is_file():
            t = nsi.read_text(encoding="utf-8")
            need = [
                "!include konfox-uninstall-data.nsh",
                "UninstPage custom un.preRemoveData un.leaveRemoveData",
                'InitInstallOptionsFile "unremovedata.ini"',
                "Call un.KonfoxInitRemovalOptions",
                "Call un.KonfoxParseRemovalArgs",
                "Call un.KonfoxRemoveSelectedData",
            ]
            for n in need:
                if n not in t:
                    bad(f"uninstaller.nsi missing wiring: {n}")
            # The page must come after the confirm page and before INSTFILES.
            i_confirm = t.find("UninstPage custom un.preConfirm")
            i_new = t.find("UninstPage custom un.preRemoveData")
            i_files = t.find("MUI_UNPAGE_INSTFILES")
            if not (0 < i_confirm < i_new < i_files):
                bad("new page must sit between un.preConfirm and MUI_UNPAGE_INSTFILES")
            else:
                ok("page order: confirm -> remove-data -> instfiles")
            # The removal must run after the maintenance-service registry block.
            i_svc = t.find("Call un.UninstallServiceIfNotUsed")
            i_rm = t.find("Call un.KonfoxRemoveSelectedData")
            if i_svc != -1 and i_rm < i_svc:
                bad("removal must run after un.UninstallServiceIfNotUsed "
                    "(that block changes the registry view)")
            else:
                ok("removal runs after upstream cleanup")
            if all(n in t for n in need):
                ok("uninstaller.nsi wiring complete")
        else:
            bad(f"{nsi} not found")

    print("\n".join(notes))
    if problems:
        print("\n" + "=" * 70)
        print(f"FAIL - {len(problems)} safety problem(s):\n")
        for p in problems:
            print("  x " + p)
        return 1
    print("\nPASS - uninstaller data-removal code satisfies the safety policy.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
