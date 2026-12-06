#!/usr/bin/env python3
"""Compile the Könfox Windows uninstaller with real NSIS, before and after step 35.

This is a faithful reproduction of the build's installer staging, not a mock:
  * file manifests come from python/mozbuild/mozbuild/nsis.py
  * defines.nsi is produced by Mozilla's own preprocessor over defines.nsi.in
  * locale .nsh/.nlf files come from Mozilla's own preprocess-locale.py
  * plugins are the vendored DLLs from other-licenses/nsis/Plugins
  * branding is the fork's real branding/konfox/branding.nsi

Upstream reference files are cached in --ref (default /var/tmp/k35/nsis); see
scripts/fetch_nsis_refs.py to populate it.

Usage:
    python3 scripts/verify_nsis_compile.py            # baseline + patched
    python3 scripts/verify_nsis_compile.py --baseline  # baseline only
"""
import argparse
import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

FORK = Path(__file__).resolve().parent.parent


def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def stage(ref: Path, work: Path, patched: bool, nsis_mod, ppl, features: str = "all"):
    """Build a source tree + NSIS config dir. Returns the config dir."""
    import re

    tree = work / "src"
    cfg = work / "cfg"
    l10n = work / "l10n" / "installer"
    for d in (tree, cfg, l10n):
        d.mkdir(parents=True, exist_ok=True)

    # --- source tree at real relative paths --------------------------------
    for f in nsis_mod._INSTALLER_BASE_FILES:
        name = Path(f).name
        if name.endswith((".nsi", ".nsh")) and (ref / name).is_file():
            dst = tree / "browser/installer/windows/nsis" / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ref / name, dst)
    dst = tree / "browser/locales/en-US/installer"
    dst.mkdir(parents=True, exist_ok=True)
    for name in ("custom.ftl", "mui.ftl", "override.ftl", "nsisstrings.ftl"):
        shutil.copy(ref / name, dst / name)
    dst = tree / "python/mozbuild/mozbuild"
    dst.mkdir(parents=True, exist_ok=True)
    shutil.copy(ref / "nsis.py", dst / "nsis.py")
    # defines.nsi.in lives in the tree so step 36 can rename the identity
    # defines, and defines.nsi is then generated from the *patched* template.
    d = tree / "browser/installer/windows/nsis/defines.nsi.in"
    d.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(ref / "defines.nsi.in", d)
    # step 36 also touches the toolkit common.nsh and two shell-service files.
    extra = {
        "toolkit/common.nsh": "toolkit/mozapps/installer/windows/nsis/common.nsh",
        "ident/WindowsDefaultBrowser.cpp": "browser/components/shell/WindowsDefaultBrowser.cpp",
        "ident/nsWindowsShellService.cpp": "browser/components/shell/nsWindowsShellService.cpp",
        # step 37 registry-root counterparts
        "ident/WinTaskbar.cpp": "widget/windows/WinTaskbar.cpp",
        "ident/ReinstallCheck.sys.mjs": "browser/components/ReinstallCheck.sys.mjs",
        "ident/InstallerPrefs.sys.mjs": "browser/components/installerprefs/InstallerPrefs.sys.mjs",
        "ident/WindowsInstallsInfo.sys.mjs": "toolkit/components/utils/WindowsInstallsInfo.sys.mjs",
        "ident/moz.configure": "browser/moz.configure",
        "ident/pathhash.cpp": "toolkit/mozapps/update/common/pathhash.cpp",
        "ident/commonupdatedir.cpp": "toolkit/mozapps/update/common/commonupdatedir.cpp",
        "ident/updatehelper.h": "toolkit/mozapps/update/common/updatehelper.h",
        "ident/UpdateService.sys.mjs": "toolkit/mozapps/update/UpdateService.sys.mjs",
        "ident/UpdateTelemetry.sys.mjs": "toolkit/mozapps/update/UpdateTelemetry.sys.mjs",
    }
    for src, rel in extra.items():
        s = ref.parent / src if src.startswith("ident/") else ref / src
        if s.is_file():
            d = tree / rel
            d.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(s, d)

    # --- apply the fork's step 35 to that tree -----------------------------
    if patched:
        sys.path.insert(0, str(FORK / "scripts"))
        import importlib
        import apply_win7_patches as awp
        importlib.reload(awp)
        touched = awp.patch_nsis_uninstall_data_options(tree, dry_run=False)
        print(f"[step35] {len(touched)} file(s):")
        for t in touched:
            print(f"  - {t}")
        if len(touched) != 4:
            raise SystemExit(f"step 35 touched {len(touched)} files, expected 4")
        again = awp.patch_nsis_uninstall_data_options(tree, dry_run=False)
        if again:
            raise SystemExit(f"step 35 is not idempotent: {again}")
        print("[step35] idempotency: OK (second run made no changes)")

        t36 = awp.patch_konfox_app_identity(tree, dry_run=False)
        print(f"[step36] {len(t36)} file(s):")
        for t in t36:
            print(f"  - {t}")
        again = awp.patch_konfox_app_identity(tree, dry_run=False)
        if again:
            raise SystemExit(f"step 36 is not idempotent: {again}")
        print("[step36] idempotency: OK")

        # MOZ_APP_VENDOR must already be "Konfox" for the step-37 root to be
        # correct; that is step 28b's job. Only moz.configure is staged here, so
        # this touches exactly that one file.
        t28 = awp.patch_konfox_profile_launcher_and_telemetry(tree, dry_run=False)
        if t28 != ["browser/moz.configure"]:
            raise SystemExit(f"step 28b staging unexpected: {t28}")

        t37 = awp.patch_konfox_registry_root(tree, dry_run=False)
        print(f"[step37] {len(t37)} file(s):")
        for t in t37:
            print(f"  - {t}")
        again = awp.patch_konfox_registry_root(tree, dry_run=False)
        if again:
            raise SystemExit(f"step 37 is not idempotent: {again}")
        print("[step37] idempotency: OK")
        # Steps 36 and 37 must also be idempotent *as a pair*: 36 rewrites
        # Software\Mozilla\Firefox, which 37 then re-roots.
        if awp.patch_konfox_app_identity(tree, dry_run=False):
            raise SystemExit("step 36 is not idempotent after step 37")
        import subprocess
        r = subprocess.run([sys.executable, str(FORK / "scripts/check_app_identity.py"),
                            str(tree)], capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stdout + r.stderr)
            raise SystemExit("identity check failed")
        print("[step37] identity + registry-root consistency: OK")

    # --- config dir --------------------------------------------------------
    # Re-read the manifest from the (possibly patched) tree, exactly as the
    # real build does. If step 35d failed to register the new include, the
    # compile below fails with "could not find" - so this also validates 35d.
    if patched:
        nsis_mod = load_mod("moz_nsis_patched", tree / "python/mozbuild/mozbuild/nsis.py")
        if "nsis/konfox-uninstall-data.nsh" not in nsis_mod._INSTALLER_BASE_FILES:
            raise SystemExit("step 35d did not register the include in _INSTALLER_BASE_FILES")
    for f in nsis_mod._INSTALLER_BASE_FILES:
        name = Path(f).name
        src = tree / "browser/installer/windows/nsis" / name
        if src.is_file():
            shutil.copy(src, cfg / name)
    for name in nsis_mod.NSIS_TOOLKIT_FILES:
        src = ref / "toolkit" / name
        if src.is_file():
            shutil.copy(src, cfg / name)
    # Included by installer.nsi under MOZ_OPTIONAL_EXTENSIONS but not part of the
    # staging manifest (the build generates/copies it separately).
    if (ref / "extensionsLocale.nsh").is_file():
        shutil.copy(ref / "extensionsLocale.nsh", cfg / "extensionsLocale.nsh")
    for name in nsis_mod.NSIS_BRANDING_FILES:
        src = FORK / "branding/konfox" / name
        if src.is_file():
            shutil.copy(src, cfg / name)
    shutil.copy(FORK / "branding/konfox/setup.ico", cfg / "setup.ico")
    for name in nsis_mod.NSIS_CUSTOM_PLUGINS:
        shutil.copy(ref / "plugins" / name, cfg / name)

    # --- defines.nsi via Mozilla's preprocessor ---------------------------
    sys.path.insert(0, str(ref / "pymoz"))
    from mozbuild.preprocessor import Preprocessor

    acdefines = {
        "APP_VERSION": "147.0a1",
        "MOZILLA_VERSION": "147.0a1",
        "AB_CD": "en-US",
        "MOZ_APP_NAME": "konfox",
        "MOZ_TOAST_APP_NAME": "Konfox",
        "MOZ_APP_DISPLAYNAME": "Könfox Nightly",
        "MOZ_UPDATE_CHANNEL": "nightly",
        "HAVE_64BIT_BUILD": 1,
        "MOZ_MAINTENANCE_SERVICE": 1,
        "MOZ_LAUNCHER_PROCESS": 1,
        "MOZ_BITS_DOWNLOAD": 1,
        "MOZ_DEFAULT_BROWSER_AGENT": 1,
        "MOZ_PUSH_NOTIFICATION_HELPER": 1,
        "DESKTOP_LAUNCHER_ENABLED": 1,
    }
    if features == "konfox":
        # The fork's mozconfigs disable all of these, so this is the config that
        # actually ships. Compiling it too proves the !ifdef branches we touched
        # are valid when those features are off.
        for k in ("MOZ_MAINTENANCE_SERVICE", "MOZ_LAUNCHER_PROCESS", "MOZ_BITS_DOWNLOAD",
                  "MOZ_DEFAULT_BROWSER_AGENT", "MOZ_PUSH_NOTIFICATION_HELPER",
                  "DESKTOP_LAUNCHER_ENABLED"):
            acdefines.pop(k, None)
    pp = Preprocessor(defines=acdefines, marker="#")
    template = tree / "browser/installer/windows/nsis/defines.nsi.in"
    with template.open(encoding="utf-8") as fin, \
            (cfg / "defines.nsi").open("w", encoding="utf-8") as fout:
        pp.processFile(fin, fout)
    text = (cfg / "defines.nsi").read_text(encoding="utf-8")
    left = re.findall(r"@[A-Z_0-9]+@", text)
    if left:
        raise SystemExit(f"unsubstituted defines: {sorted(set(left))}")
    # Win7 SP1 target, as patch_nsis_win7 rewrites it.
    text = text.replace("Microsoft Windows 10 x64", "Microsoft Windows 7 SP1 x64")
    (cfg / "defines.nsi").write_text(text, encoding="utf-8")

    # --- locales via Mozilla's generator ----------------------------------
    for name in ("custom.ftl", "mui.ftl", "override.ftl", "nsisstrings.ftl"):
        shutil.copy(tree / "browser/locales/en-US/installer" / name, l10n / name)
    ppl.preprocess_locale_files(str(cfg), [str(l10n)], "en-US")
    moz_dir = work / "mozdir"
    (moz_dir / "toolkit/mozapps/installer/windows/nsis").mkdir(parents=True, exist_ok=True)
    shutil.copy(ref / "toolkit/locales.nsi",
                moz_dir / "toolkit/mozapps/installer/windows/nsis/locales.nsi")
    ppl.create_nlf_file(str(moz_dir), "en-US", str(cfg))
    return cfg


def compile_cfg(cfg: Path, label: str, wx: bool = True, script: str = "uninstaller.nsi"):
    # All build flags reach NSIS through the preprocessed defines.nsi, so no -D
    # flags are passed here (they would collide with defines.nsi's !define).
    cmd = ["makensis", "-V3", "-INPUTCHARSET", "UTF8"]
    if wx:
        cmd.append("-WX")
    cmd.append(str(cfg / script))
    r = subprocess.run(cmd, cwd=cfg, capture_output=True, text=True)
    out = r.stdout + r.stderr
    print(f"\n===== {label} =====")
    print(out[-3000:])
    print(f"[{label}] makensis exit={r.returncode}")
    return r.returncode, out


def warnings_of(out: str) -> set[str]:
    """Normalised warning lines, ignoring byte offsets that shift with code size."""
    import re as _re
    return {_re.sub(r"\(\d+-\d+\)", "(...)", ln.strip())
            for ln in out.splitlines() if ln.strip().startswith("warning")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref", type=Path, default=Path("/var/tmp/k35/nsis"))
    ap.add_argument("--work", type=Path, default=Path("/var/tmp/k35/verify"))
    ap.add_argument("--baseline", action="store_true")
    args = ap.parse_args()

    ref = args.ref
    if not (ref / "nsis.py").is_file():
        raise SystemExit(f"missing NSIS references in {ref}; run scripts/fetch_nsis_refs.py")
    if shutil.which("makensis") is None:
        raise SystemExit("makensis not found; install NSIS (apt-get install nsis)")

    nsis_mod = load_mod("moz_nsis", ref / "nsis.py")
    ppl = load_mod("ppl", ref / "toolkit/preprocess-locale.py")

    if args.work.exists():
        shutil.rmtree(args.work)

    results = {}
    # Two feature configurations: everything on (superset of !ifdef branches) and
    # the fork's real mozconfig, which disables the maintenance service, launcher
    # process, BITS, default-browser agent, push helper and desktop launcher.
    for feats in ("all", "konfox"):
        base_cfg = stage(ref, args.work / f"baseline-{feats}", False, nsis_mod, ppl, feats)
        brc, bout = compile_cfg(base_cfg, f"baseline / {feats}", wx=False)
        bwarn = warnings_of(bout)
        if brc != 0:
            results[f"baseline-{feats}"] = brc
            continue
        if args.baseline:
            results[f"baseline-{feats}"] = 0
            continue
        p_cfg = stage(ref, args.work / f"patched-{feats}", True, nsis_mod, ppl, feats)
        # -WX only when upstream itself is warning-free in this configuration;
        # otherwise compare warning sets so we cannot introduce a new one.
        rc, out = compile_cfg(p_cfg, f"patched steps 35+36 / {feats}", wx=not bwarn)
        pwarn = warnings_of(out)
        new = pwarn - bwarn
        if new:
            print(f"[patched / {feats}] NEW warnings introduced: {sorted(new)}")
            rc = 1
        else:
            print(f"[patched / {feats}] no new warnings vs upstream "
                  f"({len(bwarn)} pre-existing upstream warning(s))")
        results[f"patched-{feats}"] = rc

        # The installer shares shared.nsh (and RemoveDeprecatedKeys, where the
        # legacy-identity cleanup is inserted), so compile it too.
        ibrc, ibout = compile_cfg(base_cfg, f"baseline installer / {feats}",
                                  wx=False, script="installer.nsi")
        iprc, ipout = compile_cfg(p_cfg, f"patched installer / {feats}",
                                  wx=False, script="installer.nsi")
        inew = warnings_of(ipout) - warnings_of(ibout)
        if ibrc != 0 or iprc != 0 or inew:
            if inew:
                print(f"[installer / {feats}] NEW warnings: {sorted(inew)}")
            results[f"installer-{feats}"] = 1
        else:
            print(f"[installer / {feats}] no new warnings vs upstream")
            results[f"installer-{feats}"] = 0
        if feats == "all":
            patched_all_cfg, patched_all_out = p_cfg, out
        if results.get("patched-all") == 0:
            p_cfg, out = patched_all_cfg, patched_all_out
            # The new page and functions must actually be in the binary.
            helper = p_cfg / "helper.exe"
            if not helper.is_file():
                raise SystemExit("makensis reported success but produced no helper.exe")
            print(f"[patched] helper.exe {helper.stat().st_size} bytes")
            for token in ("un.preRemoveData", "un.leaveRemoveData",
                          "un.KonfoxRemoveSelectedData", "unremovedata.ini"):
                if token not in (p_cfg / "konfox-uninstall-data.nsh").read_text(encoding="utf-8"):
                    raise SystemExit(f"missing {token} in staged include")
            nsi_text = (p_cfg / "uninstaller.nsi").read_text(encoding="utf-8")
            for token in ("!include konfox-uninstall-data.nsh",
                          "UninstPage custom un.preRemoveData un.leaveRemoveData",
                          "Call un.KonfoxRemoveSelectedData",
                          'InitInstallOptionsFile "unremovedata.ini"'):
                if token not in nsi_text:
                    raise SystemExit(f"missing wiring: {token}")
            print("[patched] wiring: OK")
            # 5 uninstall pages now (welcome, confirm, remove-data, instfiles, finish)
            if "Uninstall: 5 pages" not in out:
                raise SystemExit("expected 5 uninstaller pages after adding the new page")
            print("[patched] page count: OK (5 uninstaller pages)")
            # The generated locale file must contain the new strings.
            loc = (p_cfg / "customLocale.nsh").read_text(encoding="utf-16-le")
            for token in ("KONFOX_REMOVE_DATA_TITLE", "KONFOX_REMOVE_EVERYTHING",
                          "KONFOX_REMOVE_CONFIRM"):
                if token not in loc:
                    raise SystemExit(f"locale string not generated: {token}")
            print("[patched] localized strings: OK")

            # Source-level gates that a string diff cannot cover. These exist
            # because a real build failed on widget/windows/WinTaskbar.cpp using
            # MOZ_APP_VENDOR, a macro widget/windows/moz.build never defines.
            import subprocess as _sp
            HERE = Path(__file__).resolve().parent
            # p_cfg is <work>/patched-<feats>/cfg; the source tree staged by
            # stage() is <work>/patched-<feats>/src.
            patched_src = p_cfg.parent / "src"
            baseline_src = base_cfg.parent / "src"
            for label, cmd in (
                ("macro-resolution gate",
                 ["python3", str(HERE / "check_patch_only_strings.py"),
                  str(baseline_src), str(patched_src)]),
                ("C++/ESM syntax gate",
                 ["python3", str(HERE / "cpp_compile_check.py"),
                  str(patched_src)]),
            ):
                r = _sp.run(cmd, capture_output=True, text=True)
                tail = [ln for ln in r.stdout.splitlines()
                        if ln.startswith(("PASS", "FAIL", "SKIP"))]
                print(f"[patched] {label}: "
                      f"{tail[-1] if tail else 'rc=%d %s' % (r.returncode, r.stderr.strip()[:120])}")
                if r.returncode != 0:
                    print(f"[patched] {label}: FAIL")
                    print(r.stdout[-1500:])
                    results["patched-all"] = 1

    print("\n===== summary =====")
    for k, v in results.items():
        print(f"  {k}: {'PASS' if v == 0 else 'FAIL'}")
    return 0 if all(v == 0 for v in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
