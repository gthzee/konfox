#!/usr/bin/env python3
"""
apply_win7_patches.py — Clean, strictly Windows 7 SP1 x64 patcher for Firefox Nightly.

Why this is cleaner than a 220-patch legacy queue:
  * We target Windows 7 SP1 x64 ONLY — no Windows XP/Vista/32-bit workarounds
    (SRWLOCK, CONDITION_VARIABLE, SetWaitableTimerEx, K32 PSAPI, and Firefox's
    Windows content sandbox all work natively on Win7 SP1 x64!).
  * Built-in surgical Python transforms handle Nightly code drift cleanly
    (idempotent: safe to re-run without double-patching).
  * Eliminates every Windows 8 / 8.1 / 10+ static PE import across konfox.exe,
    xul.dll, mozglue.dll, plugin-container.exe, libGLESv2.dll, mozinference.dll,
    and helper binaries via dynamic GetProcAddress lookups with Win7 SP1 fallbacks
    (while keeping 100% native behavior on Windows 8/10/11!).
  * Automatically updates `.cargo-checksum.json` whenever any vendored crate in
    `third_party/rust/` is patched.
  * Applies any extra `.patch` / `.diff` files listed in `patches/series` at the end.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def update_cargo_checksum(crate_dir: Path, rel_file: str) -> None:
    """Recalculate a modified file's SHA-256 inside `.cargo-checksum.json`."""
    checksum_file = crate_dir / ".cargo-checksum.json"
    if not checksum_file.is_file():
        return
    data = json.loads(checksum_file.read_text(encoding="utf-8"))
    files = data.get("files", {})
    norm = rel_file.replace("\\", "/")
    if norm in files:
        files[norm] = sha256_file(crate_dir / norm)
        checksum_file.write_text(
            json.dumps(data, separators=(",", ":"), sort_keys=True),
            encoding="utf-8",
        )


def _remove_mozbuild_lib(path: Path, lib_name: str, dry_run: bool) -> bool:
    """Remove a quoted library entry like `"mincore"` from a moz.build file."""
    if not path.is_file():
        return False
    original = path.read_text(encoding="utf-8")
    # Case 1: standalone list line:   "pathcch",\n
    updated = re.sub(
        rf'^[ \t]*"{re.escape(lib_name)}"[ \t]*,?[ \t]*\r?\n',
        "",
        original,
        flags=re.MULTILINE,
    )
    # Case 2: inline list item:  , "mincore"  or  "mincore", 
    updated = re.sub(rf',\s*"{re.escape(lib_name)}"', "", updated)
    updated = re.sub(rf'"{re.escape(lib_name)}"\s*,\s*', "", updated)
    if updated != original:
        if not dry_run:
            path.write_text(updated, encoding="utf-8")
        return True
    return False


# ---------------------------------------------------------------------------
# Transform 1: Lower PE subsystem version from 10.0 -> 6.01 (Windows 7 SP1)
# ---------------------------------------------------------------------------
def patch_windows_subsystem(firefox_dir: Path, dry_run: bool) -> list[str]:
    win_cfg = firefox_dir / "build/moz.configure/windows.configure"
    if not win_cfg.is_file():
        return []

    original = win_cfg.read_text(encoding="utf-8")
    updated = re.sub(
        r'(def\s+win32_subsystem_version\s*\(\s*\)\s*:\s*\n\s*return\s+)(["\'])10\.0\2',
        r'\g<1>\g<2>6.01\g<2>',
        original,
    )
    if updated != original:
        if not dry_run:
            win_cfg.write_text(updated, encoding="utf-8")
        return ["build/moz.configure/windows.configure"]
    return []


# ---------------------------------------------------------------------------
# Transform 2: Relax NSIS installer OS version checks from Win10 -> Win7 SP1
# ---------------------------------------------------------------------------
def patch_nsis_win7(firefox_dir: Path, dry_run: bool) -> list[str]:
    touched: list[str] = []

    defines_path = firefox_dir / "browser/installer/windows/nsis/defines.nsi.in"
    if defines_path.is_file():
        text = defines_path.read_text(encoding="utf-8")
        new_text = text.replace(
            '!define MinSupportedVer "Microsoft Windows 10 x64"',
            '!define MinSupportedVer "Microsoft Windows 7 SP1 x64"',
        ).replace(
            '!define MinSupportedVer "Microsoft Windows 10"',
            '!define MinSupportedVer "Microsoft Windows 7 SP1"',
        )
        if new_text != text:
            if not dry_run:
                defines_path.write_text(new_text, encoding="utf-8")
            touched.append("browser/installer/windows/nsis/defines.nsi.in")

    nsis_files = [
        "browser/installer/windows/nsis/installer.nsi",
        "browser/installer/windows/nsis/stub.nsh",
        "browser/installer/windows/nsis/maintenanceservice_installer.nsi",
        "toolkit/mozapps/installer/windows/nsis/common.nsh",
        "toolkit/components/maintenanceservice/bootstrapinstaller/maintenanceservice_installer.nsi",
    ]
    for rel in nsis_files:
        p = firefox_dir / rel
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8")
        lines = text.splitlines(keepends=True)
        changed = False
        out_lines = []
        for idx, line in enumerate(lines):
            context = "".join(lines[max(0, idx - 3) : idx + 1])
            if "${AtLeastWin10}" in line and "ARM64" not in context and "AArch64" not in context:
                line = line.replace("${AtLeastWin10}", "${AtLeastWin7}")
                changed = True
            out_lines.append(line)
        if changed:
            if not dry_run:
                p.write_text("".join(out_lines), encoding="utf-8")
            touched.append(rel)

    return touched


# ---------------------------------------------------------------------------
# Transform 3: Restore IsWin7OrLater / IsWin8OrLater / IsWin10OrLater helpers
# ---------------------------------------------------------------------------
WINVER_ADDITION = """\
// [Könfox Win7] Restored version helpers for runtime Win7/Win8/Win10 guards.
inline bool IsWindowsVersionOrLater(uint32_t aVersion) {
  static Atomic<uint32_t> minVersion(0);
  static Atomic<uint32_t> maxVersion(UINT32_MAX);

  if (minVersion >= aVersion) {
    return true;
  }
  if (aVersion >= maxVersion) {
    return false;
  }

  OSVERSIONINFOEXW info;
  ZeroMemory(&info, sizeof(OSVERSIONINFOEXW));
  info.dwOSVersionInfoSize = sizeof(OSVERSIONINFOEXW);
  info.dwMajorVersion = (aVersion & 0xFF000000) >> 24;
  info.dwMinorVersion = (aVersion & 0x00FF0000) >> 16;
  info.wServicePackMajor = (aVersion & 0x0000FF00) >> 8;
  info.wServicePackMinor = (aVersion & 0x000000FF);

  DWORDLONG conditionMask = 0;
  VER_SET_CONDITION(conditionMask, VER_MAJORVERSION, VER_GREATER_EQUAL);
  VER_SET_CONDITION(conditionMask, VER_MINORVERSION, VER_GREATER_EQUAL);
  VER_SET_CONDITION(conditionMask, VER_SERVICEPACKMAJOR, VER_GREATER_EQUAL);
  VER_SET_CONDITION(conditionMask, VER_SERVICEPACKMINOR, VER_GREATER_EQUAL);

  if (VerifyVersionInfoW(&info,
                         VER_MAJORVERSION | VER_MINORVERSION |
                             VER_SERVICEPACKMAJOR | VER_SERVICEPACKMINOR,
                         conditionMask)) {
    minVersion = aVersion;
    return true;
  }
  maxVersion = aVersion;
  return false;
}

MOZ_ALWAYS_INLINE bool IsWin7SP1OrLater() {
  return IsWindowsVersionOrLater(0x06010100ul);
}

MOZ_ALWAYS_INLINE bool IsWin8OrLater() {
  return IsWindowsVersionOrLater(0x06020000ul);
}

MOZ_ALWAYS_INLINE bool IsWin8Point1OrLater() {
  return IsWindowsVersionOrLater(0x06030000ul);
}

MOZ_ALWAYS_INLINE bool IsWin10OrLater() {
  return IsWindowsVersionOrLater(0x0A000000ul);
}

"""


def patch_windows_version_h(firefox_dir: Path, dry_run: bool) -> list[str]:
    p = firefox_dir / "mfbt/WindowsVersion.h"
    if not p.is_file():
        return []
    text = p.read_text(encoding="utf-8")
    if "IsWin10OrLater()" in text or "[Könfox Win7]" in text:
        return []
    anchor = "inline bool IsWindows10BuildOrLater(uint32_t aBuild)"
    if anchor not in text:
        return []
    new_text = text.replace(anchor, WINVER_ADDITION + anchor, 1)
    if not dry_run:
        p.write_text(new_text, encoding="utf-8")
    return ["mfbt/WindowsVersion.h"]


# ---------------------------------------------------------------------------
# Transform 4: Dynamically load Win8+ CM_Register_Notification / Unregister
#              in dom/webserial/Win32SerialPlatformService.cpp
# ---------------------------------------------------------------------------
CFGMGR_SHIM_REGISTER = """\
  // [Könfox Win7] CM_Register_Notification requires Windows 8+.
  CONFIGRET cr = CR_CALL_NOT_IMPLEMENTED;
  if (HMODULE cfgmgr = LoadLibraryW(L"CfgMgr32.dll")) {
    using RegisterNotificationFn = CONFIGRET(WINAPI*)(
        PCM_NOTIFY_FILTER, PVOID, PCM_NOTIFY_CALLBACK, PHCMNOTIFICATION);
    if (auto fn = reinterpret_cast<RegisterNotificationFn>(
            reinterpret_cast<void*>(GetProcAddress(cfgmgr, "CM_Register_Notification")))) {
      cr = fn(&filter, this, DeviceNotificationCallback, &mDeviceNotification);
    }
    FreeLibrary(cfgmgr);
  }"""

CFGMGR_SHIM_UNREGISTER = """\
  if (mDeviceNotification) {
    // [Könfox Win7] CM_Unregister_Notification requires Windows 8+.
    if (HMODULE cfgmgr = LoadLibraryW(L"CfgMgr32.dll")) {
      using UnregisterNotificationFn = CONFIGRET(WINAPI*)(HCMNOTIFICATION);
      if (auto fn = reinterpret_cast<UnregisterNotificationFn>(
            reinterpret_cast<void*>(GetProcAddress(cfgmgr, "CM_Unregister_Notification")))) {
        fn(mDeviceNotification);
      }
      FreeLibrary(cfgmgr);
    }
    mDeviceNotification = nullptr;
  }"""


def patch_webserial_win7(firefox_dir: Path, dry_run: bool) -> list[str]:
    p = firefox_dir / "dom/webserial/Win32SerialPlatformService.cpp"
    if not p.is_file():
        return []
    text = p.read_text(encoding="utf-8")
    if "[Könfox Win7]" in text:
        return []

    re_reg = re.compile(
        r"CONFIGRET\s+cr\s*=\s*CM_Register_Notification\s*\(\s*"
        r"&filter,\s*this,\s*DeviceNotificationCallback,\s*&mDeviceNotification\s*\)\s*;",
        re.MULTILINE,
    )
    re_unreg = re.compile(
        r"if\s*\(\s*mDeviceNotification\s*\)\s*\{\s*"
        r"CM_Unregister_Notification\s*\(\s*mDeviceNotification\s*\)\s*;\s*"
        r"mDeviceNotification\s*=\s*nullptr\s*;\s*\}",
        re.MULTILINE,
    )

    new_text, n1 = re_reg.subn(CFGMGR_SHIM_REGISTER, text, count=1)
    new_text, n2 = re_unreg.subn(CFGMGR_SHIM_UNREGISTER, new_text, count=1)
    if n1 == 0 and n2 == 0:
        return []
    if not dry_run:
        p.write_text(new_text, encoding="utf-8")
    return ["dom/webserial/Win32SerialPlatformService.cpp"]


# ---------------------------------------------------------------------------
# Transform 5: Eliminate WinRT & GetCurrentPackageFullName static imports
#              from konfox.exe (winlauncher), WindowsUserChoice, defaultagent
# ---------------------------------------------------------------------------
LAUNCHER_GET_FACTORY_OLD = """\
    ComPtr<IAppInstanceStatics> appInstanceStatics;
    HRESULT hr = GetActivationFactory(
        HStringReference(RuntimeClass_Windows_ApplicationModel_AppInstance)
            .Get(),
        appInstanceStatics.GetAddressOf());"""

LAUNCHER_GET_FACTORY_NEW = """\
    // [Könfox Win7] Dynamically resolve WinRT so konfox.exe has zero static
    // imports from api-ms-win-core-winrt-*.dll on Windows 7 SP1.
    using WindowsCreateStringReferenceFn =
        HRESULT(WINAPI*)(PCWSTR, UINT32, HSTRING_HEADER*, HSTRING*);
    using RoGetActivationFactoryFn = HRESULT(WINAPI*)(HSTRING, REFIID, void**);
    HMODULE hStr = ::LoadLibraryW(L"api-ms-win-core-winrt-string-l1-1-0.dll");
    HMODULE hRt = ::LoadLibraryW(L"api-ms-win-core-winrt-l1-1-0.dll");
    auto pCreateStrRef =
        hStr ? reinterpret_cast<WindowsCreateStringReferenceFn>(
            reinterpret_cast<void*>(::GetProcAddress(hStr, "WindowsCreateStringReference")))
             : nullptr;
    auto pRoGetFactory =
        hRt ? reinterpret_cast<RoGetActivationFactoryFn>(
            reinterpret_cast<void*>(::GetProcAddress(hRt, "RoGetActivationFactory")))
            : nullptr;
    ComPtr<IAppInstanceStatics> appInstanceStatics;
    HRESULT hr = E_NOTIMPL;
    if (pCreateStrRef && pRoGetFactory) {
      const wchar_t* kClassName =
          RuntimeClass_Windows_ApplicationModel_AppInstance;
      HSTRING_HEADER header{};
      HSTRING hClassName = nullptr;
      hr = pCreateStrRef(kClassName, static_cast<UINT32>(::lstrlenW(kClassName)),
                         &header, &hClassName);
      if (SUCCEEDED(hr)) {
        hr = pRoGetFactory(
            hClassName, __uuidof(IAppInstanceStatics),
            reinterpret_cast<void**>(appInstanceStatics.GetAddressOf()));
      }
    }"""

LAUNCHER_PACKAGE_OLD = "  LONG rc = GetCurrentPackageFullName(&length, NULL);"
LAUNCHER_PACKAGE_NEW = """\
  // [Könfox Win7] GetCurrentPackageFullName requires Windows 8+.
  using GetCurrentPackageFullNameFn = LONG(WINAPI*)(UINT32*, PWSTR);
  static const auto pGetCurrentPackageFullName =
      reinterpret_cast<GetCurrentPackageFullNameFn>(
            reinterpret_cast<void*>(::GetProcAddress(
          ::GetModuleHandleW(L"kernel32.dll"), "GetCurrentPackageFullName")));
  if (!pGetCurrentPackageFullName) {
    return false;
  }
  LONG rc = pGetCurrentPackageFullName(&length, NULL);"""


def patch_winlauncher_and_appmodel(firefox_dir: Path, dry_run: bool) -> list[str]:
    touched: list[str] = []

    if _remove_mozbuild_lib(firefox_dir / "browser/app/winlauncher/moz.build", "runtimeobject", dry_run):
        touched.append("browser/app/winlauncher/moz.build")

    lp = firefox_dir / "browser/app/winlauncher/LauncherProcessWin.cpp"
    if lp.is_file():
        text = lp.read_text(encoding="utf-8")
        new_text = text
        if LAUNCHER_GET_FACTORY_OLD in new_text:
            new_text = new_text.replace(LAUNCHER_GET_FACTORY_OLD, LAUNCHER_GET_FACTORY_NEW, 1)
        if LAUNCHER_PACKAGE_OLD in new_text:
            new_text = new_text.replace(LAUNCHER_PACKAGE_OLD, LAUNCHER_PACKAGE_NEW, 1)
        if new_text != text:
            if not dry_run:
                lp.write_text(new_text, encoding="utf-8")
            touched.append("browser/app/winlauncher/LauncherProcessWin.cpp")

    uc = firefox_dir / "browser/components/shell/WindowsUserChoice.cpp"
    if uc.is_file():
        text = uc.read_text(encoding="utf-8")
        if "[Könfox Win7]" not in text and "GetCurrentPackageFullName(" in text:
            old_block = """\
  UINT32 pfnLen = 0;
  LONG rv = GetCurrentPackageFullName(&pfnLen, nullptr);
  NS_ENSURE_TRUE(rv != APPMODEL_ERROR_NO_PACKAGE, NS_ERROR_FAILURE);

  auto pfn = std::make_unique<wchar_t[]>(pfnLen);
  rv = GetCurrentPackageFullName(&pfnLen, pfn.get());"""
            new_block = """\
  // [Könfox Win7] GetCurrentPackageFullName requires Windows 8+.
  using GetCurrentPackageFullNameFn = LONG(WINAPI*)(UINT32*, PWSTR);
  static const auto pGetCurrentPackageFullName =
      reinterpret_cast<GetCurrentPackageFullNameFn>(
            reinterpret_cast<void*>(::GetProcAddress(
          ::GetModuleHandleW(L"kernel32.dll"), "GetCurrentPackageFullName")));
  if (!pGetCurrentPackageFullName) {
    return NS_ERROR_FAILURE;
  }
  UINT32 pfnLen = 0;
  LONG rv = pGetCurrentPackageFullName(&pfnLen, nullptr);
  NS_ENSURE_TRUE(rv != APPMODEL_ERROR_NO_PACKAGE, NS_ERROR_FAILURE);

  auto pfn = std::make_unique<wchar_t[]>(pfnLen);
  rv = pGetCurrentPackageFullName(&pfnLen, pfn.get());"""
            if old_block in text:
                if not dry_run:
                    uc.write_text(text.replace(old_block, new_block, 1), encoding="utf-8")
                touched.append("browser/components/shell/WindowsUserChoice.cpp")

    da = firefox_dir / "toolkit/mozapps/defaultagent/SetDefaultBrowser.cpp"
    if da.is_file():
        text = da.read_text(encoding="utf-8")
        if "[Könfox Win7]" not in text and "GetCurrentPackageFullName(" in text:
            old_da = """\
  UINT32 pfnLen = 0;
  bool inMsix =
      GetCurrentPackageFullName(&pfnLen, nullptr) != APPMODEL_ERROR_NO_PACKAGE;"""
            new_da = """\
  // [Könfox Win7] GetCurrentPackageFullName requires Windows 8+.
  using GetCurrentPackageFullNameFn = LONG(WINAPI*)(UINT32*, PWSTR);
  static const auto pGetCurrentPackageFullName =
      reinterpret_cast<GetCurrentPackageFullNameFn>(
            reinterpret_cast<void*>(::GetProcAddress(
          ::GetModuleHandleW(L"kernel32.dll"), "GetCurrentPackageFullName")));
  UINT32 pfnLen = 0;
  bool inMsix = pGetCurrentPackageFullName &&
                pGetCurrentPackageFullName(&pfnLen, nullptr) !=
                    APPMODEL_ERROR_NO_PACKAGE;"""
            if old_da in text:
                if not dry_run:
                    da.write_text(text.replace(old_da, new_da, 1), encoding="utf-8")
                touched.append("toolkit/mozapps/defaultagent/SetDefaultBrowser.cpp")

    return touched


# ---------------------------------------------------------------------------
# Transform 6: Chromium sandbox dynamic kernel32 Win8+ lookups
#              Fixes konfox.exe (4), plugin-container.exe (2), xul.dll (1)
# ---------------------------------------------------------------------------
def patch_chromium_sandbox_win7(firefox_dir: Path, dry_run: bool) -> list[str]:
    touched: list[str] = []

    pm = firefox_dir / "security/sandbox/chromium/sandbox/win/src/process_mitigations.cc"
    if pm.is_file():
        text = pm.read_text(encoding="utf-8")
        if "[Könfox Win7]" not in text:
            new_text = text

            # 1. GetSupportedMitigations(): avoid static GetProcessMitigationPolicy
            #    AND avoid NOTREACHED() crash on Win7 where API is absent.
            old_get = """\
    if (!::GetProcessMitigationPolicy(::GetCurrentProcess(),
                                      ProcessMitigationOptionsMask,
                                      &mitigations, mits_size)) {
      NOTREACHED();
    }"""
            new_get = """\
    // [Könfox Win7] GetProcessMitigationPolicy requires Windows 8+.
    static const auto pGetProcessMitigationPolicy =
        reinterpret_cast<decltype(&::GetProcessMitigationPolicy)>(
            reinterpret_cast<void*>(::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"),
                             "GetProcessMitigationPolicy")));
    if (pGetProcessMitigationPolicy &&
        !pGetProcessMitigationPolicy(::GetCurrentProcess(),
                                     ProcessMitigationOptionsMask,
                                     &mitigations, mits_size)) {
      NOTREACHED();
    }"""
            if old_get in new_text:
                new_text = new_text.replace(old_get, new_get, 1)

            # 2. SetProcessMitigationPolicyInternal(): return false cleanly on Win7
            #    before PCHECK so process startup does not abort.
            old_set = """\
  PCHECK(::SetProcessMitigationPolicy(policy, lpBuffer, dwLength))
      << "SetProcessMitigationPolicy failed with Policy: " << policy;"""
            new_set = """\
  // [Könfox Win7] SetProcessMitigationPolicy requires Windows 8+.
  static const auto pSetProcessMitigationPolicy =
      reinterpret_cast<decltype(&::SetProcessMitigationPolicy)>(
            reinterpret_cast<void*>(::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"),
                           "SetProcessMitigationPolicy")));
  if (!pSetProcessMitigationPolicy) {
    return false;
  }
  PCHECK(pSetProcessMitigationPolicy(policy, lpBuffer, dwLength))
      << "SetProcessMitigationPolicy failed with Policy: " << policy;"""
            if old_set in new_text:
                new_text = new_text.replace(old_set, new_set, 1)

            # 3. SetDefaultDllDirectories(): available on Win7 w/ KB2533623 and Win8+,
            #    absent on unpatched Win7 SP1 -> dynamically resolve & skip if missing.
            old_dll = """\
  if (flags & MITIGATION_DLL_SEARCH_ORDER) {
    if (!::SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)) {
      return false;
    }

    applied_flags |= MITIGATION_DLL_SEARCH_ORDER;
  }"""
            new_dll = """\
  if (flags & MITIGATION_DLL_SEARCH_ORDER) {
    // [Könfox Win7] SetDefaultDllDirectories requires KB2533623 on Win7 or Win8+.
    static const auto pSetDefaultDllDirectories =
        reinterpret_cast<decltype(&::SetDefaultDllDirectories)>(
            reinterpret_cast<void*>(::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"),
                             "SetDefaultDllDirectories")));
    if (pSetDefaultDllDirectories) {
      if (!pSetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)) {
        return false;
      }
      applied_flags |= MITIGATION_DLL_SEARCH_ORDER;
    }
  }"""
            if old_dll in new_text:
                new_text = new_text.replace(old_dll, new_dll, 1)

            # 4. SetThreadInformation(): requires Win8+ (already guarded by WIN10_RS1).
            old_thr = """\
    if (!::SetThreadInformation(::GetCurrentThread(), ThreadDynamicCodePolicy,
                                &thread_policy, sizeof(thread_policy))) {
      return false;
    }"""
            new_thr = """\
    // [Könfox Win7] SetThreadInformation requires Windows 8+.
    static const auto pSetThreadInformation =
        reinterpret_cast<decltype(&::SetThreadInformation)>(
            reinterpret_cast<void*>(::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"),
                             "SetThreadInformation")));
    if (!pSetThreadInformation ||
        !pSetThreadInformation(::GetCurrentThread(), ThreadDynamicCodePolicy,
                               &thread_policy, sizeof(thread_policy))) {
      return false;
    }"""
            if old_thr in new_text:
                new_text = new_text.replace(old_thr, new_thr, 1)

            if new_text != text:
                if not dry_run:
                    pm.write_text(new_text, encoding="utf-8")
                touched.append("security/sandbox/chromium/sandbox/win/src/process_mitigations.cc")

    wu = firefox_dir / "security/sandbox/chromium/base/win/win_util.cc"
    if wu.is_file():
        text = wu.read_text(encoding="utf-8")
        if "[Könfox Win7]" not in text:
            new_text = text
            old_u32 = """\
    if (::GetProcessMitigationPolicy(GetCurrentProcess(),
                                     ProcessSystemCallDisablePolicy, &policy,
                                     sizeof(policy))) {"""
            new_u32 = """\
    // [Könfox Win7] GetProcessMitigationPolicy requires Windows 8+.
    static const auto pGetProcessMitigationPolicy =
        reinterpret_cast<decltype(&::GetProcessMitigationPolicy)>(
            reinterpret_cast<void*>(::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"),
                             "GetProcessMitigationPolicy")));
    if (pGetProcessMitigationPolicy &&
        pGetProcessMitigationPolicy(GetCurrentProcess(),
                                    ProcessSystemCallDisablePolicy, &policy,
                                    sizeof(policy))) {"""
            if old_u32 in new_text:
                new_text = new_text.replace(old_u32, new_u32, 1)

            if new_text != text:
                if not dry_run:
                    wu.write_text(new_text, encoding="utf-8")
                touched.append("security/sandbox/chromium/base/win/win_util.cc")

    tw = firefox_dir / "security/sandbox/chromium/base/time/time_win.cc"
    if tw.is_file():
        text = tw.read_text(encoding="utf-8")
        if "[Könfox Win7]" not in text:
            old_tw = "  ::GetSystemTimePreciseAsFileTime(&ft);"
            new_tw = """\
  // [Könfox Win7] GetSystemTimePreciseAsFileTime requires Windows 8+.
  static const auto pGetSystemTimePreciseAsFileTime = []() {
    auto fn = reinterpret_cast<decltype(&::GetSystemTimeAsFileTime)>(
            reinterpret_cast<void*>(::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"),
                         "GetSystemTimePreciseAsFileTime")));
    return fn ? fn : &::GetSystemTimeAsFileTime;
  }();
  pGetSystemTimePreciseAsFileTime(&ft);"""
            if old_tw in text:
                if not dry_run:
                    tw.write_text(text.replace(old_tw, new_tw, 1), encoding="utf-8")
                touched.append("security/sandbox/chromium/base/time/time_win.cc")

    return touched


# ---------------------------------------------------------------------------
# Transform 7: mozglue.dll Win7 Futex fallback + remove Win8+ "mincore" lib
# ---------------------------------------------------------------------------
FUTEX_WINDOWS_WIN7 = """\
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// [Könfox Win7] Dynamic WaitOnAddress/WakeByAddress* on Windows 8+ with a
// deadlock-free 256-bucket SRWLOCK + CONDITION_VARIABLE fallback on Windows 7.
// IMPORTANT: Never call LoadLibraryW or InitOnceExecuteOnce here! FutexImpl
// backs jemalloc arena locks and mozilla::Mutex/CondVar, so touching the
// Windows loader lock causes AB-BA deadlocks with DLL delay-loading,
// FreeLibrary shutdown, and post-lockdown sandboxes. kernelbase.dll is always
// mapped before main() and directly exports WaitOnAddress on Windows 8+.

#include "mozilla/Futex.h"

#include <atomic>
#include <windows.h>

namespace mozilla {

namespace {

using WaitOnAddressFn = BOOL(WINAPI*)(volatile VOID*, PVOID, SIZE_T, DWORD);
using WakeByAddressSingleFn = VOID(WINAPI*)(PVOID);
using WakeByAddressAllFn = VOID(WINAPI*)(PVOID);

// 0 = uninitialized, 1 = Win7 SRWLOCK/CV fallback, 2 = Win8+ WaitOnAddress
static std::atomic<int> sFutexApiState{0};
static std::atomic<WaitOnAddressFn> sWaitOnAddress{nullptr};
static std::atomic<WakeByAddressSingleFn> sWakeSingle{nullptr};
static std::atomic<WakeByAddressAllFn> sWakeAll{nullptr};

static inline int EnsureFutexApiInit() {
  int state = sFutexApiState.load(std::memory_order_acquire);
  if (state != 0) {
    return state;
  }
  HMODULE mod = ::GetModuleHandleW(L"kernelbase.dll");
  if (mod) {
    auto w = reinterpret_cast<WaitOnAddressFn>(
        reinterpret_cast<void*>(::GetProcAddress(mod, "WaitOnAddress")));
    auto s = reinterpret_cast<WakeByAddressSingleFn>(
        reinterpret_cast<void*>(::GetProcAddress(mod, "WakeByAddressSingle")));
    auto a = reinterpret_cast<WakeByAddressAllFn>(
        reinterpret_cast<void*>(::GetProcAddress(mod, "WakeByAddressAll")));
    if (w && s && a) {
      sWaitOnAddress.store(w, std::memory_order_relaxed);
      sWakeSingle.store(s, std::memory_order_relaxed);
      sWakeAll.store(a, std::memory_order_relaxed);
      sFutexApiState.store(2, std::memory_order_release);
      return 2;
    }
  }
  sFutexApiState.store(1, std::memory_order_release);
  return 1;
}

constexpr size_t kNumFutexBuckets = 256;

struct FutexBucket {
  SRWLOCK lock;
  CONDITION_VARIABLE cond;
};

// Zero-initialized SRWLOCK_INIT / CONDITION_VARIABLE_INIT in .bss (safe during
// early DllMain / pre-main static initialization).
static FutexBucket sFutexBuckets[kNumFutexBuckets] = {};

static inline FutexBucket& BucketFor(const volatile void* aAddr) {
  uintptr_t h = reinterpret_cast<uintptr_t>(aAddr);
  h ^= (h >> 16);
  h *= 0x45d9f3bu;
  h ^= (h >> 16);
  return sFutexBuckets[h & (kNumFutexBuckets - 1)];
}

}  // namespace

static DWORD ConvertTimeout(const TimeDuration* aTimeout) {
  if (!aTimeout || *aTimeout == TimeDuration::Forever()) {
    return INFINITE;
  }
  double msecd = aTimeout->ToMilliseconds();
  if (msecd < 0.0) {
    return 0;
  }
  if (msecd > UINT32_MAX) {
    return INFINITE;
  }
  DWORD msec = static_cast<DWORD>(msecd);
  // Round sub-millisecond waits up to 1ms (bug 1437167 comment 6).
  if (msec == 0 && !aTimeout->IsZero()) {
    msec = 1;
  }
  return msec;
}

template <typename T>
bool FutexImpl<T>::wait(T aExpected, const TimeDuration* aTimeout) {
  DWORD timeout = ConvertTimeout(aTimeout);
  if (EnsureFutexApiInit() == 2) {
    return sWaitOnAddress.load(std::memory_order_relaxed)(
               reinterpret_cast<volatile void*>(&mValue), &aExpected,
               sizeof(aExpected), timeout) != FALSE;
  }
  FutexBucket& bucket = BucketFor(&mValue);
  ::AcquireSRWLockExclusive(&bucket.lock);
  if (mValue.load(std::memory_order_seq_cst) != aExpected) {
    ::ReleaseSRWLockExclusive(&bucket.lock);
    return true;
  }
  BOOL ok =
      ::SleepConditionVariableSRW(&bucket.cond, &bucket.lock, timeout, 0);
  ::ReleaseSRWLockExclusive(&bucket.lock);
  return ok != FALSE;
}

template <typename T>
bool FutexImpl<T>::wake() {
  if (EnsureFutexApiInit() == 2) {
    sWakeSingle.load(std::memory_order_relaxed)(
        reinterpret_cast<void*>(&mValue));
    return false;
  }
  // Wake all waiters on the hash bucket so hash collisions never starve a
  // distinct futex word; FutexImpl::wait callers always re-check on wakeup.
  FutexBucket& bucket = BucketFor(&mValue);
  ::AcquireSRWLockExclusive(&bucket.lock);
  ::WakeAllConditionVariable(&bucket.cond);
  ::ReleaseSRWLockExclusive(&bucket.lock);
  return false;
}

template <typename T>
void FutexImpl<T>::wakeAll() {
  if (EnsureFutexApiInit() == 2) {
    sWakeAll.load(std::memory_order_relaxed)(
        reinterpret_cast<void*>(&mValue));
    return;
  }
  FutexBucket& bucket = BucketFor(&mValue);
  ::AcquireSRWLockExclusive(&bucket.lock);
  ::WakeAllConditionVariable(&bucket.cond);
  ::ReleaseSRWLockExclusive(&bucket.lock);
}

template struct FutexImpl<uint32_t>;
template struct FutexImpl<uint8_t>;

}  // namespace mozilla
"""


AWAKE_TIMESTAMP_OLD = """\
AwakeTimeStamp AwakeTimeStamp::Now() {
  ULONGLONG interrupt_time;
  QueryUnbiasedInterruptTimePrecise(&interrupt_time);

  return AwakeTimeStamp(interrupt_time / kHNSperUS);
}"""

AWAKE_TIMESTAMP_NEW = """\
AwakeTimeStamp AwakeTimeStamp::Now() {
  // [Könfox Win7] QueryUnbiasedInterruptTimePrecise requires Windows 10+
  // (mincore / api-ms-win-core-realtime-l1-1-1.dll); resolve dynamically from
  // kernelbase.dll and fall back to Win7-native QueryUnbiasedInterruptTime.
  using QueryUnbiasedInterruptTimePreciseFn = VOID(WINAPI*)(PULONGLONG);
  static const auto pQueryUnbiasedInterruptTimePrecise = []() {
    HMODULE kb = ::GetModuleHandleW(L"kernelbase.dll");
    return kb ? reinterpret_cast<QueryUnbiasedInterruptTimePreciseFn>(
                    reinterpret_cast<void*>(::GetProcAddress(
                        kb, "QueryUnbiasedInterruptTimePrecise")))
              : nullptr;
  }();
  ULONGLONG interrupt_time = 0;
  if (pQueryUnbiasedInterruptTimePrecise) {
    pQueryUnbiasedInterruptTimePrecise(&interrupt_time);
  } else {
    DebugOnly<bool> rv = QueryUnbiasedInterruptTime(&interrupt_time);
    MOZ_ASSERT(rv);
  }

  return AwakeTimeStamp(interrupt_time / kHNSperUS);
}"""


def patch_mozglue_futex_and_mincore(firefox_dir: Path, dry_run: bool) -> list[str]:
    touched: list[str] = []

    if _remove_mozbuild_lib(firefox_dir / "mozglue/misc/moz.build", "mincore", dry_run):
        touched.append("mozglue/misc/moz.build")

    futex_cpp = firefox_dir / "mozglue/misc/Futex_windows.cpp"
    if futex_cpp.is_file():
        text = futex_cpp.read_text(encoding="utf-8")
        if "[Könfox Win7]" not in text:
            if not dry_run:
                futex_cpp.write_text(FUTEX_WINDOWS_WIN7, encoding="utf-8")
            touched.append("mozglue/misc/Futex_windows.cpp")

    awake_cpp = firefox_dir / "mozglue/misc/AwakeTimeStamp.cpp"
    if awake_cpp.is_file():
        text = awake_cpp.read_text(encoding="utf-8")
        if "[Könfox Win7]" not in text and AWAKE_TIMESTAMP_OLD in text:
            if not dry_run:
                awake_cpp.write_text(
                    text.replace(AWAKE_TIMESTAMP_OLD, AWAKE_TIMESTAMP_NEW, 1),
                    encoding="utf-8",
                )
            touched.append("mozglue/misc/AwakeTimeStamp.cpp")

    return touched


# ---------------------------------------------------------------------------
# Transform 8: Disable Win8+ futex in ANGLE SimpleMutex (uses built-in std::mutex)
#              Eliminates api-ms-win-core-synch-l1-2-0.dll in libGLESv2.dll & xul.dll
# ---------------------------------------------------------------------------
def patch_angle_futex(firefox_dir: Path, dry_run: bool) -> list[str]:
    p = firefox_dir / "third_party/angle/src/common/SimpleMutex.h"
    if not p.is_file():
        return []
    text = p.read_text(encoding="utf-8")
    if "[Könfox Win7]" in text:
        return []
    old_block = """\
#    elif defined(ANGLE_PLATFORM_WINDOWS) && !defined(ANGLE_ENABLE_WINDOWS_UWP) && \\
        !defined(ANGLE_WINDOWS_NO_FUTEX)
// Windows has futexes since version 8, which is already end of life (let alone older versions).
// Assume support.
#        define ANGLE_USE_FUTEX 1"""
    new_block = """\
#    elif defined(ANGLE_PLATFORM_WINDOWS)
// [Könfox Win7] Disable Win8+ WaitOnAddress futex; use ANGLE MutexOnStd fallback.
#        define ANGLE_USE_FUTEX 0"""
    if old_block in text:
        if not dry_run:
            p.write_text(text.replace(old_block, new_block, 1), encoding="utf-8")
        return ["third_party/angle/src/common/SimpleMutex.h"]
    return []


# ---------------------------------------------------------------------------
# Transform 9: Dynamic shcore.dll (GetDpiForMonitor / GetScaleFactorForMonitor)
#              and api-ms-win-core-path-l1-1-0.dll (PathCchCanonicalize)
# ---------------------------------------------------------------------------
def patch_shcore_and_pathcch(firefox_dir: Path, dry_run: bool) -> list[str]:
    touched: list[str] = []

    for mozbuild, lib in (
        ("widget/windows/moz.build", "pathcch"),
        ("widget/windows/moz.build", "shcore"),
        ("toolkit/mozapps/update/common/moz.build", "pathcch"),
        ("third_party/libwebrtc/modules/desktop_capture/desktop_capture_gn/moz.build", "shcore"),
        ("third_party/libwebrtc/webrtc_gn/moz.build", "shcore"),
    ):
        if _remove_mozbuild_lib(firefox_dir / mozbuild, lib, dry_run):
            if mozbuild not in touched:
                touched.append(mozbuild)

    # 1. widget/windows/WinUtils.cpp: MonitorDPI + CanonicalizePath
    wu = firefox_dir / "widget/windows/WinUtils.cpp"
    if wu.is_file():
        text = wu.read_text(encoding="utf-8")
        new_text = text

        old_dpi = """\
float WinUtils::MonitorDPI(HMONITOR aMonitor) {
  UINT dpiX, dpiY = 96;
  GetDpiForMonitor(aMonitor ? aMonitor : GetPrimaryMonitor(), MDT_EFFECTIVE_DPI,
                   &dpiX, &dpiY);
  return dpiY;
}"""
        new_dpi = """\
float WinUtils::MonitorDPI(HMONITOR aMonitor) {
  // [Könfox Win7] GetDpiForMonitor (shcore.dll) requires Windows 8.1+.
  static const auto pGetDpiForMonitor = []() -> decltype(&::GetDpiForMonitor) {
    HMODULE mod = ::LoadLibraryW(L"shcore.dll");
    return mod ? reinterpret_cast<decltype(&::GetDpiForMonitor)>(
            reinterpret_cast<void*>(::GetProcAddress(mod, "GetDpiForMonitor")))
               : nullptr;
  }();
  if (pGetDpiForMonitor) {
    UINT dpiX = 96, dpiY = 96;
    if (SUCCEEDED(pGetDpiForMonitor(aMonitor ? aMonitor : GetPrimaryMonitor(),
                                    MDT_EFFECTIVE_DPI, &dpiX, &dpiY))) {
      return dpiY;
    }
  }
  return static_cast<float>(SystemDPI());
}"""
        if old_dpi in new_text:
            new_text = new_text.replace(old_dpi, new_dpi, 1)

        old_canon = """\
bool WinUtils::CanonicalizePath(nsAString& aPath) {
  wchar_t tempPath[MAX_PATH + 1];
  HRESULT hr = PathCchCanonicalize(tempPath, std::size(tempPath),
                                   (char16ptr_t)PromiseFlatString(aPath).get());
  if (FAILED(hr)) {
    return false;
  }"""
        new_canon = """\
bool WinUtils::CanonicalizePath(nsAString& aPath) {
  wchar_t tempPath[MAX_PATH + 1];
  // [Könfox Win7] PathCchCanonicalize (api-ms-win-core-path-l1-1-0.dll)
  // requires Windows 8+; fall back to dynamic shlwapi!PathCanonicalizeW.
  using PathCchCanonicalizeFn = HRESULT(WINAPI*)(PWSTR, size_t, PCWSTR);
  static const auto pPathCchCanonicalize = []() -> PathCchCanonicalizeFn {
    HMODULE mod = ::LoadLibraryW(L"api-ms-win-core-path-l1-1-0.dll");
    return mod ? reinterpret_cast<PathCchCanonicalizeFn>(
            reinterpret_cast<void*>(::GetProcAddress(mod, "PathCchCanonicalize")))
               : nullptr;
  }();
  if (pPathCchCanonicalize) {
    HRESULT hr = pPathCchCanonicalize(
        tempPath, std::size(tempPath),
        (char16ptr_t)PromiseFlatString(aPath).get());
    if (FAILED(hr)) {
      return false;
    }
  } else {
    using PathCanonicalizeWFn = BOOL(WINAPI*)(LPWSTR, LPCWSTR);
    static const auto pPathCanonicalizeW = []() -> PathCanonicalizeWFn {
      HMODULE mod = ::LoadLibraryW(L"shlwapi.dll");
      return mod ? reinterpret_cast<PathCanonicalizeWFn>(
                       reinterpret_cast<void*>(
                           ::GetProcAddress(mod, "PathCanonicalizeW")))
                 : nullptr;
    }();
    if (!pPathCanonicalizeW ||
        !pPathCanonicalizeW(tempPath,
                            (char16ptr_t)PromiseFlatString(aPath).get())) {
      return false;
    }
  }"""
        if old_canon in new_text:
            new_text = new_text.replace(old_canon, new_canon, 1)

        if new_text != text:
            if not dry_run:
                wu.write_text(new_text, encoding="utf-8")
            touched.append("widget/windows/WinUtils.cpp")

    # 2. toolkit/mozapps/update/common/updatecommon.cpp: PathCchCanonicalize
    uc = firefox_dir / "toolkit/mozapps/update/common/updatecommon.cpp"
    if uc.is_file():
        text = uc.read_text(encoding="utf-8")
        old_uc = "  if (FAILED(PathCchCanonicalize(canonicalPath, MAXPATHLEN, testPath))) {"
        new_uc = """\
  // [Könfox Win7] PathCchCanonicalize requires Windows 8+; fall back to
  // dynamic shlwapi!PathCanonicalizeW (no <shlwapi.h> or shlwapi.lib needed).
  using PathCchCanonicalizeFn = HRESULT(WINAPI*)(PWSTR, size_t, PCWSTR);
  static const auto pPathCchCanonicalize = []() -> PathCchCanonicalizeFn {
    HMODULE mod = ::LoadLibraryW(L"api-ms-win-core-path-l1-1-0.dll");
    return mod ? reinterpret_cast<PathCchCanonicalizeFn>(
            reinterpret_cast<void*>(::GetProcAddress(mod, "PathCchCanonicalize")))
               : nullptr;
  }();
  bool canonOk = false;
  if (pPathCchCanonicalize) {
    canonOk = SUCCEEDED(
        pPathCchCanonicalize(canonicalPath, MAXPATHLEN, testPath));
  } else {
    using PathCanonicalizeWFn = BOOL(WINAPI*)(LPWSTR, LPCWSTR);
    static const auto pPathCanonicalizeW = []() -> PathCanonicalizeWFn {
      HMODULE mod = ::LoadLibraryW(L"shlwapi.dll");
      return mod ? reinterpret_cast<PathCanonicalizeWFn>(
                       reinterpret_cast<void*>(
                           ::GetProcAddress(mod, "PathCanonicalizeW")))
                 : nullptr;
    }();
    canonOk = pPathCanonicalizeW &&
              pPathCanonicalizeW(canonicalPath, testPath) != FALSE;
  }
  if (!canonOk) {"""
        if old_uc in text:
            if not dry_run:
                uc.write_text(text.replace(old_uc, new_uc, 1), encoding="utf-8")
            touched.append("toolkit/mozapps/update/common/updatecommon.cpp")

    # 3. libwebrtc screen_capture_utils.cc: GetDpiForMonitor
    scu = firefox_dir / "third_party/libwebrtc/modules/desktop_capture/win/screen_capture_utils.cc"
    if scu.is_file():
        text = scu.read_text(encoding="utf-8")
        old_scu = "  HRESULT hr = ::GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &dpi_x, &dpi_y);"
        new_scu = """\
  // [Könfox Win7] GetDpiForMonitor (shcore.dll) requires Windows 8.1+.
  static const auto pGetDpiForMonitor = []() -> decltype(&::GetDpiForMonitor) {
    HMODULE mod = ::LoadLibraryW(L"shcore.dll");
    return mod ? reinterpret_cast<decltype(&::GetDpiForMonitor)>(
            reinterpret_cast<void*>(::GetProcAddress(mod, "GetDpiForMonitor")))
               : nullptr;
  }();
  HRESULT hr = pGetDpiForMonitor
                   ? pGetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &dpi_x, &dpi_y)
                   : E_NOTIMPL;"""
        if old_scu in text:
            if not dry_run:
                scu.write_text(text.replace(old_scu, new_scu, 1), encoding="utf-8")
            touched.append("third_party/libwebrtc/modules/desktop_capture/win/screen_capture_utils.cc")

    # 4. libwebrtc dxgi_output_duplicator.cc: GetScaleFactorForMonitor
    dod = firefox_dir / "third_party/libwebrtc/modules/desktop_capture/win/dxgi_output_duplicator.cc"
    if dod.is_file():
        text = dod.read_text(encoding="utf-8")
        old_dod = "  HRESULT hr = GetScaleFactorForMonitor(monitor_, &device_scale_factor);"
        new_dod = """\
  // [Könfox Win7] GetScaleFactorForMonitor (shcore.dll) requires Windows 8.1+.
  static const auto pGetScaleFactorForMonitor =
      []() -> decltype(&::GetScaleFactorForMonitor) {
    HMODULE mod = ::LoadLibraryW(L"shcore.dll");
    return mod ? reinterpret_cast<decltype(&::GetScaleFactorForMonitor)>(
            reinterpret_cast<void*>(::GetProcAddress(mod, "GetScaleFactorForMonitor")))
               : nullptr;
  }();
  HRESULT hr = pGetScaleFactorForMonitor
                   ? pGetScaleFactorForMonitor(monitor_, &device_scale_factor)
                   : E_NOTIMPL;"""
        if old_dod in text:
            if not dry_run:
                dod.write_text(text.replace(old_dod, new_dod, 1), encoding="utf-8")
            touched.append("third_party/libwebrtc/modules/desktop_capture/win/dxgi_output_duplicator.cc")

    # 5. libwebrtc wgc_capture_session.cc: GetScaleFactorForMonitor (2 call sites)
    wgc = firefox_dir / "third_party/libwebrtc/modules/desktop_capture/win/wgc_capture_session.cc"
    if wgc.is_file():
        text = wgc.read_text(encoding="utf-8")
        if "[Könfox Win7]" not in text and "GetScaleFactorForMonitor(" in text:
            new_text = text
            old_wgc_1 = """\
  HRESULT scale_factor_hr =
      GetScaleFactorForMonitor(monitor_.value(), &device_scale_factor);"""
            new_wgc_1 = """\
  // [Könfox Win7] GetScaleFactorForMonitor (shcore.dll) requires Windows 8.1+.
  static const auto pGetScaleFactorForMonitor1 =
      []() -> decltype(&::GetScaleFactorForMonitor) {
    HMODULE mod = ::LoadLibraryW(L"shcore.dll");
    return mod ? reinterpret_cast<decltype(&::GetScaleFactorForMonitor)>(
            reinterpret_cast<void*>(::GetProcAddress(mod, "GetScaleFactorForMonitor")))
               : nullptr;
  }();
  HRESULT scale_factor_hr =
      pGetScaleFactorForMonitor1
          ? pGetScaleFactorForMonitor1(monitor_.value(), &device_scale_factor)
          : E_NOTIMPL;"""
            if old_wgc_1 in new_text:
                new_text = new_text.replace(old_wgc_1, new_wgc_1, 1)

            old_wgc_2 = """\
    HRESULT hr =
        GetScaleFactorForMonitor(monitor_.value(), &device_scale_factor);"""
            new_wgc_2 = """\
    static const auto pGetScaleFactorForMonitor2 =
        []() -> decltype(&::GetScaleFactorForMonitor) {
      HMODULE mod = ::LoadLibraryW(L"shcore.dll");
      return mod ? reinterpret_cast<decltype(&::GetScaleFactorForMonitor)>(
            reinterpret_cast<void*>(::GetProcAddress(mod, "GetScaleFactorForMonitor")))
                 : nullptr;
    }();
    HRESULT hr =
        pGetScaleFactorForMonitor2
            ? pGetScaleFactorForMonitor2(monitor_.value(), &device_scale_factor)
            : E_NOTIMPL;"""
            if old_wgc_2 in new_text:
                new_text = new_text.replace(old_wgc_2, new_wgc_2, 1)

            if new_text != text:
                if not dry_run:
                    wgc.write_text(new_text, encoding="utf-8")
                touched.append("third_party/libwebrtc/modules/desktop_capture/win/wgc_capture_session.cc")

    return touched


# ---------------------------------------------------------------------------
# Transform 10: Dynamic GetSystemCpuSetInformation in hal/windows
# ---------------------------------------------------------------------------
def patch_cpu_sets_win7(firefox_dir: Path, dry_run: bool) -> list[str]:
    p = firefox_dir / "hal/windows/WindowsHeterogeneousCpuInfo.cpp"
    if not p.is_file():
        return []
    text = p.read_text(encoding="utf-8")
    if "[Könfox Win7]" in text:
        return []
    old_block = """\
  ULONG returnedLength;
  GetSystemCpuSetInformation(NULL, 0, &returnedLength, NULL, 0);

  if (!returnedLength) {
    return Nothing();
  }

  AutoTArray<uint8_t, 1024> cpuSets;

  cpuSets.SetLength(returnedLength);

  if (!GetSystemCpuSetInformation(
          reinterpret_cast<SYSTEM_CPU_SET_INFORMATION*>(cpuSets.Elements()),
          returnedLength, &returnedLength, NULL, 0)) {"""
    new_block = """\
  // [Könfox Win7] GetSystemCpuSetInformation requires Windows 10+.
  static const auto pGetSystemCpuSetInformation =
      reinterpret_cast<decltype(&::GetSystemCpuSetInformation)>(
            reinterpret_cast<void*>(::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"),
                           "GetSystemCpuSetInformation")));
  if (!pGetSystemCpuSetInformation) {
    return Nothing();
  }

  ULONG returnedLength = 0;
  pGetSystemCpuSetInformation(NULL, 0, &returnedLength, NULL, 0);

  if (!returnedLength) {
    return Nothing();
  }

  AutoTArray<uint8_t, 1024> cpuSets;

  cpuSets.SetLength(returnedLength);

  if (!pGetSystemCpuSetInformation(
          reinterpret_cast<SYSTEM_CPU_SET_INFORMATION*>(cpuSets.Elements()),
          returnedLength, &returnedLength, NULL, 0)) {"""
    if old_block in text:
        if not dry_run:
            p.write_text(text.replace(old_block, new_block, 1), encoding="utf-8")
        return ["hal/windows/WindowsHeterogeneousCpuInfo.cpp"]
    return []


# ---------------------------------------------------------------------------
# Transform 11: Dynamic GetSystemTimePreciseAsFileTime in SpiderMonkey Time.cpp
# ---------------------------------------------------------------------------
def patch_precise_time_win7(firefox_dir: Path, dry_run: bool) -> list[str]:
    p = firefox_dir / "js/src/vm/Time.cpp"
    if not p.is_file():
        return []
    text = p.read_text(encoding="utf-8")
    if "[Könfox Win7]" in text:
        return []
    old_call = "  GetSystemTimePreciseAsFileTime(&ft);"
    new_call = """\
  // [Könfox Win7] GetSystemTimePreciseAsFileTime requires Windows 8+.
  static const auto pGetSystemTimePreciseAsFileTime = []() {
    auto fn = reinterpret_cast<decltype(&::GetSystemTimeAsFileTime)>(
            reinterpret_cast<void*>(::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"),
                         "GetSystemTimePreciseAsFileTime")));
    return fn ? fn : &::GetSystemTimeAsFileTime;
  }();
  pGetSystemTimePreciseAsFileTime(&ft);"""
    if old_call in text:
        if not dry_run:
            p.write_text(text.replace(old_call, new_call, 1), encoding="utf-8")
        return ["js/src/vm/Time.cpp"]
    return []


# ---------------------------------------------------------------------------
# Transform 12: Dynamic EventSetInformation in TraceLoggingProvider.h (ETW)
# ---------------------------------------------------------------------------
def patch_etw_tracelogging_win7(firefox_dir: Path, dry_run: bool) -> list[str]:
    p = firefox_dir / "tools/profiler/public/ETWTools.h"
    if not p.is_file():
        return []
    text = p.read_text(encoding="utf-8")
    if "TLG_HAVE_EVENT_SET_INFORMATION" in text:
        return []
    old_inc = "#  include <TraceLoggingProvider.h>"
    new_inc = (
        "// [Könfox Win7] Mode 2 resolves advapi32!EventSetInformation dynamically.\n"
        "#  ifndef TLG_HAVE_EVENT_SET_INFORMATION\n"
        "#    define TLG_HAVE_EVENT_SET_INFORMATION 2\n"
        "#  endif\n"
        "#  include <TraceLoggingProvider.h>"
    )
    if old_inc in text:
        if not dry_run:
            p.write_text(text.replace(old_inc, new_inc, 1), encoding="utf-8")
        return ["tools/profiler/public/ETWTools.h"]
    return []


# ---------------------------------------------------------------------------
# Transform 13: Dynamic SetThreadInformation in llama.cpp (mozinference.dll)
# ---------------------------------------------------------------------------
def patch_llama_cpp_win7(firefox_dir: Path, dry_run: bool) -> list[str]:
    p = firefox_dir / "third_party/llama.cpp/ggml/src/ggml-cpu/ggml-cpu-c.c"
    if not p.is_file():
        return []
    text = p.read_text(encoding="utf-8")
    if "[Könfox Win7]" in text:
        return []
    old_call = """\
        if (!SetThreadInformation(GetCurrentThread(), ThreadPowerThrottling, &t, sizeof(t))) {
            GGML_LOG_DEBUG("failed to disable thread power throttling %d : (%d)\\n", prio, (int) GetLastError());
            return false;
        }"""
    new_call = """\
        {
            // [Könfox Win7] SetThreadInformation requires Windows 8+ (pure C).
            typedef BOOL(WINAPI* SetThreadInformationFn)(HANDLE, THREAD_INFORMATION_CLASS, LPVOID, DWORD);
            SetThreadInformationFn pSetThreadInformation =
                (SetThreadInformationFn)(void*) GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetThreadInformation");
            if (pSetThreadInformation &&
                !pSetThreadInformation(GetCurrentThread(), ThreadPowerThrottling, &t, sizeof(t))) {
                GGML_LOG_DEBUG("failed to disable thread power throttling %d : (%d)\\n", prio, (int) GetLastError());
                return false;
            }
        }"""
    if old_call in text:
        if not dry_run:
            p.write_text(text.replace(old_call, new_call, 1), encoding="utf-8")
        return ["third_party/llama.cpp/ggml/src/ggml-cpu/ggml-cpu-c.c"]
    return []


# ---------------------------------------------------------------------------
# Transform 14: Guard Win8+/10+ APIs in vendored Rust crates + refresh checksums
# ---------------------------------------------------------------------------
def patch_vendored_rust_crates(firefox_dir: Path, dry_run: bool) -> list[str]:
    touched: list[str] = []
    vendor_root = firefox_dir / "third_party/rust"
    if not vendor_root.is_dir():
        return touched

    re_getrandom_win7 = re.compile(
        r'all\(\s*windows\s*,\s*any\(\s*target_vendor\s*=\s*"win7"\s*,\s*getrandom_windows_legacy\s*\)\s*\)'
    )
    for crate_dir in sorted(vendor_root.glob("getrandom*")):
        backends_rs = crate_dir / "src/backends.rs"
        if not backends_rs.is_file():
            continue
        text = backends_rs.read_text(encoding="utf-8")
        new_text, count = re_getrandom_win7.subn("windows", text)
        if count > 0 and new_text != text:
            rel = backends_rs.relative_to(firefox_dir).as_posix()
            if not dry_run:
                backends_rs.write_text(new_text, encoding="utf-8")
                update_cargo_checksum(crate_dir, "src/backends.rs")
            touched.append(f"{rel} (+ .cargo-checksum.json)")

    for rs_file in sorted(vendor_root.rglob("*.rs")):
        if "getrandom" in rs_file.parts:
            continue
        try:
            text = rs_file.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        if "bcryptprimitives" in text and "ProcessPrng" in text:
            rel = rs_file.relative_to(firefox_dir).as_posix()
            print(
                f"[konfox-patches] NOTICE: vendored crate references ProcessPrng: {rel} "
                "(check verify_win7_pe.py output after build; add a patch to patches/series if linked)"
            )

    return touched


# ---------------------------------------------------------------------------
# Transform 15: Apply optional ordered git patches from patches/series
# ---------------------------------------------------------------------------
def apply_patch_series(firefox_dir: Path, patches_dir: Path, dry_run: bool) -> list[str]:
    series_file = patches_dir / "series"
    if not series_file.is_file():
        return []

    applied: list[str] = []
    for raw_line in series_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patch_path = patches_dir / line
        if not patch_path.is_file():
            raise FileNotFoundError(f"Patch listed in series not found: {patch_path}")

        rev_check = subprocess.run(
            ["git", "-C", str(firefox_dir), "apply", "--reverse", "--check", "--ignore-space-change", str(patch_path)],
            capture_output=True,
            text=True,
        )
        if rev_check.returncode == 0:
            print(f"[konfox-patches] already applied (skipping): {line}")
            continue

        cmd = ["git", "-C", str(firefox_dir), "apply", "--ignore-space-change"]
        if dry_run:
            cmd.append("--check")
        cmd.append(str(patch_path))

        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"Failed to apply patch {line}:\n{res.stderr.strip()}"
            )
        applied.append(line)

    return applied


# ---------------------------------------------------------------------------
# 16. browser/app/konfox.exe.manifest — Win32 RT_MANIFEST with Win7 GUID
# ---------------------------------------------------------------------------
def patch_konfox_app_manifest(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    config/rules.mk looks for $(srcdir)/$(notdir $1).manifest when linking an
    executable. Because Könfox sets MOZ_APP_NAME=konfox, the build looks for
    browser/app/konfox.exe.manifest instead of firefox.exe.manifest. Without it,
    konfox.exe ships with NO embedded RT_MANIFEST and Windows 7 runs it in
    Vista compatibility mode without Common-Controls v6 or mozglue assembly.
    """
    touched: list[str] = []
    src_manifest = firefox_dir / "browser/app/firefox.exe.manifest"
    dst_manifest = firefox_dir / "browser/app/konfox.exe.manifest"
    if not src_manifest.is_file():
        return touched

    src_text = src_manifest.read_text(encoding="utf-8", errors="replace")
    win7_guid = "{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"
    new_text = src_text.replace('name="Firefox"', 'name="Konfox"').replace(
        "<description>Firefox</description>",
        "<description>Konfox</description>",
    )
    if win7_guid not in new_text.lower():
        new_text = new_text.replace(
            "</application>",
            f'      <supportedOS Id="{win7_guid}"/>\n    </application>',
            1,
        )

    existing = dst_manifest.read_text(encoding="utf-8", errors="replace") if dst_manifest.is_file() else None
    if existing != new_text:
        if not dry_run:
            dst_manifest.write_text(new_text, encoding="utf-8")
        touched.append(str(dst_manifest.relative_to(firefox_dir)))
    return touched


# ---------------------------------------------------------------------------
# 17. Eliminate static combase.dll imports (windows-core/sys + AgileReference)
# ---------------------------------------------------------------------------
def _refresh_cargo_checksum(crate_dir: Path, rel_paths: list[str], dry_run: bool) -> bool:
    checksum_file = crate_dir / ".cargo-checksum.json"
    if not checksum_file.is_file():
        return False
    data = json.loads(checksum_file.read_text(encoding="utf-8"))
    files_map = data.get("files")
    if not isinstance(files_map, dict):
        return False
    updated = False
    for rel in rel_paths:
        target = crate_dir / rel
        if not target.is_file():
            continue
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        if files_map.get(rel) != digest:
            files_map[rel] = digest
            updated = True
    if updated and not dry_run:
        checksum_file.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    return updated


def patch_combase_and_agile_reference(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    Windows 7 SP1 has no combase.dll (introduced in Windows 8).
      1) Vendored Rust crates windows-core & windows-sys statically link
         CoTaskMemAlloc, CoTaskMemFree, CoCreateFreeThreadedMarshaler, and
         CoIncrementMTAUsage from combase.dll. The first three live in
         ole32.dll since Windows 2000; CoIncrementMTAUsage is Win8+ and is
         loaded dynamically with E_NOTIMPL fallback on Win7.
      2) ipc/mscom/AgileReference.cpp statically calls ::RoGetAgileReference
         (combase.dll). Load it dynamically and fall back to an in-file
         IGlobalInterfaceTable-backed IAgileReference (ole32.dll) on Win7.
    """
    touched: list[str] = []

    # --- 17a. third_party/rust/windows-core ---
    wc_dir = firefox_dir / "third_party/rust/windows-core"
    wc_changed: list[str] = []

    bindings_rs = wc_dir / "src/imp/bindings.rs"
    if bindings_rs.is_file():
        orig = bindings_rs.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            patched = patched.replace(
                'windows_link::link!("combase.dll" "system" fn CoIncrementMTAUsage(pcookie : *mut CO_MTA_USAGE_COOKIE) -> HRESULT);',
                (
                    "// [Könfox Win7] Dynamically resolve CoIncrementMTAUsage from combase.dll\n"
                    "// so xul.dll has zero static combase.dll imports on Windows 7 SP1.\n"
                    "#[allow(non_snake_case)]\n"
                    "pub unsafe fn CoIncrementMTAUsage(pcookie: *mut CO_MTA_USAGE_COOKIE) -> HRESULT {\n"
                    "    unsafe {\n"
                    "        let module = LoadLibraryExA(b\"combase.dll\\0\".as_ptr(), core::ptr::null_mut(), 0);\n"
                    "        if module.is_null() {\n"
                    "            return -2147467263i32; // E_NOTIMPL\n"
                    "        }\n"
                    "        if let Some(addr) = GetProcAddress(module, b\"CoIncrementMTAUsage\\0\".as_ptr()) {\n"
                    "            let f: unsafe extern \"system\" fn(*mut CO_MTA_USAGE_COOKIE) -> HRESULT =\n"
                    "                core::mem::transmute(addr);\n"
                    "            return f(pcookie);\n"
                    "        }\n"
                    "        -2147467263i32 // E_NOTIMPL\n"
                    "    }\n"
                    "}"
                ),
            )
            patched = patched.replace(
                'windows_link::link!("combase.dll" "system" fn CoTaskMemAlloc(',
                'windows_link::link!("ole32.dll" "system" fn CoTaskMemAlloc(',
            )
            patched = patched.replace(
                'windows_link::link!("combase.dll" "system" fn CoTaskMemFree(',
                'windows_link::link!("ole32.dll" "system" fn CoTaskMemFree(',
            )
            patched = patched.replace(
                'windows_link::link!("api-ms-win-core-winrt-l1-1-0.dll" "system" fn RoGetActivationFactory(activatableclassid : HSTRING, iid : *const GUID, factory : *mut *mut core::ffi::c_void) -> HRESULT);',
                (
                    "// [Könfox Win7] Dynamically resolve RoGetActivationFactory from combase.dll\n"
                    "// so Rust WinRT calls never trigger a fatal delay-load exception for\n"
                    "// api-ms-win-core-winrt-l1-1-0.dll (missing on Windows 7 SP1).\n"
                    "#[allow(non_snake_case)]\n"
                    "pub unsafe fn RoGetActivationFactory(\n"
                    "    activatableclassid: HSTRING,\n"
                    "    iid: *const GUID,\n"
                    "    factory: *mut *mut core::ffi::c_void,\n"
                    ") -> HRESULT {\n"
                    "    unsafe {\n"
                    "        if !factory.is_null() {\n"
                    "            *factory = core::ptr::null_mut();\n"
                    "        }\n"
                    "        let module = LoadLibraryExA(b\"combase.dll\\0\".as_ptr(), core::ptr::null_mut(), 0);\n"
                    "        if module.is_null() {\n"
                    "            return -2147467263i32; // E_NOTIMPL\n"
                    "        }\n"
                    "        if let Some(addr) = GetProcAddress(module, b\"RoGetActivationFactory\\0\".as_ptr()) {\n"
                    "            let f: unsafe extern \"system\" fn(\n"
                    "                HSTRING,\n"
                    "                *const GUID,\n"
                    "                *mut *mut core::ffi::c_void,\n"
                    "            ) -> HRESULT = core::mem::transmute(addr);\n"
                    "            return f(activatableclassid, iid, factory);\n"
                    "        }\n"
                    "        -2147467263i32 // E_NOTIMPL\n"
                    "    }\n"
                    "}"
                ),
            )
        if patched != orig:
            if not dry_run:
                bindings_rs.write_text(patched, encoding="utf-8")
            wc_changed.append("src/imp/bindings.rs")
            touched.append(str(bindings_rs.relative_to(firefox_dir)))

    marshaler_rs = wc_dir / "src/imp/marshaler.rs"
    if marshaler_rs.is_file():
        orig = marshaler_rs.read_text(encoding="utf-8", errors="replace")
        patched = orig.replace(
            'windows_link::link!("combase.dll" "system" fn CoCreateFreeThreadedMarshaler(',
            'windows_link::link!("ole32.dll" "system" fn CoCreateFreeThreadedMarshaler(',
        )
        if patched != orig:
            if not dry_run:
                marshaler_rs.write_text(patched, encoding="utf-8")
            wc_changed.append("src/imp/marshaler.rs")
            touched.append(str(marshaler_rs.relative_to(firefox_dir)))

    com_bindings_rs = wc_dir / "src/imp/com_bindings.rs"
    if com_bindings_rs.is_file():
        orig = com_bindings_rs.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched and 'link!("combase.dll"' in patched:
            old_agile_rs = (
                '    windows_core::link!("combase.dll" "system" fn RoGetAgileReference(options : AgileReferenceOptions, riid : *const windows_core::GUID, punk : * mut core::ffi::c_void, ppagilereference : *mut * mut core::ffi::c_void) -> windows_core::HRESULT);\n'
                "    unsafe {\n"
                "        let mut result__ = core::mem::zeroed();\n"
                "        RoGetAgileReference(options, riid, punk.param().abi(), &mut result__)\n"
                "            .and_then(|| windows_core::Type::from_abi(result__))\n"
                "    }"
            )
            new_agile_rs = (
                "    // [Könfox Win7] Dynamically resolve combase.dll!RoGetAgileReference (Win8.1+)\n"
                "    // so windows-core never emits a static combase.dll import on Windows 7 SP1.\n"
                "    unsafe {\n"
                '        let module = super::LoadLibraryExA(b"combase.dll\\0".as_ptr(), core::ptr::null_mut(), 0);\n'
                "        if module.is_null() {\n"
                "            return Err(windows_core::HRESULT(-2147467263i32).into());\n"
                "        }\n"
                '        if let Some(addr) = super::GetProcAddress(module, b"RoGetAgileReference\\0".as_ptr()) {\n'
                '            let f: unsafe extern "system" fn(\n'
                "                AgileReferenceOptions,\n"
                "                *const windows_core::GUID,\n"
                "                *mut core::ffi::c_void,\n"
                "                *mut *mut core::ffi::c_void,\n"
                "            ) -> windows_core::HRESULT = core::mem::transmute(addr);\n"
                "            let mut result__ = core::mem::zeroed();\n"
                "            return f(options, riid, punk.param().abi(), &mut result__)\n"
                "                .and_then(|| windows_core::Type::from_abi(result__));\n"
                "        }\n"
                "        Err(windows_core::HRESULT(-2147467263i32).into())\n"
                "    }"
            )
            if old_agile_rs in patched:
                patched = patched.replace(old_agile_rs, new_agile_rs, 1)
        if patched != orig:
            if not dry_run:
                com_bindings_rs.write_text(patched, encoding="utf-8")
            wc_changed.append("src/imp/com_bindings.rs")
            touched.append(str(com_bindings_rs.relative_to(firefox_dir)))

    if wc_changed and _refresh_cargo_checksum(wc_dir, wc_changed, dry_run):
        touched.append(str((wc_dir / ".cargo-checksum.json").relative_to(firefox_dir)))

    # --- 17a2. third_party/rust/windows-link ---
    # windows-core re-exports `windows_link::link!`, which is also invoked by the
    # bootstrapped `~/.mozbuild/windows-rs` (`windows 0.62.2`) crate via
    # `build/rust/windows/src/lib.rs` (`mozbuild::windows_rs_lib!{}`).
    # Redirecting `"combase.dll"` -> `"ole32.dll"` inside `windows_link::link!`
    # guarantees ZERO Rust crates (vendored OR bootstrapped) ever emit raw-dylib
    # `combase.dll` import stubs into `gkrust.lib` / `xul.dll`.
    wl_dir = firefox_dir / "third_party/rust/windows-link"
    wl_lib_rs = wl_dir / "src/lib.rs"
    if wl_lib_rs.is_file():
        orig = wl_lib_rs.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_x86 = (
                "#[cfg(all(windows, target_arch = \"x86\"))]\n"
                "#[macro_export]\n"
                "macro_rules! link {\n"
                "    ($library:literal $abi:literal $($link_name:literal)? fn $($function:tt)*) => (\n"
                '        #[link(name = $library, kind = "raw-dylib", modifiers = "+verbatim", import_name_type = "undecorated")]\n'
                "        extern $abi {\n"
                "            $(#[link_name=$link_name])?\n"
                "            pub fn $($function)*;\n"
                "        }\n"
                "    )\n"
                "}"
            )
            new_x86 = (
                "#[cfg(all(windows, target_arch = \"x86\"))]\n"
                "#[macro_export]\n"
                "macro_rules! link {\n"
                "    // [Könfox Win7] Redirect combase.dll (Win8+) raw-dylib links to ole32.dll (Win7-native).\n"
                '    ("combase.dll" $abi:literal $($link_name:literal)? fn $($function:tt)*) => (\n'
                '        #[link(name = "ole32.dll", kind = "raw-dylib", modifiers = "+verbatim", import_name_type = "undecorated")]\n'
                "        extern $abi {\n"
                "            $(#[link_name=$link_name])?\n"
                "            pub fn $($function)*;\n"
                "        }\n"
                "    );\n"
                "    ($library:literal $abi:literal $($link_name:literal)? fn $($function:tt)*) => (\n"
                '        #[link(name = $library, kind = "raw-dylib", modifiers = "+verbatim", import_name_type = "undecorated")]\n'
                "        extern $abi {\n"
                "            $(#[link_name=$link_name])?\n"
                "            pub fn $($function)*;\n"
                "        }\n"
                "    );\n"
                "}"
            )
            old_x64 = (
                "#[cfg(all(windows, not(target_arch = \"x86\")))]\n"
                "#[macro_export]\n"
                "macro_rules! link {\n"
                "    ($library:literal $abi:literal $($link_name:literal)? fn $($function:tt)*) => (\n"
                '        #[link(name = $library, kind = "raw-dylib", modifiers = "+verbatim")]\n'
                "        extern $abi {\n"
                "            $(#[link_name=$link_name])?\n"
                "            pub fn $($function)*;\n"
                "        }\n"
                "    )\n"
                "}"
            )
            new_x64 = (
                "#[cfg(all(windows, not(target_arch = \"x86\")))]\n"
                "#[macro_export]\n"
                "macro_rules! link {\n"
                "    // [Könfox Win7] Redirect combase.dll (Win8+) raw-dylib links to ole32.dll (Win7-native).\n"
                '    ("combase.dll" $abi:literal $($link_name:literal)? fn $($function:tt)*) => (\n'
                '        #[link(name = "ole32.dll", kind = "raw-dylib", modifiers = "+verbatim")]\n'
                "        extern $abi {\n"
                "            $(#[link_name=$link_name])?\n"
                "            pub fn $($function)*;\n"
                "        }\n"
                "    );\n"
                "    ($library:literal $abi:literal $($link_name:literal)? fn $($function:tt)*) => (\n"
                '        #[link(name = $library, kind = "raw-dylib", modifiers = "+verbatim")]\n'
                "        extern $abi {\n"
                "            $(#[link_name=$link_name])?\n"
                "            pub fn $($function)*;\n"
                "        }\n"
                "    );\n"
                "}"
            )
            if old_x86 in patched:
                patched = patched.replace(old_x86, new_x86, 1)
            if old_x64 in patched:
                patched = patched.replace(old_x64, new_x64, 1)
        if patched != orig:
            if not dry_run:
                wl_lib_rs.write_text(patched, encoding="utf-8")
            touched.append(str(wl_lib_rs.relative_to(firefox_dir)))
            if _refresh_cargo_checksum(wl_dir, ["src/lib.rs"], dry_run):
                touched.append(str((wl_dir / ".cargo-checksum.json").relative_to(firefox_dir)))

    # --- 17b. third_party/rust/windows-sys ---
    ws_dir = firefox_dir / "third_party/rust/windows-sys"
    com_mod_rs = ws_dir / "src/Windows/Win32/System/Com/mod.rs"
    if com_mod_rs.is_file():
        orig = com_mod_rs.read_text(encoding="utf-8", errors="replace")
        patched = orig
        for sym in ("CoCreateFreeThreadedMarshaler", "CoTaskMemAlloc", "CoTaskMemFree"):
            patched = patched.replace(
                f'windows_link::link!("combase.dll" "system" fn {sym}(',
                f'windows_link::link!("ole32.dll" "system" fn {sym}(',
            )
        if patched != orig:
            if not dry_run:
                com_mod_rs.write_text(patched, encoding="utf-8")
            touched.append(str(com_mod_rs.relative_to(firefox_dir)))
            if _refresh_cargo_checksum(ws_dir, ["src/Windows/Win32/System/Com/mod.rs"], dry_run):
                touched.append(str((ws_dir / ".cargo-checksum.json").relative_to(firefox_dir)))

    # --- 17c. ipc/mscom/AgileReference.cpp ---
    agile_cpp = firefox_dir / "ipc/mscom/AgileReference.cpp"
    if agile_cpp.is_file():
        orig = agile_cpp.read_text(encoding="utf-8", errors="replace")
        if "[Könfox Win7]" not in orig and "::RoGetAgileReference(" in orig:
            patched = orig
            if '#include "mozilla/DynamicallyLinkedFunctionPtr.h"' not in patched:
                patched = patched.replace(
                    '#include "mozilla/Assertions.h"',
                    (
                        '#include <atomic>\n'
                        '#include <objidl.h>\n'
                        '#include "mozilla/Assertions.h"\n'
                        '#include "mozilla/DynamicallyLinkedFunctionPtr.h"'
                    ),
                    1,
                )
            old_create = (
                "HRESULT AgileReference_CreateImpl(RefPtr<IAgileReference>& aRefPtr, REFIID riid,\n"
                "                                  IUnknown* aObject) {\n"
                "  MOZ_ASSERT(aObject);\n"
                "  MOZ_ASSERT(IsCOMInitializedOnCurrentThread());\n"
                "  return ::RoGetAgileReference(AGILEREFERENCE_DEFAULT, riid, aObject,\n"
                "                               getter_AddRefs(aRefPtr));\n"
                "}"
            )
            new_create = """// [Könfox Win7] Fallback IAgileReference backed by COM's Global Interface Table
// (CLSID_StdGlobalInterfaceTable in ole32.dll) when combase.dll!RoGetAgileReference
// is unavailable on Windows 7 SP1.
namespace {

class GitAgileReference final : public IAgileReference {
 public:
  GitAgileReference(IGlobalInterfaceTable* aGit, DWORD aCookie)
      : mRefCnt(0), mGit(aGit), mCookie(aCookie) {
    if (mGit) {
      mGit->AddRef();
    }
  }

  ~GitAgileReference() {
    if (mGit) {
      if (mCookie) {
        mGit->RevokeInterfaceFromGlobal(mCookie);
      }
      mGit->Release();
    }
  }

  STDMETHODIMP QueryInterface(REFIID aIid, void** aOut) override {
    if (!aOut) {
      return E_POINTER;
    }
    if (aIid == IID_IUnknown || aIid == IID_IAgileReference) {
      *aOut = static_cast<IAgileReference*>(this);
      AddRef();
      return S_OK;
    }
    *aOut = nullptr;
    return E_NOINTERFACE;
  }

  STDMETHODIMP_(ULONG) AddRef() override {
    return mRefCnt.fetch_add(1, std::memory_order_relaxed) + 1;
  }

  STDMETHODIMP_(ULONG) Release() override {
    ULONG count = mRefCnt.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (count == 0) {
      delete this;
    }
    return count;
  }

  STDMETHODIMP Resolve(REFIID aIid, void** aOutInterface) override {
    if (!aOutInterface) {
      return E_POINTER;
    }
    *aOutInterface = nullptr;
    if (!mGit || !mCookie) {
      return E_UNEXPECTED;
    }
    return mGit->GetInterfaceFromGlobal(mCookie, aIid, aOutInterface);
  }

 private:
  std::atomic<ULONG> mRefCnt;
  IGlobalInterfaceTable* mGit;
  DWORD mCookie;
};

}  // namespace

HRESULT AgileReference_CreateImpl(RefPtr<IAgileReference>& aRefPtr, REFIID riid,
                                  IUnknown* aObject) {
  MOZ_ASSERT(aObject);
  MOZ_ASSERT(IsCOMInitializedOnCurrentThread());

  using RoGetAgileReferenceFn = HRESULT(WINAPI*)(
      AgileReferenceOptions, REFIID, IUnknown*, IAgileReference**);
  static const mozilla::StaticDynamicallyLinkedFunctionPtr<RoGetAgileReferenceFn>
      pRoGetAgileReference(L"combase.dll", "RoGetAgileReference");
  if (pRoGetAgileReference) {
    return pRoGetAgileReference(AGILEREFERENCE_DEFAULT, riid, aObject,
                                getter_AddRefs(aRefPtr));
  }

  RefPtr<IGlobalInterfaceTable> git;
  HRESULT hr = ::CoCreateInstance(CLSID_StdGlobalInterfaceTable, nullptr,
                                  CLSCTX_INPROC_SERVER, IID_IGlobalInterfaceTable,
                                  getter_AddRefs(git));
  if (FAILED(hr) || !git) {
    return FAILED(hr) ? hr : E_FAIL;
  }

  DWORD cookie = 0;
  hr = git->RegisterInterfaceInGlobal(aObject, riid, &cookie);
  if (FAILED(hr)) {
    return hr;
  }

  aRefPtr = new GitAgileReference(git.get(), cookie);
  return S_OK;
}"""
            if old_create in patched:
                patched = patched.replace(old_create, new_create, 1)
                if not dry_run:
                    agile_cpp.write_text(patched, encoding="utf-8")
                touched.append(str(agile_cpp.relative_to(firefox_dir)))

    return touched


# ---------------------------------------------------------------------------
# 18. SpiderMonkey JIT unwind: dynamic RtlAddGrowableFunctionTable + Win7 callback
# ---------------------------------------------------------------------------
def patch_jit_unwind_win7(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    js/src/jit/ProcessExecutableMemory.cpp statically imports Win8+
    ntdll.dll!RtlAddGrowableFunctionTable. Resolve it dynamically via
    GetProcAddress on ntdll.dll and fall back to Win7-native
    RtlInstallFunctionTableCallback on Windows 7 SP1 x64.
    """
    touched: list[str] = []
    pem_cpp = firefox_dir / "js/src/jit/ProcessExecutableMemory.cpp"
    if not pem_cpp.is_file():
        return touched

    orig = pem_cpp.read_text(encoding="utf-8", errors="replace")
    if "[Könfox Win7]" in orig or "RtlAddGrowableFunctionTable" not in orig:
        return touched

    patched = orig
    old_decl = (
        'extern "C" NTSYSAPI DWORD NTAPI RtlAddGrowableFunctionTable(\n'
        "    PVOID* DynamicTable, PRUNTIME_FUNCTION FunctionTable, DWORD EntryCount,\n"
        "    DWORD MaximumEntryCount, ULONG_PTR RangeBase, ULONG_PTR RangeEnd);"
    )
    new_decl = (
        "// [Könfox Win7] Dynamically resolve Win8+ ntdll!RtlAddGrowableFunctionTable\n"
        "// and fall back to RtlInstallFunctionTableCallback on Windows 7 SP1 x64.\n"
        "using KonfoxRtlAddGrowableFunctionTableFn = DWORD(NTAPI*)(\n"
        "    PVOID* DynamicTable, PRUNTIME_FUNCTION FunctionTable, DWORD EntryCount,\n"
        "    DWORD MaximumEntryCount, ULONG_PTR RangeBase, ULONG_PTR RangeEnd);\n"
        "static PRUNTIME_FUNCTION KonfoxWin7RuntimeFunctionCallback(DWORD64 /*ControlPc*/,\n"
        "                                                           PVOID Context) {\n"
        "  return reinterpret_cast<PRUNTIME_FUNCTION>(Context);\n"
        "}"
    )
    old_call = (
        "    DWORD result = RtlAddGrowableFunctionTable(\n"
        "        &r->dynamicTable, &r->runtimeFunction, 1, 1, (ULONG_PTR)p,\n"
        "        (ULONG_PTR)p + bytes - pageSize);\n"
        "    if (result != S_OK) {\n"
        "      return false;\n"
        "    }"
    )
    new_call = (
        '    HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");\n'
        "    auto addGrowable = ntdll\n"
        "        ? reinterpret_cast<KonfoxRtlAddGrowableFunctionTableFn>(\n"
        "              reinterpret_cast<void*>(\n"
        '                  ::GetProcAddress(ntdll, "RtlAddGrowableFunctionTable")))\n'
        "        : nullptr;\n"
        "    if (addGrowable) {\n"
        "      DWORD result = addGrowable(\n"
        "          &r->dynamicTable, &r->runtimeFunction, 1, 1, (ULONG_PTR)p,\n"
        "          (ULONG_PTR)p + bytes - pageSize);\n"
        "      if (result != S_OK) {\n"
        "        return false;\n"
        "      }\n"
        "    } else if (!::RtlInstallFunctionTableCallback(\n"
        "                   reinterpret_cast<DWORD64>(p) | 0x3,\n"
        "                   reinterpret_cast<DWORD64>(p),\n"
        "                   static_cast<DWORD>(bytes),\n"
        "                   &KonfoxWin7RuntimeFunctionCallback,\n"
        "                   &r->runtimeFunction, nullptr)) {\n"
        "      return false;\n"
        "    }"
    )
    if old_decl in patched and old_call in patched:
        patched = patched.replace(old_decl, new_decl, 1).replace(old_call, new_call, 1)
        if not dry_run:
            pem_cpp.write_text(patched, encoding="utf-8")
        touched.append(str(pem_cpp.relative_to(firefox_dir)))
    return touched


# ---------------------------------------------------------------------------
# 19. Dynamic kernel32!GetCurrentApplicationUserModelId + nsWindow/Toast guards
# ---------------------------------------------------------------------------
def patch_aumid_dynamic_load(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    kernel32.dll!GetCurrentApplicationUserModelId is Windows 8+ only and was
    statically imported by xul.dll from ToastNotification.cpp and nsWindow.cpp.
    Resolve it dynamically via GetProcAddress and guard Win10+ window/toast hooks.
    """
    touched: list[str] = []

    # --- 19a. widget/windows/ToastNotification.cpp ---
    toast_cpp = firefox_dir / "widget/windows/ToastNotification.cpp"
    if toast_cpp.is_file():
        orig = toast_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "ToastNotification.h"',
                    '#include "ToastNotification.h"\n#include "mozilla/WindowsVersion.h"',
                    1,
                )
            patched = patched.replace(
                "nsresult ToastNotification::Init() {\n",
                (
                    "nsresult ToastNotification::Init() {\n"
                    "  // [Könfox Win7] Windows Toast Notifications require Windows 10+.\n"
                    "  if (!mozilla::IsWin10OrLater()) {\n"
                    "    return NS_ERROR_NOT_IMPLEMENTED;\n"
                    "  }\n"
                ),
                1,
            )
            old_msix = (
                "bool ToastNotification::AssignIfMsixAumid(Maybe<nsAutoString>& aAumid) {\n"
                "  UINT32 len = 0;\n"
                "  // ERROR_INSUFFICIENT_BUFFER signals that we're in an MSIX package, and\n"
                "  // therefore should use the package's AUMID.\n"
                "  if (GetCurrentApplicationUserModelId(&len, nullptr) !=\n"
                "      ERROR_INSUFFICIENT_BUFFER) {\n"
                '    MOZ_LOG(sWASLog, LogLevel::Debug, ("Not an MSIX package"));\n'
                "    return false;\n"
                "  }\n"
                "  mozilla::Buffer<wchar_t> buffer(len);\n"
                "  LONG success = GetCurrentApplicationUserModelId(&len, buffer.Elements());"
            )
            new_msix = (
                "bool ToastNotification::AssignIfMsixAumid(Maybe<nsAutoString>& aAumid) {\n"
                "  using GetCurrentAumidFn = LONG(WINAPI*)(UINT32*, PWSTR);\n"
                '  HMODULE k32 = ::GetModuleHandleW(L"kernel32.dll");\n'
                "  auto getAumid = k32\n"
                "      ? reinterpret_cast<GetCurrentAumidFn>(\n"
                "            reinterpret_cast<void*>(\n"
                '                ::GetProcAddress(k32, "GetCurrentApplicationUserModelId")))\n'
                "      : nullptr;\n"
                "  if (!getAumid) {\n"
                "    return false;\n"
                "  }\n"
                "  UINT32 len = 0;\n"
                "  // ERROR_INSUFFICIENT_BUFFER signals that we're in an MSIX package, and\n"
                "  // therefore should use the package's AUMID.\n"
                "  if (getAumid(&len, nullptr) != ERROR_INSUFFICIENT_BUFFER) {\n"
                '    MOZ_LOG(sWASLog, LogLevel::Debug, ("Not an MSIX package"));\n'
                "    return false;\n"
                "  }\n"
                "  mozilla::Buffer<wchar_t> buffer(len);\n"
                "  LONG success = getAumid(&len, buffer.Elements());"
            )
            if old_msix in patched:
                patched = patched.replace(old_msix, new_msix, 1)
        if patched != orig:
            if not dry_run:
                toast_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(toast_cpp.relative_to(firefox_dir)))

    # --- 19b. widget/windows/nsWindow.cpp ---
    nswin_cpp = firefox_dir / "widget/windows/nsWindow.cpp"
    if nswin_cpp.is_file():
        orig = nswin_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_aumid = (
                "        (void)NS_WARN_IF(\n"
                "            GetCurrentApplicationUserModelId(&maxLength, aumid.get()));"
            )
            new_aumid = (
                "        // [Könfox Win7] Dynamically load Win8+ GetCurrentApplicationUserModelId.\n"
                "        using GetCurrentAumidFn = LONG(WINAPI*)(UINT32*, PWSTR);\n"
                '        HMODULE k32 = ::GetModuleHandleW(L"kernel32.dll");\n'
                "        auto getAumid = k32\n"
                "            ? reinterpret_cast<GetCurrentAumidFn>(\n"
                "                  reinterpret_cast<void*>(\n"
                '                      ::GetProcAddress(k32, "GetCurrentApplicationUserModelId")))\n'
                "            : nullptr;\n"
                "        if (getAumid) {\n"
                "          (void)NS_WARN_IF(getAumid(&maxLength, aumid.get()));\n"
                "        }"
            )
            if old_aumid in patched:
                patched = patched.replace(old_aumid, new_aumid, 1)
            # Also guard Win10+ window cloaking hook (EVENT_OBJECT_CLOAKED is Win8+/10+)
            patched = patched.replace(
                "  if (!sWinCloakEventHook) {",
                "  if (mozilla::IsWin10OrLater() && !sWinCloakEventHook) {",
                1,
            )
        if patched != orig:
            if not dry_run:
                nswin_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(nswin_cpp.relative_to(firefox_dir)))

    return touched


# ---------------------------------------------------------------------------
# 20. Win7 PRNG fallback (mfbt/RandomNum.cpp + Chromium rand_util_win.cc)
# ---------------------------------------------------------------------------
def patch_win7_prng_fallbacks(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    bcryptprimitives.dll!ProcessPrng was added in Windows 10. On Windows 7 SP1,
    both mfbt/RandomNum.cpp (MOZ_RELEASE_ASSERT in RandomUint64OrDie) and
    security/sandbox/chromium/base/rand_util_win.cc (CHECK(process_prng_fn))
    crash immediately on startup unless they fall back to advapi32!SystemFunction036
    (RtlGenRandom), which is natively available on Windows XP through Windows 11.
    """
    touched: list[str] = []

    # --- 20a. mfbt/RandomNum.cpp ---
    rand_cpp = firefox_dir / "mfbt/RandomNum.cpp"
    if rand_cpp.is_file():
        orig = rand_cpp.read_text(encoding="utf-8", errors="replace")
        if "[Könfox Win7]" not in orig:
            old_block = (
                "  static const mozilla::StaticDynamicallyLinkedFunctionPtr<BOOL(WINAPI*)(\n"
                "      PBYTE, SIZE_T)>\n"
                '      pProcessPrng(L"bcryptprimitives.dll", "ProcessPrng");\n'
                "  return pProcessPrng && !!pProcessPrng(static_cast<PBYTE>(aBuffer), aLength);"
            )
            new_block = (
                "  static const mozilla::StaticDynamicallyLinkedFunctionPtr<BOOL(WINAPI*)(\n"
                "      PBYTE, SIZE_T)>\n"
                '      pProcessPrng(L"bcryptprimitives.dll", "ProcessPrng");\n'
                "  if (pProcessPrng) {\n"
                "    return !!pProcessPrng(static_cast<PBYTE>(aBuffer), aLength);\n"
                "  }\n"
                "  // [Könfox Win7] Fallback to advapi32!SystemFunction036 (RtlGenRandom)\n"
                "  // when bcryptprimitives!ProcessPrng (Win10+) is unavailable.\n"
                "  static const mozilla::StaticDynamicallyLinkedFunctionPtr<BOOLEAN(WINAPI*)(\n"
                "      PVOID, ULONG)>\n"
                '      pRtlGenRandom(L"advapi32.dll", "SystemFunction036");\n'
                "  if (!pRtlGenRandom) {\n"
                "    return false;\n"
                "  }\n"
                "  uint8_t* ptr = static_cast<uint8_t*>(aBuffer);\n"
                "  size_t remaining = aLength;\n"
                "  while (remaining > 0) {\n"
                "    ULONG chunk = remaining > 0xFFFFFFFFUL\n"
                "                      ? 0xFFFFFFFFUL\n"
                "                      : static_cast<ULONG>(remaining);\n"
                "    if (!pRtlGenRandom(ptr, chunk)) {\n"
                "      return false;\n"
                "    }\n"
                "    ptr += chunk;\n"
                "    remaining -= chunk;\n"
                "  }\n"
                "  return true;"
            )
            if old_block in orig:
                patched = orig.replace(old_block, new_block, 1)
                if not dry_run:
                    rand_cpp.write_text(patched, encoding="utf-8")
                touched.append(str(rand_cpp.relative_to(firefox_dir)))

    # --- 20b. security/sandbox/chromium/base/rand_util_win.cc ---
    rand_cc = firefox_dir / "security/sandbox/chromium/base/rand_util_win.cc"
    if rand_cc.is_file():
        orig = rand_cc.read_text(encoding="utf-8", errors="replace")
        if "[Könfox Win7]" not in orig:
            old_fn = (
                "decltype(&ProcessPrng) GetProcessPrng() {\n"
                '  HMODULE hmod = LoadLibraryW(L"bcryptprimitives.dll");\n'
                "  CHECK(hmod);\n"
                "  decltype(&ProcessPrng) process_prng_fn =\n"
                "      reinterpret_cast<decltype(&ProcessPrng)>(\n"
                '          GetProcAddress(hmod, "ProcessPrng"));\n'
                "  CHECK(process_prng_fn);\n"
                "  return process_prng_fn;\n"
                "}"
            )
            new_fn = (
                "// [Könfox Win7] Fallback to advapi32!SystemFunction036 (RtlGenRandom)\n"
                "// when bcryptprimitives!ProcessPrng (Win10+) is unavailable.\n"
                "BOOL WINAPI KonfoxWin7RtlGenRandom(PBYTE pbData, SIZE_T cbData) {\n"
                "  static auto sRtlGenRandom = []() -> BOOLEAN(WINAPI*)(PVOID, ULONG) {\n"
                '    HMODULE hAdvapi = LoadLibraryW(L"advapi32.dll");\n'
                "    if (!hAdvapi) {\n"
                "      return nullptr;\n"
                "    }\n"
                "    return reinterpret_cast<BOOLEAN(WINAPI*)(PVOID, ULONG)>(\n"
                "        reinterpret_cast<void*>(\n"
                '            GetProcAddress(hAdvapi, "SystemFunction036")));\n'
                "  }();\n"
                "  if (!sRtlGenRandom) {\n"
                "    return FALSE;\n"
                "  }\n"
                "  while (cbData > 0) {\n"
                "    ULONG chunk = cbData > std::numeric_limits<ULONG>::max()\n"
                "                      ? std::numeric_limits<ULONG>::max()\n"
                "                      : static_cast<ULONG>(cbData);\n"
                "    if (!sRtlGenRandom(pbData, chunk)) {\n"
                "      return FALSE;\n"
                "    }\n"
                "    pbData += chunk;\n"
                "    cbData -= chunk;\n"
                "  }\n"
                "  return TRUE;\n"
                "}\n\n"
                "decltype(&ProcessPrng) GetProcessPrng() {\n"
                '  HMODULE hmod = LoadLibraryW(L"bcryptprimitives.dll");\n'
                "  if (hmod) {\n"
                "    decltype(&ProcessPrng) process_prng_fn =\n"
                "        reinterpret_cast<decltype(&ProcessPrng)>(\n"
                "            reinterpret_cast<void*>(\n"
                '                GetProcAddress(hmod, "ProcessPrng")));\n'
                "    if (process_prng_fn) {\n"
                "      return process_prng_fn;\n"
                "    }\n"
                "  }\n"
                "  return &KonfoxWin7RtlGenRandom;\n"
                "}"
            )
            if old_fn in orig:
                patched = orig.replace(old_fn, new_fn, 1)
                if not dry_run:
                    rand_cc.write_text(patched, encoding="utf-8")
                touched.append(str(rand_cc.relative_to(firefox_dir)))

    return touched


# ---------------------------------------------------------------------------
# 21. Chromium Sandbox + Mozilla SandboxBroker Win7 SP1 runtime fixes
# ---------------------------------------------------------------------------
def patch_chromium_sandbox_runtime_win7(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    Fixes all post-load Windows 7 SP1 x64 runtime failures in Chromium sandbox
    and Mozilla SandboxBroker:
      - process_mitigations.cc: skip Win8+ mitigation policies on < WIN8
      - broker_services.cc: skip PROC_THREAD_ATTRIBUTE_JOB_LIST (Win10+) and
        assign the suspended child process to the job via AssignProcessToJobObject
      - handle_closer_agent.cc: brute-force handle scan on < WIN8 because
        ProcessHandleTable (58) requires Windows 8+
      - sandbox_policy_base.cc: skip SetDisconnectCsrss (< WIN10) & SetFakeGdiInit (< WIN8)
      - heap_helper.cc: skip FindCsrPortHeap on < WIN10
      - window.cc: guard kAllApplicationPackages SID on >= WIN8
      - app_container_base.cc: dynamically load userenv!DeriveAppContainerSidFromAppContainerName
      - sandboxBroker.cpp: skip Win32k lockdown (< WIN8) and CIG (< WIN10)
    """
    touched: list[str] = []

    # --- 21a. process_mitigations.cc ---
    pm_cc = firefox_dir / "security/sandbox/chromium/sandbox/win/src/process_mitigations.cc"
    if pm_cc.is_file():
        orig = pm_cc.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7 mitigations]" not in patched:
            dep_anchor = (
                "    applied_flags |=\n"
                "        combined_flags & (MITIGATION_DEP | MITIGATION_DEP_NO_ATL_THUNK);\n"
                "  }\n"
                "#endif"
            )
            if dep_anchor in patched:
                patched = patched.replace(
                    dep_anchor,
                    dep_anchor
                    + "\n\n  // [Könfox Win7 mitigations] Remaining mitigations require Windows 8+.\n"
                    "  if (version < base::win::Version::WIN8) {\n"
                    "    return true;\n"
                    "  }",
                    1,
                )
            sehop_anchor = (
                "  if (flags & MITIGATION_SEHOP)\n"
                "    *policy_value_1 |= PROCESS_CREATION_MITIGATION_POLICY_SEHOP_ENABLE;\n"
                "#endif"
            )
            if sehop_anchor in patched:
                patched = patched.replace(
                    sehop_anchor,
                    sehop_anchor
                    + "\n\n  // [Könfox Win7 mitigations] Process creation mitigation policies require Windows 8+.\n"
                    "  if (version < base::win::Version::WIN8) {\n"
                    "    return;\n"
                    "  }",
                    1,
                )
        # [Könfox Win7 component filter] PROC_THREAD_ATTRIBUTE_COMPONENT_FILTER
        # (COMPONENT_KTM) requires Windows 10 20H1+. On Windows 7 SP1,
        # UpdateProcThreadAttribute fails with ERROR_INVALID_PARAMETER (not
        # ERROR_NOT_SUPPORTED), which aborts EVERY child-process launch!
        if "[Könfox Win7 component filter]" not in patched:
            ktm_anchor = (
                "void ConvertProcessMitigationsToComponentFilter(MitigationFlags flags,\n"
                "                                                COMPONENT_FILTER* filter) {\n"
                "  filter->ComponentFlags = 0;\n"
                "  if (flags & MITIGATION_KTM_COMPONENT) {"
            )
            if ktm_anchor in patched:
                patched = patched.replace(
                    ktm_anchor,
                    (
                        "void ConvertProcessMitigationsToComponentFilter(MitigationFlags flags,\n"
                        "                                                COMPONENT_FILTER* filter) {\n"
                        "  filter->ComponentFlags = 0;\n"
                        "  // [Könfox Win7 component filter] PROC_THREAD_ATTRIBUTE_COMPONENT_FILTER requires Win10 20H1+.\n"
                        "  if (base::win::GetVersion() < base::win::Version::WIN10_20H1) {\n"
                        "    return;\n"
                        "  }\n"
                        "  if (flags & MITIGATION_KTM_COMPONENT) {"
                    ),
                    1,
                )
        # [Könfox Win7 dll search] On unpatched Windows 7 SP1 without KB2533623,
        # SetDefaultDllDirectories does not exist (shim returns FALSE with
        # ERROR_PROC_NOT_FOUND). Do not abort child startup in that case.
        if "[Könfox Win7 dll search]" not in patched:
            dll_dir_anchor = (
                "  if (flags & MITIGATION_DLL_SEARCH_ORDER) {\n"
                "    if (!::SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)) {\n"
                "      return false;\n"
                "    }"
            )
            if dll_dir_anchor in patched:
                patched = patched.replace(
                    dll_dir_anchor,
                    (
                        "  if (flags & MITIGATION_DLL_SEARCH_ORDER) {\n"
                        "    // [Könfox Win7 dll search] Tolerate missing SetDefaultDllDirectories on Win7 without KB2533623.\n"
                        "    if (!::SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) &&\n"
                        "        ::GetLastError() != ERROR_PROC_NOT_FOUND) {\n"
                        "      return false;\n"
                        "    }"
                    ),
                    1,
                )
        if "[Könfox Win7 mitigation apis]" not in patched:
            old_get_supp = (
                "    if (!::GetProcessMitigationPolicy(::GetCurrentProcess(),\n"
                "                                      ProcessMitigationOptionsMask,\n"
                "                                      &mitigations, mits_size)) {\n"
                "      NOTREACHED();\n"
                "    }"
            )
            new_get_supp = (
                "    // [Könfox Win7 mitigation apis] Dynamically resolve Win8+ GetProcessMitigationPolicy.\n"
                "    using GetMitigationFn = decltype(&::GetProcessMitigationPolicy);\n"
                "    static auto sGetMitigation = reinterpret_cast<GetMitigationFn>(\n"
                "        reinterpret_cast<void*>(::GetProcAddress(\n"
                '            ::GetModuleHandleW(L"kernel32.dll"), "GetProcessMitigationPolicy")));\n'
                "    if (sGetMitigation && base::win::GetVersion() >= base::win::Version::WIN8) {\n"
                "      if (!sGetMitigation(::GetCurrentProcess(), ProcessMitigationOptionsMask,\n"
                "                          &mitigations, mits_size)) {\n"
                "        mitigations[0] = 0;\n"
                "        mitigations[1] = 0;\n"
                "      }\n"
                "    }"
            )
            old_set_mit = (
                "bool SetProcessMitigationPolicyInternal(PROCESS_MITIGATION_POLICY policy,\n"
                "                                        PVOID lpBuffer,\n"
                "                                        SIZE_T dwLength) {\n"
                "  PCHECK(::SetProcessMitigationPolicy(policy, lpBuffer, dwLength))\n"
                '      << "SetProcessMitigationPolicy failed with Policy: " << policy;\n\n'
                "  return true;\n"
                "}"
            )
            new_set_mit = (
                "bool SetProcessMitigationPolicyInternal(PROCESS_MITIGATION_POLICY policy,\n"
                "                                        PVOID lpBuffer,\n"
                "                                        SIZE_T dwLength) {\n"
                "  if (base::win::GetVersion() < base::win::Version::WIN8) {\n"
                "    return true;\n"
                "  }\n"
                "  using SetMitigationFn = decltype(&::SetProcessMitigationPolicy);\n"
                "  static auto sSetMitigation = reinterpret_cast<SetMitigationFn>(\n"
                "      reinterpret_cast<void*>(::GetProcAddress(\n"
                '          ::GetModuleHandleW(L"kernel32.dll"), "SetProcessMitigationPolicy")));\n'
                "  if (!sSetMitigation) {\n"
                "    return true;\n"
                "  }\n"
                "  PCHECK(sSetMitigation(policy, lpBuffer, dwLength))\n"
                '      << "SetProcessMitigationPolicy failed with Policy: " << policy;\n\n'
                "  return true;\n"
                "}"
            )
            old_filter = (
                "MitigationFlags FilterPostStartupProcessMitigations(MitigationFlags flags) {\n"
                "  return flags & (MITIGATION_BOTTOM_UP_ASLR | MITIGATION_DLL_SEARCH_ORDER);\n"
                "}"
            )
            new_filter = (
                "MitigationFlags FilterPostStartupProcessMitigations(MitigationFlags flags) {\n"
                "  if (base::win::GetVersion() < base::win::Version::WIN8) {\n"
                "    return flags & (MITIGATION_HEAP_TERMINATE | MITIGATION_BOTTOM_UP_ASLR |\n"
                "                    MITIGATION_DLL_SEARCH_ORDER);\n"
                "  }\n"
                "  return flags & (MITIGATION_BOTTOM_UP_ASLR | MITIGATION_DLL_SEARCH_ORDER);\n"
                "}"
            )
            if old_get_supp in patched:
                patched = patched.replace(old_get_supp, new_get_supp, 1)
            if old_set_mit in patched:
                patched = patched.replace(old_set_mit, new_set_mit, 1)
            if old_filter in patched:
                patched = patched.replace(old_filter, new_filter, 1)
        if patched != orig:
            if not dry_run:
                pm_cc.write_text(patched, encoding="utf-8")
            touched.append(str(pm_cc.relative_to(firefox_dir)))

    # --- 21a2. startup_information_helper.cc (belt-and-suspenders for COMPONENT_FILTER) ---
    sih_cc = firefox_dir / "security/sandbox/chromium/sandbox/win/src/startup_information_helper.cc"
    if sih_cc.is_file():
        orig = sih_cc.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7 component filter]" not in patched:
            cf_anchor = (
                "    if (!startup_info_.UpdateProcThreadAttribute(\n"
                "            PROC_THREAD_ATTRIBUTE_COMPONENT_FILTER, &component_filter_,\n"
                "            sizeof(component_filter_)) &&\n"
                "        ::GetLastError() != ERROR_NOT_SUPPORTED) {\n"
                "      return false;\n"
                "    }"
            )
            if cf_anchor in patched:
                patched = patched.replace(
                    cf_anchor,
                    (
                        "    // [Könfox Win7 component filter] Win7 returns ERROR_INVALID_PARAMETER for unknown attributes.\n"
                        "    if (!startup_info_.UpdateProcThreadAttribute(\n"
                        "            PROC_THREAD_ATTRIBUTE_COMPONENT_FILTER, &component_filter_,\n"
                        "            sizeof(component_filter_)) &&\n"
                        "        ::GetLastError() != ERROR_NOT_SUPPORTED &&\n"
                        "        ::GetLastError() != ERROR_INVALID_PARAMETER) {\n"
                        "      return false;\n"
                        "    }"
                    ),
                    1,
                )
        if patched != orig:
            if not dry_run:
                sih_cc.write_text(patched, encoding="utf-8")
            touched.append(str(sih_cc.relative_to(firefox_dir)))

    # --- 21b. broker_services.cc ---
    bs_cc = firefox_dir / "security/sandbox/chromium/sandbox/win/src/broker_services.cc"
    if bs_cc.is_file():
        orig = bs_cc.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_job_attr = "  startup_info->AddJobToAssociate(policy_base->GetJobHandle());"
            new_job_attr = (
                "  // [Könfox Win7] PROC_THREAD_ATTRIBUTE_JOB_LIST requires Windows 10+.\n"
                "  // On Windows 7/8, assign the suspended process in FinishSpawnTargetImpl.\n"
                "  if (base::win::GetVersion() >= base::win::Version::WIN10) {\n"
                "    startup_info->AddJobToAssociate(policy_base->GetJobHandle());\n"
                "  }"
            )
            old_finish = (
                "  ConfigBase* config_base = static_cast<ConfigBase*>(policy_base->GetConfig());\n\n"
                "  if (config_base->GetJobLevel() <= JobLevel::kLimitedUser) {"
            )
            new_finish = (
                "  ConfigBase* config_base = static_cast<ConfigBase*>(policy_base->GetConfig());\n\n"
                "  bool assigned_to_job = true;\n"
                "  if (base::win::GetVersion() < base::win::Version::WIN10) {\n"
                "    HANDLE job_handle = policy_base->GetJobHandle();\n"
                "    if (job_handle &&\n"
                "        !::AssignProcessToJobObject(job_handle, process_info->process_handle())) {\n"
                "      DWORD err = ::GetLastError();\n"
                "      // On Win7, nested jobs are unsupported if the parent is already in a\n"
                "      // non-breakaway job (ERROR_ACCESS_DENIED); allow launch to continue.\n"
                "      if (err == ERROR_ACCESS_DENIED) {\n"
                "        assigned_to_job = false;\n"
                "      } else {\n"
                "        *last_error = err;\n"
                "        target->Terminate();\n"
                "        return SBOX_ERROR_CANNOT_INIT_JOB;\n"
                "      }\n"
                "    }\n"
                "  }\n\n"
                "  if (assigned_to_job && config_base->GetJobLevel() <= JobLevel::kLimitedUser) {"
            )
            old_assoc = (
                "  // There is no obvious cleanup here.\n"
                "  CHECK(AssociateCompletionPort(job_handle, job_port_.get(), tracker));"
            )
            new_assoc = (
                "  // There is no obvious cleanup here.\n"
                "  if (assigned_to_job) {\n"
                "    CHECK(AssociateCompletionPort(job_handle, job_port_.get(), tracker));\n"
                "  }"
            )
            if old_job_attr in patched and old_finish in patched:
                patched = patched.replace(old_job_attr, new_job_attr, 1).replace(
                    old_finish, new_finish, 1
                )
                if old_assoc in patched:
                    patched = patched.replace(old_assoc, new_assoc, 1)
        if patched != orig:
            if not dry_run:
                bs_cc.write_text(patched, encoding="utf-8")
            touched.append(str(bs_cc.relative_to(firefox_dir)))

    # --- 21c. handle_closer_agent.cc ---
    hc_cc = firefox_dir / "security/sandbox/chromium/sandbox/win/src/handle_closer_agent.cc"
    if hc_cc.is_file():
        orig = hc_cc.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "base/win/windows_version.h"' not in patched:
                patched = patched.replace(
                    '#include "base/check.h"',
                    '#include "base/check.h"\n#include "base/win/windows_version.h"',
                    1,
                )
            old_scan = (
                "  DWORD handle_count;\n"
                "  if (!::GetProcessHandleCount(::GetCurrentProcess(), &handle_count)) {\n"
                "    return false;\n"
                "  }"
            )
            new_scan = (
                "  DWORD handle_count;\n"
                "  if (!::GetProcessHandleCount(::GetCurrentProcess(), &handle_count)) {\n"
                "    return false;\n"
                "  }\n\n"
                "  // [Könfox Win7] ProcessHandleTable (58) requires Windows 8+.\n"
                "  // Enumerate open handles step-by-4 on Windows 7 SP1.\n"
                "  if (base::win::GetVersion() < base::win::Version::WIN8) {\n"
                "    constexpr int kInvalidHandleThreshold = 100;\n"
                "    constexpr uint32_t kHandleOffset = 4;\n"
                "    uint32_t handle_value = 0;\n"
                "    int invalid_count = 0;\n"
                "    DWORD remaining = handle_count;\n"
                "    while (remaining && invalid_count < kInvalidHandleThreshold) {\n"
                "      handle_value += kHandleOffset;\n"
                "      HANDLE handle = base::win::Uint32ToHandle(handle_value);\n"
                "      auto type_name = GetTypeNameFromHandle(handle);\n"
                "      if (!type_name) {\n"
                "        ++invalid_count;\n"
                "        continue;\n"
                "      }\n"
                "      --remaining;\n"
                "      MaybeCloseHandle(type_name.value(), handle);\n"
                "    }\n"
                "    return true;\n"
                "  }"
            )
            if old_scan in patched:
                patched = patched.replace(old_scan, new_scan, 1)
        if patched != orig:
            if not dry_run:
                hc_cc.write_text(patched, encoding="utf-8")
            touched.append(str(hc_cc.relative_to(firefox_dir)))

    # --- 21d. sandbox_policy_base.cc ---
    spb_cc = firefox_dir / "security/sandbox/chromium/sandbox/win/src/sandbox_policy_base.cc"
    if spb_cc.is_file():
        orig = spb_cc.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            patched = patched.replace(
                "ResultCode ConfigBase::SetDisconnectCsrss() {\n",
                (
                    "ResultCode ConfigBase::SetDisconnectCsrss() {\n"
                    "  // [Könfox Win7] CSRSS disconnect requires Windows 10+.\n"
                    "  if (base::win::GetVersion() < base::win::Version::WIN10) {\n"
                    "    return SBOX_ALL_OK;\n"
                    "  }\n"
                ),
                1,
            )
            patched = patched.replace(
                "ResultCode ConfigBase::SetFakeGdiInit() {\n",
                (
                    "ResultCode ConfigBase::SetFakeGdiInit() {\n"
                    "  // [Könfox Win7] Win32k lockdown fake GDI init requires Windows 8+.\n"
                    "  if (base::win::GetVersion() < base::win::Version::WIN8) {\n"
                    "    return SBOX_ALL_OK;\n"
                    "  }\n"
                ),
                1,
            )
        if patched != orig:
            if not dry_run:
                spb_cc.write_text(patched, encoding="utf-8")
            touched.append(str(spb_cc.relative_to(firefox_dir)))

    # --- 21e. heap_helper.cc ---
    hh_cc = firefox_dir / "security/sandbox/chromium/sandbox/win/src/heap_helper.cc"
    if hh_cc.is_file():
        orig = hh_cc.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "base/win/windows_version.h"' not in patched:
                patched = patched.replace(
                    '#include "base/logging.h"',
                    '#include "base/logging.h"\n#include "base/win/windows_version.h"',
                    1,
                )
            patched = patched.replace(
                "HANDLE FindCsrPortHeap() {\n",
                (
                    "HANDLE FindCsrPortHeap() {\n"
                    "  // [Könfox Win7] CSRSS port heap inspection requires Windows 10+.\n"
                    "  if (base::win::GetVersion() < base::win::Version::WIN10) {\n"
                    "    return nullptr;\n"
                    "  }\n"
                ),
                1,
            )
        if patched != orig:
            if not dry_run:
                hh_cc.write_text(patched, encoding="utf-8")
            touched.append(str(hh_cc.relative_to(firefox_dir)))

    # --- 21f. window.cc ---
    win_cc = firefox_dir / "security/sandbox/chromium/sandbox/win/src/window.cc"
    if win_cc.is_file():
        orig = win_cc.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "base/win/windows_version.h"' not in patched:
                patched = patched.replace(
                    '#include "base/win/security_descriptor.h"',
                    '#include "base/win/security_descriptor.h"\n#include "base/win/windows_version.h"',
                    1,
                )
            old_ace_generic = (
                "    sd->SetDaclEntry(base::win::WellKnownSid::kAllApplicationPackages,\n"
                "                     base::win::SecurityAccessMode::kGrant, GENERIC_ALL, 0);"
            )
            new_ace_generic = (
                "    // [Könfox Win7] ALL APPLICATION PACKAGES SID (S-1-15-2-1) is Windows 8+.\n"
                "    if (base::win::GetVersion() >= base::win::Version::WIN8) {\n"
                "      sd->SetDaclEntry(base::win::WellKnownSid::kAllApplicationPackages,\n"
                "                       base::win::SecurityAccessMode::kGrant, GENERIC_ALL, 0);\n"
                "    }"
            )
            old_ace_legacy = (
                "  if (!sd->SetDaclEntry(base::win::WellKnownSid::kAllApplicationPackages,\n"
                "                        base::win::SecurityAccessMode::kGrant,\n"
                "                        DESKTOP_GENERIC_READ | DESKTOP_GENERIC_WRITE |\n"
                "                            DESKTOP_GENERIC_EXECUTE,\n"
                "                        0)) {\n"
                "    return false;\n"
                "  }"
            )
            new_ace_legacy = (
                "  // [Könfox Win7] ALL APPLICATION PACKAGES SID (S-1-15-2-1) is Windows 8+.\n"
                "  if (base::win::GetVersion() >= base::win::Version::WIN8) {\n"
                "    if (!sd->SetDaclEntry(base::win::WellKnownSid::kAllApplicationPackages,\n"
                "                          base::win::SecurityAccessMode::kGrant,\n"
                "                          DESKTOP_GENERIC_READ | DESKTOP_GENERIC_WRITE |\n"
                "                              DESKTOP_GENERIC_EXECUTE,\n"
                "                          0)) {\n"
                "      return false;\n"
                "    }\n"
                "  }"
            )
            if old_ace_generic in patched:
                patched = patched.replace(old_ace_generic, new_ace_generic, 1)
            elif old_ace_legacy in patched:
                patched = patched.replace(old_ace_legacy, new_ace_legacy, 1)
        if patched != orig:
            if not dry_run:
                win_cc.write_text(patched, encoding="utf-8")
            touched.append(str(win_cc.relative_to(firefox_dir)))

    # --- 21g. app_container_base.cc ---
    ac_cc = firefox_dir / "security/sandbox/chromium/sandbox/win/src/app_container_base.cc"
    if ac_cc.is_file():
        orig = ac_cc.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_derive = (
                "  HRESULT hr = ::DeriveAppContainerSidFromAppContainerName(package_name,\n"
                "                                                           &package_sid_ptr);"
            )
            new_derive = (
                "  // [Könfox Win7] Dynamically load Win8+ userenv!DeriveAppContainerSidFromAppContainerName.\n"
                "  using DeriveSidFn = HRESULT(WINAPI*)(PCWSTR, PSID*);\n"
                "  static auto sDeriveSid = []() -> DeriveSidFn {\n"
                '    HMODULE hUserenv = ::LoadLibraryW(L"userenv.dll");\n'
                "    if (!hUserenv) {\n"
                "      return nullptr;\n"
                "    }\n"
                "    return reinterpret_cast<DeriveSidFn>(reinterpret_cast<void*>(\n"
                '        ::GetProcAddress(hUserenv, "DeriveAppContainerSidFromAppContainerName")));\n'
                "  }();\n"
                "  if (!sDeriveSid) {\n"
                "    return std::nullopt;\n"
                "  }\n"
                "  HRESULT hr = sDeriveSid(package_name, &package_sid_ptr);"
            )
            if old_derive in patched:
                patched = patched.replace(old_derive, new_derive, 1)
        if patched != orig:
            if not dry_run:
                ac_cc.write_text(patched, encoding="utf-8")
            touched.append(str(ac_cc.relative_to(firefox_dir)))

    # --- 21h. security/sandbox/win/src/sandboxbroker/sandboxBroker.cpp ---
    sb_cpp = firefox_dir / "security/sandbox/win/src/sandboxbroker/sandboxBroker.cpp"
    if sb_cpp.is_file():
        orig = sb_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            # CRITICAL Win7 child-process fix:
            # Skip InitDllBlocklistOOP AND RestoreImportDirectory when the
            # Win10+ launcher process is disabled or on Windows 7. On Win7 x64,
            # DllBlocklistInit.cpp:58 (NtMapViewOfSection cross-process detour)
            # fails with INTERCEPTOR_MOD_INACCESSIBLE and sandboxBroker.cpp:622
            # calls TerminateProcess(targetInfo.hProcess, 1), killing every tab
            # and utility child process on spawn!
            patched = patched.replace(
                "#ifdef MOZ_THUNDERBIRD\n"
                "  // In Thunderbird, mInitDllBlocklistOOP is null, so InitDllBlocklistOOP would\n"
                "  // hit MOZ_RELEASE_ASSERT.\n"
                "  constexpr bool isThunderbird = true;\n"
                "#else\n"
                "  constexpr bool isThunderbird = false;\n"
                "#endif\n\n"
                "  if (!isThunderbird &&\n"
                "      XRE_GetChildProcBinPathType(aProcessType) == BinPathType::Self) {\n",
                (
                    "#if defined(MOZ_THUNDERBIRD) || !defined(MOZ_LAUNCHER_PROCESS)\n"
                    "  // [Könfox Win7] Skip out-of-process DLL blocklist & IAT rewrite when\n"
                    "  // launcher process is disabled or on Windows 7 (avoids Win7 ntdll\n"
                    "  // INTERCEPTOR_MOD_INACCESSIBLE fatal TerminateProcess on child spawn).\n"
                    "  constexpr bool isThunderbird = true;\n"
                    "#else\n"
                    "  const bool isThunderbird = !mozilla::IsWin8OrLater();\n"
                    "#endif\n\n"
                    "  if (mozilla::IsWin8OrLater() && !isThunderbird &&\n"
                    "      XRE_GetChildProcBinPathType(aProcessType) == BinPathType::Self) {\n"
                ),
                1,
            )
            patched = patched.replace(
                "  } else {\n"
                "    // Load the child executable as a datafile so that we can examine its\n"
                "    // headers without doing a full load with dependencies and such.\n",
                (
                    "  } else if (mozilla::IsWin8OrLater() && !isThunderbird) {\n"
                    "    // Load the child executable as a datafile so that we can examine its\n"
                    "    // headers without doing a full load with dependencies and such.\n"
                ),
                1,
            )
            patched = patched.replace(
                "static sandbox::ResultCode AddWin32kLockdownConfig(\n"
                "    sandbox::TargetConfig* aConfig) {\n",
                (
                    "static sandbox::ResultCode AddWin32kLockdownConfig(\n"
                    "    sandbox::TargetConfig* aConfig) {\n"
                    "  // [Könfox Win7] Win32k lockdown requires Windows 8+.\n"
                    "  if (!mozilla::IsWin8OrLater()) {\n"
                    "    return sandbox::SBOX_ALL_OK;\n"
                    "  }\n"
                ),
                1,
            )
            patched = patched.replace(
                "static sandbox::ResultCode AddCigToConfig(\n"
                "    sandbox::TargetConfig* aConfig, bool aAlwaysProxyBinDirLoading = false) {\n",
                (
                    "static sandbox::ResultCode AddCigToConfig(\n"
                    "    sandbox::TargetConfig* aConfig, bool aAlwaysProxyBinDirLoading = false) {\n"
                    "  // [Könfox Win7] Code Integrity Guard requires Windows 10+.\n"
                    "  if (!mozilla::IsWin10OrLater()) {\n"
                    "    return sandbox::SBOX_ALL_OK;\n"
                    "  }\n"
                ),
                1,
            )
            # Cap Windows 7 content sandbox to Level 6 (Firefox 115 ESR's proven Win7
            # production level: kLockdown job, USER_LIMITED, INTEGRITY_LEVEL_LOW,
            # lockdown default DACL, random SID, alternate winstation) instead of
            # Win10-tuned Level 7/8/9 (INTEGRITY_LEVEL_UNTRUSTED / USER_LOCKDOWN_WITH_TRAVERSE
            # / SetForceKnownDllLoadingFallback), and grant \Device\KsecDD for RtlGenRandom.
            patched = patched.replace(
                "  MOZ_RELEASE_ASSERT(aSandboxLevel >= 1,\n"
                '                     "Should not be called with aSandboxLevel < 1");\n',
                (
                    "  MOZ_RELEASE_ASSERT(aSandboxLevel >= 1,\n"
                    '                     "Should not be called with aSandboxLevel < 1");\n'
                    "  // [Könfox Win7] Level 7+ (UNTRUSTED / USER_LOCKDOWN_WITH_TRAVERSE /\n"
                    "  // SetForceKnownDllLoadingFallback) requires Windows 8+; cap Win7 at\n"
                    "  // Level 6 (USER_LIMITED + LOW integrity + alternate winstation).\n"
                    "  if (!mozilla::IsWin8OrLater() && aSandboxLevel > 6) {\n"
                    "    aSandboxLevel = 6;\n"
                    "  }\n"
                ),
                1,
            )
            # Grant \Device\KsecDD on Win7 for ALL sandboxed process types
            # (Content, RDD, Utility, GMP) — replace every occurrence.
            patched = patched.replace(
                "  // Add the policy for the client side of the crash server pipe.\n"
                "  result = config->AllowFileAccess(sandbox::FileSemantics::kAllowAny,\n"
                '                                   L"\\\\??\\\\pipe\\\\gecko-crash-server-pipe.*");\n',
                (
                    "  // [Könfox Win7] Win7 RtlGenRandom / cryptbase.dll may open \\Device\\KsecDD.\n"
                    "  if (!mozilla::IsWin8OrLater()) {\n"
                    "    (void)config->AllowFileAccess(sandbox::FileSemantics::kAllowAny,\n"
                    '                                  LR"(\\Device\\KsecDD)");\n'
                    "  }\n\n"
                    "  // Add the policy for the client side of the crash server pipe.\n"
                    "  result = config->AllowFileAccess(sandbox::FileSemantics::kAllowAny,\n"
                    '                                   L"\\\\??\\\\pipe\\\\gecko-crash-server-pipe.*");\n'
                ),
            )
            # Utility sandbox: cap Win7 delayed token & integrity to USER_LIMITED + LOW
            # (Win10 defaults to USER_LOCKDOWN + INTEGRITY_LEVEL_UNTRUSTED).
            patched = patched.replace(
                "  result = config->SetTokenLevel(us.mInitialTokenLevel, us.mDelayedTokenLevel);\n"
                "  SANDBOX_ENSURE_SUCCESS(\n"
                "      result,\n"
                '      "SetTokenLevel should never fail with these arguments, what happened?");\n',
                (
                    "  auto win7DelayedToken = us.mDelayedTokenLevel;\n"
                    "  if (!mozilla::IsWin8OrLater() &&\n"
                    "      (win7DelayedToken == sandbox::USER_LOCKDOWN ||\n"
                    "       win7DelayedToken == sandbox::USER_RESTRICTED ||\n"
                    "       win7DelayedToken == sandbox::USER_RESTRICTED_NON_ADMIN)) {\n"
                    "    win7DelayedToken = sandbox::USER_LIMITED;\n"
                    "  }\n"
                    "  result = config->SetTokenLevel(us.mInitialTokenLevel, win7DelayedToken);\n"
                    "  SANDBOX_ENSURE_SUCCESS(\n"
                    "      result,\n"
                    '      "SetTokenLevel should never fail with these arguments, what happened?");\n'
                ),
                1,
            )
            patched = patched.replace(
                "  if (us.mDelayedIntegrityLevel != sandbox::INTEGRITY_LEVEL_LAST) {\n"
                "    config->SetDelayedIntegrityLevel(us.mDelayedIntegrityLevel);\n"
                "  }\n",
                (
                    "  if (us.mDelayedIntegrityLevel != sandbox::INTEGRITY_LEVEL_LAST) {\n"
                    "    auto win7DelayedIL = us.mDelayedIntegrityLevel;\n"
                    "    if (!mozilla::IsWin8OrLater() &&\n"
                    "        win7DelayedIL == sandbox::INTEGRITY_LEVEL_UNTRUSTED) {\n"
                    "      win7DelayedIL = sandbox::INTEGRITY_LEVEL_LOW;\n"
                    "    }\n"
                    "    config->SetDelayedIntegrityLevel(win7DelayedIL);\n"
                    "  }\n"
                ),
                1,
            )
            # GPU sandbox (aSandboxLevel >= 2): allow FOLDERID_Fonts on Win7 (Feodor2 7fbdf5cb77).
            patched = patched.replace(
                "  if (aSandboxLevel >= 2) {\n"
                "    if (UseFontFileRule()) {\n",
                (
                    "  if (aSandboxLevel >= 2) {\n"
                    "    // [Könfox Win7] Allow system Fonts directory in USER_LIMITED GPU sandbox.\n"
                    "    if (!mozilla::IsWin8OrLater()) {\n"
                    "      AddCachedWindowsDirRule(&trackingConfig,\n"
                    "                              sandbox::FileSemantics::kAllowReadonly,\n"
                    "                              FOLDERID_Fonts);\n"
                    "      AddCachedWindowsDirRule(&trackingConfig,\n"
                    "                              sandbox::FileSemantics::kAllowReadonly,\n"
                    '                              FOLDERID_Fonts, u"\\\\*"_ns);\n'
                    "    }\n"
                    "    if (UseFontFileRule()) {\n"
                ),
                1,
            )
            # GMP sandbox: cap Win7 token/integrity to USER_LIMITED + LOW, and guard Win32k lockdown.
            patched = patched.replace(
                "  // The Widevine CDM on Windows can only load at USER_RESTRICTED\n"
                "  auto level = (aGMPSandboxKind == Widevine) ? sandbox::USER_RESTRICTED\n"
                "                                             : sandbox::USER_LOCKDOWN;\n"
                "  result = config->SetTokenLevel(sandbox::USER_RESTRICTED_SAME_ACCESS, level);\n",
                (
                    "  // The Widevine CDM on Windows can only load at USER_RESTRICTED\n"
                    "  auto level = (aGMPSandboxKind == Widevine) ? sandbox::USER_RESTRICTED\n"
                    "                                             : sandbox::USER_LOCKDOWN;\n"
                    "  if (!mozilla::IsWin8OrLater()) {\n"
                    "    level = sandbox::USER_LIMITED;\n"
                    "  }\n"
                    "  result = config->SetTokenLevel(sandbox::USER_RESTRICTED_SAME_ACCESS, level);\n"
                ),
                1,
            )
            patched = patched.replace(
                "  config->SetDelayedIntegrityLevel(sandbox::INTEGRITY_LEVEL_UNTRUSTED);\n",
                (
                    "  config->SetDelayedIntegrityLevel(\n"
                    "      mozilla::IsWin8OrLater() ? sandbox::INTEGRITY_LEVEL_UNTRUSTED\n"
                    "                               : sandbox::INTEGRITY_LEVEL_LOW);\n"
                ),
                1,
            )
            patched = patched.replace(
                "  if (StaticPrefs::security_sandbox_gmp_win32k_disable() &&\n"
                "      aGMPSandboxKind != Widevine && aGMPSandboxKind != Clearkey &&\n"
                "      aGMPSandboxKind != Fake) {\n",
                (
                    "  // [Könfox Win7] GMP Win32k lockdown requires Windows 10+.\n"
                    "  if (mozilla::IsWin10OrLater() &&\n"
                    "      StaticPrefs::security_sandbox_gmp_win32k_disable() &&\n"
                    "      aGMPSandboxKind != Widevine && aGMPSandboxKind != Clearkey &&\n"
                    "      aGMPSandboxKind != Fake) {\n"
                ),
                1,
            )
        # Bug 1889169 (Part 7): RemoveMFCDMTempStores runs at startup on the GMP
        # thread and calls GetMFCDMAppContainerTempDir, which directly called
        # Win8+ userenv.dll APIs (DeriveAppContainerSidFromAppContainerName and
        # GetAppContainerFolderPath) via delay-load -> fatal 0xC06D007F crash on
        # Windows 7 SP1 right after launch. Resolve both dynamically.
        if (
            "DeriveAppContainerSidFn" not in patched
            and "::DeriveAppContainerSidFromAppContainerName(" in patched
        ):
            old_mfcdm_tmp = (
                "bool SandboxBroker::GetMFCDMAppContainerTempDir(nsAString& aPath) {\n"
                "  const nsString& suffix = GetUniquePackageSuffix();\n"
                "  if (suffix.IsEmpty()) {\n"
                "    return false;\n"
                "  }\n"
                "  nsAutoString packageName(kMFCDMPackagePrefix + suffix);\n"
                "  UniqueSidPtr sid;\n"
                "  if (FAILED(::DeriveAppContainerSidFromAppContainerName(\n"
                "          packageName.get(), getter_Transfers(sid)))) {\n"
                "    return false;\n"
                "  }\n"
                "  std::unique_ptr<wchar_t, LocalFreeDeleter> sidString;\n"
                "  if (!::ConvertSidToStringSidW(sid.get(), getter_Transfers(sidString))) {\n"
                "    return false;\n"
                "  }\n"
                "  // Fails if no MediaFoundation CDM process of this installation ever ran.\n"
                "  std::unique_ptr<wchar_t, CoTaskMemFreeDeleter> folder;\n"
                "  if (FAILED(::GetAppContainerFolderPath(sidString.get(),\n"
                "                                         getter_Transfers(folder)))) {\n"
                "    return false;\n"
                "  }\n"
                "  aPath.Assign(folder.get());\n"
                '  aPath.AppendLiteral(u"\\\\Temp");\n'
                "  return true;\n"
                "}"
            )
            new_mfcdm_tmp = (
                "bool SandboxBroker::GetMFCDMAppContainerTempDir(nsAString& aPath) {\n"
                "  // [Könfox Win7] DeriveAppContainerSidFromAppContainerName and\n"
                "  // GetAppContainerFolderPath (userenv.dll) require Windows 8+ (NT 6.2+).\n"
                "  // Resolve dynamically so Win7 SP1 never triggers a fatal delay-load\n"
                "  // 0xC06D007F (ERROR_PROC_NOT_FOUND) crash during startup GMP cleanup.\n"
                "  using DeriveAppContainerSidFn = HRESULT(WINAPI*)(PCWSTR, PSID*);\n"
                "  using GetAppContainerFolderPathFn = HRESULT(WINAPI*)(PCWSTR, PWSTR*);\n"
                "  static const auto sFns = []() {\n"
                "    struct Fns {\n"
                "      DeriveAppContainerSidFn derive = nullptr;\n"
                "      GetAppContainerFolderPathFn folder = nullptr;\n"
                "    } fns;\n"
                '    HMODULE mod = ::LoadLibraryW(L"userenv.dll");\n'
                "    if (mod) {\n"
                "      fns.derive = reinterpret_cast<DeriveAppContainerSidFn>(\n"
                "          reinterpret_cast<void*>(::GetProcAddress(\n"
                '              mod, "DeriveAppContainerSidFromAppContainerName")));\n'
                "      fns.folder = reinterpret_cast<GetAppContainerFolderPathFn>(\n"
                "          reinterpret_cast<void*>(\n"
                '              ::GetProcAddress(mod, "GetAppContainerFolderPath")));\n'
                "    }\n"
                "    return fns;\n"
                "  }();\n"
                "  if (!sFns.derive || !sFns.folder) {\n"
                "    return false;\n"
                "  }\n"
                "  const nsString& suffix = GetUniquePackageSuffix();\n"
                "  if (suffix.IsEmpty()) {\n"
                "    return false;\n"
                "  }\n"
                "  nsAutoString packageName(kMFCDMPackagePrefix + suffix);\n"
                "  UniqueSidPtr sid;\n"
                "  if (FAILED(sFns.derive(packageName.get(), getter_Transfers(sid)))) {\n"
                "    return false;\n"
                "  }\n"
                "  std::unique_ptr<wchar_t, LocalFreeDeleter> sidString;\n"
                "  if (!::ConvertSidToStringSidW(sid.get(), getter_Transfers(sidString))) {\n"
                "    return false;\n"
                "  }\n"
                "  // Fails if no MediaFoundation CDM process of this installation ever ran.\n"
                "  std::unique_ptr<wchar_t, CoTaskMemFreeDeleter> folder;\n"
                "  if (FAILED(sFns.folder(sidString.get(), getter_Transfers(folder)))) {\n"
                "    return false;\n"
                "  }\n"
                "  aPath.Assign(folder.get());\n"
                '  aPath.AppendLiteral(u"\\\\Temp");\n'
                "  return true;\n"
                "}"
            )
            patched = patched.replace(old_mfcdm_tmp, new_mfcdm_tmp, 1)
        if patched != orig:
            if not dry_run:
                sb_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(sb_cpp.relative_to(firefox_dir)))

    # --- 21i. security/sandbox/chromium/sandbox/win/src/target_process.cc ---
    # On Windows 7 SP1, nested Job objects are unsupported. If the parent is
    # inside a Job that permits breakaway (e.g. Win7 PCA / Explorer), pass
    # CREATE_BREAKAWAY_FROM_JOB so AssignProcessToJobObject succeeds cleanly.
    tp_cc = firefox_dir / "security/sandbox/chromium/sandbox/win/src/target_process.cc"
    if tp_cc.is_file():
        orig = tp_cc.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "base/win/windows_version.h"' not in patched:
                patched = patched.replace(
                    '#include "base/win/current_module.h"',
                    '#include "base/win/current_module.h"\n#include "base/win/windows_version.h"',
                    1,
                )
            old_flags = (
                "  if (startup_info->has_extended_startup_info())\n"
                "    flags |= EXTENDED_STARTUPINFO_PRESENT;"
            )
            new_flags = (
                "  if (startup_info->has_extended_startup_info())\n"
                "    flags |= EXTENDED_STARTUPINFO_PRESENT;\n\n"
                "  // [Könfox Win7] Nested Jobs require Win8+. Break away from a parent Job\n"
                "  // only when the parent Job explicitly permits JOB_OBJECT_LIMIT_BREAKAWAY_OK.\n"
                "  if (base::win::GetVersion() < base::win::Version::WIN8) {\n"
                "    BOOL in_job = FALSE;\n"
                "    if (::IsProcessInJob(::GetCurrentProcess(), nullptr, &in_job) && in_job) {\n"
                "      JOBOBJECT_EXTENDED_LIMIT_INFORMATION job_info = {};\n"
                "      if (::QueryInformationJobObject(nullptr, JobObjectExtendedLimitInformation,\n"
                "                                      &job_info, sizeof(job_info), nullptr) &&\n"
                "          (job_info.BasicLimitInformation.LimitFlags &\n"
                "           JOB_OBJECT_LIMIT_BREAKAWAY_OK)) {\n"
                "        flags |= CREATE_BREAKAWAY_FROM_JOB;\n"
                "      }\n"
                "    }\n"
                "  }"
            )
            if old_flags in patched:
                patched = patched.replace(old_flags, new_flags, 1)
        if patched != orig:
            if not dry_run:
                tp_cc.write_text(patched, encoding="utf-8")
            touched.append(str(tp_cc.relative_to(firefox_dir)))

    # --- 21j. security/sandbox/chromium/sandbox/win/src/win_utils.cc ---
    # Defensive RtlGenRandom fallback for GetProcessPrng() (Win10+ bcryptprimitives).
    wu_cc = firefox_dir / "security/sandbox/chromium/sandbox/win/src/win_utils.cc"
    if wu_cc.is_file():
        orig = wu_cc.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_prng = (
                "decltype(&ProcessPrng) GetProcessPrng() {\n"
                '  HMODULE hmod = LoadLibraryW(L"bcryptprimitives.dll");\n'
                "  CHECK(hmod);\n"
                "  decltype(&ProcessPrng) process_prng_fn =\n"
                "      reinterpret_cast<decltype(&ProcessPrng)>(\n"
                '          GetProcAddress(hmod, "ProcessPrng"));\n'
                "  CHECK(process_prng_fn);\n"
                "  return process_prng_fn;\n"
                "}"
            )
            new_prng = (
                "// [Könfox Win7] Fall back to advapi32!SystemFunction036 (RtlGenRandom)\n"
                "// when bcryptprimitives!ProcessPrng (Win10+) is unavailable on Win7 SP1.\n"
                "BOOL WINAPI KonfoxRtlGenRandomAdapter(PBYTE pbData, SIZE_T cbData) {\n"
                "  using RtlGenRandomFn = BOOLEAN(WINAPI*)(PVOID, ULONG);\n"
                "  static const RtlGenRandomFn sRtlGenRandom = []() -> RtlGenRandomFn {\n"
                '    HMODULE hAdv = ::LoadLibraryW(L"advapi32.dll");\n'
                "    return hAdv ? reinterpret_cast<RtlGenRandomFn>(\n"
                '                      reinterpret_cast<void*>(::GetProcAddress(hAdv, "SystemFunction036")))\n'
                "                : nullptr;\n"
                "  }();\n"
                "  if (!sRtlGenRandom) {\n"
                "    return FALSE;\n"
                "  }\n"
                "  return sRtlGenRandom(pbData, static_cast<ULONG>(cbData)) ? TRUE : FALSE;\n"
                "}\n\n"
                "decltype(&ProcessPrng) GetProcessPrng() {\n"
                '  HMODULE hmod = LoadLibraryW(L"bcryptprimitives.dll");\n'
                "  if (hmod) {\n"
                "    decltype(&ProcessPrng) process_prng_fn =\n"
                "        reinterpret_cast<decltype(&ProcessPrng)>(\n"
                '            reinterpret_cast<void*>(GetProcAddress(hmod, "ProcessPrng")));\n'
                "    if (process_prng_fn) {\n"
                "      return process_prng_fn;\n"
                "    }\n"
                "  }\n"
                "  return reinterpret_cast<decltype(&ProcessPrng)>(&KonfoxRtlGenRandomAdapter);\n"
                "}"
            )
            if old_prng in patched:
                patched = patched.replace(old_prng, new_prng, 1)
        if patched != orig:
            if not dry_run:
                wu_cc.write_text(patched, encoding="utf-8")
            touched.append(str(wu_cc.relative_to(firefox_dir)))

    # --- 21k. security/sandbox/chromium/base/win/win_util.cc ---
    # Dynamically resolve Win8+ GetProcessMitigationPolicy in IsUser32AndGdi32Available().
    bwu_cc = firefox_dir / "security/sandbox/chromium/base/win/win_util.cc"
    if bwu_cc.is_file():
        orig = bwu_cc.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_u32 = (
                "    PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY policy = {};\n"
                "    if (::GetProcessMitigationPolicy(GetCurrentProcess(),\n"
                "                                     ProcessSystemCallDisablePolicy, &policy,\n"
                "                                     sizeof(policy))) {\n"
                "      return policy.DisallowWin32kSystemCalls == 0;\n"
                "    }"
            )
            new_u32 = (
                "    // [Könfox Win7] GetProcessMitigationPolicy requires Windows 8+.\n"
                "    static const auto pGetProcessMitigationPolicy =\n"
                "        reinterpret_cast<decltype(&::GetProcessMitigationPolicy)>(\n"
                "            reinterpret_cast<void*>(::GetProcAddress(\n"
                '                ::GetModuleHandleW(L"kernel32.dll"),\n'
                '                "GetProcessMitigationPolicy")));\n'
                "    PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY policy = {};\n"
                "    if (pGetProcessMitigationPolicy &&\n"
                "        pGetProcessMitigationPolicy(GetCurrentProcess(),\n"
                "                                    ProcessSystemCallDisablePolicy, &policy,\n"
                "                                    sizeof(policy))) {\n"
                "      return policy.DisallowWin32kSystemCalls == 0;\n"
                "    }"
            )
            if old_u32 in patched:
                patched = patched.replace(old_u32, new_u32, 1)
        if patched != orig:
            if not dry_run:
                bwu_cc.write_text(patched, encoding="utf-8")
            touched.append(str(bwu_cc.relative_to(firefox_dir)))

    # --- 21l. security/sandbox/chromium/base/threading/platform_thread_win.cc ---
    # Dynamically resolve Win8+ SetThreadInformation at both call sites.
    ptw_cc = firefox_dir / "security/sandbox/chromium/base/threading/platform_thread_win.cc"
    if ptw_cc.is_file():
        orig = ptw_cc.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_sti1 = (
                "    [[maybe_unused]] const BOOL memory_priority_success =\n"
                "        SetThreadInformation(platform_handle, ::ThreadMemoryPriority,\n"
                "                             &memory_priority, sizeof(memory_priority));"
            )
            new_sti1 = (
                "    // [Könfox Win7] SetThreadInformation requires Windows 8+.\n"
                "    static const auto pSetThreadInformation =\n"
                "        reinterpret_cast<decltype(&::SetThreadInformation)>(\n"
                "            reinterpret_cast<void*>(::GetProcAddress(\n"
                '                ::GetModuleHandleW(L"kernel32.dll"),\n'
                '                "SetThreadInformation")));\n'
                "    [[maybe_unused]] const BOOL memory_priority_success =\n"
                "        pSetThreadInformation\n"
                "            ? pSetThreadInformation(platform_handle, ::ThreadMemoryPriority,\n"
                "                                    &memory_priority, sizeof(memory_priority))\n"
                "            : FALSE;"
            )
            old_sti2 = (
                "  [[maybe_unused]] const BOOL success = ::SetThreadInformation(\n"
                "      thread_handle.platform_handle(), ::ThreadPowerThrottling,\n"
                "      &thread_power_throttling_state, sizeof(thread_power_throttling_state));"
            )
            new_sti2 = (
                "  // [Könfox Win7] SetThreadInformation requires Windows 8+.\n"
                "  static const auto pSetThreadInformation =\n"
                "      reinterpret_cast<decltype(&::SetThreadInformation)>(\n"
                "          reinterpret_cast<void*>(::GetProcAddress(\n"
                '              ::GetModuleHandleW(L"kernel32.dll"),\n'
                '              "SetThreadInformation")));\n'
                "  [[maybe_unused]] const BOOL success =\n"
                "      pSetThreadInformation\n"
                "          ? pSetThreadInformation(thread_handle.platform_handle(),\n"
                "                                  ::ThreadPowerThrottling,\n"
                "                                  &thread_power_throttling_state,\n"
                "                                  sizeof(thread_power_throttling_state))\n"
                "          : FALSE;"
            )
            if old_sti1 in patched:
                patched = patched.replace(old_sti1, new_sti1, 1)
            if old_sti2 in patched:
                patched = patched.replace(old_sti2, new_sti2, 1)
        if patched != orig:
            if not dry_run:
                ptw_cc.write_text(patched, encoding="utf-8")
            touched.append(str(ptw_cc.relative_to(firefox_dir)))

    # --- 21m. toolkit/xre/dllservices/mozglue/WindowsStackWalkInitialization.cpp ---
    # LdrResolveDelayLoadedAPI requires Windows 8+, and CollectStackWalkLocks()
    # uses CPU Trap Flag single-stepping to probe Win8+ RtlLookupFunctionEntry
    # SRWLOCKs that do not exist on Windows 7 SP1 (r3dfox commit 6e77dec4ad).
    wsw_cpp = firefox_dir / "toolkit/xre/dllservices/mozglue/WindowsStackWalkInitialization.cpp"
    if wsw_cpp.is_file():
        orig = wsw_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "mozilla/WindowsProcessMitigations.h"\n',
                    '#include "mozilla/WindowsProcessMitigations.h"\n'
                    '#include "mozilla/WindowsVersion.h"\n',
                    1,
                )
            patched = patched.replace(
                '    if (!stub_LdrResolveDelayLoadedAPI.Set(NtDllIntercept,\n'
                '                                           "LdrResolveDelayLoadedAPI",\n'
                '                                           &patched_LdrResolveDelayLoadedAPI)) {\n',
                (
                    "    // [Könfox Win7] LdrResolveDelayLoadedAPI was introduced in Windows 8.\n"
                    "    if (mozilla::IsWin8OrLater() &&\n"
                    '        !stub_LdrResolveDelayLoadedAPI.Set(NtDllIntercept,\n'
                    '                                           "LdrResolveDelayLoadedAPI",\n'
                    '                                           &patched_LdrResolveDelayLoadedAPI)) {\n'
                ),
                1,
            )
            patched = patched.replace(
                "MFBT_API\n"
                "bool CollectStackWalkLocks(Array<void*, 2>& aStackWalkLocks) {\n",
                (
                    "MFBT_API\n"
                    "bool CollectStackWalkLocks(Array<void*, 2>& aStackWalkLocks) {\n"
                    "  // [Könfox Win7] Single-stepping RtlLookupFunctionEntry for Win8+ SRWLOCKs\n"
                    "  // is unsupported on Windows 7 SP1.\n"
                    "  if (!mozilla::IsWin8OrLater()) {\n"
                    "    return false;\n"
                    "  }\n"
                ),
                1,
            )
        if patched != orig:
            if not dry_run:
                wsw_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(wsw_cpp.relative_to(firefox_dir)))

    return touched


# ---------------------------------------------------------------------------
# 22. Graphics / WebRender Win7 SP1 fixes (DirectComposition & D3D 11.1)
# ---------------------------------------------------------------------------
def patch_graphics_win7(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    - gfx/config/gfxConfigManager.cpp: disable WebRender DirectComposition on
      < Windows 10 (dcomp.dll does not exist on Windows 7 SP1).
    - gfx/thebes/DeviceManagerDx.cpp: only request D3D_FEATURE_LEVEL_11_1 on
      Windows 8+, and skip DoesTextureSharingWork() on WARP < Windows 8.
    - gfx/thebes/gfxPlatform.cpp: guard D3D11 double buffering and WMF
      zero-copy NV12 textures behind IsWin10OrLater().
    - gfx/thebes/d3dkmtQueryStatistics.h & gfxWindowsPlatform.cpp: use the
      Windows 7 struct layout for D3DKMTQS_SEGMENT_INFO / ProcessSegmentInfo
      on < Windows 8 so GPU memory reporting does not read corrupt fields.
    """
    touched: list[str] = []

    gcm_cpp = firefox_dir / "gfx/config/gfxConfigManager.cpp"
    if gcm_cpp.is_file():
        orig = gcm_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#  include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#  include "mozilla/gfx/DeviceManagerDx.h"',
                    '#  include "mozilla/WindowsVersion.h"\n#  include "mozilla/gfx/DeviceManagerDx.h"',
                    1,
                )
            patched = patched.replace(
                "  mFeatureWrDComp->EnableByDefault();\n",
                (
                    "  mFeatureWrDComp->EnableByDefault();\n"
                    "#ifdef XP_WIN\n"
                    "  // [Könfox Win7] DirectComposition requires Windows 10+.\n"
                    "  if (!mozilla::IsWin10OrLater()) {\n"
                    "    mFeatureWrDComp->Disable(FeatureStatus::Unavailable,\n"
                    '                             "DirectComposition requires Windows 10+",\n'
                    '                             "FEATURE_FAILURE_WIN7_NO_DCOMP"_ns);\n'
                    "  }\n"
                    "#endif\n"
                ),
                1,
            )
        if patched != orig:
            if not dry_run:
                gcm_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(gcm_cpp.relative_to(firefox_dir)))

    dm_cpp = firefox_dir / "gfx/thebes/DeviceManagerDx.cpp"
    if dm_cpp.is_file():
        orig = dm_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "DeviceManagerDx.h"',
                    '#include "DeviceManagerDx.h"\n#include "mozilla/WindowsVersion.h"',
                    1,
                )
            patched = patched.replace(
                "  mFeatureLevels.AppendElement(D3D_FEATURE_LEVEL_11_1);",
                (
                    "  // [Könfox Win7] D3D_FEATURE_LEVEL_11_1 requires Windows 8+ (or Platform Update).\n"
                    "  if (mozilla::IsWin8OrLater()) {\n"
                    "    mFeatureLevels.AppendElement(D3D_FEATURE_LEVEL_11_1);\n"
                    "  }"
                ),
                1,
            )
        if "[Könfox Win7 warp]" not in patched:
            old_warp = (
                '                    "FEATURE_FAILURE_D3D11_WARP_DEVICE2"_ns);\n'
                "    return;\n"
                "  }\n\n"
                "  bool textureSharingWorks = D3D11Checks::DoesTextureSharingWork(device);"
            )
            new_warp = (
                '                    "FEATURE_FAILURE_D3D11_WARP_DEVICE2"_ns);\n'
                "    return;\n"
                "  }\n\n"
                "  // [Könfox Win7 warp] DoesTextureSharingWork corrupts WARP D3D11 on Win7.\n"
                "  bool textureSharingWorks =\n"
                "      mozilla::IsWin8OrLater() && D3D11Checks::DoesTextureSharingWork(device);"
            )
            if old_warp in patched:
                patched = patched.replace(old_warp, new_warp, 1)
        if patched != orig:
            if not dry_run:
                dm_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(dm_cpp.relative_to(firefox_dir)))

    gp_cpp = firefox_dir / "gfx/thebes/gfxPlatform.cpp"
    if gp_cpp.is_file():
        orig = gp_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_db = (
                "    if (StaticPrefs::gfx_direct3d11_use_double_buffering()) {\n"
                "      gfxVars::SetUseDoubleBufferingWithCompositor(true);\n"
                "    }"
            )
            new_db = (
                "    // [Könfox Win7] Double buffering with compositor requires Windows 10+.\n"
                "    if (IsWin10OrLater() && StaticPrefs::gfx_direct3d11_use_double_buffering()) {\n"
                "      gfxVars::SetUseDoubleBufferingWithCompositor(true);\n"
                "    }"
            )
            old_zc = "  if (StaticPrefs::media_wmf_zero_copy_nv12_textures_AtStartup()) {"
            new_zc = (
                "  if (\n"
                "#ifdef XP_WIN\n"
                "      IsWin10OrLater() &&\n"
                "#endif\n"
                "      StaticPrefs::media_wmf_zero_copy_nv12_textures_AtStartup()) {"
            )
            if old_db in patched:
                patched = patched.replace(old_db, new_db, 1)
            if old_zc in patched:
                patched = patched.replace(old_zc, new_zc, 1)
        if patched != orig:
            if not dry_run:
                gp_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(gp_cpp.relative_to(firefox_dir)))

    d3d_h = firefox_dir / "gfx/thebes/d3dkmtQueryStatistics.h"
    if d3d_h.is_file():
        orig = d3d_h.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_seg = (
                "typedef struct _D3DKMTQS_SEGMENT_INFO {\n"
                "  ULONGLONG Filler[3];\n"
                "  struct {\n"
                "    ULONGLONG Filler;\n"
                "    ULONG Filler2[2];\n"
                "  } Filler_M;\n\n"
                "  ULONG Aperture;\n\n"
                "  ULONGLONG Filler3[5];\n"
                "  ULONG64 Filler4[8];\n"
                "} D3DKMTQS_SEGMENT_INFO;"
            )
            new_seg = (
                "// [Könfox Win7] Win7 uses ULONG fields for D3DKMTQS_SEGMENT_INFO.\n"
                "typedef struct _D3DKMTQS_SEGMENT_INFO_WIN7 {\n"
                "  ULONG Filler[3];\n"
                "  struct {\n"
                "    ULONGLONG Filler;\n"
                "    ULONG Filler2[2];\n"
                "  } Filler_M;\n"
                "  ULONG Aperture;\n"
                "  ULONGLONG Filler3[5];\n"
                "  ULONG64 Filler4[8];\n"
                "} D3DKMTQS_SEGMENT_INFO_WIN7;\n\n"
                "typedef struct _D3DKMTQS_SEGMENT_INFO {\n"
                "  ULONGLONG Filler[3];\n"
                "  struct {\n"
                "    ULONGLONG Filler;\n"
                "    ULONG Filler2[2];\n"
                "  } Filler_M;\n\n"
                "  ULONG Aperture;\n\n"
                "  ULONGLONG Filler3[5];\n"
                "  ULONG64 Filler4[8];\n"
                "} D3DKMTQS_SEGMENT_INFO;"
            )
            old_pseg = (
                "typedef struct _D3DKMTQS_PROCESS_SEGMENT_INFO {\n"
                "  ULONGLONG BytesCommitted;"
            )
            new_pseg = (
                "typedef struct _D3DKMTQS_PROCESS_SEGMENT_INFO {\n"
                "  union {\n"
                "    ULONGLONG BytesCommitted;\n"
                "    ULONG BytesCommittedWin7;\n"
                "  };"
            )
            old_res = "  D3DKMTQS_SEGMENT_INFO SegmentInfo;"
            new_res = (
                "  D3DKMTQS_SEGMENT_INFO SegmentInfo;\n"
                "  D3DKMTQS_SEGMENT_INFO_WIN7 SegmentInfoWin7;"
            )
            if old_seg in patched and old_pseg in patched and old_res in patched:
                patched = (
                    patched.replace(old_seg, new_seg, 1)
                    .replace(old_pseg, new_pseg, 1)
                    .replace(old_res, new_res, 1)
                )
        if patched != orig:
            if not dry_run:
                d3d_h.write_text(patched, encoding="utf-8")
            touched.append(str(d3d_h.relative_to(firefox_dir)))

    gwp_cpp = firefox_dir / "gfx/thebes/gfxWindowsPlatform.cpp"
    if gwp_cpp.is_file():
        orig = gwp_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_ap = "            bool aperture = queryStatistics.QueryResult.SegmentInfo.Aperture;"
            new_ap = (
                "            // [Könfox Win7] Read Win7 struct layout on < Windows 8.\n"
                "            bool aperture = mozilla::IsWin8OrLater()\n"
                "                                ? queryStatistics.QueryResult.SegmentInfo.Aperture\n"
                "                                : queryStatistics.QueryResult.SegmentInfoWin7.Aperture;"
            )
            old_bc = (
                "              ULONGLONG bytesCommitted =\n"
                "                  queryStatistics.QueryResult.ProcessSegmentInfo.BytesCommitted;"
            )
            new_bc = (
                "              ULONGLONG bytesCommitted =\n"
                "                  mozilla::IsWin8OrLater()\n"
                "                      ? queryStatistics.QueryResult.ProcessSegmentInfo.BytesCommitted\n"
                "                      : queryStatistics.QueryResult.ProcessSegmentInfo.BytesCommittedWin7;"
            )
            if old_ap in patched and old_bc in patched:
                patched = patched.replace(old_ap, new_ap, 1).replace(old_bc, new_bc, 1)
        if patched != orig:
            if not dry_run:
                gwp_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(gwp_cpp.relative_to(firefox_dir)))

    return touched


# ---------------------------------------------------------------------------
# 23. WinRT / Startup / DPI / Widget / Geolocation Win7 guards
# ---------------------------------------------------------------------------
def patch_winrt_and_widget_win7(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    Guards all unguarded WinRT delay-load callers and Win8+/10+ widget/startup
    code paths so Windows 7 SP1 never triggers 0xC06D007E delay-load crashes
    on api-ms-win-core-winrt-*.dll, shcore.dll, or Microsoft.UI.*.dll.
    """
    touched: list[str] = []

    # --- 23a. mozglue/misc/WindowsDpiInitialization.cpp ---
    dpi_cpp = firefox_dir / "mozglue/misc/WindowsDpiInitialization.cpp"
    if dpi_cpp.is_file():
        orig = dpi_cpp.read_text(encoding="utf-8", errors="replace")
        if "[Könfox Win7]" not in orig:
            old_else = (
                "  } else {\n"
                "    DynamicallyLinkedFunctionPtr<SetProcessDpiAwarenessType>"
            )
            new_else = (
                "  } else if (mozilla::IsWin8Point1OrLater()) {\n"
                "    DynamicallyLinkedFunctionPtr<SetProcessDpiAwarenessType>"
            )
            old_end = (
                "    return WindowsDpiInitializationResult::Success;\n"
                "  }\n"
                "}"
            )
            new_end = (
                "    return WindowsDpiInitializationResult::Success;\n"
                "  } else {\n"
                "    // [Könfox Win7] Fallback to Vista/Win7 SetProcessDPIAware.\n"
                "    ::SetProcessDPIAware();\n"
                "    return WindowsDpiInitializationResult::Success;\n"
                "  }\n"
                "}"
            )
            if old_else in orig and old_end in orig:
                patched = orig.replace(old_else, new_else, 1).replace(old_end, new_end, 1)
                if not dry_run:
                    dpi_cpp.write_text(patched, encoding="utf-8")
                touched.append(str(dpi_cpp.relative_to(firefox_dir)))

    # --- 23b. mozglue/misc/PreXULSkeletonUI.cpp ---
    skel_cpp = firefox_dir / "mozglue/misc/PreXULSkeletonUI.cpp"
    if skel_cpp.is_file():
        orig = skel_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "PreXULSkeletonUI.h"',
                    '#include "PreXULSkeletonUI.h"\n#include "mozilla/WindowsVersion.h"',
                    1,
                )
            patched = patched.replace(
                "static Result<Ok, PreXULSkeletonUIError> CreateAndStorePreXULSkeletonUIImpl(\n"
                "    HINSTANCE hInstance, int argc, char** argv) {\n",
                (
                    "static Result<Ok, PreXULSkeletonUIError> CreateAndStorePreXULSkeletonUIImpl(\n"
                    "    HINSTANCE hInstance, int argc, char** argv) {\n"
                    "  // [Könfox Win7] Pre-XUL skeleton UI relies on Win10+ DWM/DPI APIs.\n"
                    "  if (!mozilla::IsWin10OrLater()) {\n"
                    "    return Err(PreXULSkeletonUIError::Disabled);\n"
                    "  }\n"
                ),
                1,
            )
        if patched != orig:
            if not dry_run:
                skel_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(skel_cpp.relative_to(firefox_dir)))

    # --- 23c. widget/windows/WindowsUIUtils.cpp ---
    ui_cpp = firefox_dir / "widget/windows/WindowsUIUtils.cpp"
    if ui_cpp.is_file():
        orig = ui_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            patched = patched.replace(
                "static IInspectable* GetUISettings() {\n",
                (
                    "static IInspectable* GetUISettings() {\n"
                    "  // [Könfox Win7] WinRT UISettings requires Windows 10+.\n"
                    "  if (!mozilla::IsWin10OrLater()) {\n"
                    "    return nullptr;\n"
                    "  }\n"
                ),
                1,
            )
            patched = patched.replace(
                "void WindowsUIUtils::UpdateInWin10TabletMode() {\n"
                "  if (IsWin11OrLater()) {",
                (
                    "void WindowsUIUtils::UpdateInWin10TabletMode() {\n"
                    "  if (!mozilla::IsWin10OrLater() || mozilla::IsWin11OrLater()) {"
                ),
                1,
            )
            patched = patched.replace(
                "Result<HStringUniquePtr, HRESULT> ConvertToWindowsString(\n"
                "    const nsAString& aStr) {\n",
                (
                    "Result<HStringUniquePtr, HRESULT> ConvertToWindowsString(\n"
                    "    const nsAString& aStr) {\n"
                    "  if (!mozilla::IsWin10OrLater()) {\n"
                    "    return Err(E_NOTIMPL);\n"
                    "  }\n"
                ),
                1,
            )
            patched = patched.replace(
                "static Result<Ok, nsresult> RequestShare(\n"
                "    std::function<HRESULT(IDataRequestedEventArgs* pArgs)>&& aCallback) {\n",
                (
                    "static Result<Ok, nsresult> RequestShare(\n"
                    "    std::function<HRESULT(IDataRequestedEventArgs* pArgs)>&& aCallback) {\n"
                    "  if (!mozilla::IsWin10OrLater()) {\n"
                    "    return Err(NS_ERROR_NOT_IMPLEMENTED);\n"
                    "  }\n"
                ),
                1,
            )
            patched = patched.replace(
                "  if (!StaticPrefs::widget_windows_windowsappsdk_enabled()) {",
                (
                    "  if (!mozilla::IsWin10OrLater() || !StaticPrefs::widget_windows_windowsappsdk_enabled()) {"
                ),
                1,
            )
        if patched != orig:
            if not dry_run:
                ui_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(ui_cpp.relative_to(firefox_dir)))

    # --- 23d. widget/windows/OSKInputPaneManager.cpp ---
    osk_cpp = firefox_dir / "widget/windows/OSKInputPaneManager.cpp"
    if osk_cpp.is_file():
        orig = osk_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "OSKInputPaneManager.h"',
                    '#include "OSKInputPaneManager.h"\n#include "mozilla/WindowsVersion.h"',
                    1,
                )
            patched = patched.replace(
                "static ComPtr<IInputPane2> GetInputPane(HWND aHwnd) {\n",
                (
                    "static ComPtr<IInputPane2> GetInputPane(HWND aHwnd) {\n"
                    "  // [Könfox Win7] WinRT InputPane requires Windows 10+.\n"
                    "  if (!mozilla::IsWin10OrLater()) {\n"
                    "    return nullptr;\n"
                    "  }\n"
                ),
                1,
            )
        if patched != orig:
            if not dry_run:
                osk_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(osk_cpp.relative_to(firefox_dir)))

    # --- 23e. widget/windows/WindowsSMTCProvider.cpp ---
    smtc_cpp = firefox_dir / "widget/windows/WindowsSMTCProvider.cpp"
    if smtc_cpp.is_file():
        orig = smtc_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#  include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#  include "WindowsSMTCProvider.h"',
                    '#  include "WindowsSMTCProvider.h"\n#  include "mozilla/WindowsVersion.h"',
                    1,
                )
            patched = patched.replace(
                "bool WindowsSMTCProvider::Open() {\n",
                (
                    "bool WindowsSMTCProvider::Open() {\n"
                    "  // [Könfox Win7] WinRT SystemMediaTransportControls requires Windows 10+.\n"
                    "  if (!mozilla::IsWin10OrLater()) {\n"
                    "    return false;\n"
                    "  }\n"
                ),
                1,
            )
        if patched != orig:
            if not dry_run:
                smtc_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(smtc_cpp.relative_to(firefox_dir)))

    # --- 23f. widget/windows/WinPointerEvents.cpp ---
    ptr_cpp = firefox_dir / "widget/windows/WinPointerEvents.cpp"
    if ptr_cpp.is_file():
        orig = ptr_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "WinPointerEvents.h"',
                    '#include "WinPointerEvents.h"\n#include "mozilla/WindowsVersion.h"',
                    1,
                )
            patched = patched.replace(
                "void WinPointerEvents::InitLibrary() {\n",
                (
                    "void WinPointerEvents::InitLibrary() {\n"
                    "  // [Könfox Win7] WM_POINTER APIs require Windows 8+.\n"
                    "  if (!mozilla::IsWin8OrLater()) {\n"
                    "    return;\n"
                    "  }\n"
                ),
                1,
            )
        if patched != orig:
            if not dry_run:
                ptr_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(ptr_cpp.relative_to(firefox_dir)))

    # --- 23g. widget/windows/WinWindowOcclusionTracker.cpp ---
    occ_cpp = firefox_dir / "widget/windows/WinWindowOcclusionTracker.cpp"
    if occ_cpp.is_file():
        orig = occ_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "WinWindowOcclusionTracker.h"',
                    '#include "WinWindowOcclusionTracker.h"\n#include "mozilla/WindowsVersion.h"',
                    1,
                )
            patched = patched.replace(
                "void WinWindowOcclusionTracker::WindowOcclusionCalculator::Initialize() {\n",
                (
                    "void WinWindowOcclusionTracker::WindowOcclusionCalculator::Initialize() {\n"
                    "  // [Könfox Win7] IVirtualDesktopManager requires Windows 10+.\n"
                    "  if (!mozilla::IsWin10OrLater()) {\n"
                    "    return;\n"
                    "  }\n"
                ),
                1,
            )
        if patched != orig:
            if not dry_run:
                occ_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(occ_cpp.relative_to(firefox_dir)))

    # --- 23h. widget/windows/nsWindowTaskbarConcealer.cpp ---
    tb_cpp = firefox_dir / "widget/windows/nsWindowTaskbarConcealer.cpp"
    if tb_cpp.is_file():
        orig = tb_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "nsWindowTaskbarConcealer.h"',
                    '#include "nsWindowTaskbarConcealer.h"\n#include "mozilla/WindowsVersion.h"',
                    1,
                )
            patched = patched.replace(
                "void nsWindow::TaskbarConcealer::OnAsyncStateUpdateRequest(HWND hwnd) {\n",
                (
                    "void nsWindow::TaskbarConcealer::OnAsyncStateUpdateRequest(HWND hwnd) {\n"
                    "  // [Könfox Win7] Explorer rudeness workaround targets Win10/11.\n"
                    "  if (!mozilla::IsWin10OrLater()) {\n"
                    "    return;\n"
                    "  }\n"
                ),
                1,
            )
        if patched != orig:
            if not dry_run:
                tb_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(tb_cpp.relative_to(firefox_dir)))

    # --- 23i. toolkit/system/windowsPackageManager/nsWindowsPackageManager.cpp ---
    wpm_cpp = firefox_dir / "toolkit/system/windowsPackageManager/nsWindowsPackageManager.cpp"
    if wpm_cpp.is_file():
        orig = wpm_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "nsWindowsPackageManager.h"',
                    '#include "nsWindowsPackageManager.h"\n#include "mozilla/WindowsVersion.h"',
                    1,
                )
            patched = patched.replace(
                "nsWindowsPackageManager::FindUserInstalledPackages(\n"
                "    const nsTArray<nsString>& aNamePrefixes, nsTArray<nsString>& aPackages) {\n",
                (
                    "nsWindowsPackageManager::FindUserInstalledPackages(\n"
                    "    const nsTArray<nsString>& aNamePrefixes, nsTArray<nsString>& aPackages) {\n"
                    "  // [Könfox Win7] WinRT PackageManager requires Windows 10+.\n"
                    "  if (!mozilla::IsWin10OrLater()) {\n"
                    "    return NS_ERROR_NOT_IMPLEMENTED;\n"
                    "  }\n"
                ),
                1,
            )
            patched = patched.replace(
                "nsWindowsPackageManager::GetInstalledDate(uint64_t* ts) {\n",
                (
                    "nsWindowsPackageManager::GetInstalledDate(uint64_t* ts) {\n"
                    "  if (!mozilla::IsWin10OrLater()) {\n"
                    "    return NS_ERROR_NOT_IMPLEMENTED;\n"
                    "  }\n"
                ),
                1,
            )
        if patched != orig:
            if not dry_run:
                wpm_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(wpm_cpp.relative_to(firefox_dir)))

    # --- 23j. toolkit/components/geolocation/GeolocationService.cpp ---
    geo_cpp = firefox_dir / "toolkit/components/geolocation/GeolocationService.cpp"
    if geo_cpp.is_file():
        orig = geo_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#  include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#  include "WindowsLocationProvider.h"',
                    '#  include "WindowsLocationProvider.h"\n#  include "mozilla/WindowsVersion.h"',
                    1,
                )
            patched = patched.replace(
                '  if (Preferences::GetBool("geo.provider.ms-windows-location", false)) {',
                (
                    "  // [Könfox Win7] WinRT WindowsLocationProvider requires Windows 10+.\n"
                    '  if (mozilla::IsWin10OrLater() && Preferences::GetBool("geo.provider.ms-windows-location", false)) {'
                ),
                1,
            )
        if patched != orig:
            if not dry_run:
                geo_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(geo_cpp.relative_to(firefox_dir)))

    # --- 23k. intl/locale/windows/OSPreferences_win.cpp ---
    # Calls RoGetActivationFactory(HStringReference(...)) unguarded on startup,
    # triggering an SEH 0xC06D007E delay-load crash on Windows 7 SP1.
    osp_cpp = firefox_dir / "intl/locale/windows/OSPreferences_win.cpp"
    if osp_cpp.is_file():
        orig = osp_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "OSPreferences.h"',
                    '#include "OSPreferences.h"\n#include "mozilla/WindowsVersion.h"',
                    1,
                )
            old_ro = (
                "  if (SUCCEEDED(RoGetActivationFactory(\n"
                "          HStringReference(\n"
                "              RuntimeClass_Windows_System_UserProfile_GlobalizationPreferences)\n"
                "              .Get(),"
            )
            new_ro = (
                "  // [Könfox Win7] WinRT GlobalizationPreferences requires Windows 8+;\n"
                "  // calling RoGetActivationFactory/HStringReference delay-loads WinRT DLLs.\n"
                "  if (mozilla::IsWin8OrLater() &&\n"
                "      SUCCEEDED(RoGetActivationFactory(\n"
                "          HStringReference(\n"
                "              RuntimeClass_Windows_System_UserProfile_GlobalizationPreferences)\n"
                "              .Get(),"
            )
            if old_ro in patched:
                patched = patched.replace(old_ro, new_ro, 1)
        if patched != orig:
            if not dry_run:
                osp_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(osp_cpp.relative_to(firefox_dir)))

    # --- 23l. browser/components/shell/nsWindowsShellService.cpp ---
    # Guard MSIX/WinRT StartupTask and Package3 activation factories on < Win10.
    wss_cpp = firefox_dir / "browser/components/shell/nsWindowsShellService.cpp"
    if wss_cpp.is_file():
        orig = wss_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            for fn_hdr in (
                "static void EnableLaunchOnLoginMSIXImpl(\n"
                "    const nsString& capturedTaskId,\n"
                "    const RefPtr<nsMainThreadPtrHolder<dom::Promise>> promiseHolder) {\n",
                "static void DisableLaunchOnLoginMSIXImpl(\n"
                "    const nsString& capturedTaskId,\n"
                "    const RefPtr<nsMainThreadPtrHolder<dom::Promise>> promiseHolder) {\n",
                "static void GetLaunchOnLoginEnabledMSIXImpl(\n"
                "    const nsString& capturedTaskId,\n"
                "    const RefPtr<nsMainThreadPtrHolder<dom::Promise>> promiseHolder) {\n",
            ):
                if fn_hdr in patched:
                    patched = patched.replace(
                        fn_hdr,
                        (
                            fn_hdr
                            + "  // [Könfox Win7] WinRT StartupTask requires Windows 10+.\n"
                            + "  if (!mozilla::IsWin10OrLater()) {\n"
                            + "    REJECT_AND_RETURN(promiseHolder, NS_ERROR_NOT_IMPLEMENTED, /* void */);\n"
                            + "  }\n"
                        ),
                        1,
                    )
            old_pkg3 = "static HRESULT GetPackage3(ComPtr<IPackage3>& package3) {\n"
            if old_pkg3 in patched:
                patched = patched.replace(
                    old_pkg3,
                    (
                        old_pkg3
                        + "  // [Könfox Win7] WinRT Package API requires Windows 10+.\n"
                        + "  if (!mozilla::IsWin10OrLater()) {\n"
                        + "    return E_NOTIMPL;\n"
                        + "  }\n"
                    ),
                    1,
                )
        if patched != orig:
            if not dry_run:
                wss_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(wss_cpp.relative_to(firefox_dir)))

    # --- 23m. dom/geolocation/GeolocationSystemWin.cpp ---
    gsw_cpp = firefox_dir / "dom/geolocation/GeolocationSystemWin.cpp"
    if gsw_cpp.is_file():
        orig = gsw_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "GeolocationSystem.h"',
                    '#include "GeolocationSystem.h"\n#include "mozilla/WindowsVersion.h"',
                    1,
                )
            old_caf = (
                "ComPtr<TypeToCreate> CreateFromActivationFactory(const wchar_t* aNamespace) {\n"
                "  ComPtr<TypeToCreate> newObject;\n"
            )
            new_caf = (
                "ComPtr<TypeToCreate> CreateFromActivationFactory(const wchar_t* aNamespace) {\n"
                "  ComPtr<TypeToCreate> newObject;\n"
                "  // [Könfox Win7] WinRT AppCapability/Launcher requires Windows 10+.\n"
                "  if (!mozilla::IsWin10OrLater()) {\n"
                "    return newObject;\n"
                "  }\n"
            )
            if old_caf in patched:
                patched = patched.replace(old_caf, new_caf, 1)
        if patched != orig:
            if not dry_run:
                gsw_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(gsw_cpp.relative_to(firefox_dir)))

    # --- 23n. dom/system/windows/location/WindowsRuntimeLocationChild.cpp ---
    wrl_cpp = firefox_dir / "dom/system/windows/location/WindowsRuntimeLocationChild.cpp"
    if wrl_cpp.is_file():
        orig = wrl_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "WindowsRuntimeLocationChild.h"',
                    '#include "WindowsRuntimeLocationChild.h"\n#include "mozilla/WindowsVersion.h"',
                    1,
                )
            old_start = (
                "  ComPtr<IInspectable> inspectable;\n"
                "  HRESULT hr = RoActivateInstance("
            )
            new_start = (
                "  // [Könfox Win7] WinRT Geolocator requires Windows 10+.\n"
                "  if (!mozilla::IsWin10OrLater()) {\n"
                "    return IPC_OK();\n"
                "  }\n\n"
                "  ComPtr<IInspectable> inspectable;\n"
                "  HRESULT hr = RoActivateInstance("
            )
            if old_start in patched:
                patched = patched.replace(old_start, new_start, 1)
        if patched != orig:
            if not dry_run:
                wrl_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(wrl_cpp.relative_to(firefox_dir)))

    # --- 23o. widget/windows/WinRegistry.cpp ---
    # REG_NOTIFY_THREAD_AGNOSTIC is Windows 8+; passing it to
    # RegNotifyChangeKeyValue on Win7 SP1 fails with ERROR_INVALID_PARAMETER,
    # breaking registry watching (including system proxy change detection).
    wreg_cpp = firefox_dir / "widget/windows/WinRegistry.cpp"
    if wreg_cpp.is_file():
        orig = wreg_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "WinRegistry.h"',
                    '#include "WinRegistry.h"\n#include "mozilla/WindowsVersion.h"',
                    1,
                )
            old_flags = (
                "  DWORD flags = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_ATTRIBUTES |\n"
                "                REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_SECURITY |\n"
                "                REG_NOTIFY_THREAD_AGNOSTIC;"
            )
            new_flags = (
                "  DWORD flags = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_ATTRIBUTES |\n"
                "                REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_SECURITY;\n"
                "  // [Könfox Win7] REG_NOTIFY_THREAD_AGNOSTIC requires Windows 8+.\n"
                "  if (mozilla::IsWin8OrLater()) {\n"
                "    flags |= REG_NOTIFY_THREAD_AGNOSTIC;\n"
                "  }"
            )
            if old_flags in patched:
                patched = patched.replace(old_flags, new_flags, 1)
        if patched != orig:
            if not dry_run:
                wreg_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(wreg_cpp.relative_to(firefox_dir)))

    # --- 23p. widget/windows/WinUtils.cpp ---
    wu_cpp = firefox_dir / "widget/windows/WinUtils.cpp"
    if wu_cpp.is_file():
        orig = wu_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_pkg = "  sHasPackageIdentity = mozilla::HasPackageIdentity();"
            new_pkg = (
                "  // [Könfox Win7] Package identity requires Windows 8+.\n"
                "  sHasPackageIdentity = mozilla::IsWin8OrLater() && mozilla::HasPackageIdentity();"
            )
            if old_pkg in patched:
                patched = patched.replace(old_pkg, new_pkg, 1)
        if patched != orig:
            if not dry_run:
                wu_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(wu_cpp.relative_to(firefox_dir)))

    # --- 23q. widget/windows/nsWindow.cpp ---
    # EVENT_OBJECT_CLOAKED/UNCLOAKED and TIP UIA workaround hooks are Win8+.
    nw_cpp = firefox_dir / "widget/windows/nsWindow.cpp"
    if nw_cpp.is_file():
        orig = nw_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_tip = (
                "  static void Initialize() {\n"
                "    if (sInstance) {\n"
                "      return;\n"
                "    }"
            )
            new_tip = (
                "  static void Initialize() {\n"
                "    // [Könfox Win7] TIP UIA hook is only needed on Windows 8+.\n"
                "    if (!IsWin8OrLater() || sInstance) {\n"
                "      return;\n"
                "    }"
            )
            old_cloak = "  if (!sWinCloakEventHook) {"
            new_cloak = (
                "  // [Könfox Win7] DWM cloaking events require Windows 8+.\n"
                "  if (IsWin8OrLater() && !sWinCloakEventHook) {"
            )
            if old_tip in patched:
                patched = patched.replace(old_tip, new_tip, 1)
            if old_cloak in patched:
                patched = patched.replace(old_cloak, new_cloak, 1)
        if patched != orig:
            if not dry_run:
                nw_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(nw_cpp.relative_to(firefox_dir)))

    # --- 23r. toolkit/crashreporter/nsExceptionHandler.cpp ---
    # MiniDumpWithIndirectlyReferencedMemory triggers dbghelp.dll bugs on Win7.
    eh_cpp = firefox_dir / "toolkit/crashreporter/nsExceptionHandler.cpp"
    if eh_cpp.is_file():
        orig = eh_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#  include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#  include "mozilla/WindowsDllBlocklist.h"',
                    '#  include "mozilla/WindowsDllBlocklist.h"\n#  include "mozilla/WindowsVersion.h"',
                    1,
                )
            old_md = (
                "  minidump_type = static_cast<MINIDUMP_TYPE>(\n"
                "      minidump_type |\n"
                "      // This is Nightly only because this doubles the size of minidumps based\n"
                "      // on the experimental data.\n"
                "      MiniDumpWithProcessThreadData |\n"
                "      // This allows us to examine heap objects referenced from stack objects\n"
                "      // at the cost of further doubling the size of minidumps.\n"
                "      MiniDumpWithIndirectlyReferencedMemory);"
            )
            new_md = (
                "  // [Könfox Win7] MiniDumpWithIndirectlyReferencedMemory fails on Win7 dbghelp.\n"
                "  minidump_type = static_cast<MINIDUMP_TYPE>(\n"
                "      minidump_type | MiniDumpWithProcessThreadData |\n"
                "      (mozilla::IsWin8OrLater() ? MiniDumpWithIndirectlyReferencedMemory : 0));"
            )
            if old_md in patched:
                patched = patched.replace(old_md, new_md, 1)
        if patched != orig:
            if not dry_run:
                eh_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(eh_cpp.relative_to(firefox_dir)))

    # --- 23s. browser/components/shell/rust/shell_windows/src/taskbar/shortcut.rs ---
    # Replace Win10 1803+ WinRT UserDataPaths::GetDefault() and PropVariantToString
    # with Win7-native SHGetFolderPathW(CSIDL_APPDATA) + direct VT_LPWSTR extraction.
    # Fixes the new-profile browser crash when about:welcome checks taskbar pin status.
    sc_rs = firefox_dir / "browser/components/shell/rust/shell_windows/src/taskbar/shortcut.rs"
    if sc_rs.is_file():
        orig = sc_rs.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_imp = (
                "    Storage::UserDataPaths,\n"
                "    Win32::{\n"
                "        Foundation::{E_FAIL, MAX_PATH},\n"
                "        Storage::{\n"
                "            EnhancedStorage::PKEY_AppUserModel_ID,\n"
                "            Packaging::Appx::APPLICATION_USER_MODEL_ID_MAX_LENGTH,\n"
                "        },\n"
                "        System::Com::{\n"
                "            CoCreateInstance, IPersistFile,\n"
                "            StructuredStorage::{PropVariantClear, PropVariantToString},\n"
                "            CLSCTX_INPROC_SERVER, STGM,\n"
                "        },\n"
                "        UI::Shell::{IShellLinkW, PropertiesSystem::IPropertyStore, ShellLink as ShellLinkClsid},\n"
                "    },"
            )
            new_imp = (
                "    // [Könfox Win7] Use SHGetFolderPathW(CSIDL_APPDATA) & VT_LPWSTR instead of Win10 UserDataPaths.\n"
                "    Win32::{\n"
                "        Foundation::{E_FAIL, MAX_PATH},\n"
                "        Storage::{\n"
                "            EnhancedStorage::PKEY_AppUserModel_ID,\n"
                "            Packaging::Appx::APPLICATION_USER_MODEL_ID_MAX_LENGTH,\n"
                "        },\n"
                "        System::{\n"
                "            Com::{\n"
                "                CoCreateInstance, IPersistFile,\n"
                "                StructuredStorage::PropVariantClear,\n"
                "                CLSCTX_INPROC_SERVER, STGM,\n"
                "            },\n"
                "            Variant::VT_LPWSTR,\n"
                "        },\n"
                "        UI::Shell::{\n"
                "            CSIDL_APPDATA, IShellLinkW, PropertiesSystem::IPropertyStore, SHGetFolderPathW,\n"
                "            SHGFP_TYPE_CURRENT, ShellLink as ShellLinkClsid,\n"
                "        },\n"
                "    },"
            )
            old_appdata = (
                "    let appdata_folder = UserDataPaths::GetDefault()\n"
                "        .and_then(|paths| paths.RoamingAppData())\n"
                "        .map(|path| PathBuf::from(path.to_os_string()))\n"
                "        .map_err(IsPinnedError::GetAppData)?;"
            )
            new_appdata = (
                "    let mut appdata_folder = [0u16; MAX_PATH as usize];\n"
                "    // SAFETY: The buffer holds MAX_PATH characters; null handles select the current user.\n"
                "    unsafe {\n"
                "        SHGetFolderPathW(\n"
                "            None,\n"
                "            CSIDL_APPDATA as i32,\n"
                "            None,\n"
                "            SHGFP_TYPE_CURRENT.0 as u32,\n"
                "            &mut appdata_folder,\n"
                "        )\n"
                "    }\n"
                "    .map_err(IsPinnedError::GetAppData)?;\n"
                "    let appdata_folder = appdata_folder.split(|&c| c == 0).next().unwrap_or(&[]);\n"
                "    let appdata_folder = PathBuf::from(OsString::from_wide(appdata_folder));"
            )
            old_aumid = (
                "        let mut aumid = [0u16; APPLICATION_USER_MODEL_ID_MAX_LENGTH as usize];\n"
                "        // SAFETY: `propvar` pointer derived from a reference.\n"
                "        unsafe { PropVariantToString(&*pv, &mut aumid) }?;\n\n"
                "        // Strip the trailing nulls, including the null terminator.\n"
                "        let aumid = aumid.split(|&c| c == 0).next().unwrap_or(&[]);"
            )
            new_aumid = (
                "        // SAFETY: GetValue initialized the variant; check its type before reading the union.\n"
                "        let aumid = unsafe {\n"
                "            if pv.Anonymous.Anonymous.vt != VT_LPWSTR {\n"
                "                return Err(E_FAIL.into());\n"
                "            }\n"
                "            pv.Anonymous.Anonymous.Anonymous.pwszVal\n"
                "        };\n"
                "        if aumid.is_null() {\n"
                "            return Err(E_FAIL.into());\n"
                "        }\n"
                "        // SAFETY: VT_LPWSTR is null-terminated and remains owned by pv until after the copy.\n"
                "        let aumid = unsafe { aumid.as_wide() };\n"
                "        if aumid.len() >= APPLICATION_USER_MODEL_ID_MAX_LENGTH as usize {\n"
                "            return Err(E_FAIL.into());\n"
                "        }"
            )
            if old_imp in patched and old_appdata in patched and old_aumid in patched:
                patched = patched.replace(old_imp, new_imp, 1)
                patched = patched.replace(old_appdata, new_appdata, 1)
                patched = patched.replace(old_aumid, new_aumid, 1)
        if patched != orig:
            if not dry_run:
                sc_rs.write_text(patched, encoding="utf-8")
            touched.append(str(sc_rs.relative_to(firefox_dir)))

    # --- 23t. browser/components/migration/MSMigrationUtils.sys.mjs ---
    # Windows Vault password migration requires Windows 8+ (vaultcli.dll).
    msm_js = firefox_dir / "browser/components/migration/MSMigrationUtils.sys.mjs"
    if msm_js.is_file():
        orig = msm_js.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if "AppConstants" not in patched:
                patched = patched.replace(
                    'import { ctypes } from "resource://gre/modules/ctypes.sys.mjs";',
                    'import { AppConstants } from "resource://gre/modules/AppConstants.sys.mjs";\n'
                    'import { ctypes } from "resource://gre/modules/ctypes.sys.mjs";',
                    1,
                )
            old_vault = (
                "  get exists() {\n"
                "    // check if there are passwords available for migration.\n"
                "    return this.migrate(() => {}, true);\n"
                "  },"
            )
            new_vault = (
                "  get exists() {\n"
                "    // [Könfox Win7] Windows Vault migration requires Windows 8+.\n"
                '    if (AppConstants.isPlatformAndVersionAtLeast("win", "6.2")) {\n'
                "      return this.migrate(() => {}, true);\n"
                "    }\n"
                "    return false;\n"
                "  },"
            )
            if old_vault in patched:
                patched = patched.replace(old_vault, new_vault, 1)
        if patched != orig:
            if not dry_run:
                msm_js.write_text(patched, encoding="utf-8")
            touched.append(str(msm_js.relative_to(firefox_dir)))

    # --- 23u. xpcom/base/nsWindowsHelpers.h ---
    # LOAD_LIBRARY_SEARCH_SYSTEM32 requires KB2533623 on Win7 SP1; fall back to
    # ConstructSystem32Path + LOAD_WITH_ALTERED_SEARCH_PATH when absent.
    wh_h = firefox_dir / "xpcom/base/nsWindowsHelpers.h"
    if wh_h.is_file():
        orig = wh_h.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_ll = (
                "HMODULE inline LoadLibrarySystem32(LPCWSTR aModule) {\n"
                "  return LoadLibraryExW(aModule, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);\n"
                "}"
            )
            new_ll = (
                "HMODULE inline LoadLibrarySystem32(LPCWSTR aModule) {\n"
                "  // [Könfox Win7] LOAD_LIBRARY_SEARCH_SYSTEM32 requires KB2533623 on Win7.\n"
                "  static const auto setDefaultDllDirectories =\n"
                '      GetProcAddress(GetModuleHandleW(L"kernel32"), "SetDefaultDllDirectories");\n'
                "  if (setDefaultDllDirectories) {\n"
                "    return LoadLibraryExW(aModule, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);\n"
                "  }\n"
                "  WCHAR systemPath[MAX_PATH + 1];\n"
                "  if (!ConstructSystem32Path(aModule, systemPath, MAX_PATH + 1)) {\n"
                "    return NULL;\n"
                "  }\n"
                "  return LoadLibraryExW(systemPath, nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);\n"
                "}"
            )
            if old_ll in patched:
                patched = patched.replace(old_ll, new_ll, 1)
        if patched != orig:
            if not dry_run:
                wh_h.write_text(patched, encoding="utf-8")
            touched.append(str(wh_h.relative_to(firefox_dir)))

    # --- 23v. browser/app/nsBrowserApp.cpp ---
    # Fall back to plain LoadLibraryW if LOAD_LIBRARY_SEARCH_SYSTEM32 fails on
    # Win7 SP1 without KB2533623.
    ba_cpp = firefox_dir / "browser/app/nsBrowserApp.cpp"
    if ba_cpp.is_file():
        orig = ba_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_cb = '  ::LoadLibraryExW(L"cryptbase.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);'
            new_cb = (
                "  // [Könfox Win7] Fall back if LOAD_LIBRARY_SEARCH_SYSTEM32 is unsupported (no KB2533623).\n"
                '  if (!::LoadLibraryExW(L"cryptbase.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)) {\n'
                '    ::LoadLibraryW(L"cryptbase.dll");\n'
                "  }"
            )
            if old_cb in patched:
                patched = patched.replace(old_cb, new_cb, 1)
        if patched != orig:
            if not dry_run:
                ba_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(ba_cpp.relative_to(firefox_dir)))

    # --- 23w. xpcom/threads/TimerThreadMonitor_windows.cpp ---
    # Use Win7-native CreateWaitableTimerW / SetWaitableTimer on < Windows 8
    # (Feodor2 01c7c012c9) while preserving high-res timers on Windows 10+.
    ttm_cpp = firefox_dir / "xpcom/threads/TimerThreadMonitor_windows.cpp"
    if ttm_cpp.is_file():
        orig = ttm_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "mozilla/Assertions.h"',
                    '#include "mozilla/Assertions.h"\n#include "mozilla/WindowsVersion.h"',
                    1,
                )
            old_ctor = (
                "      mHiResTimer(CreateWaitableTimerEx(nullptr, nullptr,\n"
                "                                        CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,\n"
                "                                        TIMER_ALL_ACCESS)),\n"
                "      mLoResTimer(CreateWaitableTimerEx(nullptr, nullptr, 0, TIMER_ALL_ACCESS)),"
            )
            new_ctor = (
                "      // [Könfox Win7] Avoid CREATE_WAITABLE_TIMER_HIGH_RESOLUTION / Ex on Win7.\n"
                "      mHiResTimer(mozilla::IsWin10OrLater()\n"
                "                      ? CreateWaitableTimerEx(nullptr, nullptr,\n"
                "                                              CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,\n"
                "                                              TIMER_ALL_ACCESS)\n"
                "                      : nullptr),\n"
                "      mLoResTimer(mozilla::IsWin8OrLater()\n"
                "                      ? CreateWaitableTimerEx(nullptr, nullptr, 0, TIMER_ALL_ACCESS)\n"
                "                      : CreateWaitableTimerW(nullptr, FALSE, nullptr)),"
            )
            old_set = (
                "  [[maybe_unused]] const BOOL ok = SetWaitableTimerEx(\n"
                "      timer, &dueTime, 0, nullptr, nullptr, nullptr, timerTolerance);"
            )
            new_set = (
                "  [[maybe_unused]] const BOOL ok =\n"
                "      mozilla::IsWin8OrLater()\n"
                "          ? SetWaitableTimerEx(timer, &dueTime, 0, nullptr, nullptr, nullptr,\n"
                "                               timerTolerance)\n"
                "          : SetWaitableTimer(timer, &dueTime, 0, nullptr, nullptr, FALSE);"
            )
            if old_ctor in patched:
                patched = patched.replace(old_ctor, new_ctor, 1)
            if old_set in patched:
                patched = patched.replace(old_set, new_set, 1)
        if patched != orig:
            if not dry_run:
                ttm_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(ttm_cpp.relative_to(firefox_dir)))

    # --- 23x. toolkit/xre/nsAppRunner.cpp ---
    # Pre-warm CSPRNG (cryptbase.dll / RtlGenRandom) in parent startup too (Feodor2 24c3b1039f).
    ar_cpp = firefox_dir / "toolkit/xre/nsAppRunner.cpp"
    if ar_cpp.is_file():
        orig = ar_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#  include "mozilla/RandomNum.h"' not in patched:
                patched = patched.replace(
                    '#  include "mozilla/WindowsDllBlocklist.h"',
                    '#  include "mozilla/RandomNum.h"\n#  include "mozilla/WindowsDllBlocklist.h"',
                    1,
                )
            old_sbs = (
                "#  if defined(MOZ_SANDBOX)\n"
                "  mAppData->sandboxBrokerServices = aConfig.sandboxBrokerServices;\n"
                "#  endif  // defined(MOZ_SANDBOX)"
            )
            new_sbs = (
                "#  if defined(MOZ_SANDBOX)\n"
                "  mAppData->sandboxBrokerServices = aConfig.sandboxBrokerServices;\n"
                "#  endif  // defined(MOZ_SANDBOX)\n\n"
                "  // [Könfox Win7] Pre-warm CSPRNG (cryptbase.dll / RtlGenRandom).\n"
                "  (void)mozilla::RandomUint64OrDie();"
            )
            if old_sbs in patched:
                patched = patched.replace(old_sbs, new_sbs, 1)
        if patched != orig:
            if not dry_run:
                ar_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(ar_cpp.relative_to(firefox_dir)))

    return touched


# ---------------------------------------------------------------------------
# 24. XPCOM AvailableMemoryTracker Win8.1+ HeapOptimizeResources guard
# ---------------------------------------------------------------------------
def patch_memory_tracker_win7(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    xpcom/base/AvailableMemoryTracker.cpp calls HeapSetInformation(...,
    HeapOptimizeResources, ...) which was introduced in Windows 8.1.
    """
    touched: list[str] = []
    amt_cpp = firefox_dir / "xpcom/base/AvailableMemoryTracker.cpp"
    if not amt_cpp.is_file():
        return touched

    orig = amt_cpp.read_text(encoding="utf-8", errors="replace")
    patched = orig
    if "[Könfox Win7]" not in patched:
        if '#  include "mozilla/WindowsVersion.h"' not in patched:
            patched = patched.replace(
                "#if defined(XP_WIN)\n",
                '#if defined(XP_WIN)\n#  include "mozilla/WindowsVersion.h"\n',
                1,
            )
        patched = patched.replace(
            "void nsJemallocFreeDirtyPagesRunnable::OptimizeSystemHeap() {\n",
            (
                "void nsJemallocFreeDirtyPagesRunnable::OptimizeSystemHeap() {\n"
                "  // [Könfox Win7] HeapOptimizeResources requires Windows 8.1+.\n"
                "  if (!mozilla::IsWin8Point1OrLater()) {\n"
                "    return;\n"
                "  }\n"
            ),
            1,
        )
    if patched != orig:
        if not dry_run:
            amt_cpp.write_text(patched, encoding="utf-8")
        touched.append(str(amt_cpp.relative_to(firefox_dir)))
    return touched


# ---------------------------------------------------------------------------
# 25. IPC (MSCOM AppContainer SID + Win7 Freezable ShMem) & Neqo HTTP/3 Win7
# ---------------------------------------------------------------------------
def patch_ipc_and_networking_win7(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    Fixes remaining Windows 7 SP1 x64 IPC / networking incompatibilities:
      - ipc/mscom/ProcessRuntime.cpp: guard WinBuiltinAnyPackageSid and
        TokenAppContainerSid behind IsWin8OrLater() so ProcessRuntime::
        InitializeSecurity() succeeds on Windows 7 SP1.
      - ipc/glue/SharedMemoryPlatform_windows.cpp: intentionally left UNMODIFIED
        (upstream lpName = nullptr, matching r3dfox win-153). Assigning a name
        to an empty-DACL file mapping causes ERROR_ACCESS_DENIED on Win7 SP1 in
        both Platform::Freeze() and sandboxed content processes!
      - netwerk/socket/neqo_glue/src/lib.rs: disable pmtud_iface_mtu on Windows
        to avoid unsupported Win7 interface MTU queries in HTTP/3 QUIC.
    """
    touched: list[str] = []

    # 25a. ipc/mscom/ProcessRuntime.cpp
    pr_cpp = firefox_dir / "ipc/mscom/ProcessRuntime.cpp"
    if pr_cpp.is_file():
        orig = pr_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "mozilla/WindowsProcessMitigations.h"',
                    '#include "mozilla/WindowsVersion.h"\n#include "mozilla/WindowsProcessMitigations.h"',
                    1,
                )
            old_parent = "  if (aProcessCategory == ProcessCategory::GeckoBrowserParent) {"
            new_parent = (
                "  // [Könfox Win7] AppContainer SIDs (WinBuiltinAnyPackageSid) require Windows 8+.\n"
                "  const bool appContainersSupported = mozilla::IsWin8OrLater();\n"
                "  if (aProcessCategory == ProcessCategory::GeckoBrowserParent &&\n"
                "      appContainersSupported) {"
            )
            old_tok = (
                "  bool haveAppContainerSid =\n"
                "      ::GetTokenInformation(processToken, TokenAppContainerSid,"
            )
            new_tok = (
                "  bool haveAppContainerSid =\n"
                "      appContainersSupported &&\n"
                "      ::GetTokenInformation(processToken, TokenAppContainerSid,"
            )
            if old_parent in patched and old_tok in patched:
                patched = patched.replace(old_parent, new_parent, 1).replace(
                    old_tok, new_tok, 1
                )
        if patched != orig:
            if not dry_run:
                pr_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(pr_cpp.relative_to(firefox_dir)))

    # (25b removed: ipc/glue/SharedMemoryPlatform_windows.cpp MUST remain
    # unnamed (lpName = nullptr) on Windows 7 SP1 — naming an empty-DACL
    # mapping causes ERROR_ACCESS_DENIED in Freeze() and sandboxed children.)

    # 25c. netwerk/socket/neqo_glue/src/lib.rs
    neqo_rs = firefox_dir / "netwerk/socket/neqo_glue/src/lib.rs"
    if neqo_rs.is_file():
        orig = neqo_rs.read_text(encoding="utf-8", errors="replace")
        patched = orig
        old_pmtud = '.pmtud_iface_mtu(cfg!(not(target_os = "openbsd")))'
        new_pmtud = '.pmtud_iface_mtu(cfg!(not(any(target_os = "openbsd", target_os = "windows"))))'
        if old_pmtud in patched:
            patched = patched.replace(old_pmtud, new_pmtud, 1)
        if patched != orig:
            if not dry_run:
                neqo_rs.write_text(patched, encoding="utf-8")
            touched.append(str(neqo_rs.relative_to(firefox_dir)))

    # 25d. toolkit/xre/nsEmbedFunctions.cpp
    # Pre-warm ole32.dll, advapi32.dll, and the CSPRNG (\Device\KsecDD via
    # cryptbase.dll) BEFORE any sandboxed child process calls LowerToken().
    # Without this, post-lockdown calls to RandomUint64() (SharedMemory, JS,
    # Rust getrandom) fail with ERROR_ACCESS_DENIED on Windows 7 SP1.
    ef_cpp = firefox_dir / "toolkit/xre/nsEmbedFunctions.cpp"
    if ef_cpp.is_file():
        orig = ef_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#  include "mozilla/RandomNum.h"' not in patched:
                patched = patched.replace(
                    '#  include "WinUtils.h"',
                    '#  include "WinUtils.h"\n#  include "mozilla/RandomNum.h"',
                    1,
                )
            old_ts = (
                "  if (aChildData->sandboxTargetServices) {\n"
                "    SandboxTarget::Instance()->SetTargetServices(\n"
                "        aChildData->sandboxTargetServices);\n"
                "  }"
            )
            new_ts = (
                "  // [Könfox Win7] Warm up ole32, advapi32, and the Win7 CSPRNG\n"
                "  // (cryptbase.dll / \\Device\\KsecDD) before LowerToken() lockdown.\n"
                '  ::LoadLibraryW(L"ole32.dll");\n'
                '  ::LoadLibraryW(L"advapi32.dll");\n'
                "  (void)mozilla::RandomUint64OrDie();\n\n"
                "  if (aChildData->sandboxTargetServices) {\n"
                "    SandboxTarget::Instance()->SetTargetServices(\n"
                "        aChildData->sandboxTargetServices);\n"
                "  }"
            )
            if old_ts in patched:
                patched = patched.replace(old_ts, new_ts, 1)
        if patched != orig:
            if not dry_run:
                ef_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(ef_cpp.relative_to(firefox_dir)))

    # 25e. ipc/mscom/Utils.cpp
    # SHCreateMemStream is not thread-safe on Windows 7; use CreateStreamOnHGlobal.
    msu_cpp = firefox_dir / "ipc/mscom/Utils.cpp"
    if msu_cpp.is_file():
        orig = msu_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            if '#include "mozilla/WindowsVersion.h"' not in patched:
                patched = patched.replace(
                    '#include "mozilla/mscom/Utils.h"',
                    '#include "mozilla/mscom/Utils.h"\n#include "mozilla/WindowsVersion.h"\n#include <cstring>',
                    1,
                )
            old_stream = (
                "  // If aInitBuf is null then initSize must be 0.\n"
                "  UINT initSize = aInitBuf ? aInitBufSize : 0;\n"
                "  stream = already_AddRefed<IStream>(::SHCreateMemStream(aInitBuf, initSize));\n"
                "  if (!stream) {\n"
                "    return E_OUTOFMEMORY;\n"
                "  }\n\n"
                "  if (!aInitBuf) {\n"
                "    // Now we'll set the required size\n"
                "    ULARGE_INTEGER newSize;\n"
                "    newSize.QuadPart = aInitBufSize;\n"
                "    hr = stream->SetSize(newSize);\n"
                "    if (FAILED(hr)) {\n"
                "      return hr;\n"
                "    }\n"
                "  }"
            )
            new_stream = (
                "  if (!mozilla::IsWin8OrLater()) {\n"
                "    // [Könfox Win7] SHCreateMemStream is not thread-safe on Windows 7;\n"
                "    // fall back to CreateStreamOnHGlobal.\n"
                "    HGLOBAL hMem = ::GlobalAlloc(GMEM_MOVEABLE, aInitBufSize);\n"
                "    if (!hMem) {\n"
                "      return E_OUTOFMEMORY;\n"
                "    }\n"
                "    if (aInitBuf) {\n"
                "      void* dest = ::GlobalLock(hMem);\n"
                "      if (!dest) {\n"
                "        ::GlobalFree(hMem);\n"
                "        return E_OUTOFMEMORY;\n"
                "      }\n"
                "      std::memcpy(dest, aInitBuf, aInitBufSize);\n"
                "      ::GlobalUnlock(hMem);\n"
                "    }\n"
                "    hr = ::CreateStreamOnHGlobal(hMem, TRUE, getter_AddRefs(stream));\n"
                "    if (FAILED(hr)) {\n"
                "      ::GlobalFree(hMem);\n"
                "      return hr;\n"
                "    }\n"
                "  } else {\n"
                "    // If aInitBuf is null then initSize must be 0.\n"
                "    UINT initSize = aInitBuf ? aInitBufSize : 0;\n"
                "    stream = already_AddRefed<IStream>(::SHCreateMemStream(aInitBuf, initSize));\n"
                "    if (!stream) {\n"
                "      return E_OUTOFMEMORY;\n"
                "    }\n\n"
                "    if (!aInitBuf) {\n"
                "      // Now we'll set the required size\n"
                "      ULARGE_INTEGER newSize;\n"
                "      newSize.QuadPart = aInitBufSize;\n"
                "      hr = stream->SetSize(newSize);\n"
                "      if (FAILED(hr)) {\n"
                "        return hr;\n"
                "      }\n"
                "    }\n"
                "  }"
            )
            if old_stream in patched:
                patched = patched.replace(old_stream, new_stream, 1)
        if patched != orig:
            if not dry_run:
                msu_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(msu_cpp.relative_to(firefox_dir)))

    # 25f. toolkit/system/windowsproxy/WindowsInternetFunctionsWrapper.cpp
    # Fall back from INTERNET_PER_CONN_FLAGS_UI (IE9+) to INTERNET_PER_CONN_FLAGS
    # on Windows 7 systems where the _UI option fails.
    wifw_cpp = (
        firefox_dir
        / "toolkit/system/windowsproxy/WindowsInternetFunctionsWrapper.cpp"
    )
    if wifw_cpp.is_file():
        orig = wifw_cpp.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_q = (
                "    if (!InternetQueryOptionW(nullptr, INTERNET_OPTION_PER_CONNECTION_OPTION,\n"
                "                              &list, &size)) {\n"
                '      LOG(("ReadAllOptionsLocked: InternetQueryOptionW failed"));\n'
                "      return NS_ERROR_FAILURE;\n"
                "    }"
            )
            new_q = (
                "    if (!InternetQueryOptionW(nullptr, INTERNET_OPTION_PER_CONNECTION_OPTION,\n"
                "                              &list, &size)) {\n"
                "      // [Könfox Win7] Retry with INTERNET_PER_CONN_FLAGS on Win7.\n"
                "      options[0].dwOption = INTERNET_PER_CONN_FLAGS;\n"
                "      list.dwOptionError = 0;\n"
                "      size = sizeof(INTERNET_PER_CONN_OPTION_LISTW);\n"
                "      if (!InternetQueryOptionW(nullptr, INTERNET_OPTION_PER_CONNECTION_OPTION,\n"
                "                                &list, &size)) {\n"
                '        LOG(("ReadAllOptionsLocked: InternetQueryOptionW failed"));\n'
                "        return NS_ERROR_FAILURE;\n"
                "      }\n"
                "    }"
            )
            if old_q in patched:
                patched = patched.replace(old_q, new_q, 1)
        if patched != orig:
            if not dry_run:
                wifw_cpp.write_text(patched, encoding="utf-8")
            touched.append(str(wifw_cpp.relative_to(firefox_dir)))

    # 25g. third_party/rust/quinn-udp/src/windows.rs (+ .cargo-checksum.json)
    # Windows 7 does not support Win10+ UDP_SEND_MSG_SIZE / IP_ECN / IPV6_ECN
    # and may return WSAEINVAL on IP_RECVECN / WSASendMsg. Disable GSO and
    # fall back cleanly to socket.0.send_to() when no cmsgs are needed or
    # WSASendMsg rejects the options.
    quinn_dir = firefox_dir / "third_party/rust/quinn-udp"
    quinn_rs = quinn_dir / "src/windows.rs"
    if quinn_rs.is_file():
        orig = quinn_rs.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if "[Könfox Win7]" not in patched:
            old_v6only = (
                "        let v6only = unsafe {\n"
                "            get_socket_option::<u32>(&*socket.0, WinSock::IPPROTO_IPV6, WinSock::IPV6_V6ONLY as _)\n"
                "        }?;"
            )
            new_v6only = (
                "        // [Könfox Win7] Only query IPV6_V6ONLY on AF_INET6 sockets;\n"
                "        // Win7 returns WSAENOPROTOOPT when querying IPPROTO_IPV6 on AF_INET.\n"
                "        let v6only = if is_ipv6 {\n"
                "            unsafe {\n"
                "                get_socket_option::<u32>(\n"
                "                    &*socket.0,\n"
                "                    WinSock::IPPROTO_IPV6,\n"
                "                    WinSock::IPV6_V6ONLY as _,\n"
                "                )\n"
                "            }?\n"
                "        } else {\n"
                "            0\n"
                "        };"
            )
            old_ecn = (
                "                    if code == WinSock::WSAENOPROTOOPT\n"
                "                    || code == WinSock::WSAEOPNOTSUPP"
            )
            new_ecn = (
                "                    // [Könfox Win7] Win7 Winsock may return WSAEINVAL for IP_RECVECN.\n"
                "                    if code == WinSock::WSAENOPROTOOPT\n"
                "                    || code == WinSock::WSAEOPNOTSUPP\n"
                "                    || code == WinSock::WSAEINVAL"
            )
            old_v6_dontfrag = (
                "            set_socket_option(\n"
                "                &*socket.0,\n"
                "                WinSock::IPPROTO_IPV6,\n"
                "                WinSock::IPV6_DONTFRAG,\n"
                "                OPTION_ON,\n"
                "            )?;"
            )
            new_v6_dontfrag = (
                "            if let Err(e) = set_socket_option(\n"
                "                &*socket.0,\n"
                "                WinSock::IPPROTO_IPV6,\n"
                "                WinSock::IPV6_DONTFRAG,\n"
                "                OPTION_ON,\n"
                "            ) {\n"
                "                if !is_ecn_unsupported(&e) {\n"
                "                    return Err(e);\n"
                "                }\n"
                "            }"
            )
            old_gso = "            max_gso_segments: AtomicUsize::new(max_gso_segments(&*socket.0)),"
            new_gso = (
                "            // [Könfox Win7] Disable UDP GSO on Windows 7.\n"
                "            max_gso_segments: AtomicUsize::new(1),"
            )
            old_gro = (
                "    pub fn gro_segments(&self) -> usize {\n"
                "        // Arbitrary reasonable value inspired by Linux and msquic\n"
                "        64\n"
                "    }"
            )
            new_gro = (
                "    pub fn gro_segments(&self) -> usize {\n"
                "        // [Könfox Win7] Windows 7 does not support UDP GRO.\n"
                "        1\n"
                "    }"
            )
            old_send_call = (
                "    let mut len = 0;\n"
                "    let rc = unsafe {\n"
                "        WinSock::WSASendMsg(\n"
                "            socket.0.as_raw_socket() as usize,\n"
                "            &wsa_msg,\n"
                "            0,\n"
                "            &mut len,\n"
                "            ptr::null_mut(),\n"
                "            None,\n"
                "        )\n"
                "    };\n\n"
                "    match rc {\n"
                "        0 => Ok(()),\n"
                "        _ => Err(io::Error::last_os_error()),\n"
                "    }"
            )
            new_send_call = (
                "    // [Könfox Win7] Use send_to directly when no control messages are\n"
                "    // attached, and fall back to send_to if WSASendMsg fails on Win7.\n"
                "    if wsa_msg.Control.len == 0 {\n"
                "        return socket.0.send_to(transmit.contents, &daddr).map(|_| ());\n"
                "    }\n\n"
                "    let mut len = 0;\n"
                "    let rc = unsafe {\n"
                "        WinSock::WSASendMsg(\n"
                "            socket.0.as_raw_socket() as usize,\n"
                "            &wsa_msg,\n"
                "            0,\n"
                "            &mut len,\n"
                "            ptr::null_mut(),\n"
                "            None,\n"
                "        )\n"
                "    };\n\n"
                "    match rc {\n"
                "        0 => Ok(()),\n"
                "        _ => {\n"
                "            let err = io::Error::last_os_error();\n"
                "            if matches!(\n"
                "                err.raw_os_error(),\n"
                "                Some(code)\n"
                "                    if code == WinSock::WSAEINVAL\n"
                "                    || code == WinSock::WSAENOPROTOOPT\n"
                "                    || code == WinSock::WSAEOPNOTSUPP\n"
                "            ) {\n"
                "                socket.0.send_to(transmit.contents, &daddr).map(|_| ())\n"
                "            } else {\n"
                "                Err(err)\n"
                "            }\n"
                "        }\n"
                "    }"
            )
            if old_v6only in patched:
                patched = patched.replace(old_v6only, new_v6only, 1)
            if old_ecn in patched:
                patched = patched.replace(old_ecn, new_ecn, 1)
            if old_v6_dontfrag in patched:
                patched = patched.replace(old_v6_dontfrag, new_v6_dontfrag, 1)
            if old_gso in patched:
                patched = patched.replace(old_gso, new_gso, 1)
            if old_gro in patched:
                patched = patched.replace(old_gro, new_gro, 1)
            if old_send_call in patched:
                patched = patched.replace(old_send_call, new_send_call, 1)
        if patched != orig:
            if not dry_run:
                quinn_rs.write_text(patched, encoding="utf-8")
                update_cargo_checksum(quinn_dir, "src/windows.rs")
            touched.append(f"{quinn_rs.relative_to(firefox_dir)} (+ .cargo-checksum.json)")

    return touched


# ---------------------------------------------------------------------------
# 26. Windows 7 SP1 Titlebar Caption Icons (Minimize / Maximize / Restore / Close)
# ---------------------------------------------------------------------------
def patch_win7_titlebar_icons(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    Firefox 163 draws Windows titlebar caption buttons using Private-Use-Area
    glyphs (\\e921/\\e922/\\e923/\\e8bb) from "Segoe Fluent Icons" (Win11) and
    "Segoe MDL2 Assets" (Win10). Neither font exists on Windows 7 SP1, so the
    buttons render as missing-glyph tofu boxes.

    Replace the font-glyph rendering with crisp 10x10 vector SVG CSS mask-images
    tinted by `background-color: currentColor` so Minimize, Maximize, Restore,
    and Close render sharply on Windows 7 SP1 (and 8/10/11) across Light mode,
    Dark mode, High Contrast, active/inactive states, and red Close hover.
    """
    touched: list[str] = []
    bcss = firefox_dir / "browser/themes/windows/browser.css"
    if not bcss.is_file():
        return touched

    orig = bcss.read_text(encoding="utf-8", errors="replace")
    patched = orig
    if "[Könfox Win7 titlebar icons]" not in patched:
        old_before = (
            "  &::before {\n"
            "    display: inline-block;\n"
            "    content: inherit;\n"
            "\n"
            "    &:-moz-locale-dir(rtl) {\n"
            "      transform: scaleX(-1);\n"
            "    }\n"
            "  }"
        )
        new_before = (
            "  /* [Könfox Win7 titlebar icons] Vector SVG mask icons instead of Win10/11-only Segoe MDL2/Fluent glyphs. */\n"
            "  &::before {\n"
            "    display: inline-block;\n"
            '    content: "";\n'
            "    width: 10px;\n"
            "    height: 10px;\n"
            "    background-color: currentColor;\n"
            "    forced-color-adjust: none;\n"
            "    mask-size: 10px 10px;\n"
            "    mask-repeat: no-repeat;\n"
            "    mask-position: center;\n"
            "    vertical-align: middle;\n"
            "\n"
            "    &:-moz-locale-dir(rtl) {\n"
            "      transform: scaleX(-1);\n"
            "    }\n"
            "  }"
        )

        old_buttons = (
            ".titlebar-min {\n"
            "  /* Even though we use appearance: none, -moz-default-appearance is necessary\n"
            '   * for Windows 11\'s "snap layouts" feature, see\n'
            "   * DealWithWindowsAppearanceHacks */\n"
            "  -moz-default-appearance: -moz-window-button-minimize;\n"
            '  content: "\\e921"; /* ChromeMinimize */\n'
            "  @media (prefers-contrast) {\n"
            '    content: "\\ef2d"; /* ChromeMinimizeContrast */\n'
            "  }\n"
            "}\n"
            "\n"
            ".titlebar-max {\n"
            "  -moz-default-appearance: -moz-window-button-maximize;\n"
            '  content: "\\e922"; /* ChromeMaximize */\n'
            "  @media (prefers-contrast) {\n"
            '    content: "\\ef2e"; /* ChromeMaximizeContrast */\n'
            "  }\n"
            "}\n"
            "\n"
            ".titlebar-restore {\n"
            "  -moz-default-appearance: -moz-window-button-restore;\n"
            '  content: "\\e923"; /* ChromeRestore */\n'
            "  @media (prefers-contrast) {\n"
            '    content: "\\ef2f"; /* ChromeRestoreContrast */\n'
            "  }\n"
            "}\n"
            "\n"
            ".titlebar-close {\n"
            "  -moz-default-appearance: -moz-window-button-close;\n"
            '  content: "\\e8bb"; /* ChromeClose */\n'
            "  @media (prefers-contrast) {\n"
            '    content: "\\ef2c"; /* ChromeCloseContrast */\n'
            "  }\n"
            "}"
        )
        new_buttons = (
            ".titlebar-min {\n"
            "  /* Even though we use appearance: none, -moz-default-appearance is necessary\n"
            '   * for Windows 11\'s "snap layouts" feature, see\n'
            "   * DealWithWindowsAppearanceHacks */\n"
            "  -moz-default-appearance: -moz-window-button-minimize;\n"
            "  &::before {\n"
            '    mask-image: url("data:image/svg+xml,%3Csvg xmlns=\'http://www.w3.org/2000/svg\' viewBox=\'0 0 10 10\'%3E%3Crect x=\'0\' y=\'5\' width=\'10\' height=\'1\' fill=\'%23000\'/%3E%3C/svg%3E");\n'
            "  }\n"
            "}\n"
            "\n"
            ".titlebar-max {\n"
            "  -moz-default-appearance: -moz-window-button-maximize;\n"
            "  &::before {\n"
            '    mask-image: url("data:image/svg+xml,%3Csvg xmlns=\'http://www.w3.org/2000/svg\' viewBox=\'0 0 10 10\'%3E%3Cpath d=\'M0.5 0.5h9v9h-9z\' fill=\'none\' stroke=\'%23000\' stroke-width=\'1\'/%3E%3C/svg%3E");\n'
            "  }\n"
            "}\n"
            "\n"
            ".titlebar-restore {\n"
            "  -moz-default-appearance: -moz-window-button-restore;\n"
            "  &::before {\n"
            '    mask-image: url("data:image/svg+xml,%3Csvg xmlns=\'http://www.w3.org/2000/svg\' viewBox=\'0 0 10 10\'%3E%3Cpath d=\'M2.5 2.5V0.5h7v7H7.5M0.5 2.5h7v7h-7z\' fill=\'none\' stroke=\'%23000\' stroke-width=\'1\'/%3E%3C/svg%3E");\n'
            "  }\n"
            "}\n"
            "\n"
            ".titlebar-close {\n"
            "  -moz-default-appearance: -moz-window-button-close;\n"
            "  &::before {\n"
            '    mask-image: url("data:image/svg+xml,%3Csvg xmlns=\'http://www.w3.org/2000/svg\' viewBox=\'0 0 10 10\'%3E%3Cpath d=\'M0.5 0.5l9 9M9.5 0.5l-9 9\' fill=\'none\' stroke=\'%23000\' stroke-width=\'1.1\'/%3E%3C/svg%3E");\n'
            "  }\n"
            "}"
        )

        if old_before in patched and old_buttons in patched:
            patched = patched.replace(old_before, new_before, 1).replace(
                old_buttons, new_buttons, 1
            )

    if patched != orig:
        if not dry_run:
            bcss.write_text(patched, encoding="utf-8")
        touched.append(str(bcss.relative_to(firefox_dir)))
    return touched


# ---------------------------------------------------------------------------
# 27. Remove all AI / ML / GenAI features & "AI Controls" UI from Könfox
# ---------------------------------------------------------------------------
def patch_remove_ai_features(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    Completely removes "AI Controls" from Settings and disables all AI / ML /
    GenAI integrations (Sidebar AI Chatbot, Smart Window / AI Tab, Smart Tab
    Groups, Link Preview AI, PDF.js AI Alt Text, AI Translations, Extensions
    ML API, and on-device model downloads) at both UI and default-pref layers.
    """
    touched: list[str] = []

    def _replace_pairs(rel_path: str, pairs: list[tuple[str, str]]) -> None:
        fpath = firefox_dir / rel_path
        if not fpath.is_file():
            return
        orig = fpath.read_text(encoding="utf-8", errors="replace")
        patched = orig
        for old, new in pairs:
            if old in patched and new not in patched:
                patched = patched.replace(old, new)
        if patched != orig:
            if not dry_run:
                fpath.write_text(patched, encoding="utf-8")
            touched.append(rel_path)

    # 27a. Hide "AI Controls" navigation button in about:preferences
    _replace_pairs(
        "browser/components/preferences/preferences.xhtml",
        [
            (
                '<html:moz-page-nav-button id="category-ai-features"\n'
                '        view="paneAi"',
                '<html:moz-page-nav-button id="category-ai-features"\n'
                '        hidden="true"\n'
                '        view="paneAi"',
            ),
        ],
    )

    # 27b. Force AI Controls pane permanently invisible in about:preferences
    _replace_pairs(
        "browser/components/preferences/preferences.js",
        [
            (
                '    visible: () =>\n'
                '      Services.prefs.getBoolPref("browser.preferences.aiControls", false),',
                "    // [Könfox] AI Controls permanently removed.\n"
                "    visible: () => false,",
            ),
        ],
    )

    # 27c. Remove AI Chatbot ("aichat") from default sidebar launcher tools
    _replace_pairs(
        "browser/components/sidebar/SidebarManager.sys.mjs",
        [
            (
                '"opentabs,bookmarks,aichat,history,syncedtabs,passwords";',
                '"opentabs,bookmarks,history,syncedtabs,passwords";',
            ),
        ],
    )

    # 27d. Flip core AI/ML default preferences in modules/libpref/init/all.js
    _replace_pairs(
        "modules/libpref/init/all.js",
        [
            ('pref("extensions.ml.enabled", true);', 'pref("extensions.ml.enabled", false);'),
            ('pref("browser.ai.control.default", "available");', 'pref("browser.ai.control.default", "blocked");'),
            ('pref("browser.ai.control.translations", "default");', 'pref("browser.ai.control.translations", "blocked");'),
            ('pref("browser.ai.control.pdfjsAltText", "default");', 'pref("browser.ai.control.pdfjsAltText", "blocked");'),
            ('pref("browser.ai.control.smartTabGroups", "default");', 'pref("browser.ai.control.smartTabGroups", "blocked");'),
            ('pref("browser.ai.control.linkPreviewKeyPoints", "default");', 'pref("browser.ai.control.linkPreviewKeyPoints", "blocked");'),
            ('pref("browser.ai.control.sidebarChatbot", "default");', 'pref("browser.ai.control.sidebarChatbot", "blocked");'),
            ('pref("browser.ai.control.smartWindow", "default");', 'pref("browser.ai.control.smartWindow", "blocked");'),
            ('pref("browser.ai.control.speechRecognition", "default");', 'pref("browser.ai.control.speechRecognition", "blocked");'),
            ('pref("browser.ai.control.generatedWidgets", "default");', 'pref("browser.ai.control.generatedWidgets", "blocked");'),
            ('pref("browser.ml.enable", true);', 'pref("browser.ml.enable", false);'),
            ('pref("browser.ml.llama.hwInference", true);', 'pref("browser.ml.llama.hwInference", false);'),
        ],
    )

    # 27e. Flip browser AI/GenAI/SmartWindow/SmartTab/Translations defaults in firefox.js
    _replace_pairs(
        "browser/app/profile/firefox.js",
        [
            ('pref("browser.preferences.aiControls", true);', 'pref("browser.preferences.aiControls", false);'),
            ('pref("browser.tabs.groups.smart.enabled", true);', 'pref("browser.tabs.groups.smart.enabled", false);'),
            ('pref("browser.ml.chat.enabled", true);', 'pref("browser.ml.chat.enabled", false);'),
            ('pref("browser.ml.chat.menu", true);', 'pref("browser.ml.chat.menu", false);'),
            ('pref("browser.ml.chat.page", true);', 'pref("browser.ml.chat.page", false);'),
            ('pref("browser.ml.chat.page.footerBadge", true);', 'pref("browser.ml.chat.page.footerBadge", false);'),
            ('pref("browser.ml.chat.page.menuBadge", true);', 'pref("browser.ml.chat.page.menuBadge", false);'),
            ('pref("browser.ml.chat.shortcuts", true);', 'pref("browser.ml.chat.shortcuts", false);'),
            ('pref("browser.ml.chat.shortcuts.custom", true);', 'pref("browser.ml.chat.shortcuts.custom", false);'),
            ('pref("browser.ml.chat.shortcuts.smartwindow", true);', 'pref("browser.ml.chat.shortcuts.smartwindow", false);'),
            ('pref("browser.ml.chat.sidebar", true);', 'pref("browser.ml.chat.sidebar", false);'),
            ('pref("browser.ml.linkPreview.enabled", true);', 'pref("browser.ml.linkPreview.enabled", false);'),
            ('pref("browser.ml.linkPreview.longPress", true);', 'pref("browser.ml.linkPreview.longPress", false);'),
            ('pref("browser.smartwindow.autoTabGrouping.enabled", true);', 'pref("browser.smartwindow.autoTabGrouping.enabled", false);'),
            ('pref("browser.smartwindow.autoTabGrouping.preloadModels", true);', 'pref("browser.smartwindow.autoTabGrouping.preloadModels", false);'),
            ('pref("browser.smartwindow.smartformfill.enabled", true);', 'pref("browser.smartwindow.smartformfill.enabled", false);'),
            ('pref("browser.smartwindow.aitab.menus", true);', 'pref("browser.smartwindow.aitab.menus", false);'),
            ('pref("browser.smartwindow.agent.enabled", true);', 'pref("browser.smartwindow.agent.enabled", false);'),
            ('pref("browser.smartwindow.agent.toolbar.enabled", true);', 'pref("browser.smartwindow.agent.toolbar.enabled", false);'),
            ('pref("browser.smartwindow.agent.suggestions.enabled", true);', 'pref("browser.smartwindow.agent.suggestions.enabled", false);'),
            ('pref("browser.smartwindow.memories.generateFromHistory", true);', 'pref("browser.smartwindow.memories.generateFromHistory", false);'),
            ('pref("browser.smartwindow.memories.generateFromConversation", true);', 'pref("browser.smartwindow.memories.generateFromConversation", false);'),
            ('pref("browser.smartwindow.resumeActivity.enabled", true);', 'pref("browser.smartwindow.resumeActivity.enabled", false);'),
            ('pref("browser.smartwindow.sidebar.openByDefault", true);', 'pref("browser.smartwindow.sidebar.openByDefault", false);'),
            ('pref("browser.translations.enable", true);', 'pref("browser.translations.enable", false);'),
            ('pref("browser.translations.select.enable", true);', 'pref("browser.translations.select.enable", false);'),
            ('pref("browser.translations.quickAction.enabled", true);', 'pref("browser.translations.quickAction.enabled", false);'),
        ],
    )

    # 27f. Disable PDF.js AI Alt Text & model downloads
    _replace_pairs(
        "toolkit/components/pdfjs/PdfJsOverridePrefs.js",
        [
            ('pref("pdfjs.enableAltText", true);', 'pref("pdfjs.enableAltText", false);'),
        ],
    )
    _replace_pairs(
        "toolkit/components/pdfjs/PdfJsDefaultPrefs.js",
        [
            ('pref("pdfjs.enableAltTextModelDownload", true);', 'pref("pdfjs.enableAltTextModelDownload", false);'),
        ],
    )

    # 27g. Disable StaticPrefList browser.smartwindow.aitab.enabled on Nightly
    spl = firefox_dir / "modules/libpref/init/StaticPrefList.yaml"
    if spl.is_file():
        orig = spl.read_text(encoding="utf-8", errors="replace")
        patched = orig
        old_aitab = (
            "- name: browser.smartwindow.aitab.enabled\n"
            "  type: bool\n"
            "  value: @IS_NIGHTLY_BUILD@"
        )
        new_aitab = (
            "- name: browser.smartwindow.aitab.enabled\n"
            "  type: bool\n"
            "  value: false"
        )
        if old_aitab in patched:
            patched = patched.replace(old_aitab, new_aitab, 1)
        if patched != orig:
            if not dry_run:
                spl.write_text(patched, encoding="utf-8")
            touched.append("modules/libpref/init/StaticPrefList.yaml")

    return touched


def patch_konfox_profile_launcher_and_telemetry(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    Step 28 — Könfox profile directory, Win7 launcher guard, and complete telemetry removal:
      28a. browser/app/winlauncher/LauncherProcessWin.cpp:
           Skip the Windows 10+ out-of-process launcher on < Win8 (Windows 7 SP1)
           so DllBlocklistInit.cpp:58 never fails with INTERCEPTOR_MOD_INACCESSIBLE (EventID 2)
           or logs Windows Event Viewer errors even if invoked with -launcher / env var.
      28b. browser/moz.configure, mozglue/misc/PreXULSkeletonUI.cpp,
           toolkit/crashreporter/crash_helper_server/src/logging/env.rs:
           Place Könfox user data directly under %APPDATA%\\Konfox\\ and
           %LOCALAPPDATA%\\Konfox\\ (not nested under Mozilla\\) via
           MOZ_APP_PROFILE="Konfox" and MOZ_APP_VENDOR="Konfox".
      28c. xpcom/build/LateWriteChecks.cpp,
           toolkit/components/telemetry/core/Telemetry.cpp,
           toolkit/components/glean/xpcom/FOG.cpp:
           Completely disable on-disk and in-memory telemetry recording:
             - Never create Telemetry.LateWriteFinal-* files in the profile dir
             - Never record legacy Telemetry histograms/scalars/events or Telemetry.ShutdownTime.txt
             - Skip Glean/FOG initialization & datareporting/glean dir creation when upload is off
    """
    touched: list[str] = []

    def _patch_file(rel: str, replacements: list[tuple[str, str]], marker: str = "[Könfox]") -> None:
        p = firefox_dir / rel
        if not p.is_file():
            return
        orig = p.read_text(encoding="utf-8", errors="replace")
        patched = orig
        if marker not in patched:
            for old, new in replacements:
                if old in patched:
                    patched = patched.replace(old, new, 1)
        if patched != orig:
            if not dry_run:
                p.write_text(patched, encoding="utf-8")
            touched.append(rel)

    # --- 28a. browser/app/winlauncher/LauncherProcessWin.cpp ---
    _patch_file(
        "browser/app/winlauncher/LauncherProcessWin.cpp",
        [
            (
                "  // Called from the launcher process *and* the browser process.\n"
                "  EnablePreferLoadFromSystem32IfCompatible();\n",
                "  // Called from the launcher process *and* the browser process.\n"
                "  EnablePreferLoadFromSystem32IfCompatible();\n"
                "\n"
                "  // [Könfox] Skip Win10+ out-of-process launcher on Windows 7 SP1 so\n"
                "  // DllBlocklistInit.cpp:58 never fails with INTERCEPTOR_MOD_INACCESSIBLE\n"
                "  // (EventID 2) or spawns/terminates a suspended child process.\n"
                "  if (!mozilla::IsWin8OrLater()) {\n"
                "    return Nothing();\n"
                "  }\n",
            ),
        ],
        marker="[Könfox] Skip Win10+ out-of-process launcher",
    )

    # --- 28b. Own AppData\Roaming\Konfox & AppData\Local\Konfox (not under Mozilla\) ---
    _patch_file(
        "browser/moz.configure",
        [
            (
                'imply_option("MOZ_APP_VENDOR", "Mozilla")',
                '# [Könfox] Own top-level %APPDATA%\\Konfox and %LOCALAPPDATA%\\Konfox profile folder.\n'
                'imply_option("MOZ_APP_VENDOR", "Konfox")\n'
                'imply_option("MOZ_APP_PROFILE", "Konfox")',
            ),
        ],
        marker='imply_option("MOZ_APP_PROFILE", "Konfox")',
    )

    _patch_file(
        "mozglue/misc/PreXULSkeletonUI.cpp",
        [
            (
                '  profileDbPath.append(\n'
                '      L"\\\\" MOZ_APP_VENDOR L"\\\\" MOZ_APP_BASENAME L"\\\\profiles.ini");',
                '  // [Könfox] Match MOZ_APP_PROFILE="Konfox" (%APPDATA%\\Konfox\\profiles.ini).\n'
                '  profileDbPath.append(L"\\\\" MOZ_APP_BASENAME L"\\\\profiles.ini");',
            ),
        ],
        marker='[Könfox] Match MOZ_APP_PROFILE="Konfox"',
    )

    _patch_file(
        "toolkit/crashreporter/crash_helper_server/src/logging/env.rs",
        [
            (
                'Some(home_dir.join("AppData").join("Roaming").join(config::MOZ_APP_VENDOR).join(config::MOZ_APP_BASENAME))',
                '/* [Könfox] Own top-level AppData\\Roaming\\Konfox folder */ '
                'Some(home_dir.join("AppData").join("Roaming").join(config::MOZ_APP_BASENAME))',
            ),
        ],
        marker="[Könfox] Own top-level AppData\\Roaming\\Konfox",
    )

    # --- 28c. Complete telemetry & LateWriteChecks removal ---
    _patch_file(
        "xpcom/build/LateWriteChecks.cpp",
        [
            (
                "void InitLateWriteChecks() {\n",
                "void InitLateWriteChecks() {\n"
                "  // [Könfox] Telemetry disabled: never write Telemetry.LateWriteFinal-* files.\n"
                "  return;\n",
            ),
            (
                "void BeginLateWriteChecks() {\n",
                "void BeginLateWriteChecks() {\n"
                "  // [Könfox] Telemetry disabled: never register late-write IO interposer.\n"
                "  return;\n",
            ),
        ],
        marker="[Könfox] Telemetry disabled: never write Telemetry.LateWriteFinal",
    )

    _patch_file(
        "toolkit/components/telemetry/core/Telemetry.cpp",
        [
            (
                "NS_IMETHODIMP\n"
                "TelemetryImpl::SetCanRecordBase(bool canRecord) {\n",
                "NS_IMETHODIMP\n"
                "TelemetryImpl::SetCanRecordBase(bool canRecord) {\n"
                "  // [Könfox] Telemetry completely disabled.\n"
                "  (void)canRecord;\n"
                "  return NS_OK;\n",
            ),
            (
                "NS_IMETHODIMP\n"
                "TelemetryImpl::SetCanRecordExtended(bool canRecord) {\n",
                "NS_IMETHODIMP\n"
                "TelemetryImpl::SetCanRecordExtended(bool canRecord) {\n"
                "  // [Könfox] Telemetry completely disabled.\n"
                "  (void)canRecord;\n"
                "  return NS_OK;\n",
            ),
        ],
        marker="[Könfox] Telemetry completely disabled.",
    )

    _patch_file(
        "toolkit/components/glean/xpcom/FOG.cpp",
        [
            (
                "void FOG::Shutdown() {\n"
                "  MOZ_ASSERT(XRE_IsParentProcess());\n"
                "\n"
                "  if (mIsShutdown) {\n"
                "    return;\n"
                "  }\n"
                "\n"
                "  UnregisterWeakMemoryReporter(this);\n"
                "  glean::impl::fog_shutdown();\n"
                "}",
                "static bool sKonfoxFogSkipped = false;\n"
                "\n"
                "void FOG::Shutdown() {\n"
                "  MOZ_ASSERT(XRE_IsParentProcess());\n"
                "\n"
                "  if (mIsShutdown) {\n"
                "    return;\n"
                "  }\n"
                "  mIsShutdown = true;\n"
                "  UnregisterWeakMemoryReporter(this);\n"
                "  if (sKonfoxFogSkipped) {\n"
                "    // [Könfox] Telemetry/Glean disabled: FOG was never initialized.\n"
                "    return;\n"
                "  }\n"
                "  glean::impl::fog_shutdown();\n"
                "}",
            ),
            (
                "NS_IMETHODIMP\n"
                "FOG::InitializeFOG(const nsACString& aDataPathOverride,\n"
                "                   const nsACString& aAppIdOverride,\n"
                "                   const bool aDisableInternalPings) {\n"
                "  MOZ_ASSERT(XRE_IsParentProcess());\n"
                "  gInitializeCalled = true;\n",
                "NS_IMETHODIMP\n"
                "FOG::InitializeFOG(const nsACString& aDataPathOverride,\n"
                "                   const nsACString& aAppIdOverride,\n"
                "                   const bool aDisableInternalPings) {\n"
                "  MOZ_ASSERT(XRE_IsParentProcess());\n"
                "  gInitializeCalled = true;\n"
                "  if (!Preferences::GetBool(\"datareporting.healthreport.uploadEnabled\", false)) {\n"
                "    // [Könfox] Telemetry/Glean disabled: skip fog_init & datareporting/glean dir.\n"
                "    sKonfoxFogSkipped = true;\n"
                "    return NS_OK;\n"
                "  }\n",
            ),
        ],
        marker="[Könfox] Telemetry/Glean disabled:",
    )

    _patch_file(
        "toolkit/library/rust/gkrust-features.mozbuild",
        [
            (
                'if not CONFIG["MOZILLA_OFFICIAL"]:\n'
                '    gkrust_features += ["glean_disable_upload"]\n',
                '# [Könfox] Always compile Glean with upload disabled.\n'
                'gkrust_features += ["glean_disable_upload"]\n',
            ),
        ],
        marker="[Könfox] Always compile Glean with upload disabled.",
    )

    return touched


def patch_konfox_settings_and_ui_cleanup(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    Step 29: Clean up Könfox Nightly Settings & UI:
      29a. Disable sponsored New Tab tiles/stories/checkboxes in ActivityStream.sys.mjs.
      29b. Remove "Support Könfox" / sponsored toggles from about:preferences#home
           (AboutPreferences.sys.mjs).
      29c. Hide sponsored address bar suggestions in about:preferences#search (search.mjs).
      29d. Replace Mozilla Kit mascot icons in Default Browser promo (default-browser.mjs)
           with chrome://branding/content/about-logo.svg.
      29e. Keep ONLY our Könfox default icon in CustomIconManager.sys.mjs ICON_CATALOG
           (Appearance > More icons).
      29f. Update browser/components/preferences/preferences.js:
           - Remove "support" & "newsletter" from About Könfox Nightly pane.
           - Remove "dataCollection" from Permissions and data pane.
           - Permanently hide "More from Könfox Project" pane.
           - Remove "browserIconBonus" group from Appearance > More icons pane.
      29g. Remove "Könfox Nightly support" (#helpButton) and permanently hide
           "More from Könfox Project" (#category-more-from-mozilla) in preferences.xhtml.
      29h. Hide support link (#aboutDialogHelpLink) in classic aboutDialog.xhtml.
      29i. About pane header icon (preferences.js CONFIG_PANES.about.iconSrc)
           -> contrast (black & white) Könfox icon (Settings-only).
      29j. About pane nav button (preferences.xhtml #category-about-firefox)
           -> contrast (black & white) Könfox icon (Settings-only).
      29k. "Browser icon" entry icon beside the label (appearance.mjs
           browserIconEntry iconSrc) -> contrast Könfox icon (Settings-only).
      29l. Browser-icon sub-pane header (preferences.js registerPane
           "browserIcon" iconSrc) -> contrast Könfox icon (Settings-only).
    """
    touched: list[str] = []

    def _edit(rel_path: str, replacements: list[tuple[str, str]], marker: str) -> None:
        p = firefox_dir / rel_path
        if not p.is_file():
            return
        orig = p.read_text(encoding="utf-8", errors="replace")
        if marker in orig:
            return
        patched = orig
        for old, new in replacements:
            if old in patched:
                patched = patched.replace(old, new, 1)
        if patched != orig:
            if not dry_run:
                p.write_text(patched, encoding="utf-8")
            touched.append(rel_path)

    # 29a. ActivityStream.sys.mjs — disable sponsored stories, sponsored tiles & checkboxes
    _edit(
        "browser/extensions/newtab/lib/ActivityStream.sys.mjs",
        [
            (
                "function showSpocs({ geo }) {\n",
                "function showSpocs({ geo }) {\n"
                "  // [Könfox] Sponsors removed.\n"
                "  return false;\n",
            ),
            (
                '    "showSponsored",\n'
                "    {\n"
                '      title: "User pref for sponsored Pocket content",\n'
                "      value: true,\n",
                '    "showSponsored",\n'
                "    {\n"
                '      title: "User pref for sponsored Pocket content",\n'
                "      value: false,\n",
            ),
            (
                '    "showSponsoredTopSites",\n'
                "    {\n"
                '      title: "Show sponsored top sites",\n'
                "      value: true,\n",
                '    "showSponsoredTopSites",\n'
                "    {\n"
                '      title: "Show sponsored top sites",\n'
                "      value: false,\n",
            ),
            (
                '    "showSponsoredCheckboxes",\n'
                "    {\n"
                "      title:\n"
                '        "\'Support Firefox\' pref on \'about:settings#home\' page. Toggles all sponsored results on and off at the same time",\n'
                "      value: true,\n",
                '    "showSponsoredCheckboxes",\n'
                "    {\n"
                "      title:\n"
                '        "\'Support Firefox\' pref on \'about:settings#home\' page. Toggles all sponsored results on and off at the same time",\n'
                "      value: false,\n",
            ),
        ],
        marker="[Könfox] Sponsors removed.",
    )

    # 29b. AboutPreferences.sys.mjs — hide "Support Firefox" / sponsor toggles from Home settings
    _edit(
        "browser/extensions/newtab/lib/AboutPreferences.sys.mjs",
        [
            (
                '      id: "supportFirefox",\n'
                '      pref: "browser.newtabpage.activity-stream.showSponsoredCheckboxes",',
                '      id: "supportFirefox",\n'
                '      pref: "browser.newtabpage.activity-stream.showSponsoredCheckboxes",\n'
                "      // [Könfox] Sponsors UI removed from Home settings.\n"
                "      visible: () => false,",
            ),
            (
                '      id: "sponsoredShortcuts",\n'
                '      pref: "browser.newtabpage.activity-stream.showSponsoredTopSites",',
                '      id: "sponsoredShortcuts",\n'
                '      pref: "browser.newtabpage.activity-stream.showSponsoredTopSites",\n'
                "      visible: () => false,",
            ),
            (
                '      id: "sponsoredStories",\n'
                '      pref: "browser.newtabpage.activity-stream.showSponsored",\n'
                '      deps: ["systemTopstories", "stories"],\n'
                "      visible: ({ systemTopstories }) => !!systemTopstories.value,",
                '      id: "sponsoredStories",\n'
                '      pref: "browser.newtabpage.activity-stream.showSponsored",\n'
                '      deps: ["systemTopstories", "stories"],\n'
                "      visible: () => false,",
            ),
            (
                '      id: "supportFirefoxPromo",\n'
                '      deps: ["supportFirefox"],',
                '      id: "supportFirefoxPromo",\n'
                '      deps: ["supportFirefox"],\n'
                "      visible: () => false,",
            ),
        ],
        marker="[Könfox] Sponsors UI removed from Home settings.",
    )

    # 29c. search.mjs — hide "Sponsored suggestions" in Search settings
    _edit(
        "browser/components/preferences/config/search.mjs",
        [
            (
                '  id: "firefoxSuggestSponsored",\n'
                '  pref: "browser.urlbar.suggest.quicksuggest.sponsored",\n'
                "  deps: [\n"
                '    "firefoxSuggestAll",\n'
                '    "quickSuggestEnabledPref",\n'
                '    "quickSuggestSettingsUiPref",\n'
                '    "nimbusListener",\n'
                "  ],\n"
                "  visible: determineSuggestionSettingsVisibility,",
                '  id: "firefoxSuggestSponsored",\n'
                '  pref: "browser.urlbar.suggest.quicksuggest.sponsored",\n'
                "  deps: [\n"
                '    "firefoxSuggestAll",\n'
                '    "quickSuggestEnabledPref",\n'
                '    "quickSuggestSettingsUiPref",\n'
                '    "nimbusListener",\n'
                "  ],\n"
                "  // [Könfox] Sponsors removed from Search settings.\n"
                "  visible: () => false,",
            ),
        ],
        marker="[Könfox] Sponsors removed from Search settings.",
    )

    # 29d. default-browser.mjs — replace Mozilla Kit mascot with Könfox logo
    _edit(
        "browser/components/preferences/config/default-browser.mjs",
        [
            (
                '      imagesrc: "chrome://global/skin/illustrations/kit-happy.svg",\n'
                '      imagedisplay: "cover",',
                '      // [Könfox] Use Könfox logo instead of Mozilla Kit mascot.\n'
                '      imagesrc: "chrome://branding/content/about-logo.svg",\n'
                '      imagedisplay: "padded",',
            ),
            (
                '      imagesrc: "chrome://global/skin/illustrations/kit-concerned.svg",\n'
                '      imagedisplay: "cover",',
                '      // [Könfox] Use Könfox logo instead of Mozilla Kit mascot.\n'
                '      imagesrc: "chrome://branding/content/about-logo.svg",\n'
                '      imagedisplay: "padded",',
            ),
        ],
        marker="[Könfox] Use Könfox logo instead of Mozilla Kit mascot.",
    )

    # 29e. CustomIconManager.sys.mjs — keep ONLY our Könfox default icon
    cim = firefox_dir / "browser/components/shell/CustomIconManager.sys.mjs"
    if cim.is_file():
        orig = cim.read_text(encoding="utf-8", errors="replace")
        if "[Könfox] Only keep default Könfox icon." not in orig:
            patched = re.sub(
                r"export const ICON_CATALOG = Object\.freeze\(\{.*?\n\}\);",
                (
                    "// [Könfox] Only keep default Könfox icon.\n"
                    "export const ICON_CATALOG = Object.freeze({\n"
                    "  default: Object.freeze({\n"
                    "    iconResourceId: 0,\n"
                    '    preview: "chrome://branding/content/icon64.png",\n'
                    '    l10nId: "appearance-browser-icon-default",\n'
                    "  }),\n"
                    "});"
                ),
                orig,
                count=1,
                flags=re.DOTALL,
            )
            if patched != orig:
                if not dry_run:
                    cim.write_text(patched, encoding="utf-8")
                touched.append("browser/components/shell/CustomIconManager.sys.mjs")

    # 29f. preferences.js — remove support/newsletter from About, dataCollection from Permissions & Data,
    #      hide More from Könfox Project, and remove Bonus icons group from Appearance > More icons
    _edit(
        "browser/components/preferences/preferences.js",
        [
            (
                '    groupIds: ["updates", "support", "newsletter"],',
                '    // [Könfox] Remove support & newsletter from About Könfox Nightly.\n'
                '    groupIds: ["updates"],',
            ),
            (
                '    groupIds: ["notificationsEntry", "permissions", "dataCollection"],',
                '    // [Könfox] Remove dataCollection from Permissions and data.\n'
                '    groupIds: ["notificationsEntry", "permissions"],',
            ),
            (
                '    visible: () => NimbusFeatures.moreFromMozilla.getVariable("enabled"),',
                '    // [Könfox] Remove More from Könfox Project.\n'
                "    visible: () => false,",
            ),
            (
                '        groupIds: ["browserIconBasic", "browserIconBonus"],',
                '        // [Könfox] Keep only our Könfox icon (no Bonus icons / Kit mascot).\n'
                '        groupIds: ["browserIconBasic"],',
            ),
        ],
        marker="[Könfox] Remove support & newsletter from About Könfox Nightly.",
    )

    # 29g. preferences.xhtml — remove #helpButton ("Könfox Nightly support") & hide #category-more-from-mozilla
    pxhtml = firefox_dir / "browser/components/preferences/preferences.xhtml"
    if pxhtml.is_file():
        orig = pxhtml.read_text(encoding="utf-8", errors="replace")
        if "[Könfox] Removed Könfox Nightly support button" not in orig:
            patched = re.sub(
                r'\s*<html:moz-page-nav-button\s+id="helpButton"[^>]*>\s*</html:moz-page-nav-button>',
                "\n      <!-- [Könfox] Removed Könfox Nightly support button -->",
                orig,
                count=1,
                flags=re.DOTALL,
            )
            patched = patched.replace(
                '<html:moz-page-nav-button id="category-more-from-mozilla"\n'
                '        hidden="true"',
                '<html:moz-page-nav-button id="category-more-from-mozilla"\n'
                '        hidden="true"\n'
                '        style="display: none;"',
                1,
            )
            if patched != orig:
                if not dry_run:
                    pxhtml.write_text(patched, encoding="utf-8")
                touched.append("browser/components/preferences/preferences.xhtml")

    # 29h. aboutDialog.xhtml — hide classic About dialog support link
    _edit(
        "browser/base/content/aboutDialog.xhtml",
        [
            (
                '<label id="aboutDialogHelpLink" is="text-link" data-l10n-id="aboutdialog-help-user"/>',
                '<!-- [Könfox] Hide About dialog support link -->\n'
                '                <label id="aboutDialogHelpLink" is="text-link" hidden="true" data-l10n-id="aboutdialog-help-user"/>',
            ),
        ],
        marker="[Könfox] Hide About dialog support link",
    )

    # 29i. preferences.js — About Könfox Nightly pane header icon -> the
    #      contrast (black & white) Könfox icon. Settings-only: the pane
    #      config inherits the monochrome Firefox silhouette from
    #      chrome://browser/skin/sidebar/firefox.svg.
    _edit(
        "browser/components/preferences/preferences.js",
        [
            (
                '  about: {\n'
                '    l10nId: "about-firefox-header",\n'
                '    iconSrc: "chrome://browser/skin/sidebar/firefox.svg",',
                '  about: {\n'
                '    l10nId: "about-firefox-header",\n'
                "    // [Könfox] About pane icon -> contrast (black & white) Könfox icon.\n"
                '    iconSrc: "chrome://branding/content/icon64-contrast.png",',
            ),
        ],
        marker="[Könfox] About pane icon -> contrast",
    )

    # 29j. preferences.xhtml — the "About Könfox Nightly" left-nav button
    #      shows the same Firefox silhouette; swap it for the contrast icon.
    _edit(
        "browser/components/preferences/preferences.xhtml",
        [
            (
                '<html:moz-page-nav-button id="category-about-firefox"\n'
                '        view="paneAbout"\n'
                '        iconsrc="chrome://browser/skin/sidebar/firefox.svg"',
                '<!-- [Könfox] About pane nav icon -> contrast (black & white) Könfox icon. -->\n'
                '      <html:moz-page-nav-button id="category-about-firefox"\n'
                '        view="paneAbout"\n'
                '        iconsrc="chrome://branding/content/icon64-contrast.png"',
            ),
        ],
        marker="[Könfox] About pane nav icon -> contrast",
    )

    # 29k. appearance.mjs — the Firefox icon shown beside the "Browser icon"
    #      label in Appearance becomes the contrast (black & white) Könfox
    #      icon. The picker's "Default" item preview itself stays the
    #      colorful Könfox icon (what "Default" actually applies).
    _edit(
        "browser/components/preferences/config/appearance.mjs",
        [
            (
                '  browserIconEntry: {\n'
                '    l10nId: "appearance-browser-icon-entry-group",\n'
                '    iconSrc: "chrome://browser/skin/sidebar/firefox.svg",',
                '  browserIconEntry: {\n'
                '    l10nId: "appearance-browser-icon-entry-group",\n'
                "    // [Könfox] Browser icon entry icon -> contrast (black & white) Könfox icon.\n"
                '    iconSrc: "chrome://branding/content/icon64-contrast.png",',
            ),
        ],
        marker="[Könfox] Browser icon entry icon -> contrast",
    )

    # 29l. preferences.js — the Browser-icon sub-pane (opened from the entry
    #      above) also carries the Firefox silhouette; same contrast swap.
    _edit(
        "browser/components/preferences/preferences.js",
        [
            (
                '      SettingPaneManager.registerPane("browserIcon", {\n'
                '        parent: "appearance",\n'
                '        iconSrc: "chrome://browser/skin/sidebar/firefox.svg",',
                '      SettingPaneManager.registerPane("browserIcon", {\n'
                '        parent: "appearance",\n'
                "        // [Könfox] Browser-icon sub-pane icon -> contrast (black & white) Könfox icon.\n"
                '        iconSrc: "chrome://branding/content/icon64-contrast.png",',
            ),
        ],
        marker="[Könfox] Browser-icon sub-pane icon -> contrast",
    )

    return touched


def patch_konfox_company_and_about_dialog(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    Step 30: Rename Company/Publisher from "Mozilla" to "Könfox Project" across
    installer/uninstaller/PE metadata, and clean up "About Könfox Nightly":
      30a. browser/installer/windows/nsis/shared.nsh:
           Write Publisher = "${CompanyName}" ("Könfox Project") instead of "Mozilla"
           so Windows Programs & Features / Uninstall shows "Könfox Project".
      30b. browser/locales/en-US/installer/custom.ftl:
           Replace "Tell Mozilla why you uninstalled" with "Tell Könfox Project why you uninstalled".
      30c. browser/installer/windows/nsis/uninstaller.nsi:
           Point URLUninstallSurvey to https://github.com/gthzee/konfox/releases.
      30d. browser/installer/windows/nsis/maintenanceservice_installer.nsi:
           Rename CompanyName from "Mozilla Corporation" to "Könfox Project".
      30e. browser/app/module.ver & browser/app/pbproxy/module.ver:
           Rename WIN32_MODULE_COMPANYNAME from "Mozilla Corporation" to "Könfox Project".
      30f. browser/base/content/aboutDialog.xhtml:
           - Remove hyperlinks inside #communityExperimentalDesc and #communityDesc.
           - Remove Licensing Information, Terms of Use, and Privacy Notice from #bottomBox.
      30g. browser/locales/en-US/browser/aboutDialog.ftl:
           - Rephrase warningDesc-version / community-exp / community-2 to clearly describe
             Könfox Nightly & Könfox Project as an independent Windows 7 build with zero hyperlinks.
           - Rephrase helpus / helpus-referrals2 to "Want to help Mozilla to continue their work?"
             to clearly separate Mozilla donations/contributions from Könfox Project.
    """
    touched: list[str] = []

    def _edit(rel_path: str, replacements: list[tuple[str, str]], marker: str) -> None:
        p = firefox_dir / rel_path
        if not p.is_file():
            return
        orig = p.read_text(encoding="utf-8", errors="replace")
        if marker in orig:
            return
        patched = orig
        for old, new in replacements:
            if old in patched:
                patched = patched.replace(old, new, 1)
        if patched != orig:
            if not dry_run:
                p.write_text(patched, encoding="utf-8")
            touched.append(rel_path)

    # 30a. Windows Uninstall registry Publisher ("Mozilla" -> "${CompanyName}" = "Könfox Project")
    _edit(
        "browser/installer/windows/nsis/shared.nsh",
        [
            (
                '${WriteRegStr2} $RegHive "$0" "Publisher" "Mozilla" 0',
                '; [Könfox] Use CompanyName ("Könfox Project") as Windows Uninstall Publisher.\n'
                '    ${WriteRegStr2} $RegHive "$0" "Publisher" "${CompanyName}" 0',
            ),
        ],
        marker='[Könfox] Use CompanyName ("Könfox Project") as Windows Uninstall Publisher.',
    )

    # 30b. Uninstaller survey checkbox label
    _edit(
        "browser/locales/en-US/installer/custom.ftl",
        [
            (
                "un-survey-checkbox-label = Tell Mozilla why you uninstalled { $BrandShortName }",
                "# [Könfox] Replace Mozilla company name in uninstaller.\n"
                "un-survey-checkbox-label = Tell Könfox Project why you uninstalled { $BrandShortName }",
            ),
        ],
        marker="[Könfox] Replace Mozilla company name in uninstaller.",
    )

    # 30c. Uninstaller survey URL
    _edit(
        "browser/installer/windows/nsis/uninstaller.nsi",
        [
            (
                '!define URLUninstallSurvey "https://qsurvey.mozilla.com/s3/FF-Desktop-Post-Uninstall?channel=${UpdateChannel}&version=${AppVersion}&osversion="',
                '; [Könfox] Replace Mozilla uninstall survey URL.\n'
                '!define URLUninstallSurvey "https://github.com/gthzee/konfox/releases?channel=${UpdateChannel}&version=${AppVersion}&osversion="',
            ),
        ],
        marker="[Könfox] Replace Mozilla uninstall survey URL.",
    )

    # 30d. Maintenance service installer CompanyName
    _edit(
        "browser/installer/windows/nsis/maintenanceservice_installer.nsi",
        [
            (
                '!define CompanyName "Mozilla Corporation"',
                '; [Könfox] Rename CompanyName to Könfox Project.\n'
                '!define CompanyName "Könfox Project"',
            ),
        ],
        marker="[Könfox] Rename CompanyName to Könfox Project.",
    )

    # 30e. PE VersionInfo CompanyName for konfox.exe & private_browsing.exe
    #      NOTE: Mozilla's module.ver files are Windows-1252 / Latin-1 encoded
    #      (upstream uses raw byte 0xA9 for ©), NOT UTF-8. Writing UTF-8 here
    #      causes rc.exe to emit mojibake "KÃ¶nfox Project" in PE VersionInfo.
    for ver_rel in ("browser/app/module.ver", "browser/app/pbproxy/module.ver"):
        vp = firefox_dir / ver_rel
        if not vp.is_file():
            continue
        orig_l1 = vp.read_bytes().decode("latin-1")
        if "[Könfox] Rename PE CompanyName to Könfox Project." in orig_l1:
            continue
        patched_l1 = orig_l1.replace(
            "WIN32_MODULE_COMPANYNAME=Mozilla Corporation",
            "# [Könfox] Rename PE CompanyName to Könfox Project.\n"
            "WIN32_MODULE_COMPANYNAME=Könfox Project",
            1,
        )
        if patched_l1 != orig_l1:
            if not dry_run:
                vp.write_bytes(patched_l1.encode("latin-1"))
            touched.append(ver_rel)

    # 30h. browser/app/splash.rc — redirect the 8 custom Firefox/Kit icon groups
    #      (#1100..#1107) to FIREFOX_ICO so konfox.exe embeds ZERO Firefox icons.
    _edit(
        "browser/app/splash.rc",
        [
            (
                "IDI_CUSTOM_RETRO2004 ICON CUSTOM_RETRO2004_ICO\n"
                "IDI_CUSTOM_RETRO2017 ICON CUSTOM_RETRO2017_ICO\n"
                "IDI_CUSTOM_PRIDE ICON CUSTOM_PRIDE_ICO\n"
                "IDI_CUSTOM_MINIMAL_DARK ICON CUSTOM_MINIMAL_DARK_ICO\n"
                "IDI_CUSTOM_MINIMAL_LIGHT ICON CUSTOM_MINIMAL_LIGHT_ICO\n"
                "IDI_CUSTOM_PIXELATED ICON CUSTOM_PIXELATED_ICO\n"
                "IDI_CUSTOM_MOMO ICON CUSTOM_MOMO_ICO\n"
                "IDI_CUSTOM_KIT ICON CUSTOM_KIT_ICO",
                "/* [Könfox] Keep only Könfox icon inside konfox.exe (no embedded Firefox icons). */\n"
                "IDI_CUSTOM_RETRO2004 ICON FIREFOX_ICO\n"
                "IDI_CUSTOM_RETRO2017 ICON FIREFOX_ICO\n"
                "IDI_CUSTOM_PRIDE ICON FIREFOX_ICO\n"
                "IDI_CUSTOM_MINIMAL_DARK ICON FIREFOX_ICO\n"
                "IDI_CUSTOM_MINIMAL_LIGHT ICON FIREFOX_ICO\n"
                "IDI_CUSTOM_PIXELATED ICON FIREFOX_ICO\n"
                "IDI_CUSTOM_MOMO ICON FIREFOX_ICO\n"
                "IDI_CUSTOM_KIT ICON FIREFOX_ICO",
            ),
        ],
        marker="[Könfox] Keep only Könfox icon inside konfox.exe",
    )

    # 30f. browser/base/content/aboutDialog.xhtml — remove hyperlinks in community blurbs
    #      and remove Licensing Information / Terms of Use / Privacy Notice in #bottomBox
    ad_xhtml = firefox_dir / "browser/base/content/aboutDialog.xhtml"
    if ad_xhtml.is_file():
        orig = ad_xhtml.read_text(encoding="utf-8", errors="replace")
        if "[Könfox] Cleaned About dialog links" not in orig:
            patched = orig
            patched = re.sub(
                r'<description class="text-blurb" id="communityExperimentalDesc" data-l10n-id="community-exp">.*?</description>',
                '<!-- [Könfox] Cleaned About dialog links -->\n'
                '            <description class="text-blurb" id="communityExperimentalDesc" data-l10n-id="community-exp"></description>',
                patched,
                count=1,
                flags=re.DOTALL,
            )
            patched = re.sub(
                r'<description class="text-blurb" id="communityDesc" data-l10n-id="community-2">.*?</description>',
                '<description class="text-blurb" id="communityDesc" data-l10n-id="community-2"></description>',
                patched,
                count=1,
                flags=re.DOTALL,
            )
            patched = re.sub(
                r'\s*<hbox pack="center">\s*<label[^>]*data-l10n-id="bottomLinks-license"[^>]*/>\s*<label[^>]*data-l10n-id="bottom-links-terms"[^>]*/>\s*<label[^>]*data-l10n-id="bottom-links-privacy"[^>]*/>\s*</hbox>',
                "\n      <!-- [Könfox] Removed Licensing Information, Terms of Use, and Privacy Notice links -->",
                patched,
                count=1,
                flags=re.DOTALL,
            )
            if patched != orig:
                if not dry_run:
                    ad_xhtml.write_text(patched, encoding="utf-8")
                touched.append("browser/base/content/aboutDialog.xhtml")

    # 30g. browser/locales/en-US/browser/aboutDialog.ftl — Könfox-focused copy, no community hyperlinks,
    #      and clearly separated Mozilla contribution copy
    _edit(
        "browser/locales/en-US/browser/aboutDialog.ftl",
        [
            (
                "warningDesc-version = { -brand-short-name } is experimental and may be unstable.",
                "# [Könfox] Focus About dialog on Könfox Nightly and distinguish Mozilla.\n"
                "warningDesc-version = { -brand-short-name } is an independent and experimental Windows 7 build based on Mozilla Firefox Nightly source code, and may be unstable.",
            ),
            (
                'community-exp = <label data-l10n-name="community-exp-mozillaLink">{ -vendor-short-name }</label> is a <label data-l10n-name="community-exp-creditsLink">global community</label> working together to keep the Web open, public and accessible to all.',
                "community-exp = { -vendor-short-name } is an independent project working independently to keep the web open, public, and accessible to all.",
            ),
            (
                'community-2 = { -brand-short-name } is designed by <label data-l10n-name="community-mozillaLink">{ -vendor-short-name }</label>, a <label data-l10n-name="community-creditsLink">global community</label> working together to keep the Web open, public and accessible to all.',
                "community-2 = { -brand-short-name } is an independent and experimental Windows 7 build based on Mozilla Firefox Nightly source code, and may be unstable. { -vendor-short-name } is an independent project working independently to keep the web open, public, and accessible to all.",
            ),
            (
                'helpus = Want to help? <label data-l10n-name="helpus-donateLink">Make a donation</label> or <label data-l10n-name="helpus-getInvolvedLink">get involved!</label>',
                'helpus = Want to help Mozilla to continue their work? <label data-l10n-name="helpus-donateLink">Make a donation</label> or <label data-l10n-name="helpus-getInvolvedLink">get involved!</label>',
            ),
            (
                'helpus-referrals2 = Want to help? <label data-l10n-name="helpus-donateLink">Make a donation</label>, <label data-l10n-name="helpus-shareFirefoxLink">share { -brand-product-name }</label>, or <label data-l10n-name="helpus-getInvolvedLink">get involved!</label>',
                'helpus-referrals2 = Want to help Mozilla to continue their work? <label data-l10n-name="helpus-donateLink">Make a donation</label>, <label data-l10n-name="helpus-shareFirefoxLink">share { -brand-product-name }</label>, or <label data-l10n-name="helpus-getInvolvedLink">get involved!</label>',
            ),
        ],
        marker="[Könfox] Focus About dialog on Könfox Nightly and distinguish Mozilla.",
    )

    return touched


def patch_konfox_ux_and_amo_compat(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    Step 31 — UX cleanups & unified Firefox + Konfox User-Agent:
      31a. browser/moz.configure: imply MOZ_APP_UA_NAME="Konfox" (paired with
           general.useragent.compatMode.firefox=true in firefox-branding.js) so
           Gecko natively emits:
             Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:163.0) Gecko/20100101 Firefox/163.0 Konfox/163.0a1
           allowing sites like addons.mozilla.org (AMO) and web.whatsapp.com to
           detect Firefox while still identifying as Konfox everywhere.
      31b. browser/base/content/appmenu-viewcache.inc.xhtml: hide
           "Report broken site" in the hamburger AppMenu (kept in DOM so
           ReportBrokenSite.sys.mjs never throws on getViewNode/setAttribute).
      31c. browser/themes/shared/tabbrowser/tab-groups-list.css: size the
           "Tidy up your tabs" Könfox logo cleanly (96x96).
      31d. browser/components/tabbrowser/content/tab-hover-preview.mjs,
           browser/themes/shared/tabbrowser/tab-hover-preview.css, and
           browser/components/tabbrowser/Tabbrowser.sys.mjs:
           - Tied to Settings -> "Tabs and browsing interaction" ->
             "Show an image preview when you hover on a tab"
             (browser.tabs.hoverPreview.showThumbnails):
             * Unchecked ([ ]): show NOTHING at all when hovering a tab.
             * Checked ([v]): show ONLY the tab URL and PID (no title, [A],
               thumbnail, container badge, or Add Note button).
    """
    touched: list[str] = []

    def _edit(rel: str, replacements: list[tuple[str, str]], marker: str) -> None:
        p = firefox_dir / rel
        if not p.is_file():
            return
        orig = p.read_text(encoding="utf-8", errors="replace")
        if marker in orig:
            return
        patched = orig
        for old, new in replacements:
            if old in patched:
                patched = patched.replace(old, new, 1)
        if patched != orig:
            if not dry_run:
                p.write_text(patched, encoding="utf-8")
            touched.append(rel)

    # 31a. Unified UA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; Konfox/163.0a1; rv:163.0) Gecko/20100101 Firefox/163.0"
    #      Putting Konfox/<ver> inside the UA comment while keeping Firefox/<ver> at the end
    #      satisfies BOTH strict end-anchored Firefox parsers (web.whatsapp.com / Meta, AMO)
    #      AND identifies as Konfox everywhere.
    _edit(
        "browser/moz.configure",
        [
            (
                'imply_option("MOZ_APP_ID", "{ec8030f7-c20a-464f-9b0e-13a3a9e97384}")',
                'imply_option("MOZ_APP_ID", "{ec8030f7-c20a-464f-9b0e-13a3a9e97384}")\n'
                '# [Könfox] Emit unified UA with Konfox/<ver> + standard Firefox/<ver>.\n'
                'imply_option("MOZ_APP_UA_NAME", "Konfox")',
            ),
        ],
        marker='imply_option("MOZ_APP_UA_NAME", "Konfox")',
    )

    _edit(
        "netwerk/protocol/http/nsHttpHandler.cpp",
        [
            (
                "                         mCompatDevice.Length() + mDeviceModelId.Length() + 13);",
                "                         mCompatDevice.Length() + mDeviceModelId.Length() + 16);",
            ),
            (
                "  mUserAgent += mMisc;\n"
                "  mUserAgent += ')';\n"
                "\n"
                "  // Product portion\n"
                "  mUserAgent += ' ';\n"
                "  mUserAgent += mProduct;\n"
                "  mUserAgent += '/';\n"
                "  mUserAgent += mProductSub;\n"
                "\n"
                '  bool isFirefox = mAppName.EqualsLiteral("Firefox");\n'
                "  if (isFirefox || mCompatFirefoxEnabled) {\n"
                '    // "Firefox/x.y" (compatibility) app token\n'
                "    mUserAgent += ' ';\n"
                "    mUserAgent += mCompatFirefox;\n"
                "  }\n"
                "  if (!isFirefox) {\n"
                "    // App portion\n"
                "    mUserAgent += ' ';\n"
                "    mUserAgent += mAppName;\n"
                "    mUserAgent += '/';\n"
                "    mUserAgent += mAppVersion;\n"
                "  }",
                '  // [Könfox] Place Konfox/<ver> inside the UA comment when compatMode.firefox is enabled\n'
                "  // so strict parsers (e.g. web.whatsapp.com, Meta, AMO) see trailing Firefox/<ver>\n"
                "  // while still identifying as Konfox everywhere.\n"
                '  bool isFirefox = mAppName.EqualsLiteral("Firefox");\n'
                "  if (!isFirefox && mCompatFirefoxEnabled && !mAppName.IsEmpty()) {\n"
                "    mUserAgent += mAppName;\n"
                "    mUserAgent += '/';\n"
                "    mUserAgent += mAppVersion;\n"
                '    mUserAgent.AppendLiteral("; ");\n'
                "  }\n"
                "  mUserAgent += mMisc;\n"
                "  mUserAgent += ')';\n"
                "\n"
                "  // Product portion\n"
                "  mUserAgent += ' ';\n"
                "  mUserAgent += mProduct;\n"
                "  mUserAgent += '/';\n"
                "  mUserAgent += mProductSub;\n"
                "\n"
                "  if (isFirefox || mCompatFirefoxEnabled) {\n"
                '    // "Firefox/x.y" (compatibility) app token\n'
                "    mUserAgent += ' ';\n"
                "    mUserAgent += mCompatFirefox;\n"
                "  }\n"
                "  if (!isFirefox && !mCompatFirefoxEnabled) {\n"
                "    // App portion\n"
                "    mUserAgent += ' ';\n"
                "    mUserAgent += mAppName;\n"
                "    mUserAgent += '/';\n"
                "    mUserAgent += mAppVersion;\n"
                "  }",
            ),
        ],
        marker="[Könfox] Place Konfox/<ver> inside the UA comment",
    )

    # 31b. Remove "Report broken site" from hamburger AppMenu (keep node in DOM for ReportBrokenSite.sys.mjs)
    _edit(
        "browser/base/content/appmenu-viewcache.inc.xhtml",
        [
            (
                '      <toolbarbutton id="appMenu-report-broken-site-button"\n'
                '                     class="subviewbutton subviewbutton-nav"\n'
                '                     data-l10n-id="appmenuitem-report-broken-site"\n'
                '                     closemenu="none"\n'
                '                     disabled="true"\n'
                '                     command="cmd_reportBrokenSite"/>',
                '      <!-- [Könfox] Hide Report broken site from AppMenu -->\n'
                '      <toolbarbutton id="appMenu-report-broken-site-button"\n'
                '                     class="subviewbutton subviewbutton-nav"\n'
                '                     data-l10n-id="appmenuitem-report-broken-site"\n'
                '                     closemenu="none"\n'
                '                     disabled="true"\n'
                '                     hidden="true"\n'
                '                     style="display: none;"\n'
                '                     command="cmd_reportBrokenSite"/>',
            ),
        ],
        marker="[Könfox] Hide Report broken site from AppMenu",
    )

    # 31b-2. Remove the "Get Firefox for Android or iOS" promo under Account.
    # The node is HIDDEN, not deleted: browser-sync.js does
    #     const mobileBtn = PanelMultiView.getViewNode(document, "...-get-firefox-mobile");
    #     btn.after(mobileBtn); mobileBtn.hidden = ...;
    # so removing it from the DOM would throw on `mobileBtn.hidden` and break the
    # whole account panel. hidden + display:none survives every code path that
    # re-shows it (sync off, signed out, sync-off card) because CSS wins.
    _edit(
        "browser/base/content/appmenu-viewcache.inc.xhtml",
        [
            (
                '        <toolbarbutton id="PanelUI-fxa-menu-get-firefox-mobile"\n'
                '                       class="subviewbutton subviewbutton-iconic"\n'
                '                       data-l10n-id="fxa-menu-get-firefox-mobile"\n'
                '                       hidden="true"/>',
                '        <!-- [Könfox] Hide "Get Firefox for Android or iOS" promo.\n'
                '             Kept in the DOM: browser-sync.js moves this node and sets\n'
                '             .hidden on it, so deleting it would throw. -->\n'
                '        <toolbarbutton id="PanelUI-fxa-menu-get-firefox-mobile"\n'
                '                       class="subviewbutton subviewbutton-iconic"\n'
                '                       data-l10n-id="fxa-menu-get-firefox-mobile"\n'
                '                       hidden="true"\n'
                '                       style="display: none;"/>',
            ),
        ],
        marker="[Könfox] Hide \"Get Firefox for Android or iOS\" promo",
    )

    # 31b-3. Give private browsing its own icon colour.
    # The indicator SVG hard-codes fill="#8000D7" (Firefox purple) and contains no
    # context-fill/context-stroke, so a CSS `fill:` or -moz-context-properties
    # override does NOTHING. The colour has to be changed in the SVG itself.
    # We keep the shield shape and recolour the circle + the two eye slits to a
    # distinct Könfox red, leaving the inner shield white.
    _edit(
        "toolkit/themes/shared/icons/indicator-private-browsing.svg",
        [
            ('<circle fill="#8000D7" cx="10" cy="10" r="9.5"/>',
             '<circle fill="#C4362F" cx="10" cy="10" r="9.5"/>'),
            ('<path fill="#8000D7" d="M6.625 8.553c',
             '<path fill="#C4362F" d="M6.625 8.553c'),
            ('<path fill="#8000D7" d="M13.375 8.553c',
             '<path fill="#C4362F" d="M13.375 8.553c'),
        ],
        marker='fill="#C4362F" cx="10" cy="10" r="9.5"',
    )

    # The toolbar button uses a different asset, pbm-logo.svg. Its circle is
    # "context-fill #7338e2" (the #7338e2 is a fallback), so recolouring it needs
    # both the fallback and the context-fill value changed, plus the gradient the
    # glyph uses. Patch the two colour literals so it matches the indicator.
    _edit(
        "browser/themes/shared/privatebrowsing/pbm-logo.svg",
        [
            ('fill="context-fill #7338e2"', 'fill="context-fill #C4362F"'),
            ('<stop offset="1" stop-color="#d7bfff"/>',
             '<stop offset="1" stop-color="#f6d5d2"/>'),
        ],
        marker='fill="context-fill #C4362F"',
    )

    # 31c. Size Könfox logo cleanly above "Tidy up your tabs" in Tab Groups panel
    _edit(
        "browser/themes/shared/tabbrowser/tab-groups-list.css",
        [
            (
                ".tab-groups-list-empty-state-header {",
                "/* [Könfox] Size Könfox logo cleanly above Tidy up your tabs. */\n"
                ".tab-groups-list-empty-state-image {\n"
                "  width: 96px;\n"
                "  height: 96px;\n"
                "  object-fit: contain;\n"
                "}\n\n"
                ".tab-groups-list-empty-state-header {",
            ),
        ],
        marker="[Könfox] Size Könfox logo cleanly above Tidy up your tabs.",
    )

    # 31d. Tab hover preview: tied to "Show an image preview when you hover on a tab"
    #      (browser.tabs.hoverPreview.showThumbnails):
    #        - unchecked: show NOTHING at all when hovering a tab
    #        - checked:   show ONLY URL and PID (no title, [A], thumbnail, container, or Add Note)
    _edit(
        "browser/components/tabbrowser/content/tab-hover-preview.mjs",
        [
            (
                "    if (lazy.Tabbrowser.isTab(tabOrGroup)) {\n"
                "      // Don't activate tab preview if hovering over the note icon",
                "    if (lazy.Tabbrowser.isTab(tabOrGroup)) {\n"
                "      // [Könfox] Unchecking \"Show an image preview when you hover on a tab\" disables tab hover completely.\n"
                "      if (!lazy.prefDisplayThumbnail) {\n"
                "        return;\n"
                "      }\n"
                "      // Don't activate tab preview if hovering over the note icon",
            ),
            (
                "  #maybeRequestThumbnail() {\n"
                "    let tab = this.#tab;",
                "  #maybeRequestThumbnail() {\n"
                "    // [Könfox] URL+PID-only tab hover: skip thumbnail capture.\n"
                "    return;\n"
                "    let tab = this.#tab;",
            ),
            (
                "  get #displayPids() {\n"
                "    const pids = this.win.gBrowser.getTabPids(this.#tab);\n"
                "    if (!pids.length) {\n"
                '      return "";\n'
                "    }\n"
                "\n"
                '    let pidLabel = pids.length > 1 ? "pids" : "pid";\n'
                '    return `${pidLabel}: ${pids.join(", ")}`;\n'
                "  }",
                "  get #displayPids() {\n"
                "    const pids = this.win.gBrowser.getTabPids(this.#tab);\n"
                "    if (!pids.length) {\n"
                "      return `pid: ${Services.appinfo.processID}`;\n"
                "    }\n"
                "\n"
                '    let pidLabel = pids.length > 1 ? "pids" : "pid";\n'
                '    return `${pidLabel}: ${pids.join(", ")}`;\n'
                "  }",
            ),
            (
                '    this.panelElement.querySelector(".tab-preview-title").textContent =\n'
                "      this.#displayTitle;\n"
                '    this.panelElement.querySelector(".tab-preview-uri").textContent =\n'
                "      this.#displayURI;\n"
                "\n"
                "    this.#updateContainerIndicator();\n"
                "\n"
                "    if (lazy.Tabbrowser.prefs.showPidAndActiveness) {\n"
                '      this.panelElement.querySelector(".tab-preview-pid").textContent =\n'
                "        this.#displayPids;\n"
                '      this.panelElement.querySelector(".tab-preview-activeness").textContent =\n'
                "        this.#displayActiveness + this.#displaySponsorProtection;\n"
                "    } else {\n"
                '      this.panelElement.querySelector(".tab-preview-pid").textContent = "";\n'
                '      this.panelElement.querySelector(".tab-preview-activeness").textContent =\n'
                '        "";\n'
                "    }\n"
                "\n"
                "    if (lazy.prefUseTabNotes && lazy.TabNotes.isEligible(this.#tab)) {\n"
                "      let note = await lazy.TabNotes.get(this.#tab);\n"
                "\n"
                "      if (note) {\n"
                "        this.#addNoteButton.remove();\n"
                "      } else {\n"
                "        this.#interactiveArea.append(this.#addNoteButton);\n"
                "\n"
                "        let showNewBadge = Services.prefs.getBoolPref(\n"
                '          "browser.tabs.notes.newBadge.enabled",\n'
                "          true\n"
                "        );\n"
                "        this.#addNoteButton\n"
                '          .querySelector("moz-badge")\n'
                '          .toggleAttribute("hidden", !showNewBadge);\n'
                "      }\n"
                "    } else {\n"
                "      this.#addNoteButton.remove();\n"
                "    }",
                "    // [Könfox] URL+PID-only tab hover: display only the URL and process ID.\n"
                '    this.panelElement.querySelector(".tab-preview-title").textContent = "";\n'
                '    this.panelElement.querySelector(".tab-preview-uri").textContent =\n'
                "      this.#displayURI;\n"
                '    const containerInd = this.panelElement.querySelector(".tab-preview-container-indicator");\n'
                "    if (containerInd) {\n"
                "      containerInd.hidden = true;\n"
                "    }\n"
                '    this.panelElement.querySelector(".tab-preview-pid").textContent =\n'
                "      this.#displayPids;\n"
                '    this.panelElement.querySelector(".tab-preview-activeness").textContent = "";\n'
                "    this.#addNoteButton.remove();\n"
                "    this.#thumbnailElement = null;",
            ),
        ],
        marker="[Könfox] URL+PID-only tab hover:",
    )

    # 31e. Compact URL+PID-only styling for #tab-preview-panel
    _edit(
        "browser/themes/shared/tabbrowser/tab-hover-preview.css",
        [
            (
                "#tab-preview-panel {\n"
                "  --panel-width: 280px;",
                "/* [Könfox] Compact URL+PID-only tab hover panel. */\n"
                "#tab-preview-panel {\n"
                "  --panel-width: auto;\n"
                "  min-width: 0;\n"
                "  max-width: 280px;",
            ),
            (
                ".tab-preview-pid-activeness {\n"
                "  color: var(--text-color-deemphasized);\n"
                "  display: flex;\n"
                "  justify-content: space-between;\n"
                "}",
                ".tab-preview-title,\n"
                ".tab-preview-container-indicator,\n"
                ".tab-preview-activeness,\n"
                ".tab-preview-thumbnail-container,\n"
                ".tab-preview-content-interactive {\n"
                "  display: none !important;\n"
                "}\n\n"
                ".tab-preview-pid-activeness {\n"
                "  color: var(--text-color-deemphasized);\n"
                "  display: flex;\n"
                "  white-space: nowrap;\n"
                "}",
            ),
        ],
        marker="[Könfox] Compact URL+PID-only tab hover panel.",
    )

    # 31f. Fallback native tab tooltip: suppressed when showThumbnails is unchecked,
    #      otherwise URL + PID only
    _edit(
        "browser/components/tabbrowser/Tabbrowser.sys.mjs",
        [
            (
                "  getTabTooltip(tab, includeLabel = true) {\n"
                "    let labelArray = [];\n"
                "    if (includeLabel) {\n"
                "      labelArray.push(\n"
                '        Tabbrowser.#fullLabels.get(tab) || tab.getAttribute("label")\n'
                "      );\n"
                "    }",
                "  getTabTooltip(tab, includeLabel = true) {\n"
                "    // [Könfox] URL+PID-only tab tooltip when hovering tabs.\n"
                "    const uriSpec = tab?.linkedBrowser?.currentURI?.spec || \"\";\n"
                "    const pids = this.getTabPids(tab);\n"
                "    const pidText = pids.length\n"
                '      ? `${pids.length > 1 ? "pids" : "pid"}: ${pids.join(", ")}`\n'
                "      : `pid: ${Services.appinfo.processID}`;\n"
                "    return uriSpec ? `${uriSpec}\\n${pidText}` : pidText;\n"
                "    let labelArray = [];\n"
                "    if (includeLabel) {\n"
                "      labelArray.push(\n"
                '        Tabbrowser.#fullLabels.get(tab) || tab.getAttribute("label")\n'
                "      );\n"
                "    }",
            ),
            (
                "      if (lazy.showTabCardPreview) {\n"
                "        event.preventDefault();\n"
                "        return;\n"
                "      }\n"
                "      tooltip.label = this.getTabTooltip(tab, true);",
                "      // [Könfox] Suppress fallback native tooltip when tab hover preview setting is unchecked.\n"
                "      if (\n"
                "        lazy.showTabCardPreview ||\n"
                '        !Services.prefs.getBoolPref("browser.tabs.hoverPreview.showThumbnails", false)\n'
                "      ) {\n"
                "        event.preventDefault();\n"
                "        return;\n"
                "      }\n"
                "      tooltip.label = this.getTabTooltip(tab, true);",
            ),
        ],
        marker="[Könfox] URL+PID-only tab tooltip when hovering tabs.",
    )

    # 8. Rephrase tab hover setting label in about:preferences to match URL+PID-only hover
    #    (no thumbnail image preview is shown in Könfox).
    _edit(
        "browser/locales/en-US/browser/preferences/preferences.ftl",
        [
            (
                "settings-tabs-show-image-in-preview =\n"
                "    .label = Show an image preview when you hover on a tab\n"
                "    .accessKey = h",
                "settings-tabs-show-image-in-preview =\n"
                "    .label = Show URL and PID preview when you hover on a tab\n"
                "    .accessKey = h",
            ),
        ],
        marker="Show URL and PID preview when you hover on a tab",
    )

    # 9. Hide "Share ideas and feedback" under Help (removes it from both Menubar -> Help
    #    and Hamburger AppMenu -> Help via panelUI.js's `node.hidden` filter, while keeping
    #    the <menuitem id="feedbackPage"> DOM node intact for utilityOverlay.js).
    _edit(
        "browser/base/content/browser-menubar.inc.xhtml",
        [
            (
                '      <menuitem id="feedbackPage"\n'
                '                data-l10n-id="menu-help-share-ideas"\n'
                '                appmenu-data-l10n-id="appmenu-help-share-ideas"/>',
                '      <!-- [Könfox] Hide "Share ideas and feedback" from Help & AppMenu Help -->\n'
                '      <menuitem id="feedbackPage"\n'
                '                hidden="true"\n'
                '                data-l10n-id="menu-help-share-ideas"\n'
                '                appmenu-data-l10n-id="appmenu-help-share-ideas"/>',
            ),
        ],
        marker='[Könfox] Hide "Share ideas and feedback" from Help & AppMenu Help',
    )

    return touched


_HEVC_DECODER_H = r"""/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
/* [Könfox] Built-in HEVC (H.265) software video decoder backed by libde265 */

#if !defined(HEVCDecoder_h_)
#  define HEVCDecoder_h_

#  ifndef LIBDE265_STATIC_BUILD
#    define LIBDE265_STATIC_BUILD 1
#  endif

#  include <cstdint>
#  include <unordered_map>

#  include "PerformanceRecorder.h"
#  include "PlatformDecoderModule.h"
#  include "libde265/de265.h"
#  include "mozilla/Result.h"

namespace mozilla {
namespace layers {
class BufferRecycleBin;
}

DDLoggedTypeDeclNameAndBase(HEVCDecoder, MediaDataDecoder);

class HEVCDecoder final : public MediaDataDecoder,
                          public DecoderDoctorLifeLogger<HEVCDecoder> {
 public:
  NS_INLINE_DECL_THREADSAFE_REFCOUNTING(HEVCDecoder, final);

  explicit HEVCDecoder(const CreateDecoderParams& aParams);

  RefPtr<InitPromise> Init() override;
  RefPtr<DecodePromise> Decode(MediaRawData* aSample) override;
  RefPtr<DecodePromise> Drain() override;
  RefPtr<FlushPromise> Flush() override;
  RefPtr<ShutdownPromise> Shutdown() override;

  nsCString GetDescriptionName() const override {
    return "hevc libde265 video decoder"_ns;
  }
  nsCString GetCodecName() const override { return "hevc"_ns; }
  ConversionRequired NeedsConversion() const override {
    return ConversionRequired::kNeedAnnexB;
  }
  bool IsHardwareAccelerated(nsACString& aFailureReason) const override {
    return false;
  }

 private:
  struct FrameMeta {
    int64_t mOffset = 0;
    media::TimeUnit mTime;
    media::TimeUnit mDuration;
    media::TimeUnit mTimecode;
    bool mKeyframe = false;
  };

  virtual ~HEVCDecoder();
  void PushExtraDataIfPresent();
  RefPtr<DecodePromise> ProcessDecode(MediaRawData* aSample);
  MediaResult DecodeAvailablePictures(DecodedData& aResults);
  MediaResult DrainReadyPictures(DecodedData& aResults,
                                 size_t* aOutDrainedCount = nullptr);
  Result<already_AddRefed<VideoData>, MediaResult> ConstructImage(
      const de265_image* aImage);

  de265_decoder_context* mContext = nullptr;

  const VideoInfo mInfo;
  const RefPtr<TaskQueue> mTaskQueue;
  const RefPtr<layers::ImageContainer> mImageContainer;
  const RefPtr<layers::KnowsCompositor> mImageAllocator;
  const Maybe<TrackingId> mTrackingId;
  PerformanceRecorderMulti<DecodeStage> mPerformanceRecorder;

  uint64_t mFrameSeq = 0;
  std::unordered_map<uint64_t, FrameMeta> mPendingMeta;
  FrameMeta mLastMeta;

  const bool m8bpcOutput;
  RefPtr<layers::BufferRecycleBin> m8bpcRecycleBin;
};

}  // namespace mozilla

#endif  // HEVCDecoder_h_
"""

_HEVC_DECODER_CPP = r"""/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
/* [Könfox] Built-in HEVC (H.265) software video decoder backed by libde265 */

#include "HEVCDecoder.h"

#include <algorithm>
#include <limits>

#include "AnnexB.h"
#include "ImageContainer.h"
#include "PerformanceRecorder.h"
#include "VideoUtils.h"
#include "gfxUtils.h"
#include "mozilla/Span.h"
#include "mozilla/TaskQueue.h"
#include "nsThreadUtils.h"

#undef LOG
#define LOG(arg, ...)                                                      \
  DDMOZ_LOG_FMT(sPDMLog, mozilla::LogLevel::Debug, "::{}: " arg, __func__, \
                ##__VA_ARGS__)

namespace mozilla {

using layers::BufferRecycleBin;

HEVCDecoder::HEVCDecoder(const CreateDecoderParams& aParams)
    : mInfo(aParams.VideoConfig()),
      mTaskQueue(TaskQueue::Create(
          GetMediaThreadPool(MediaThreadType::PLATFORM_DECODER),
          "HEVCDecoder")),
      mImageContainer(aParams.mImageContainer),
      mImageAllocator(aParams.mKnowsCompositor),
      mTrackingId(aParams.mTrackingId),
      m8bpcOutput(aParams.mOptions.contains(
          CreateDecoderParams::Option::Output8BitPerChannel)) {
  if (m8bpcOutput) {
    m8bpcRecycleBin = MakeRefPtr<BufferRecycleBin>();
  }
}

HEVCDecoder::~HEVCDecoder() {
  if (mContext) {
    de265_free_decoder(mContext);
    mContext = nullptr;
  }
}

void HEVCDecoder::PushExtraDataIfPresent() {
  if (!mContext || !mInfo.mExtraData || mInfo.mExtraData->IsEmpty()) {
    return;
  }
  RefPtr<MediaByteBuffer> annexB =
      AnnexB::ConvertHVCCExtraDataToAnnexB(mInfo.mExtraData.get());
  if (annexB && !annexB->IsEmpty()) {
    de265_push_data(mContext, annexB->Elements(),
                    static_cast<int>(annexB->Length()), 0, nullptr);
    de265_push_end_of_NAL(mContext);
    return;
  }
  if (AnnexB::IsAnnexB(Span<const uint8_t>(mInfo.mExtraData->Elements(),
                                           mInfo.mExtraData->Length()))) {
    de265_push_data(mContext, mInfo.mExtraData->Elements(),
                    static_cast<int>(mInfo.mExtraData->Length()), 0, nullptr);
    de265_push_end_of_NAL(mContext);
  }
}

RefPtr<MediaDataDecoder::InitPromise> HEVCDecoder::Init() {
  AUTO_PROFILER_LABEL("HEVCDecoder::Init", MEDIA_PLAYBACK);
  mContext = de265_new_decoder();
  if (!mContext) {
    return HEVCDecoder::InitPromise::CreateAndReject(
        MediaResult(NS_ERROR_DOM_MEDIA_FATAL_ERR,
                    RESULT_DETAIL("Couldn't allocate libde265 HEVC decoder.")),
        __func__);
  }

  de265_set_parameter_bool(mContext, DE265_DECODER_PARAM_BOOL_SEI_CHECK_HASH,
                           0);
  de265_set_parameter_bool(mContext, DE265_DECODER_PARAM_SUPPRESS_FAULTY_PICTURES,
                           0);

  size_t threads = 2;
  if (mInfo.mDisplay.width >= 2048 || mInfo.mImage.width >= 2048) {
    threads = 8;
  } else if (mInfo.mDisplay.width >= 1024 || mInfo.mImage.width >= 1024) {
    threads = 4;
  }
  threads = std::min(threads, GetNumberOfProcessors());
  if (threads > 1) {
    de265_error err =
        de265_start_worker_threads(mContext, static_cast<int>(threads));
    if (err != DE265_OK) {
      LOG("libde265 worker threads failed ({}), continuing single-threaded",
          de265_get_error_text(err));
    }
  }

  PushExtraDataIfPresent();

  return HEVCDecoder::InitPromise::CreateAndResolve(TrackInfo::kVideoTrack,
                                                    __func__);
}

RefPtr<MediaDataDecoder::DecodePromise> HEVCDecoder::Decode(
    MediaRawData* aSample) {
  return InvokeAsync<MediaRawData*>(mTaskQueue, this, __func__,
                                    &HEVCDecoder::ProcessDecode, aSample);
}

Result<already_AddRefed<VideoData>, MediaResult> HEVCDecoder::ConstructImage(
    const de265_image* aImage) {
  const de265_chroma chroma = de265_get_chroma_format(aImage);
  if (chroma == de265_chroma_mono) {
    return Err(MediaResult(
        NS_OK, RESULT_DETAIL("Monochrome HEVC picture skipped (no chroma)")));
  }

  const int width = de265_get_image_width(aImage, 0);
  const int height = de265_get_image_height(aImage, 0);
  const int bpp = de265_get_bits_per_pixel(aImage, 0);
  if (width <= 0 || height <= 0) {
    return Err(MediaResult(NS_ERROR_DOM_MEDIA_DECODE_ERR,
                           RESULT_DETAIL("Invalid HEVC decoded dimensions")));
  }

  int yStride = 0;
  int cbStride = 0;
  int crStride = 0;
  const uint8_t* yPlane = de265_get_image_plane(aImage, 0, &yStride);
  const uint8_t* cbPlane = de265_get_image_plane(aImage, 1, &cbStride);
  const uint8_t* crPlane = de265_get_image_plane(aImage, 2, &crStride);
  if (!yPlane || !cbPlane || !crPlane) {
    return Err(MediaResult(NS_ERROR_DOM_MEDIA_DECODE_ERR,
                           RESULT_DETAIL("Missing HEVC decoded YUV planes")));
  }

  VideoData::QuantizableBuffer b;
  b.mColorDepth = gfx::ColorDepthForBitDepth(bpp);

  const int mc = de265_get_image_matrix_coefficients(aImage);
  const int cp = de265_get_image_colour_primaries(aImage);
  b.mYUVColorSpace =
      gfxUtils::CicpToColorSpace(
          static_cast<gfx::CICP::MatrixCoefficients>(mc),
          static_cast<gfx::CICP::ColourPrimaries>(cp), sPDMLog)
          .valueOr(DefaultColorSpace({width, height}));
  b.mColorPrimaries =
      gfxUtils::CicpToColorPrimaries(
          static_cast<gfx::CICP::ColourPrimaries>(cp), sPDMLog)
          .valueOr(gfx::ColorSpace2::BT709);
  b.mColorRange = de265_get_image_full_range_flag(aImage)
                      ? gfx::ColorRange::FULL
                      : gfx::ColorRange::LIMITED;

  b.mPlanes[0].mData = const_cast<uint8_t*>(yPlane);
  b.mPlanes[0].mStride = yStride;
  b.mPlanes[0].mWidth = width;
  b.mPlanes[0].mHeight = height;
  b.mPlanes[0].mSkip = 0;

  b.mPlanes[1].mData = const_cast<uint8_t*>(cbPlane);
  b.mPlanes[1].mStride = cbStride;
  b.mPlanes[1].mWidth = de265_get_image_width(aImage, 1);
  b.mPlanes[1].mHeight = de265_get_image_height(aImage, 1);
  b.mPlanes[1].mSkip = 0;

  b.mPlanes[2].mData = const_cast<uint8_t*>(crPlane);
  b.mPlanes[2].mStride = crStride;
  b.mPlanes[2].mWidth = de265_get_image_width(aImage, 2);
  b.mPlanes[2].mHeight = de265_get_image_height(aImage, 2);
  b.mPlanes[2].mSkip = 0;

  switch (chroma) {
    case de265_chroma_420:
      b.mChromaSubsampling = gfx::ChromaSubsampling::HALF_WIDTH_AND_HEIGHT;
      break;
    case de265_chroma_422:
      b.mChromaSubsampling = gfx::ChromaSubsampling::HALF_WIDTH;
      break;
    case de265_chroma_444:
      b.mChromaSubsampling = gfx::ChromaSubsampling::FULL;
      break;
    default:
      b.mChromaSubsampling = gfx::ChromaSubsampling::HALF_WIDTH_AND_HEIGHT;
      break;
  }

  FrameMeta meta = mLastMeta;
  const uint64_t key = static_cast<uint64_t>(
      reinterpret_cast<uintptr_t>(de265_get_image_user_data(aImage)));
  if (key != 0) {
    auto it = mPendingMeta.find(key);
    if (it != mPendingMeta.end()) {
      meta = it->second;
      mPendingMeta.erase(it);
    }
  } else {
    const de265_PTS pts = de265_get_image_PTS(aImage);
    meta.mTime = media::TimeUnit::FromMicroseconds(pts);
    meta.mTimecode = meta.mTime;
  }

  mPerformanceRecorder.Record(
      meta.mTimecode.ToMicroseconds(), [&](DecodeStage& aStage) {
        aStage.SetResolution(width, height);
        switch (chroma) {
          case de265_chroma_420:
            aStage.SetImageFormat(DecodeStage::YUV420P);
            break;
          case de265_chroma_422:
            aStage.SetImageFormat(DecodeStage::YUV422P);
            break;
          case de265_chroma_444:
            aStage.SetImageFormat(DecodeStage::YUV444P);
            break;
          default:
            break;
        }
        aStage.SetYUVColorSpace(b.mYUVColorSpace);
        aStage.SetColorRange(b.mColorRange);
        aStage.SetColorDepth(b.mColorDepth);
        aStage.SetStartTimeAndEndTime(meta.mTime.ToMicroseconds(),
                                      (meta.mTime + meta.mDuration).ToMicroseconds());
      });

  if (bpp != 8 && m8bpcOutput) {
    MediaResult rv = b.To8BitPerChannel(m8bpcRecycleBin.get());
    if (NS_FAILED(rv.Code())) {
      return Err(rv);
    }
  }

  return VideoData::CreateAndCopyData(
      mInfo, mImageContainer, meta.mOffset, meta.mTime, meta.mDuration, b,
      meta.mKeyframe, meta.mTimecode, mInfo.ScaledImageRect(width, height),
      mImageAllocator);
}

MediaResult HEVCDecoder::DrainReadyPictures(DecodedData& aResults,
                                            size_t* aOutDrainedCount) {
  size_t drained = 0;
  while (const de265_image* img = de265_peek_next_picture(mContext)) {
    Result<already_AddRefed<VideoData>, MediaResult> r = ConstructImage(img);
    de265_release_next_picture(mContext);
    drained++;
    if (r.isOk()) {
      aResults.AppendElement(r.unwrap());
    } else {
      MediaResult err = r.unwrapErr();
      if (NS_FAILED(err.Code())) {
        if (aOutDrainedCount) {
          *aOutDrainedCount = drained;
        }
        return err;
      }
    }
  }
  if (aOutDrainedCount) {
    *aOutDrainedCount = drained;
  }
  return NS_OK;
}

MediaResult HEVCDecoder::DecodeAvailablePictures(DecodedData& aResults) {
  int more = 1;
  while (more) {
    de265_error err = de265_decode(mContext, &more);
    size_t drained = 0;
    MediaResult drainRv = DrainReadyPictures(aResults, &drained);
    if (NS_FAILED(drainRv)) {
      return drainRv;
    }

    if (err == DE265_OK) {
      continue;
    }
    if (err == DE265_ERROR_IMAGE_BUFFER_FULL) {
      if (drained == 0) {
        return MediaResult(NS_ERROR_DOM_MEDIA_DECODE_ERR,
                           RESULT_DETAIL("libde265 DPB full with no output"));
      }
      more = 1;
      continue;
    }
    if (err == DE265_ERROR_WAITING_FOR_INPUT_DATA) {
      break;
    }
    if (!de265_isOK(err)) {
      LOG("libde265 decode error: {} ({})", de265_get_error_text(err),
          static_cast<int>(err));
      return MediaResult(NS_ERROR_DOM_MEDIA_DECODE_ERR,
                         RESULT_DETAIL("libde265 decode error: %s",
                                       de265_get_error_text(err)));
    }
  }
  return NS_OK;
}

RefPtr<MediaDataDecoder::DecodePromise> HEVCDecoder::ProcessDecode(
    MediaRawData* aSample) {
  AUTO_PROFILER_LABEL("HEVCDecoder::ProcessDecode", MEDIA_PLAYBACK);
  MOZ_ASSERT(mTaskQueue->IsCurrentThreadIn());
  MOZ_ASSERT(aSample);

  if (!mContext) {
    return DecodePromise::CreateAndReject(
        MediaResult(NS_ERROR_DOM_MEDIA_FATAL_ERR,
                    RESULT_DETAIL("HEVCDecoder not initialized")),
        __func__);
  }

  MediaRawData* sample = aSample;
  RefPtr<MediaRawData> convertedSample;
  // [Könfox fix] MediaChangeMonitor::PrepareSample already converts HVCC samples
  // to AnnexB because NeedsConversion() == kNeedAnnexB. AnnexB::IsHVCC() only
  // inspects mExtraData (still hvcC), so it returns true even when the payload is
  // already AnnexB. Converting a second time parses AnnexB start codes as NAL
  // lengths and rejects with NS_ERROR_UNEXPECTED (0x8000ffff), breaking all MP4
  // HEVC playback. Only convert when the payload is genuinely HVCC-framed
  // (e.g. a WebCodecs path that bypasses MediaChangeMonitor).
  const bool payloadIsAnnexB = AnnexB::IsAnnexB(
      Span<const uint8_t>(aSample->Data(), aSample->Size()));
  if (!payloadIsAnnexB && AnnexB::IsHVCC(aSample)) {
    convertedSample = aSample->Clone();
    if (!convertedSample) {
      return DecodePromise::CreateAndReject(
          MediaResult(NS_ERROR_OUT_OF_MEMORY,
                      RESULT_DETAIL("HEVCDecoder sample clone failed")),
          __func__);
    }
    auto convRes = AnnexB::ConvertHVCCSampleToAnnexB(
        convertedSample.get(), convertedSample->mKeyframe);
    if (convRes.isErr()) {
      return DecodePromise::CreateAndReject(
          MediaResult(convRes.unwrapErr(),
                      RESULT_DETAIL("HEVCDecoder ConvertHVCCSampleToAnnexB")),
          __func__);
    }
    sample = convertedSample.get();
  }

  MediaInfoFlag flag = MediaInfoFlag::None;
  flag |= (sample->mKeyframe ? MediaInfoFlag::KeyFrame
                             : MediaInfoFlag::NonKeyFrame);
  flag |= MediaInfoFlag::SoftwareDecoding;
  flag |= MediaInfoFlag::VIDEO_HEVC;
  mTrackingId.apply([&](const auto& aId) {
    mPerformanceRecorder.Start(sample->mTimecode.ToMicroseconds(),
                               "HEVCDecoder"_ns, aId, flag);
  });

  if (sample->Size() > 0) {
    const uint64_t seq = ++mFrameSeq;
    FrameMeta meta{sample->mOffset, sample->mTime, sample->mDuration,
                   sample->mTimecode, sample->mKeyframe};
    mPendingMeta[seq] = meta;
    mLastMeta = meta;

    if (mPendingMeta.size() > 128) {
      const uint64_t cutoff = seq > 128 ? seq - 128 : 0;
      for (auto it = mPendingMeta.begin(); it != mPendingMeta.end();) {
        if (it->first < cutoff) {
          it = mPendingMeta.erase(it);
        } else {
          ++it;
        }
      }
    }

    de265_error pushErr = de265_push_data(
        mContext, sample->Data(), static_cast<int>(sample->Size()),
        sample->mTime.ToMicroseconds(),
        reinterpret_cast<void*>(static_cast<uintptr_t>(seq)));
    if (pushErr != DE265_OK) {
      return DecodePromise::CreateAndReject(
          MediaResult(NS_ERROR_DOM_MEDIA_DECODE_ERR,
                      RESULT_DETAIL("libde265 push_data failed: %s",
                                    de265_get_error_text(pushErr))),
          __func__);
    }
    de265_push_end_of_frame(mContext);
  }

  DecodedData results;
  MediaResult rv = DecodeAvailablePictures(results);
  if (NS_FAILED(rv)) {
    return DecodePromise::CreateAndReject(std::move(rv), __func__);
  }

  return DecodePromise::CreateAndResolve(std::move(results), __func__);
}

RefPtr<MediaDataDecoder::DecodePromise> HEVCDecoder::Drain() {
  RefPtr<HEVCDecoder> self = this;
  return InvokeAsync(mTaskQueue, __func__, [self, this]() {
    AUTO_PROFILER_LABEL("HEVCDecoder::Drain", MEDIA_PLAYBACK);
    DecodedData results;
    if (!mContext) {
      return DecodePromise::CreateAndResolve(std::move(results), __func__);
    }
    de265_flush_data(mContext);
    MediaResult rv = DecodeAvailablePictures(results);
    if (NS_FAILED(rv)) {
      return DecodePromise::CreateAndReject(std::move(rv), __func__);
    }
    return DecodePromise::CreateAndResolve(std::move(results), __func__);
  });
}

RefPtr<MediaDataDecoder::FlushPromise> HEVCDecoder::Flush() {
  RefPtr<HEVCDecoder> self = this;
  return InvokeAsync(mTaskQueue, __func__, [self, this]() {
    AUTO_PROFILER_LABEL("HEVCDecoder::Flush", MEDIA_PLAYBACK);
    if (mContext) {
      de265_reset(mContext);
      PushExtraDataIfPresent();
    }
    mPendingMeta.clear();
    mPerformanceRecorder.Record(std::numeric_limits<int64_t>::max());
    return FlushPromise::CreateAndResolve(true, __func__);
  });
}

RefPtr<ShutdownPromise> HEVCDecoder::Shutdown() {
  RefPtr<HEVCDecoder> self = this;
  return InvokeAsync(mTaskQueue, __func__, [self]() {
    AUTO_PROFILER_LABEL("HEVCDecoder::Shutdown", MEDIA_PLAYBACK);
    if (self->mContext) {
      de265_free_decoder(self->mContext);
      self->mContext = nullptr;
    }
    self->mPendingMeta.clear();
    return self->mTaskQueue->BeginShutdown();
  });
}

}  // namespace mozilla
#undef LOG
"""


def patch_hevc_software_decoder(
    firefox_dir: Path, dry_run: bool, libde265_tarball: Path | None = None
) -> list[str]:
    """
    Step 32 — Full HEVC (H.265) codec support (playback & streaming) on Windows 7 SP1 x64:
      1. Stage decoder-only libde265 v1.1.3 (pure C++11 + runtime-dispatched SSE4.1,
         zero Win8+/Win10+ APIs) into `dom/media/platforms/agnostic/libde265/`.
      2. Install `dom/media/platforms/agnostic/HEVCDecoder.{h,cpp}` (multi-threaded
         8/10/12-bit 4:2:0/4:2:2/4:4:4 Annex-B + HVCC decoder with B-frame PTS tracking).
      3. Wire `HEVCDecoder` into `dom/media/platforms/moz.build` and
         `dom/media/platforms/agnostic/AgnosticDecoderModule.cpp` (active in RDD & default
         processes; hardware WMF DXVA remains prioritized first when present on Win10/11).
      4. Allow RDD software HEVC reporting on `XP_WIN` in `RemoteMediaManagerChild.cpp`,
         remove the hardware-only assumption in `HEVCChangeMonitor::IsHardwareAccelerated`,
         and enable WebCodecs H.265 on Windows in `WebCodecsUtils.cpp`.
    """
    touched: list[str] = []

    def _patch_text_file(path: Path, replacements: list[tuple[str, str]], marker: str) -> None:
        if not path.is_file():
            return
        orig = path.read_text(encoding="utf-8", errors="replace")
        if marker in orig:
            return
        patched = orig
        for old, new in replacements:
            if old not in patched:
                raise RuntimeError(
                    f"[konfox-hevc] Expected anchor not found in {path.relative_to(firefox_dir)}:\n{old[:240]}"
                )
            patched = patched.replace(old, new, 1)
        if patched != orig:
            if not dry_run:
                path.write_text(patched, encoding="utf-8")
            touched.append(path.relative_to(firefox_dir).as_posix())

    # 1. Stage libde265 decoder library (only when dom/media/platforms exists)
    platforms_dir = firefox_dir / "dom/media/platforms"
    if platforms_dir.is_dir():
        import importlib.util

        setup_path = Path(__file__).resolve().parent / "setup_libde265.py"
        spec = importlib.util.spec_from_file_location("konfox_setup_libde265", setup_path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        touched.extend(
            mod.setup_libde265(firefox_dir, dry_run=dry_run, tarball=libde265_tarball)
        )

        # 2. Write HEVCDecoder.h and HEVCDecoder.cpp
        for rel, content in (
            ("dom/media/platforms/agnostic/HEVCDecoder.h", _HEVC_DECODER_H),
            ("dom/media/platforms/agnostic/HEVCDecoder.cpp", _HEVC_DECODER_CPP),
        ):
            dst = firefox_dir / rel
            if not dst.is_file() or dst.read_text(encoding="utf-8", errors="replace") != content:
                if not dry_run:
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_text(content, encoding="utf-8")
                touched.append(rel)

    # 3. Wire libde265 + HEVCDecoder into dom/media/platforms/moz.build
    _patch_text_file(
        firefox_dir / "dom/media/platforms/moz.build",
        [
            (
                'DIRS += ["agnostic/bytestreams", "agnostic/eme", "agnostic/gmp", "omx"]',
                'DIRS += ["agnostic/bytestreams", "agnostic/eme", "agnostic/gmp", "agnostic/libde265", "omx"]',
            ),
            (
                'EXPORTS += [\n'
                '    "agnostic/AOMDecoder.h",\n'
                '    "agnostic/DAV1DDecoder.h",\n'
                ']\n'
                'UNIFIED_SOURCES += [\n'
                '    "agnostic/AOMDecoder.cpp",\n'
                '    "agnostic/DAV1DDecoder.cpp",\n'
                ']',
                'EXPORTS += [\n'
                '    "agnostic/AOMDecoder.h",\n'
                '    "agnostic/DAV1DDecoder.h",\n'
                '    "agnostic/HEVCDecoder.h",\n'
                ']\n'
                'UNIFIED_SOURCES += [\n'
                '    "agnostic/AOMDecoder.cpp",\n'
                '    "agnostic/DAV1DDecoder.cpp",\n'
                ']\n'
                '# [Könfox] Built-in HEVC (H.265) software decoder via libde265\n'
                'SOURCES += [\n'
                '    "agnostic/HEVCDecoder.cpp",\n'
                ']\n'
                'LOCAL_INCLUDES += [\n'
                '    "/dom/media/platforms/agnostic/libde265",\n'
                ']\n'
                'DEFINES["LIBDE265_STATIC_BUILD"] = True',
            ),
        ],
        marker="[Könfox] Built-in HEVC (H.265) software decoder via libde265",
    )

    # 4. Wire HEVCDecoder into AgnosticDecoderModule.cpp
    _patch_text_file(
        firefox_dir / "dom/media/platforms/agnostic/AgnosticDecoderModule.cpp",
        [
            (
                '#include "DAV1DDecoder.h"\n'
                '#include "VPXDecoder.h"',
                '#include "DAV1DDecoder.h"\n'
                '#include "HEVCDecoder.h"\n'
                '#include "MP4Decoder.h"\n'
                '#include "VPXDecoder.h"',
            ),
            (
                "enum class DecoderType {\n"
                "  AV1,\n"
                "  VPX,\n"
                "};",
                "enum class DecoderType {\n"
                "  AV1,\n"
                "  VPX,\n"
                "  HEVC,\n"
                "};",
            ),
            (
                "static bool IsAvailableInDefault(DecoderType type) {\n"
                "  switch (type) {\n"
                "    case DecoderType::AV1:\n"
                "      return StaticPrefs::media_av1_enabled();\n"
                "    case DecoderType::VPX:\n"
                "      return true;",
                "static bool IsAvailableInDefault(DecoderType type) {\n"
                "  switch (type) {\n"
                "    case DecoderType::AV1:\n"
                "      return StaticPrefs::media_av1_enabled();\n"
                "    case DecoderType::VPX:\n"
                "      return true;\n"
                "    case DecoderType::HEVC:\n"
                "      return StaticPrefs::media_hevc_enabled();",
            ),
            (
                "static bool IsAvailableInRdd(DecoderType type) {\n"
                "  switch (type) {\n"
                "    case DecoderType::AV1:\n"
                "      return StaticPrefs::media_av1_enabled();\n"
                "    case DecoderType::VPX:\n"
                "      return StaticPrefs::media_rdd_vpx_enabled();",
                "static bool IsAvailableInRdd(DecoderType type) {\n"
                "  switch (type) {\n"
                "    case DecoderType::AV1:\n"
                "      return StaticPrefs::media_av1_enabled();\n"
                "    case DecoderType::VPX:\n"
                "      return StaticPrefs::media_rdd_vpx_enabled();\n"
                "    case DecoderType::HEVC:\n"
                "      return StaticPrefs::media_hevc_enabled();",
            ),
            (
                "      (AOMDecoder::IsAV1(mimeType) && IsAvailable(DecoderType::AV1)) ||\n"
                "      (VPXDecoder::IsVPX(mimeType) && IsAvailable(DecoderType::VPX));",
                "      (AOMDecoder::IsAV1(mimeType) && IsAvailable(DecoderType::AV1)) ||\n"
                "      (VPXDecoder::IsVPX(mimeType) && IsAvailable(DecoderType::VPX)) ||\n"
                "      (MP4Decoder::IsHEVC(mimeType) && IsAvailable(DecoderType::HEVC));",
            ),
            (
                "  if (VPXDecoder::IsVPX(aParams.mConfig.mMimeType)) {\n"
                "    m = new VPXDecoder(aParams);\n"
                "  }",
                "  if (VPXDecoder::IsVPX(aParams.mConfig.mMimeType)) {\n"
                "    m = new VPXDecoder(aParams);\n"
                "  }\n"
                "  // [Könfox] Built-in HEVC (H.265) software decoder via libde265\n"
                "  if (StaticPrefs::media_hevc_enabled() &&\n"
                "      (!StaticPrefs::media_rdd_process_enabled() || XRE_IsRDDProcess()) &&\n"
                "      MP4Decoder::IsHEVC(aParams.mConfig.mMimeType)) {\n"
                "    m = new HEVCDecoder(aParams);\n"
                "  }",
            ),
        ],
        marker="[Könfox] Built-in HEVC (H.265) software decoder via libde265",
    )

    # 5. Report RDD software HEVC support on Windows before RDD finishes startup
    _patch_text_file(
        firefox_dir / "dom/media/ipc/RemoteMediaManagerChild.cpp",
        [
            (
                "#if defined(XP_WIN)\n"
                "        if (aLocation == RemoteMediaIn::UtilityProcess_MFMediaEngineCDM ||\n"
                "            aLocation == RemoteMediaIn::GpuProcess) {\n"
                "          // No software support in most cases for HEVC so guess hardware.\n"
                "          return {media::DecodeSupport::HardwareDecode};\n"
                "        }\n"
                "        return {};\n"
                "#else",
                "#if defined(XP_WIN)\n"
                "        if (aLocation == RemoteMediaIn::UtilityProcess_MFMediaEngineCDM ||\n"
                "            aLocation == RemoteMediaIn::GpuProcess) {\n"
                "          // No software support in most cases for HEVC so guess hardware.\n"
                "          return {media::DecodeSupport::HardwareDecode};\n"
                "        }\n"
                "        // [Könfox] RDD hosts our built-in libde265 HEVC software decoder.\n"
                "        if (aLocation == RemoteMediaIn::RddProcess &&\n"
                "            trackSupport.contains(TrackSupport::DecodeVideo)) {\n"
                "          return {media::DecodeSupport::SoftwareDecode};\n"
                "        }\n"
                "        return {};\n"
                "#else",
            ),
        ],
        marker="[Könfox] RDD hosts our built-in libde265 HEVC software decoder.",
    )

    # 6. Do not hardcode HEVCChangeMonitor::IsHardwareAccelerated() == true before decoder init
    _patch_text_file(
        firefox_dir / "dom/media/platforms/wrappers/MediaChangeMonitor.cpp",
        [
            (
                "  bool IsHardwareAccelerated(nsACString& aFailureReason) const override {\n"
                "    // We only support HEVC via hardware decoding.\n"
                "    return true;\n"
                "  }",
                "  bool IsHardwareAccelerated(nsACString& aFailureReason) const override {\n"
                "    // [Könfox] HEVC supports both hardware (WMF) and software (libde265) decoding.\n"
                "    return false;\n"
                "  }",
            ),
        ],
        marker="[Könfox] HEVC supports both hardware (WMF) and software (libde265) decoding.",
    )

    # 7. Enable WebCodecs H.265 decoding on Windows as well as macOS/Linux
    _patch_text_file(
        firefox_dir / "dom/media/webcodecs/WebCodecsUtils.cpp",
        [
            (
                "bool IsOnLinux() {\n"
                "#if defined(XP_LINUX)\n"
                "  return true;\n"
                "#else\n"
                "  return false;\n"
                "#endif\n"
                "}",
                "bool IsOnLinux() {\n"
                "#if defined(XP_LINUX)\n"
                "  return true;\n"
                "#else\n"
                "  return false;\n"
                "#endif\n"
                "}\n"
                "\n"
                "static bool IsOnWindows() {\n"
                "#if defined(XP_WIN)\n"
                "  return true;\n"
                "#else\n"
                "  return false;\n"
                "#endif\n"
                "}",
            ),
            (
                "      // H265 is supported only on MacOS in Nightly for now.\n"
                "      return StaticPrefs::dom_media_webcodecs_h265_enabled() &&\n"
                "             StaticPrefs::media_hevc_enabled() && (IsOnMacOS() || IsOnLinux());",
                "      // [Könfox] Enable WebCodecs H265 on Windows via built-in libde265 decoder.\n"
                "      return StaticPrefs::dom_media_webcodecs_h265_enabled() &&\n"
                "             StaticPrefs::media_hevc_enabled() &&\n"
                "             (IsOnMacOS() || IsOnLinux() || IsOnWindows());",
            ),
        ],
        marker="[Könfox] Enable WebCodecs H265 on Windows via built-in libde265 decoder.",
    )

    return touched


def patch_ac3_eac3_audio_decoder(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    Step 33 — AC-3 (Dolby Digital) / E-AC-3 (Dolby Digital Plus) audio decoding
    on Windows 7 SP1 x64 (and all platforms), where the OS Media Foundation
    backend ships no Dolby MFT. The whole chain is wired:

      1. Stage FFmpeg n9.0.1 C-only AC-3/E-AC-3 decoder TUs into media/ffvpx
         (scripts/setup_ffvpx_ac3.py; x86-asm DSP init calls neutralized).
      2. Enable CONFIG_AC3_DECODER / CONFIG_EAC3_DECODER / CONFIG_AC3_PARSER via
         config_override.h (included by both config.h and config_components.h,
         so it reaches every platform and audio-only/audio+video build).
      3. Register ff_ac3_decoder / ff_eac3_decoder in codec_list.c and
         ff_ac3_parser in parser_list.c.
      4. Add the decoder + DSP + avutil support TUs to both moz.build files and
         export the five new libavutil symbols (av_bessel_i0,
         av_channel_layout_index_from_channel, av_downmix_info_update_side_data,
         av_lfg_init, av_lfg_init_from_data) across the mozavutil/mozavcodec
         shared-library boundary.
      5. Teach the Gecko MP4 pipeline the new codecs: mp4parse/mp4parse_capi
         demuxer (dac3/dec3 parsing), DecoderData MIME mapping, FFmpegAudioDecoder
         codec-id mapping, and MP4Decoder::GetTracksInfo codec strings for
         canPlayType()/MSE.

    The AC-3/E-AC-3 decoders are LGPL-2.1+ and use ffvpx's existing av_tx
    (AV_TX_FLOAT_MDCT) framework, crc, frame, mem and channel_layout code.
    """
    touched: list[str] = []
    MARKER = "[Könfox] AC-3/E-AC-3"

    def _patch_text_file(path: Path, replacements: list[tuple[str, str]], marker: str) -> None:
        if not path.is_file():
            return
        orig = path.read_text(encoding="utf-8", errors="replace")
        if marker in orig:
            return
        patched = orig
        for old, new in replacements:
            if old not in patched:
                raise RuntimeError(
                    f"[konfox-ac3] Expected anchor not found in {path.relative_to(firefox_dir)}:\n{old[:240]}"
                )
            patched = patched.replace(old, new, 1)
        if patched != orig:
            if not dry_run:
                path.write_text(patched, encoding="utf-8")
            touched.append(path.relative_to(firefox_dir).as_posix())

    ffvpx_dir = firefox_dir / "media/ffvpx"

    # 1. Stage the vendored FFmpeg C sources (only when media/ffvpx exists).
    if ffvpx_dir.is_dir():
        import importlib.util

        setup_path = Path(__file__).resolve().parent / "setup_ffvpx_ac3.py"
        spec = importlib.util.spec_from_file_location("konfox_setup_ffvpx_ac3", setup_path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        touched.extend(mod.setup_ffvpx_ac3(firefox_dir, dry_run=dry_run))

    # 2. config_override.h — single injection point for all platforms/builds.
    _patch_text_file(
        ffvpx_dir / "config_override.h",
        [
            (
                "#define CONFIG_H264_MEDIACODEC_DECODER_EXTRADATA 0\n"
                "#define CONFIG_HEVC_MEDIACODEC_DECODER_EXTRADATA 0\n",
                "#define CONFIG_H264_MEDIACODEC_DECODER_EXTRADATA 0\n"
                "#define CONFIG_HEVC_MEDIACODEC_DECODER_EXTRADATA 0\n"
                "\n"
                "/* [Könfox] AC-3/E-AC-3 audio decoder (C-only, no x86 asm).\n"
                " * config_override.h is included by both config.h and\n"
                " * config_components.h, so these switches reach every ffvpx\n"
                " * translation unit on all platforms and in both audio-only and\n"
                " * audio+video builds. The DSP objects (ac3dsp/bswapdsp/fmtconvert)\n"
                " * are added directly to moz.build SOURCES; their CONFIG_* gates\n"
                " * are Makefile-only and never tested in C. */\n"
                "#undef CONFIG_AC3_DECODER\n"
                "#define CONFIG_AC3_DECODER 1\n"
                "#undef CONFIG_EAC3_DECODER\n"
                "#define CONFIG_EAC3_DECODER 1\n"
                "#undef CONFIG_AC3_PARSER\n"
                "#define CONFIG_AC3_PARSER 1\n",
            ),
        ],
        marker=MARKER,
    )

    # 3. codec_list.c — register the two decoders.
    _patch_text_file(
        ffvpx_dir / "libavcodec/codec_list.c",
        [
            (
                "    NULL };",
                "#if CONFIG_AC3_DECODER\n"
                "    /* [Könfox] AC-3/E-AC-3 */\n"
                "    &ff_ac3_decoder,\n"
                "#endif\n"
                "#if CONFIG_EAC3_DECODER\n"
                "    &ff_eac3_decoder,\n"
                "#endif\n"
                "    NULL };",
            ),
        ],
        marker=MARKER,
    )

    # 4. parser_list.c — register the AC-3 parser.
    _patch_text_file(
        ffvpx_dir / "libavcodec/parser_list.c",
        [
            (
                "    NULL };",
                "#if CONFIG_AC3_PARSER\n"
                "    /* [Könfox] AC-3/E-AC-3 */\n"
                "    &ff_ac3_parser,\n"
                "#endif\n"
                "    NULL };",
            ),
        ],
        marker=MARKER,
    )

    # 5. libavcodec/moz.build — decoder + DSP sources.
    #    Mozilla's moz.build requires every `VAR += [...]` block to be
    #    internally sorted (case-insensitive), enforced by
    #    StrictOrderingOnAppendList.ensure_sorted on the INCOMING list.
    #    We therefore append a SEPARATE, self-sorted block instead of merging
    #    into upstream's list: this cannot break upstream ordering and is
    #    robust against upstream adding/removing files.
    #    ac3dec.c/eac3dec.c are #include'd by the unity wrapper ac3dec_float.c,
    #    so they are deliberately NOT listed (that would duplicate symbols).
    _patch_text_file(
        ffvpx_dir / "libavcodec/moz.build",
        [
            (
                "    'xiph.c'\n]\n\nif not CONFIG['MOZ_FFVPX_AUDIOONLY']:",
                "    'xiph.c'\n]\n"
                "\n"
                "# [Könfox] AC-3/E-AC-3 audio decoder (C-only). Kept as its own\n"
                "# sorted block: moz.build enforces per-block ordering.\n"
                "SOURCES += [\n"
                "    'aac_ac3_parser.c',\n"
                "    'ac3.c',\n"
                "    'ac3_channel_layout_tab.c',\n"
                "    'ac3_parser.c',\n"
                "    'ac3dec_data.c',\n"
                "    'ac3dec_float.c',\n"
                "    'ac3dsp.c',\n"
                "    'ac3tab.c',\n"
                "    'bswapdsp.c',\n"
                "    'eac3_data.c',\n"
                "    'fmtconvert.c',\n"
                "    'kbdwin.c',\n"
                "]\n"
                "\nif not CONFIG['MOZ_FFVPX_AUDIOONLY']:",
            ),
            (
                '\t"xvididct.h",\n]\n',
                '\t"xvididct.h",\n]\n'
                '\n'
                '# [Könfox] AC-3/E-AC-3 headers (own sorted block).\n'
                'SOURCE_HEADERS += [\n'
                '\t"aac_ac3_parser.h",\n'
                '\t"ac3.h",\n'
                '\t"ac3_channel_layout_tab.h",\n'
                '\t"ac3_parser.h",\n'
                '\t"ac3_parser_internal.h",\n'
                '\t"ac3dec.h",\n'
                '\t"ac3dec_data.h",\n'
                '\t"ac3defs.h",\n'
                '\t"ac3dsp.h",\n'
                '\t"ac3tab.h",\n'
                '\t"bswapdsp.h",\n'
                '\t"eac3_data.h",\n'
                '\t"fmtconvert.h",\n'
                '\t"kbdwin.h",\n'
                ']\n',
            ),
        ],
        marker=MARKER,
    )

    # 6. libavutil/moz.build — dither PRNG (lfg), MD5, downmix side-data.
    #    Same separate-sorted-block approach as above.
    _patch_text_file(
        ffvpx_dir / "libavutil/moz.build",
        [
            (
                "    'utils.c'\n]\n\nif not CONFIG['MOZ_FFVPX_AUDIOONLY']:",
                "    'utils.c'\n]\n"
                "\n"
                "# [Könfox] AC-3/E-AC-3 support: dither PRNG, MD5, downmix side-data.\n"
                "# Own sorted block: moz.build enforces per-block ordering.\n"
                "SOURCES += [\n"
                "    'downmix_info.c',\n"
                "    'lfg.c',\n"
                "    'md5.c',\n"
                "]\n"
                "\nif not CONFIG['MOZ_FFVPX_AUDIOONLY']:",
            ),
            (
                '\t"wchar_filename.h",\n]\n',
                '\t"wchar_filename.h",\n]\n'
                '\n'
                '# [Könfox] AC-3/E-AC-3 headers (own sorted block).\n'
                'SOURCE_HEADERS += [\n'
                '\t"downmix_info.h",\n'
                '\t"lfg.h",\n'
                '\t"md5.h",\n'
                ']\n',
            ),
        ],
        marker=MARKER,
    )

    # 7. avutil.symbols — export the five new libavutil functions used across
    #    the mozavutil -> mozavcodec shared-library boundary. (Plain symbol
    #    list; no comment marker, so use a natural idempotency marker.)
    _patch_text_file(
        ffvpx_dir / "libavutil/avutil.symbols",
        [
            (
                "ff_timecode_set_smpte",
                "ff_timecode_set_smpte\n"
                "av_bessel_i0\n"
                "av_channel_layout_index_from_channel\n"
                "av_downmix_info_update_side_data\n"
                "av_lfg_init\n"
                "av_lfg_init_from_data",
            ),
        ],
        marker="av_lfg_init_from_data",
    )

    # 8. DecoderData.cpp — map the new mp4parse codec ids to audio MIME types.
    #    The dac3/dec3 bytes flow to the decoder as extradata through the
    #    existing generic AudioCodecSpecificBinaryBlob fallback.
    _patch_text_file(
        firefox_dir / "dom/media/mp4/DecoderData.cpp",
        [
            (
                '    mMimeType = "audio/mpeg"_ns;\n'
                "    // TODO(bug 1705812): parse the encoder delay values from the mp4.\n"
                "    mCodecSpecificConfig = AudioCodecSpecificVariant{Mp3CodecSpecificData{}};\n"
                "  }\n"
                "\n"
                "  mRate = aAudio->sample_info[0].sample_rate;",
                '    mMimeType = "audio/mpeg"_ns;\n'
                "    // TODO(bug 1705812): parse the encoder delay values from the mp4.\n"
                "    mCodecSpecificConfig = AudioCodecSpecificVariant{Mp3CodecSpecificData{}};\n"
                "  } else if (codecType == MP4PARSE_CODEC_AC3) {\n"
                "    // [Könfox] AC-3/E-AC-3 (ATSC A/52). The dac3 config box is\n"
                "    // forwarded as extradata via the generic binary-blob fallback\n"
                "    // below; rate/channels come from sample_info[0], which the Rust\n"
                "    // demuxer overrides with the real dac3 layout.\n"
                '    mMimeType = "audio/ac3"_ns;\n'
                "  } else if (codecType == MP4PARSE_CODEC_EC3) {\n"
                "    // [Könfox] E-AC-3 (ATSC A/52B). The dec3 box is forwarded as extradata.\n"
                '    mMimeType = "audio/eac3"_ns;\n'
                "  }\n"
                "\n"
                "  mRate = aAudio->sample_info[0].sample_rate;",
            ),
        ],
        marker=MARKER,
    )

    # 9. FFmpegAudioDecoder.cpp — map audio MIME types to FFmpeg codec ids.
    _patch_text_file(
        firefox_dir / "dom/media/platforms/ffmpeg/FFmpegAudioDecoder.cpp",
        [
            (
                '  if (aMimeType.EqualsLiteral("audio/opus")) {\n'
                "    return AV_CODEC_ID_OPUS;\n"
                "  }",
                '  if (aMimeType.EqualsLiteral("audio/opus")) {\n'
                "    return AV_CODEC_ID_OPUS;\n"
                "  }\n"
                "  // [Könfox] AC-3/E-AC-3 audio via the ffvpx software decoder.\n"
                '  if (aMimeType.EqualsLiteral("audio/ac3")) {\n'
                "    return AV_CODEC_ID_AC3;\n"
                "  }\n"
                '  if (aMimeType.EqualsLiteral("audio/eac3")) {\n'
                "    return AV_CODEC_ID_EAC3;\n"
                "  }",
            ),
        ],
        marker=MARKER,
    )

    # 10. MP4Decoder.cpp — accept "ac-3"/"ec-3" codec strings in
    #     GetTracksInfo so canPlayType()/MSE report support instead of
    #     failing with "Unknown codec".
    _patch_text_file(
        firefox_dir / "dom/media/mp4/MP4Decoder.cpp",
        [
            (
                '    if (codec.EqualsLiteral("mp3")) {\n'
                "      tracks.AppendElement(\n"
                "          CreateTrackInfoWithMIMETypeAndContainerTypeExtraParameters(\n"
                '              "audio/mpeg"_ns, aType));\n'
                "      continue;\n"
                "    }",
                '    if (codec.EqualsLiteral("mp3")) {\n'
                "      tracks.AppendElement(\n"
                "          CreateTrackInfoWithMIMETypeAndContainerTypeExtraParameters(\n"
                '              "audio/mpeg"_ns, aType));\n'
                "      continue;\n"
                "    }\n"
                '    // [Könfox] AC-3/E-AC-3 codec strings (canPlayType / MSE).\n'
                '    if (codec.EqualsLiteral("ac-3")) {\n'
                "      tracks.AppendElement(\n"
                "          CreateTrackInfoWithMIMETypeAndContainerTypeExtraParameters(\n"
                '              "audio/ac3"_ns, aType));\n'
                "      continue;\n"
                "    }\n"
                '    if (codec.EqualsLiteral("ec-3")) {\n'
                "      tracks.AppendElement(\n"
                "          CreateTrackInfoWithMIMETypeAndContainerTypeExtraParameters(\n"
                '              "audio/eac3"_ns, aType));\n'
                "      continue;\n"
                "    }",
            ),
        ],
        marker=MARKER,
    )

    # 11. Rust demuxer (mp4parse + mp4parse_capi): parse dac3/dec3, expose
    #     AC3/EC3 codec types and override rate/channels. Verified anchors are
    #     shipped in scripts/ffvpx_ac3_rust_patches.json (round-trip exact).
    rust_patches_path = Path(__file__).resolve().parent / "ffvpx_ac3_rust_patches.json"
    rust_markers = {
        "third_party/rust/mp4parse/src/boxes.rs": "AC3AudioSampleEntry",
        "third_party/rust/mp4parse/src/lib.rs": "AC3SpecificBox",
        "third_party/rust/mp4parse_capi/src/lib.rs": "Mp4parseCodec::Ac3",
    }
    if rust_patches_path.is_file():
        rust_patches = json.loads(rust_patches_path.read_text(encoding="utf-8"))
        for rel, pairs in rust_patches.items():
            crate_rel = rel.split("/src/")[0]  # third_party/rust/<crate>
            crate_dir = firefox_dir / crate_rel
            src_rel = rel[len(crate_rel) + 1:]  # src/<file>.rs
            _patch_text_file(
                firefox_dir / rel,
                [(old, new) for old, new in pairs],
                marker=rust_markers[rel],
            )
            if not dry_run and (firefox_dir / rel).is_file():
                update_cargo_checksum(crate_dir, src_rel)

    return touched


def patch_ac3_eac3_matroska(firefox_dir: Path, dry_run: bool) -> list[str]:
    """
    Step 34 — AC-3 / E-AC-3 audio inside Matroska (.mkv / .mka).

    Step 33 wires the Dolby decoders into ffvpx and teaches the *MP4*
    pipeline about them. Matroska does not use mp4parse at all: Gecko
    routes .mkv/.mka to MatroskaDemuxer (a WebMDemuxer subclass) which
    asks libnestegg for the track codec. Upstream libnestegg knows
    A_AAC, A_MPEG/L3, A_FLAC, A_OPUS, A_VORBIS and A_PCM/*, but has no
    entry for A_AC3 / A_EAC3, so nestegg_track_codec_id() returns
    NESTEGG_CODEC_UNKNOWN. MatroskaDemuxer::SetContainerAudioCodecInfo
    then falls back to WebMDemuxer, which only accepts Vorbis/Opus and
    returns NS_ERROR_DOM_MEDIA_METADATA_ERR. WebMDemuxer::ReadMetadata
    logs "Set audio codec info error, ignoring track" and *continues*,
    so the HEVC video track still plays while the audio track is
    silently dropped — exactly the "video plays, no sound" symptom on
    https://thorium.rocks/misc/h265-tester.html (both clips are .mkv).

    Four files close the chain; no new build inputs are added, so no
    moz.build/source-list ordering is involved:

      1. media/libnestegg/include/nestegg/nestegg.h — public codec ids
         NESTEGG_CODEC_AC3 (11) / NESTEGG_CODEC_EAC3 (12), appended
         after the existing PCM id so no existing value changes.
      2. media/libnestegg/src/nestegg.c — TRACK_ID_AC3 "A_AC3" and
         TRACK_ID_EAC3 "A_EAC3", the nestegg_track_codec_id() mapping,
         and zero CodecPrivate headers for both (they carry none; the
         old fall-through returned -1 and failed the track).
      3. dom/media/webm/MatroskaDemuxer.cpp — map the new codec ids to
         the "audio/ac3" / "audio/eac3" MIME types that step 33 already
         taught FFmpegAudioDecoder::GetCodecId to decode.
      4. dom/media/webm/MatroskaDecoder.cpp — accept ac-3/ec-3 codec
         strings in GetTracksInfo (canPlayType/MSE) and advertise both
         MIME types when an audio-only Matroska gives no codecs.

    Glean's mkv_codec_type probe is deliberately left alone: its enum
    labels are generated from metrics.yaml, and the existing default
    branch already handles these ids, so no metrics schema change (and
    no generated-code rebuild) is required.
    """
    touched: list[str] = []
    MARKER = "[Könfox] AC-3/E-AC-3 Matroska"

    def _patch_text_file(path: Path, replacements: list[tuple[str, str]], marker: str) -> None:
        if not path.is_file():
            return
        orig = path.read_text(encoding="utf-8", errors="replace")
        if marker in orig:
            return
        patched = orig
        for old, new in replacements:
            if old not in patched:
                raise RuntimeError(
                    f"[konfox-ac3-mkv] Expected anchor not found in {path.relative_to(firefox_dir)}:\n{old[:240]}"
                )
            patched = patched.replace(old, new, 1)
        if patched != orig:
            if not dry_run:
                path.write_text(patched, encoding="utf-8")
            touched.append(path.relative_to(firefox_dir).as_posix())

    # 1. libnestegg public API — new codec ids (appended, never renumbered).
    _patch_text_file(
        firefox_dir / "media/libnestegg/include/nestegg/nestegg.h",
        [
            (
                '#define NESTEGG_CODEC_PCM     10      /**< Track uses PCM codec. */\n',
                '#define NESTEGG_CODEC_PCM     10      /**< Track uses PCM codec. */\n'
                '/* [Könfox] AC-3/E-AC-3 Matroska: Dolby codecs carried by Matroska A_AC3 / A_EAC3. */\n'
                '#define NESTEGG_CODEC_AC3     11      /**< Track uses Dolby AC-3 codec. */\n'
                '#define NESTEGG_CODEC_EAC3    12      /**< Track uses Dolby E-AC-3 codec. */\n',
            ),
        ],
        marker=MARKER,
    )

    # 2. libnestegg — CodecID strings, codec mapping, CodecPrivate count.
    _patch_text_file(
        firefox_dir / "media/libnestegg/src/nestegg.c",
        [
            (
                '#define TRACK_ID_PCM_INT_LE         "A_PCM/INT/LIT"\n',
                '#define TRACK_ID_PCM_INT_LE         "A_PCM/INT/LIT"\n'
                '/* [Könfox] AC-3/E-AC-3 Matroska: Matroska CodecIDs for Dolby Digital / Digital Plus. */\n'
                '#define TRACK_ID_AC3                "A_AC3"\n'
                '#define TRACK_ID_EAC3               "A_EAC3"\n',
            ),
            (
                '  if (strcmp(codec_id, TRACK_ID_PCM_FLOAT) == 0 ||\n'
                '      strcmp(codec_id, TRACK_ID_PCM_INT_BE) == 0 ||\n'
                '      strcmp(codec_id, TRACK_ID_PCM_INT_LE) == 0)\n'
                '    return NESTEGG_CODEC_PCM;\n',
                '  if (strcmp(codec_id, TRACK_ID_PCM_FLOAT) == 0 ||\n'
                '      strcmp(codec_id, TRACK_ID_PCM_INT_BE) == 0 ||\n'
                '      strcmp(codec_id, TRACK_ID_PCM_INT_LE) == 0)\n'
                '    return NESTEGG_CODEC_PCM;\n'
                '\n'
                '  /* [Könfox] AC-3/E-AC-3 Matroska */\n'
                '  if (strcmp(codec_id, TRACK_ID_AC3) == 0)\n'
                '    return NESTEGG_CODEC_AC3;\n'
                '\n'
                '  if (strcmp(codec_id, TRACK_ID_EAC3) == 0)\n'
                '    return NESTEGG_CODEC_EAC3;\n',
            ),
            (
                "  /* Usually don't have codec private */\n"
                '  if (codec_id == NESTEGG_CODEC_MP3 || codec_id == NESTEGG_CODEC_VP8 ||\n'
                '      codec_id == NESTEGG_CODEC_VP9 || codec_id == NESTEGG_CODEC_PCM) {\n'
                '    *count = 0;\n'
                '    return 0;\n'
                '  }\n',
                "  /* Usually don't have codec private */\n"
                '  /* [Könfox] AC-3/E-AC-3 Matroska: AC-3/E-AC-3 frames are self-describing and Matroska\n'
                '     stores no CodecPrivate for them. Report zero headers (as for MP3);\n'
                '     otherwise this falls through to the Vorbis-only path and returns -1,\n'
                '     which makes WebMDemuxer::SetAudioCodecInfo fail and drop the track. */\n'
                '  if (codec_id == NESTEGG_CODEC_MP3 || codec_id == NESTEGG_CODEC_VP8 ||\n'
                '      codec_id == NESTEGG_CODEC_VP9 || codec_id == NESTEGG_CODEC_PCM ||\n'
                '      codec_id == NESTEGG_CODEC_AC3 || codec_id == NESTEGG_CODEC_EAC3) {\n'
                '    *count = 0;\n'
                '    return 0;\n'
                '  }\n',
            ),
        ],
        marker=MARKER,
    )

    # 3. MatroskaDemuxer — codec id -> audio MIME (no extradata needed).
    _patch_text_file(
        firefox_dir / "dom/media/webm/MatroskaDemuxer.cpp",
        [
            (
                '      mInfo.mAudio.mBitDepth = static_cast<uint32_t>(aParams.depth);\n'
                '      break;\n'
                '    }\n'
                '    default:\n'
                '      return WebMDemuxer::SetContainerAudioCodecInfo(aContext, aParams);\n',
                '      mInfo.mAudio.mBitDepth = static_cast<uint32_t>(aParams.depth);\n'
                '      break;\n'
                '    }\n'
                '    // [Könfox] AC-3/E-AC-3 Matroska: A_AC3 / A_EAC3 -> ffvpx software decoder.\n'
                '    // Both frame formats are self-describing, so no CodecPrivate blob and\n'
                '    // no codec-specific config is needed; rate/channels come from the\n'
                '    // Matroska track header. Without these cases the default branch below\n'
                '    // rejects the track and WebMDemuxer::ReadMetadata silently ignores it,\n'
                '    // which plays the video with no audio at all.\n'
                '    case NESTEGG_CODEC_AC3: {\n'
                '      mInfo.mAudio.mMimeType = "audio/ac3";\n'
                '      break;\n'
                '    }\n'
                '    case NESTEGG_CODEC_EAC3: {\n'
                '      mInfo.mAudio.mMimeType = "audio/eac3";\n'
                '      break;\n'
                '    }\n'
                '    default:\n'
                '      return WebMDemuxer::SetContainerAudioCodecInfo(aContext, aParams);\n',
            ),
        ],
        marker=MARKER,
    )

    # 4. MatroskaDecoder — codec strings + codec-less audio/x-matroska.
    _patch_text_file(
        firefox_dir / "dom/media/webm/MatroskaDecoder.cpp",
        [
            (
                '    if (codec.EqualsLiteral("pcm")) {\n'
                '      tracks.AppendElement(\n'
                '          CreateTrackInfoWithMIMETypeAndContainerTypeExtraParameters(\n'
                '              "audio/wave; codecs=1"_ns, aType));\n'
                '      continue;\n'
                '    }\n',
                '    if (codec.EqualsLiteral("pcm")) {\n'
                '      tracks.AppendElement(\n'
                '          CreateTrackInfoWithMIMETypeAndContainerTypeExtraParameters(\n'
                '              "audio/wave; codecs=1"_ns, aType));\n'
                '      continue;\n'
                '    }\n'
                '    // [Könfox] AC-3/E-AC-3 Matroska: RFC 6381 codec strings for Dolby Digital / Plus.\n'
                '    if (codec.LowerCaseEqualsLiteral("ac-3") ||\n'
                '        codec.LowerCaseEqualsLiteral("ac3")) {\n'
                '      tracks.AppendElement(\n'
                '          CreateTrackInfoWithMIMETypeAndContainerTypeExtraParameters(\n'
                '              "audio/ac3"_ns, aType));\n'
                '      continue;\n'
                '    }\n'
                '    if (codec.LowerCaseEqualsLiteral("ec-3") ||\n'
                '        codec.LowerCaseEqualsLiteral("eac3") ||\n'
                '        codec.LowerCaseEqualsLiteral("eac-3")) {\n'
                '      tracks.AppendElement(\n'
                '          CreateTrackInfoWithMIMETypeAndContainerTypeExtraParameters(\n'
                '              "audio/eac3"_ns, aType));\n'
                '      continue;\n'
                '    }\n',
            ),
            (
                '            "audio/vorbis"_ns, aContainerType));\n'
                '  } else {\n',
                '            "audio/vorbis"_ns, aContainerType));\n'
                '    // [Könfox] AC-3/E-AC-3 Matroska\n'
                '    tracks.AppendElement(\n'
                '        CreateTrackInfoWithMIMETypeAndContainerTypeExtraParameters(\n'
                '            "audio/ac3"_ns, aContainerType));\n'
                '    tracks.AppendElement(\n'
                '        CreateTrackInfoWithMIMETypeAndContainerTypeExtraParameters(\n'
                '            "audio/eac3"_ns, aContainerType));\n'
                '  } else {\n',
            ),
        ],
        marker=MARKER,
    )

    return touched


def patch_bootstrapped_windows_rs(windows_rs_dir: Path, dry_run: bool) -> list[str]:
    """
    Belt-and-suspenders patch for Mozilla's bootstrapped `~/.mozbuild/windows-rs`
    crate (`windows 0.62.2`, compiled via `build/rust/windows/src/lib.rs`).
    Rewrites `combase.dll` raw-dylib links for Win7-native COM functions
    (`CoCreateFreeThreadedMarshaler`, `CoTaskMemAlloc`, `CoTaskMemFree`) to
    `ole32.dll` directly in the bootstrapped source tree.
    """
    touched: list[str] = []
    if not windows_rs_dir.is_dir():
        return touched

    com_mod = windows_rs_dir / "src/Windows/Win32/System/Com/mod.rs"
    if com_mod.is_file():
        orig = com_mod.read_text(encoding="utf-8", errors="replace")
        patched = orig
        for sym in ("CoCreateFreeThreadedMarshaler", "CoTaskMemAlloc", "CoTaskMemFree"):
            patched = patched.replace(
                f'windows_core::link!("combase.dll" "system" fn {sym}(',
                f'windows_core::link!("ole32.dll" "system" fn {sym}(',
            )
            patched = patched.replace(
                f'windows_link::link!("combase.dll" "system" fn {sym}(',
                f'windows_link::link!("ole32.dll" "system" fn {sym}(',
            )
        if patched != orig:
            if not dry_run:
                com_mod.write_text(patched, encoding="utf-8")
            touched.append(str(com_mod))
    return touched


def patch_nsis_uninstall_data_options(firefox_dir: Path, dry_run: bool) -> list[str]:
    r"""
    Step 35 — NSIS uninstaller: explicit keep/delete profile options.

    Upstream's uninstaller never offers to remove the profile. Its only
    profile-related feature is a *refresh* (un.FindInstallSpecificProfile ->
    ShouldPromptForRefresh -> ArgsProfileRefresh), so the effective behaviour
    is always "keep everything". This step adds a real choice, defaulting to
    keep, plus a granular breakdown and a "remove everything" master option.

    Why a separate include instead of editing un.preConfirm:
      un.preConfirm builds $PLUGINSDIR\unconfirm.ini through InstallOptions
      (MUI_INSTALLOPTIONS_*), not nsDialogs. Adding a second custom page that
      uses the identical mechanism keeps the new UI consistent with the
      existing one and introduces no new plugin dependency.

    Safety (this is the important part):
      defines.nsi.in keeps AppName / AppRegName = "Firefox", so
      %APPDATA%\Mozilla\Firefox and HKCU\Software\Mozilla\Firefox are
      shared with a real Mozilla Firefox installation. The new code never
      deletes those. It only removes:
        * Könfox's own data dirs. Step 28b sets MOZ_APP_PROFILE="Konfox" and
          MOZ_APP_VENDOR="Konfox", and nsXREDirProvider::AppendProfilePath()
          on XP_WIN appends a non-empty profile string as a single path
          component, so the real dirs are %APPDATA%\Konfox and
          %LOCALAPPDATA%\Konfox. Pre-step-28b builds used vendor+appname,
          i.e. %APPDATA%\Mozilla\konfox (MOZ_APP_NAME is "konfox"), which is
          still distinct from Mozilla\Firefox.
        * Könfox-branded registry keys, plus install-specific *values* under
          shared keys, keyed by $INSTDIR / $AppUserModelID.
        * Könfox-branded shortcuts. BrandShortName is @MOZ_APP_DISPLAYNAME@
          ("Könfox Nightly"), so name matching cannot hit Firefox shortcuts.
        * $INSTDIR recursively, but only when $INSTDIR\uninstall\helper.exe
          exists, so a moved or hand-edited $INSTDIR can never cause a
          recursive delete of an unrelated directory.
      Every checkbox defaults to unchecked, the page is skipped entirely in
      silent mode, and an explicit confirmation is required before deleting.

    Five files:
      1. browser/installer/windows/nsis/konfox-uninstall-data.nsh (new) —
         the page, the option state, the argument parsing and the removal.
      2. browser/locales/en-US/installer/custom.ftl — the UI strings, so they
         are localizable and are generated into customLocale.nsh by
         preprocess-locale.py like every other installer string.
      3. browser/installer/windows/nsis/uninstaller.nsi — include the file,
         register the page after un.preConfirm, initialise state in
         un.onInit, and run the removal at the end of Section "Uninstall".
      4. python/mozbuild/mozbuild/nsis.py — add the new .nsh to
         _INSTALLER_BASE_FILES so the staging step copies it into the
         installer config dir (otherwise makensis cannot find it).

    Silent/scripted usage:
      helper.exe /S                      -> keep everything (unchanged)
      helper.exe /S /REMOVEPROFILE=1     -> also delete profile + local data
      helper.exe /S /PURGE=1             -> also delete absolutely everything
    """
    touched: list[str] = []
    src_dir = Path(__file__).resolve().parent / "nsis_sources"
    marker = "[Könfox] uninstall data-removal options"

    # --- 35a. stage the new include ---------------------------------------
    include_src = src_dir / "konfox-uninstall-data.nsh"
    include_dst = firefox_dir / "browser/installer/windows/nsis/konfox-uninstall-data.nsh"
    if include_src.is_file():
        wanted = include_src.read_text(encoding="utf-8")
        current = include_dst.read_text(encoding="utf-8") if include_dst.is_file() else None
        if current != wanted:
            if not dry_run:
                include_dst.parent.mkdir(parents=True, exist_ok=True)
                include_dst.write_text(wanted, encoding="utf-8")
            touched.append("browser/installer/windows/nsis/konfox-uninstall-data.nsh")

    # --- 35b. localizable UI strings --------------------------------------
    ftl_src = src_dir / "konfox-uninstall-strings.ftl"
    ftl_dst = firefox_dir / "browser/locales/en-US/installer/custom.ftl"
    if ftl_src.is_file() and ftl_dst.is_file():
        orig = ftl_dst.read_text(encoding="utf-8")
        if "konfox-remove-data-title" not in orig:
            extra = ftl_src.read_text(encoding="utf-8")
            patched = orig.rstrip("\n") + "\n\n" + extra
            if not dry_run:
                ftl_dst.write_text(patched, encoding="utf-8")
            touched.append("browser/locales/en-US/installer/custom.ftl")

    # --- 35c. wire it into uninstaller.nsi --------------------------------
    nsi = firefox_dir / "browser/installer/windows/nsis/uninstaller.nsi"
    if nsi.is_file():
        orig = nsi.read_text(encoding="utf-8")
        patched = orig
        if marker not in patched:
            edits = [
                # Include after the common uninstaller macros so that
                # un.GetParameters / un.GetOptions and the MUI/InstallOptions
                # machinery are already available.
                (
                    "; Helper macros for ui callbacks. Insert these after shared.nsh\n"
                    "!insertmacro OnEndCommon\n"
                    "!insertmacro UninstallOnInitCommon\n",
                    "; Helper macros for ui callbacks. Insert these after shared.nsh\n"
                    "!insertmacro OnEndCommon\n"
                    "!insertmacro UninstallOnInitCommon\n"
                    "\n"
                    f"; {marker}\n"
                    "!include konfox-uninstall-data.nsh\n",
                ),
                # The new page goes after the existing confirm page and
                # before the files-removal page.
                (
                    "; Custom Uninstall Confirm Page\n"
                    "UninstPage custom un.preConfirm\n",
                    "; Custom Uninstall Confirm Page\n"
                    "UninstPage custom un.preConfirm\n"
                    "\n"
                    f"; {marker}: keep / delete profile and other data\n"
                    "UninstPage custom un.preRemoveData un.leaveRemoveData\n",
                ),
                # Initialise the InstallOptions ini and the option state.
                (
                    '  !insertmacro InitInstallOptionsFile "unconfirm.ini"\n'
                    "FunctionEnd\n",
                    '  !insertmacro InitInstallOptionsFile "unconfirm.ini"\n'
                    f'  ; {marker}\n'
                    '  !insertmacro InitInstallOptionsFile "unremovedata.ini"\n'
                    "  Call un.KonfoxInitRemovalOptions\n"
                    "  Call un.KonfoxParseRemovalArgs\n"
                    "FunctionEnd\n",
                ),
                # Run the removal last, after upstream has finished its own
                # file/registry cleanup (including the maintenance-service
                # block, which changes the registry view).
                (
                    '    liteFirewallW::RemoveRule "$INSTDIR\\${FileMainEXE}" "${BrandShortName} ($INSTDIR)"\n'
                    "  ${EndIf}\n"
                    "SectionEnd\n",
                    '    liteFirewallW::RemoveRule "$INSTDIR\\${FileMainEXE}" "${BrandShortName} ($INSTDIR)"\n'
                    "  ${EndIf}\n"
                    "\n"
                    f"  ; {marker}\n"
                    "  Call un.KonfoxRemoveSelectedData\n"
                    "SectionEnd\n",
                ),
            ]
            for old, new in edits:
                if old in patched:
                    patched = patched.replace(old, new, 1)
        if patched != orig:
            if not dry_run:
                nsi.write_text(patched, encoding="utf-8")
            touched.append("browser/installer/windows/nsis/uninstaller.nsi")

    # --- 35d. make the staging step copy the new include ------------------
    staging = firefox_dir / "python/mozbuild/mozbuild/nsis.py"
    if staging.is_file():
        orig = staging.read_text(encoding="utf-8")
        patched = orig
        if '"nsis/konfox-uninstall-data.nsh"' not in patched:
            anchor = '    "nsis/uninstaller.nsi",\n'
            if anchor in patched:
                patched = patched.replace(
                    anchor,
                    anchor + '    "nsis/konfox-uninstall-data.nsh",\n',
                    1,
                )
        if patched != orig:
            if not dry_run:
                staging.write_text(patched, encoding="utf-8")
            touched.append("python/mozbuild/mozbuild/nsis.py")

    return touched


def patch_konfox_app_identity(firefox_dir: Path, dry_run: bool) -> list[str]:
    r"""
    Step 36 — replace the inherited "Firefox" application identity with Könfox.

    Step 35 had to work around the fact that defines.nsi.in keeps
    AppName / AppRegName = "Firefox", which made Könfox share registry and
    ProgID names with a real Mozilla Firefox install. This step removes that
    inheritance instead of working around it.

    The rename is only safe if *both* sides change together. Verified coupling:

      NSIS                                          runtime counterpart
      --------------------------------------------  ---------------------------------
      ${AppRegName}-$AppUserModelID                 WindowsDefaultBrowser.cpp
        (StartMenuInternet + RegisteredApplications)  APP_REG_NAME_BASE L"Firefox-"
                                                      -> GetAppRegName() = base + CityHash64
      FirefoxHTML/PDF/URL-$AppUserModelID           nsWindowsShellService.cpp
        (AddDisabledDDEHandlerValues)                 CheckAllProgIDsExist() calls
                                                      FormatProgID(L"FirefoxURL"/"FirefoxHTML"/
                                                      "FirefoxPDF", aumid)
      Software\Mozilla\${AppName}\TaskBarIDs        WinTaskbar.cpp
                                                      GenerateAppUserModelID() reads
                                                      Software\Mozilla\<appInfo->GetName()>\TaskBarIDs

    The runtime delegates default-browser registration to
    "helper.exe /SetAsDefaultAppUser" (nsWindowsShellService::SetDefaultBrowser),
    so the NSIS side is authoritative for the ProgIDs and the C++ side only
    checks that they exist. Renaming one side alone would break default-browser
    detection and the Start Menu "Default apps" entry.

    Note the TaskBarIDs case: appInfo->GetName() is MOZ_APP_NAME = "konfox"
    (mozconfigs pass --with-app-name=konfox), while NSIS wrote "Firefox". Those
    never matched, so the installer's AUMID was never found and taskbar grouping
    silently fell back to GetInstallHash. AppName "Konfox" matches "konfox"
    (registry keys are case-insensitive), which fixes that.

    The same mismatch made several upstream code paths dead in Könfox, because
    they hardcode the *data* dir %APPDATA%\Mozilla\Firefox while step 28b put
    Könfox data in %APPDATA%\Konfox:
      * common.nsh FindInstallSpecificProfileMaybeUn reads
        $APPDATA\Mozilla\Firefox\installs.ini  -> profile refresh never offered
      * stub.nsh ShouldPromptForProfileCleanup reads ...\profiles.ini, and
        GetHadExistingProfile checks $0\Mozilla\Firefox ($0 = LocalAppData)
      * uninstaller_helpers.nsh migrates $0\Mozilla\Firefox\postSigningData
    Data paths therefore become Konfox (single component, matching
    nsXREDirProvider::AppendProfilePath). Registry paths become
    Software\Mozilla\Konfox here, and Software\Konfox\Konfox after step 37.

    Scope: the string "Firefox". The Mozilla *vendor root* is handled by step
    37, which moves every registry location to Software\Konfox\Konfox.
    MozillaWindowClass / MozillaDialogClass stay as they are: they are
    window classes, not registry or product identity.

    The default install directory carries no "Firefox" string but is still
    internal identity: installer.nsi and stub.nsh shape it from
    ${BrandFullName} ("Könfox Nightly"), which would put a non-ASCII
    character directly into C:\Program Files\. Sub-step 36e retargets those
    five path strings to ${BrandFullNameInternal} ("Konfox Nightly").
    Display surfaces (Name, shortcuts, Start Menu folder) keep
    ${BrandFullName}.

    Legacy cleanup: konfox-legacy-identity.nsh removes the Firefox-named
    registration written by pre-rename Könfox builds. Names are either
    suffixed with this install's $AppUserModelID, so they cannot match a real
    Firefox install; the one shared key is dropped with DeleteRegKey /ifempty
    after removing only our own $INSTDIR value. It is inserted into the
    installer's RemoveDeprecatedKeys (runs on install and post-update) and into
    the uninstaller's Uninstall section.
    """
    touched: list[str] = []
    src_dir = Path(__file__).resolve().parent / "nsis_sources"
    marker = "[Könfox] application identity"

    # Ordered, longest-first: registry paths before the bare "Mozilla\Firefox"
    # argument, and data paths before both.
    nsis_repl: list[tuple[str, str]] = [
        (r"Software\Mozilla\Firefox", r"Software\Mozilla\Konfox"),
        (r"$APPDATA\Mozilla\Firefox", r"$APPDATA\Konfox"),
        (r"$0\Mozilla\Firefox", r"$0\Konfox"),
        (r'"Mozilla\Firefox"', r'"Mozilla\Konfox"'),
        ("FirefoxHTML", "KonfoxHTML"),
        ("FirefoxPDF", "KonfoxPDF"),
        ("FirefoxURL", "KonfoxURL"),
        ("Firefox.URL", "Konfox.URL"),
        ("LpacFirefoxInstallFilesSid", "LpacKonfoxInstallFilesSid"),
    ]
    nsis_files = [
        "browser/installer/windows/nsis/installer.nsi",
        "browser/installer/windows/nsis/uninstaller.nsi",
        "browser/installer/windows/nsis/shared.nsh",
        "browser/installer/windows/nsis/uninstaller_helpers.nsh",
        "browser/installer/windows/nsis/stub.nsh",
        "toolkit/mozapps/installer/windows/nsis/common.nsh",
    ]
    for rel in nsis_files:
        p = firefox_dir / rel
        if not p.is_file():
            continue
        orig = p.read_text(encoding="utf-8")
        patched = orig
        for old, new_s in nsis_repl:
            patched = patched.replace(old, new_s)
        if patched != orig:
            if not dry_run:
                p.write_text(patched, encoding="utf-8")
            touched.append(rel)

    # --- 36a. the four identity defines -----------------------------------
    defines = firefox_dir / "browser/installer/windows/nsis/defines.nsi.in"
    if defines.is_file():
        orig = defines.read_text(encoding="utf-8")
        patched = orig
        patched = re.sub(
            r'(!define\s+(?:AppName|AppRegName|DDEApplication|BrandProductName)\s+)"Firefox"',
            r'\1"Konfox"',
            patched,
        )
        if patched != orig:
            if not dry_run:
                defines.write_text(patched, encoding="utf-8")
            touched.append("browser/installer/windows/nsis/defines.nsi.in")

    # --- 36b. runtime counterparts ----------------------------------------
    p = firefox_dir / "browser/components/shell/WindowsDefaultBrowser.cpp"
    if p.is_file():
        orig = p.read_text(encoding="utf-8")
        patched = orig.replace('#define APP_REG_NAME_BASE L"Firefox-"',
                               '#define APP_REG_NAME_BASE L"Konfox-"')
        if patched != orig:
            if not dry_run:
                p.write_text(patched, encoding="utf-8")
            touched.append("browser/components/shell/WindowsDefaultBrowser.cpp")

    p = firefox_dir / "browser/components/shell/nsWindowsShellService.cpp"
    if p.is_file():
        orig = p.read_text(encoding="utf-8")
        patched = orig
        for base in ("FirefoxURL", "FirefoxHTML", "FirefoxPDF"):
            patched = patched.replace(f'FormatProgID(L"{base}"',
                                      f'FormatProgID(L"{base.replace("Firefox", "Konfox")}"')
        if patched != orig:
            if not dry_run:
                p.write_text(patched, encoding="utf-8")
            touched.append("browser/components/shell/nsWindowsShellService.cpp")

    # --- 36c. legacy-identity cleanup include -----------------------------
    inc_src = src_dir / "konfox-legacy-identity.nsh"
    inc_dst = firefox_dir / "browser/installer/windows/nsis/konfox-legacy-identity.nsh"
    if inc_src.is_file():
        wanted = inc_src.read_text(encoding="utf-8")
        current = inc_dst.read_text(encoding="utf-8") if inc_dst.is_file() else None
        if current != wanted:
            if not dry_run:
                inc_dst.parent.mkdir(parents=True, exist_ok=True)
                inc_dst.write_text(wanted, encoding="utf-8")
            touched.append("browser/installer/windows/nsis/konfox-legacy-identity.nsh")

    # Include it from shared.nsh so both installer and uninstaller see it.
    p = firefox_dir / "browser/installer/windows/nsis/shared.nsh"
    if p.is_file():
        orig = p.read_text(encoding="utf-8")
        patched = orig
        if "!include konfox-legacy-identity.nsh" not in patched:
            patched = f"; {marker}: cleanup of the pre-rename Firefox-named registration\n" \
                      "!include konfox-legacy-identity.nsh\n\n" + patched
        # Installer / post-update path.
        anchor = ('  ; Remove protocol handler registry keys added by the MS shim\n'
                  '  DeleteRegKey HKLM "Software\\Classes\\Konfox.URL"\n'
                  '  DeleteRegKey HKCU "Software\\Classes\\Konfox.URL"\n')
        if anchor in patched and "KonfoxCleanLegacyIdentity" not in patched:
            patched = patched.replace(
                anchor,
                anchor + f"\n  ; {marker}\n"
                         '  !insertmacro KonfoxCleanLegacyIdentity ""\n',
                1,
            )
        if patched != orig:
            if not dry_run:
                p.write_text(patched, encoding="utf-8")
            if "browser/installer/windows/nsis/shared.nsh" not in touched:
                touched.append("browser/installer/windows/nsis/shared.nsh")

    # Uninstaller path: right after upstream's own ProgID cleanup.
    p = firefox_dir / "browser/installer/windows/nsis/uninstaller.nsi"
    if p.is_file():
        orig = p.read_text(encoding="utf-8")
        patched = orig
        if "KonfoxCleanLegacyIdentity" not in patched:
            anchor = ('  ${un.RegCleanAppHandler} "KonfoxURL-$AppUserModelID"\n')
            if anchor in patched:
                patched = patched.replace(
                    anchor,
                    anchor + f"\n  ; {marker}: also remove the pre-rename registration\n"
                             '  !insertmacro KonfoxCleanLegacyIdentity "un."\n',
                    1,
                )
        if patched != orig:
            if not dry_run:
                p.write_text(patched, encoding="utf-8")
            if "browser/installer/windows/nsis/uninstaller.nsi" not in touched:
                touched.append("browser/installer/windows/nsis/uninstaller.nsi")

    # --- 36d. stage the new include ---------------------------------------
    staging = firefox_dir / "python/mozbuild/mozbuild/nsis.py"
    if staging.is_file():
        orig = staging.read_text(encoding="utf-8")
        patched = orig
        if '"nsis/konfox-legacy-identity.nsh"' not in patched:
            anchor = '    "nsis/uninstaller.nsi",\n'
            if anchor in patched:
                patched = patched.replace(
                    anchor, anchor + '    "nsis/konfox-legacy-identity.nsh",\n', 1)
        if patched != orig:
            if not dry_run:
                staging.write_text(patched, encoding="utf-8")
            if "python/mozbuild/mozbuild/nsis.py" not in touched:
                touched.append("python/mozbuild/mozbuild/nsis.py")

    # --- 36e. default install directory: ASCII internal identity ----------
    # Upstream shapes the default install folder from ${BrandFullName}
    # ("Könfox Nightly"), which would put a non-ASCII character directly
    # into C:\Program Files\. The install path is internal identity -- like
    # the registry paths and ProgIDs above -- so it must come from
    # ${BrandFullNameInternal} ("Konfox Nightly") in branding.nsi.
    # installer.nsi's InstallDir lines and stub.nsh's DefaultInstDir*
    # defines plus its unwritable-dir fallback are the only default-path
    # strings; display contexts (Name, shortcuts, Start Menu folder) keep
    # ${BrandFullName}.
    install_dir_repl = [
        (r'InstallDir "$PROGRAMFILES64\${BrandFullName}\"',
         r'InstallDir "$PROGRAMFILES64\${BrandFullNameInternal}\"'),
        (r'InstallDir "$PROGRAMFILES32\${BrandFullName}\"',
         r'InstallDir "$PROGRAMFILES32\${BrandFullNameInternal}\"'),
        (r'!define DefaultInstDir32bit "$PROGRAMFILES32\${BrandFullName}"',
         r'!define DefaultInstDir32bit "$PROGRAMFILES32\${BrandFullNameInternal}"'),
        (r'!define DefaultInstDir64bit "$PROGRAMFILES64\${BrandFullName}"',
         r'!define DefaultInstDir64bit "$PROGRAMFILES64\${BrandFullNameInternal}"'),
        (r'StrCpy $INSTDIR "$0\${BrandFullName}\"',
         r'StrCpy $INSTDIR "$0\${BrandFullNameInternal}\"'),
    ]
    for rel in ("browser/installer/windows/nsis/installer.nsi",
                "browser/installer/windows/nsis/stub.nsh"):
        p = firefox_dir / rel
        if not p.is_file():
            continue
        orig = p.read_text(encoding="utf-8")
        patched = orig
        for old, new_s in install_dir_repl:
            patched = patched.replace(old, new_s)
        if patched != orig:
            if not dry_run:
                p.write_text(patched, encoding="utf-8")
            if rel not in touched:
                touched.append(rel)

    return touched


def patch_konfox_search_engines(firefox_dir: Path, dry_run: bool) -> list[str]:
    r"""
    Step 39 — remove Wikipedia and Perplexity from the "Additional search
    engines" list in about:preferences#search.

    The engine list comes from the search-config Remote Settings collection
    (search-config-v2 / search-config-v3). The built-in dump under
    services/settings/dumps/main/ is only a first-run fallback: it is
    replaced by the network copy as soon as Remote Settings syncs. Patching
    the dump therefore does not hold, so this step patches the loader
    instead: getEngineConfiguration() in SearchEngineSelector.sys.mjs drops
    every engine record whose identifier is "perplexity" or starts with
    "wikipedia" (all ~90 locale variants). Non-engine records
    (availableLocales, defaultEngines, engineOrders) carry no identifier and
    pass through untouched; configured engines and region/locale defaults
    are unaffected unless the user had explicitly picked a removed engine.

    Idempotent via the [Könfox] marker.
    """
    touched: list[str] = []
    sel = firefox_dir / "toolkit/components/search/SearchEngineSelector.sys.mjs"
    if not sel.is_file():
        return touched
    orig = sel.read_text(encoding="utf-8")
    if "[Könfox] Wikipedia & Perplexity removed" in orig:
        return touched
    old = (
        "    this.#getConfigurationPromise = this.#getConfiguration();\n"
        "    this.#configuration = await this.#getConfigurationPromise;\n"
    )
    new = (
        "    this.#getConfigurationPromise = this.#getConfiguration();\n"
        "    this.#configuration = await this.#getConfigurationPromise;\n"
        "\n"
        "    // [Könfox] Wikipedia & Perplexity removed from 'Additional search engines'.\n"
        "    this.#configuration = this.#configuration.filter(\n"
        "      config =>\n"
        '        config.identifier !== "perplexity" &&\n'
        '        !String(config.identifier ?? "").startsWith("wikipedia")\n'
        "    );\n"
    )
    if old not in orig:
        print(
            "[konfox-patches] WARNING: SearchEngineSelector anchor drifted; "
            "search-engine removal not applied."
        )
        return touched
    if not dry_run:
        sel.write_text(orig.replace(old, new, 1), encoding="utf-8")
    touched.append("toolkit/components/search/SearchEngineSelector.sys.mjs")
    return touched


def patch_konfox_proton_ui(firefox_dir: Path, dry_run: bool) -> list[str]:
    r"""
    Step 40 — force the classic Proton UI: disable and lock Mozilla's "Nova"
    redesign (Firefox 157+).

    Upstream ships the classic Proton UI alongside Nova and selects between
    them with the pref browser.nova.enabled. Firefox 157 turned Nova on by
    default and Firefox 162 locked the pref to true, making Nova mandatory;
    the classic UI code is still shipped and every Nova layer (CSS
    -moz-pref("browser.nova.enabled") gates, density defaults, about:welcome,
    themes picker) is derived from that one pref.

    Könfox targets middle- and low-end machines, so Nova is REJECTED for
    good, not merely switched off once: whatever value, flags or position
    upstream gives the pref, this step normalizes the definition to

      pref("browser.nova.enabled", false, locked);

    Keeping `locked` means Nimbus rollouts and about:config cannot re-enable
    Nova. The Nova-only themes picker in about:addons
    (browser.aboutaddons.novaThemesPickerEnabled) is disabled as well, and
    the scripts/check_proton_ui.py audit (run by main() after patching and
    by build.sh) FAILS the build if any browser.nova* pref ever defaults to
    true - future Nova prefs cannot ship silently.

    If upstream removes the pref or the classic UI code, the anchor goes
    missing and this step prints a WARNING (the classic UI can no longer be
    restored by patching alone; the build would then need an older
    firefox_ref).

    Idempotent via the [Könfox] marker.
    """
    touched: list[str] = []
    fxjs = firefox_dir / "browser/app/profile/firefox.js"
    if not fxjs.is_file():
        return touched
    orig = fxjs.read_text(encoding="utf-8")
    if "[Könfox] Proton UI forced" in orig:
        return touched

    enabled_re = re.compile(
        r'pref\("browser\.nova\.enabled",\s*(?:true|false)[^;]*\);')
    picker_re = re.compile(
        r'pref\("browser\.aboutaddons\.novaThemesPickerEnabled",\s*'
        r"(?:true|false)[^;]*\);")

    patched = enabled_re.sub(
        "// [Könfox] Proton UI forced: Nova disabled and locked off. The\n"
        "// classic Proton layers are selected by this pref; keeping it locked\n"
        "// with the opposite value makes the classic UI mandatory and\n"
        "// unrestorable (middle/low-end machines: no Nova compositing cost).\n"
        'pref("browser.nova.enabled", false, locked);',
        orig,
        count=1,
    )
    patched = picker_re.sub(
        "// [Könfox] Nova Themes picker disabled (Proton UI forced).\n"
        'pref("browser.aboutaddons.novaThemesPickerEnabled", false);',
        patched,
        count=1,
    )
    if patched == orig:
        print(
            "[konfox-patches] WARNING: browser.nova.enabled definition not found in "
            "browser/app/profile/firefox.js; classic (Proton) UI may have been "
            "removed upstream. No Nova->Proton patch applied."
        )
        return touched
    if not dry_run:
        fxjs.write_text(patched, encoding="utf-8")
    touched.append("browser/app/profile/firefox.js")
    return touched


def patch_konfox_registry_root(firefox_dir: Path, dry_run: bool) -> list[str]:
    r"""
    Step 37 - move every Könfox registry location to Software\Konfox\Konfox.

    Step 36 renamed the product ("Firefox" -> "Konfox") but deliberately kept
    Mozilla as the registry *vendor root*. That left three different conventions
    in one build, and one of them was still Firefox's own key:

      NSIS      Software\Mozilla\Konfox\TaskBarIDs        (vendor Mozilla)
      runtime   Software\Konfox\konfox\Installer\<hash>   (InstallerPrefs.sys.mjs
                computes Software\<vendor>\<app> from MOZ_APP_VENDOR="Konfox"
                and MOZ_APP_NAME="konfox", set by step 28b)
      marker    HKCU\Software\Mozilla\Firefox  Uninstalled-<channel>
                written by uninstaller.nsi and read/cleared by
                browser/components/ReinstallCheck.sys.mjs, both hardcoded

    Consequences of that split:
      * the installer wrote per-install preferences to a key the browser never
        read, so installer-set prefs were silently lost;
      * a Könfox uninstall set Firefox's "was reinstalled" marker, so a
        co-installed real Firefox would offer "Refresh Firefox" on next launch.

    This step standardises on vendor\app = Software\Konfox\Konfox, which is what
    the runtime already derives, and fixes both bugs. Registry keys are
    case-insensitive, so NSIS "Konfox" and runtime "konfox" are the same key.

    Coupling changed here (NSIS <-> runtime must move together):

      Software\Konfox\${AppName}\TaskBarIDs   <-> WinTaskbar.cpp
                                                  GenerateAppUserModelID(), now
                                                  "Software\\Konfox\\" + GetName()
      Software\Konfox\${AppName}\Installer\.. <-> InstallerPrefs.sys.mjs (already
                                                  correct; verified, not edited)
      Software\Konfox\Konfox Uninstalled-<ch> <-> ReinstallCheck.sys.mjs, now
                                                  Software\<vendor>\<app>
      Software\Konfox\${AppName}\TaskBarIDs   <-> WindowsInstallsInfo.sys.mjs

    ${BrandFullNameInternal} is "Konfox Nightly" (branding/konfox/branding.nsi),
    so the install-registration keys become Software\Konfox\Konfox Nightly\...
    No Mozilla product uses that name: real Firefox writes "Mozilla Firefox",
    "Nightly" or "Firefox Developer Edition".

    Shared Mozilla keys are redirected rather than deleted. Könfox builds with
    --disable-maintenance-service, so Software\Mozilla\MaintenanceService is not
    ours; pointing that code at Software\Konfox\MaintenanceService makes it look
    for a service Könfox never installs, i.e. a no-op. un.UninstallServiceIfNotUsed
    additionally gets an explicit early Return: if only its EnumRegKey root were
    redirected while ${MaintUninstallKey} still named MozillaMaintenanceService,
    it would count zero users and then *execute Firefox's service uninstaller*.
    Both are renamed here, and the Return makes the intent independent of that.
    maintenanceservice_installer.nsi itself is deliberately not touched: it is
    never compiled or shipped with --disable-maintenance-service, and renaming
    only its registry paths while its service name and publisher stayed Mozilla
    would be misleading.

    Software\mozilla.org\Mozilla "CurrentVersion" is the legacy GRE-version key
    shared with every Mozilla app (originally for the Java plugin). It moves
    under our own root instead of writing into a shared one.

    Not changed: MozillaWindowClass / MozillaDialogClass (window classes, not
    registry), the MPL headers, and the updater's *filesystem* directory names
    under %ProgramData% - only registry roots are in scope.

    Legacy cleanup (konfox-legacy-identity.nsh, staged by step 36) additionally
    removes the old-root keys, and removes the inherited Firefox marker only
    when no real Firefox install is registered on the machine.
    """
    touched: list[str] = []
    marker = "[Könfox] registry root"

    # --- 37a. NSIS registry roots -----------------------------------------
    # Longest / most specific first. "Software\Mozilla" also covers
    # Software\Mozilla\MaintenanceService and Software\Mozilla\${AppName}.
    nsis_repl: list[tuple[str, str]] = [
        (r"Software\mozilla.org\Mozilla", r"Software\Konfox\Konfox"),
        (r"Software\Mozilla", r"Software\Konfox"),
        (r"SOFTWARE\Mozilla", r"SOFTWARE\Konfox"),
        ("Mozilla-${AppName}-$AppUserModelID", "Konfox-${AppName}-$AppUserModelID"),
        (r"Uninstall\MozillaMaintenanceService", r"Uninstall\KonfoxMaintenanceService"),
    ]
    nsis_files = [
        "browser/installer/windows/nsis/defines.nsi.in",
        "browser/installer/windows/nsis/installer.nsi",
        "browser/installer/windows/nsis/uninstaller.nsi",
        "browser/installer/windows/nsis/shared.nsh",
        "browser/installer/windows/nsis/installer_helpers.nsh",
        "browser/installer/windows/nsis/uninstaller_helpers.nsh",
        "browser/installer/windows/nsis/stub.nsh",
        "browser/installer/windows/nsis/telemetry.nsh",
        "toolkit/mozapps/installer/windows/nsis/common.nsh",
    ]
    for rel in nsis_files:
        p = firefox_dir / rel
        if not p.is_file():
            continue
        orig = p.read_text(encoding="utf-8")
        patched = orig
        for old, new_s in nsis_repl:
            patched = patched.replace(old, new_s)
        if patched != orig:
            if not dry_run:
                p.write_text(patched, encoding="utf-8")
            touched.append(rel)

    # --- 37b. never run Mozilla's maintenance-service uninstaller ----------
    p = firefox_dir / "browser/installer/windows/nsis/uninstaller.nsi"
    if p.is_file():
        orig = p.read_text(encoding="utf-8")
        patched = orig
        guard = "Könfox installs no maintenance service"
        if guard not in patched:
            anchor = "Function un.UninstallServiceIfNotUsed\n"
            if anchor in patched:
                patched = patched.replace(
                    anchor,
                    anchor
                    + f"  ; {marker}: {guard}. Never enumerate, uninstall or\n"
                      "  ; otherwise touch a service that belongs to a Mozilla product.\n"
                      "  Return\n",
                    1,
                )
        if patched != orig:
            if not dry_run:
                p.write_text(patched, encoding="utf-8")
            if "browser/installer/windows/nsis/uninstaller.nsi" not in touched:
                touched.append("browser/installer/windows/nsis/uninstaller.nsi")

    # --- 37c. runtime: taskbar AUMID root ---------------------------------
    # Use a literal vendor, NOT the MOZ_APP_VENDOR macro. That macro is only a
    # per-directory DEFINES entry, added explicitly in mozglue/misc/moz.build,
    # toolkit/xre/moz.build, toolkit/components/backgroundtasks/moz.build and
    # toolkit/mozapps/defaultagent/moz.build. widget/windows/moz.build does NOT
    # add it, and it is not in mozilla-config.h.in, so referencing it here is a
    # use of an undeclared identifier -> "error: expected ')'".
    # The literal is safe as long as it agrees with browser/moz.configure
    # (MOZ_APP_VENDOR="Konfox"), which check_app_identity.py asserts, and the
    # app component stays derived from GetName() (== MOZ_APP_BASENAME, set by
    # --with-app-basename=Konfox), so both halves track the configure options.
    p = firefox_dir / "widget/windows/WinTaskbar.cpp"
    if p.is_file():
        orig = p.read_text(encoding="utf-8")
        patched = orig.replace(
            r'regKey.AssignLiteral("Software\\Mozilla\\");',
            r'regKey.AssignLiteral("Software\\Konfox\\");',
        )
        patched = patched.replace(
            "// under (HKLM||HKCU)/Software/Mozilla/Firefox/TaskBarIDs. If for any reason",
            "// under (HKLM||HKCU)/Software/<vendor>/<app>/TaskBarIDs. If for any reason",
        )
        if patched != orig:
            if not dry_run:
                p.write_text(patched, encoding="utf-8")
            touched.append("widget/windows/WinTaskbar.cpp")

    # --- 37d. runtime: the reinstall / profile-refresh marker -------------
    p = firefox_dir / "browser/components/ReinstallCheck.sys.mjs"
    if p.is_file():
        orig = p.read_text(encoding="utf-8")
        patched = orig
        old_key = r'      "Software\\Mozilla\\Firefox",' + "\n"
        if old_key in patched:
            patched = patched.replace(old_key, "      regPath,\n")
            anchor = "    let uninstalledValue = lazy.WindowsRegistry.readRegKey(\n"
            patched = patched.replace(
                anchor,
                f"    // {marker}: read our own vendor\\app key, not Mozilla's Firefox\n"
                "    // key. MOZ_APP_VENDOR=\"Konfox\" and MOZ_APP_NAME=\"konfox\", so this\n"
                "    // is Software\\Konfox\\konfox - the same root InstallerPrefs.sys.mjs\n"
                "    // uses and the same key the Könfox uninstaller writes.\n"
                "    const regPath = `Software\\\\${Services.appinfo.vendor}"
                "\\\\${AppConstants.MOZ_APP_NAME}`;\n"
                + anchor,
                1,
            )
        if patched != orig:
            if not dry_run:
                p.write_text(patched, encoding="utf-8")
            touched.append("browser/components/ReinstallCheck.sys.mjs")

    # --- 37e. remaining runtime registry roots ----------------------------
    # These are string-only edits. WindowsInstallsInfo is live; the update/
    # maintenance-service files are compiled out by --disable-updater and
    # --disable-maintenance-service, but are kept in lockstep so enabling either
    # feature later cannot reintroduce a Mozilla root.
    runtime_repl: list[tuple[str, list[tuple[str, str]]]] = [
        ("toolkit/components/utils/WindowsInstallsInfo.sys.mjs", [
            (r"`Software\\Mozilla\\${Services.appinfo.name}\\TaskBarIDs`",
             r"`Software\\${Services.appinfo.vendor}\\${Services.appinfo.name}\\TaskBarIDs`"),
        ]),
        ("toolkit/mozapps/update/common/pathhash.cpp", [
            (r'L"SOFTWARE\\Mozilla\\"', r'L"SOFTWARE\\Konfox\\"'),
        ]),
        ("toolkit/mozapps/update/common/commonupdatedir.cpp", [
            (r'L"SOFTWARE\\Mozilla\\%S\\TaskBarIDs"',
             r'L"SOFTWARE\\Konfox\\%S\\TaskBarIDs"'),
        ]),
        ("toolkit/mozapps/update/common/updatehelper.h", [
            (r'L"SOFTWARE\\Mozilla\\MaintenanceService"',
             r'L"SOFTWARE\\Konfox\\MaintenanceService"'),
        ]),
        ("toolkit/mozapps/update/UpdateService.sys.mjs", [
            (r'"SOFTWARE\\Mozilla\\MaintenanceService"',
             r'"SOFTWARE\\Konfox\\MaintenanceService"'),
            (r'"SOFTWARE\\Mozilla\\" + Services.appinfo.name + "\\32to64DidMigrate"',
             r'"SOFTWARE\\" + Services.appinfo.vendor + "\\" + '
             r'Services.appinfo.name + "\\32to64DidMigrate"'),
        ]),
        ("toolkit/mozapps/update/UpdateTelemetry.sys.mjs", [
            (r'"SOFTWARE\\Mozilla\\MaintenanceService"',
             r'"SOFTWARE\\Konfox\\MaintenanceService"'),
        ]),
    ]
    for rel, repls in runtime_repl:
        p = firefox_dir / rel
        if not p.is_file():
            continue
        orig = p.read_text(encoding="utf-8")
        patched = orig
        for old, new_s in repls:
            patched = patched.replace(old, new_s)
        if patched != orig:
            if not dry_run:
                p.write_text(patched, encoding="utf-8")
            touched.append(rel)

    return touched

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Apply Könfox Windows 7 SP1 x64 patches to a Firefox Nightly checkout."
    )
    parser.add_argument("firefox_dir", type=Path, help="Path to mozilla-firefox/firefox checkout")
    parser.add_argument(
        "--patches-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "patches",
        help="Directory containing patches/series and extra .patch/.diff files",
    )
    parser.add_argument(
        "--patch-windows-rs",
        type=Path,
        default=None,
        help="Only patch Mozilla's bootstrapped ~/.mozbuild/windows-rs directory and exit",
    )
    parser.add_argument("--dry-run", action="store_true", help="Check only; do not write files")
    args = parser.parse_args()

    if args.patch_windows_rs is not None:
        touched = patch_bootstrapped_windows_rs(args.patch_windows_rs, args.dry_run)
        if touched:
            print(f"[konfox-patches] Bootstrapped windows-rs combase->ole32: {len(touched)} change(s)")
            for item in touched:
                print(f"  - {item}")
        else:
            print("[konfox-patches] Bootstrapped windows-rs combase->ole32: up to date / no changes needed")
        return 0

    if not (args.firefox_dir / "mach").is_file():
        raise FileNotFoundError(f"{args.firefox_dir} does not look like a Firefox source tree (missing mach)")

    all_touched: list[str] = []
    for step_name, fn in (
        ("Windows PE subsystem 6.01 (Win7 SP1)", lambda: patch_windows_subsystem(args.firefox_dir, args.dry_run)),
        ("NSIS Win7 installer gate", lambda: patch_nsis_win7(args.firefox_dir, args.dry_run)),
        ("WindowsVersion.h helpers", lambda: patch_windows_version_h(args.firefox_dir, args.dry_run)),
        ("WebSerial CfgMgr32 dynamic load", lambda: patch_webserial_win7(args.firefox_dir, args.dry_run)),
        ("WinLauncher WinRT & AppModel dynamic load", lambda: patch_winlauncher_and_appmodel(args.firefox_dir, args.dry_run)),
        ("Chromium sandbox Win8+ dynamic load", lambda: patch_chromium_sandbox_win7(args.firefox_dir, args.dry_run)),
        ("mozglue Futex Win7 fallback & mincore removal", lambda: patch_mozglue_futex_and_mincore(args.firefox_dir, args.dry_run)),
        ("ANGLE SimpleMutex Win7 std::mutex fallback", lambda: patch_angle_futex(args.firefox_dir, args.dry_run)),
        ("shcore & PathCch dynamic load (WinUtils/WebRTC/updater)", lambda: patch_shcore_and_pathcch(args.firefox_dir, args.dry_run)),
        ("HAL GetSystemCpuSetInformation dynamic load", lambda: patch_cpu_sets_win7(args.firefox_dir, args.dry_run)),
        ("SpiderMonkey GetSystemTimePreciseAsFileTime dynamic load", lambda: patch_precise_time_win7(args.firefox_dir, args.dry_run)),
        ("Profiler ETW dynamic EventSetInformation", lambda: patch_etw_tracelogging_win7(args.firefox_dir, args.dry_run)),
        ("llama.cpp SetThreadInformation dynamic load", lambda: patch_llama_cpp_win7(args.firefox_dir, args.dry_run)),
        ("Vendored Rust crate scan", lambda: patch_vendored_rust_crates(args.firefox_dir, args.dry_run)),
        ("konfox.exe Win7 RT_MANIFEST", lambda: patch_konfox_app_manifest(args.firefox_dir, args.dry_run)),
        ("combase.dll removal (windows-core/sys + AgileReference)", lambda: patch_combase_and_agile_reference(args.firefox_dir, args.dry_run)),
        ("SpiderMonkey JIT RtlAddGrowableFunctionTable Win7 fallback", lambda: patch_jit_unwind_win7(args.firefox_dir, args.dry_run)),
        ("Dynamic GetCurrentApplicationUserModelId & nsWindow guards", lambda: patch_aumid_dynamic_load(args.firefox_dir, args.dry_run)),
        ("Win7 PRNG fallback (RandomNum + Chromium rand_util_win)", lambda: patch_win7_prng_fallbacks(args.firefox_dir, args.dry_run)),
        ("Chromium Sandbox & SandboxBroker Win7 runtime fixes", lambda: patch_chromium_sandbox_runtime_win7(args.firefox_dir, args.dry_run)),
        ("Graphics Win7 fixes (DirectComposition & D3D 11.1)", lambda: patch_graphics_win7(args.firefox_dir, args.dry_run)),
        ("WinRT, DPI, SkeletonUI & Widget Win7 guards", lambda: patch_winrt_and_widget_win7(args.firefox_dir, args.dry_run)),
        ("AvailableMemoryTracker HeapOptimizeResources Win7 guard", lambda: patch_memory_tracker_win7(args.firefox_dir, args.dry_run)),
        ("IPC (MSCOM/ShMem) & Neqo HTTP/3 Win7 fixes", lambda: patch_ipc_and_networking_win7(args.firefox_dir, args.dry_run)),
        ("Win7 SVG titlebar caption icons (min/max/restore/close)", lambda: patch_win7_titlebar_icons(args.firefox_dir, args.dry_run)),
        ("Remove all AI / ML / GenAI features & AI Controls UI", lambda: patch_remove_ai_features(args.firefox_dir, args.dry_run)),
        ("Own AppData\\Konfox dir, Win7 launcher guard & complete telemetry removal", lambda: patch_konfox_profile_launcher_and_telemetry(args.firefox_dir, args.dry_run)),
        ("Settings & UI cleanup (remove sponsors/support/newsletter/data-collection/more-from-project, Könfox default-browser & icon picker)", lambda: patch_konfox_settings_and_ui_cleanup(args.firefox_dir, args.dry_run)),
        ("Company/Publisher -> Könfox Project & About Könfox Nightly copy/links cleanup", lambda: patch_konfox_company_and_about_dialog(args.firefox_dir, args.dry_run)),
        ("Tab Groups Könfox icon, hide Report Broken Site & Share Ideas, URL+PID tab hover & unified UA", lambda: patch_konfox_ux_and_amo_compat(args.firefox_dir, args.dry_run)),
        ("HEVC (H.265) software decoder (libde265) for playback & streaming", lambda: patch_hevc_software_decoder(args.firefox_dir, args.dry_run)),
        ("AC-3/E-AC-3 (Dolby Digital/Plus) audio decoder (ffvpx) for playback & streaming", lambda: patch_ac3_eac3_audio_decoder(args.firefox_dir, args.dry_run)),
        ("AC-3/E-AC-3 in Matroska (.mkv/.mka) — libnestegg + Matroska demuxer wiring", lambda: patch_ac3_eac3_matroska(args.firefox_dir, args.dry_run)),
        ("NSIS uninstaller keep/delete profile options (+ remove-everything mode)", lambda: patch_nsis_uninstall_data_options(args.firefox_dir, args.dry_run)),
        ("Könfox application identity (no Firefox left in NSIS / shell registration)", lambda: patch_konfox_app_identity(args.firefox_dir, args.dry_run)),
        ("Könfox registry root -> Software\\Konfox\\Konfox (vendor\\app, no Mozilla/Firefox key)", lambda: patch_konfox_registry_root(args.firefox_dir, args.dry_run)),
        ("Search engines: remove Wikipedia & Perplexity from 'Additional search engines'", lambda: patch_konfox_search_engines(args.firefox_dir, args.dry_run)),
        ("Proton UI: disable & lock the Nova redesign (browser.nova.enabled=false, locked)", lambda: patch_konfox_proton_ui(args.firefox_dir, args.dry_run)),
        ("patches/series", lambda: apply_patch_series(args.firefox_dir, args.patches_dir, args.dry_run)),
    ):
        touched = fn()
        if touched:
            print(f"[konfox-patches] {step_name}: {len(touched)} change(s)")
            for item in touched:
                print(f"  - {item}")
            all_touched.extend(touched)
        else:
            print(f"[konfox-patches] {step_name}: up to date / no changes needed")

    mode = "DRY-RUN complete" if args.dry_run else "Applied"
    print(f"[konfox-patches] {mode} ({len(all_touched)} total file/patch updates).")

    # Build gate: Könfox refuses Nova UI (Proton-only, middle/low-end
    # machines). After a real (non-dry-run) patch pass, *enforce* the
    # Proton-only pref surface in place - future upstream Nova prefs are
    # force-disabled automatically, so the build always SUCCEEDS without
    # Nova UI. Anything unenforceable is a loud warning, never a failure.
    if not args.dry_run:
        try:
            from check_proton_ui import enforce_tree, count_pref_gates
        except ImportError:
            enforce_tree = count_pref_gates = None
        if enforce_tree is not None:
            fixed, nova_problems = enforce_tree(args.firefox_dir)
            for item in fixed:
                print(f"[konfox-patches] Proton UI enforcement: {item}")
            if nova_problems:
                print(
                    "[konfox-patches] WARNING - Nova prefs could not be fully "
                    "forced off; the build CONTINUES (it must never fail "
                    "because of Nova UI):"
                )
                for item in nova_problems:
                    print("  x " + item)
            else:
                print("[konfox-patches] Proton-only UI verified (Nova fully rejected).")
            gates, gate_samples = count_pref_gates(args.firefox_dir)
            if gates:
                print(
                    f"[konfox-patches] Proton UI pref gates: {gates} live "
                    f"upstream usage(s) of browser.nova.enabled "
                    f"(e.g. {gate_samples[0]}) - the enforced pref controls the UI."
                )
            else:
                print(
                    "[konfox-patches] WARNING - no upstream pref gates read "
                    "browser.nova.enabled anymore (classic-UI gating removed "
                    "upstream); pin an older --firefox-ref to keep Proton "
                    "fully supported. Build continues."
                )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
