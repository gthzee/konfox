#!/usr/bin/env python3
"""
test_konfox_toolchain.py — End-to-end self-test suite for the Könfox build toolkit.

Verifies:
  1. scripts/patch_rust_win7.py (rewriting win7 vendor cfg predicates safely & idempotently)
  2. scripts/apply_branding.py (Könfox Nightly branding overlay inheritance & overrides)
  3. scripts/apply_win7_patches.py (NSIS Win7 gate, ARM64 preservation, WindowsVersion.h,
     WebSerial CfgMgr32 dynamic loading, Cargo checksum hashing, idempotency)
  4. scripts/verify_win7_pe.py (real synthetic PE32+ x64 binary import parsing — both
     Win7-clean PASS and Win10-polluted FAIL cases)
"""

from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import apply_branding
import apply_win7_patches
import install_msvc1444_win7
import patch_rust_win7
import verify_win7_pe

# Pillow is needed only by the binary icon-asset checks; CI installs it (see
# build-konfox.yml) and local runs without it skip those checks instead of
# failing the whole suite.
try:
    import PIL  # noqa: F401

    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False


def build_synthetic_pe64(imports: list[tuple[str, list[str]]]) -> bytes:
    """Construct a minimal valid PE32+ (x64) binary with a real .rdata Import Table."""
    # DOS header (64 bytes) with e_lfanew = 0x80
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    # PE signature + COFF header (20 bytes) + Optional header PE32+ (240 bytes) + 1 section (40 bytes)
    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x0022)

    rdata_rva = 0x2000
    rdata_raw = 0x400

    # Build .rdata import descriptors, ILTs, DLL names, and Hint/Name entries
    num_dlls = len(imports)
    desc_size = (num_dlls + 1) * 20
    cursor = desc_size
    ilt_offsets: list[int] = []
    for _, funcs in imports:
        ilt_offsets.append(cursor)
        cursor += (len(funcs) + 1) * 8

    dll_name_offsets: list[int] = []
    strings_blob = bytearray()
    for dll, _ in imports:
        dll_name_offsets.append(cursor + len(strings_blob))
        strings_blob.extend(dll.encode("ascii") + b"\x00")

    hint_name_offsets: list[list[int]] = []
    for _, funcs in imports:
        fn_offs: list[int] = []
        for fn in funcs:
            if len(strings_blob) % 2:
                strings_blob.append(0)
            fn_offs.append(cursor + len(strings_blob))
            strings_blob.extend(b"\x00\x00" + fn.encode("ascii") + b"\x00")
        hint_name_offsets.append(fn_offs)

    rdata = bytearray(cursor + len(strings_blob))
    for idx, (_, funcs) in enumerate(imports):
        ilt_rva = rdata_rva + ilt_offsets[idx]
        name_rva = rdata_rva + dll_name_offsets[idx]
        struct.pack_into("<IIIII", rdata, idx * 20, ilt_rva, 0, 0, name_rva, ilt_rva)
        for f_idx, hn_off in enumerate(hint_name_offsets[idx]):
            struct.pack_into("<Q", rdata, ilt_offsets[idx] + f_idx * 8, rdata_rva + hn_off)
    rdata[cursor:] = strings_blob

    # Pad .rdata to 0x200 boundary
    if len(rdata) % 0x200:
        rdata.extend(b"\x00" * (0x200 - (len(rdata) % 0x200)))

    # Optional Header (PE32+ = 240 bytes: 112 fixed + 16*8 data directories)
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)  # PE32+
    struct.pack_into("<I", opt, 108, 16)   # NumberOfRvaAndSizes
    # Data Directory[1] = Import Table (RVA, Size)
    struct.pack_into("<II", opt, 112 + 1 * 8, rdata_rva, desc_size)

    # Section header for .rdata
    sec = bytearray(40)
    sec[0:6] = b".rdata"
    struct.pack_into("<IIII", sec, 8, len(rdata), rdata_rva, len(rdata), rdata_raw)

    headers = bytes(dos) + pe_sig + coff + bytes(opt) + bytes(sec)
    assert len(headers) <= rdata_raw
    return headers + b"\x00" * (rdata_raw - len(headers)) + bytes(rdata)


class KonfoxToolchainTests(unittest.TestCase):
    def test_detect_rust_version_uses_only_released_policy_entries(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        import detect_rust_version

        policy = """
| Firefox 163 | Rust 1.99.1 | 1.95.0 | 2026 October 15 | 2026 November 26 | 2027 January 12
| Firefox 164 | Rust 1.101.0 | ? | 2026 December 24 | 2026 December 31 | 2027 January 26
| Firefox 167 | Rust 1.102.0 | ? | 2027 February 4 | 2027 February 11 | 2027 March 9
"""
        self.assertEqual(
            detect_rust_version.detect_rust_version(policy, date.fromisoformat("2026-12-27")),
            "1.101.0",
        )
        self.assertIsNone(detect_rust_version.parse_policy_release_date("2026 February 30"))

    def test_rust_win7_patcher_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rust = Path(tmp) / "rust"
            (rust / "library/std/src/sys/pal/windows").mkdir(parents=True)
            (rust / "library/std/src/sys/random").mkdir(parents=True)
            (rust / "library/std/src/sys/sync/mutex").mkdir(parents=True)
            (rust / "library/std/src/sys/sync/thread_parking").mkdir(parents=True)
            (rust / "library/windows_targets/src").mkdir(parents=True)
            (rust / "library/backtrace/src/symbolize").mkdir(parents=True)

            (rust / "library/std/src/sys/pal/windows/c.rs").write_text(
                '#[cfg(not(target_vendor = "win7"))]\n'
                'extern "system" { pub fn ProcessPrng(); }\n'
                '#[cfg(target_vendor = "win7")]\n'
                'compat_fn_optional! { pub fn WaitOnAddress(); }\n',
                encoding="utf-8",
            )
            (rust / "library/std/src/sys/random/windows.rs").write_text(
                '#[cfg(not(target_vendor = "win7"))]\n'
                'pub fn fill_bytes() {}\n'
                '#[cfg(target_vendor = "win7")]\n'
                'pub fn fill_bytes() {}\n',
                encoding="utf-8",
            )
            (rust / "library/std/src/sys/sync/mutex/mod.rs").write_text(
                'cfg_select! {\n'
                '  any(all(target_os = "windows", not(target_vendor="win7")), target_os = "linux") => {}\n'
                '  all(target_os = "windows", target_vendor = "win7") => { mod windows7; }\n'
                '}\n',
                encoding="utf-8",
            )
            (rust / "library/std/src/sys/sync/thread_parking/mod.rs").write_text(
                'cfg_select! {\n'
                '  target_vendor = "win7" => { mod windows7; }\n'
                '}\n',
                encoding="utf-8",
            )
            (rust / "library/windows_targets/src/lib.rs").write_text(
                '#[cfg_attr(target_vendor = "win7", link(name = "advapi32"))]\n',
                encoding="utf-8",
            )
            (rust / "library/backtrace/src/symbolize/dbghelp.rs").write_text(
                '#[cfg(not(target_vendor = "win7"))]\nfn a() {}\n'
                '#[cfg(target_vendor = "win7")]\nfn b() {}\n',
                encoding="utf-8",
            )

            changes = patch_rust_win7.patch_rust_tree(rust)
            self.assertEqual(len(changes), 6)

            c_rs = (rust / "library/std/src/sys/pal/windows/c.rs").read_text(encoding="utf-8")
            self.assertIn('#[cfg(not(target_os = "windows"))]', c_rs)
            self.assertIn('#[cfg(target_os = "windows")]', c_rs)
            self.assertNotIn("win7", c_rs)

            park = (rust / "library/std/src/sys/sync/thread_parking/mod.rs").read_text(encoding="utf-8")
            self.assertIn('target_os = "windows" => { mod windows7; }', park)

            wt = (rust / "library/windows_targets/src/lib.rs").read_text(encoding="utf-8")
            self.assertIn('#[cfg_attr(target_os = "windows", link(name = "advapi32"))]', wt)

            # Second run must be a no-op
            changes_second = patch_rust_win7.patch_rust_tree(rust)
            self.assertEqual(changes_second, {})

    def test_branding_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            nightly = ff / "browser/branding/nightly"
            (nightly / "content").mkdir(parents=True)
            (nightly / "locales/en-US").mkdir(parents=True)
            (nightly / "pref").mkdir(parents=True)
            (nightly / "moz.build").write_text("FirefoxBranding()\n", encoding="utf-8")
            (nightly / "firefox.ico").write_bytes(b"FAKEICO")
            (nightly / "configure.sh").write_text('MOZ_APP_DISPLAYNAME="Firefox Nightly"\n', encoding="utf-8")

            out = apply_branding.apply_branding(ff, ROOT / "branding/konfox", rasterize=False)
            self.assertTrue((out / "moz.build").is_file())
            self.assertTrue((out / "firefox.ico").is_file())
            self.assertIn("Könfox Nightly", (out / "configure.sh").read_text(encoding="utf-8"))
            self.assertIn('pref("app.update.enabled", false);', (out / "pref/firefox-branding.js").read_text(encoding="utf-8"))
            self.assertIn("-brand-shorter-name = Könfox", (out / "locales/en-US/brand.ftl").read_text(encoding="utf-8"))
            self.assertTrue((out / "content/about-logo.svg").is_file())

    def test_win7_patches_and_checksum_update(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            (ff / "browser/installer/windows/nsis").mkdir(parents=True)
            (ff / "build/moz.configure").mkdir(parents=True)
            (ff / "mach").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            (ff / "mfbt").mkdir(parents=True)
            (ff / "dom/webserial").mkdir(parents=True)

            (ff / "build/moz.configure/windows.configure").write_text(
                '    def win32_subsystem_version():\n'
                '        return "10.0"\n',
                encoding="utf-8",
            )
            (ff / "browser/installer/windows/nsis/defines.nsi.in").write_text(
                '!define MinSupportedVer "Microsoft Windows 10 x64"\n', encoding="utf-8"
            )
            (ff / "browser/installer/windows/nsis/installer.nsi").write_text(
                '  ${If} "${ARCH}" == "AArch64"\n'
                '    ${IfNot} ${AtLeastWin10}\n'
                '      Quit\n'
                '    ${EndIf}\n'
                '  ${Else}\n'
                '    ${Unless} ${AtLeastWin10}\n'
                '      Quit\n'
                '    ${EndUnless}\n'
                '  ${EndIf}\n',
                encoding="utf-8",
            )
            (ff / "mfbt/WindowsVersion.h").write_text(
                "namespace mozilla {\ninline bool IsWindows10BuildOrLater(uint32_t aBuild) { return true; }\n}\n",
                encoding="utf-8",
            )
            (ff / "dom/webserial/Win32SerialPlatformService.cpp").write_text(
                "CONFIGRET cr = CM_Register_Notification(\n"
                "    &filter, this, DeviceNotificationCallback, &mDeviceNotification);\n"
                "if (mDeviceNotification) {\n"
                "  CM_Unregister_Notification(mDeviceNotification);\n"
                "  mDeviceNotification = nullptr;\n"
                "}\n",
                encoding="utf-8",
            )

            self.assertEqual(len(apply_win7_patches.patch_windows_subsystem(ff, False)), 1)
            self.assertIn('return "6.01"', (ff / "build/moz.configure/windows.configure").read_text(encoding="utf-8"))
            self.assertEqual(apply_win7_patches.patch_windows_subsystem(ff, False), [])

            self.assertEqual(len(apply_win7_patches.patch_nsis_win7(ff, False)), 2)
            self.assertEqual(len(apply_win7_patches.patch_windows_version_h(ff, False)), 1)
            self.assertEqual(len(apply_win7_patches.patch_webserial_win7(ff, False)), 1)

            # Verify ARM64 kept AtLeastWin10 while x64 became AtLeastWin7
            inst = (ff / "browser/installer/windows/nsis/installer.nsi").read_text(encoding="utf-8")
            self.assertIn("${IfNot} ${AtLeastWin10}", inst)
            self.assertIn("${Unless} ${AtLeastWin7}", inst)

            # Verify WebSerial shim uses CfgMgr32.dll (no typo) and dynamic GetProcAddress
            ws = (ff / "dom/webserial/Win32SerialPlatformService.cpp").read_text(encoding="utf-8")
            self.assertIn('LoadLibraryW(L"CfgMgr32.dll")', ws)
            self.assertIn('"CM_Register_Notification"', ws)
            self.assertIn('"CM_Unregister_Notification"', ws)

            # Verify idempotency
            self.assertEqual(apply_win7_patches.patch_nsis_win7(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_windows_version_h(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_webserial_win7(ff, False), [])

            # Verify vendored `getrandom` Win7 backend switch + automatic Cargo checksum update
            crate = ff / "third_party/rust/getrandom"
            (crate / "src").mkdir(parents=True)
            (crate / "src/backends.rs").write_text(
                '} else if #[cfg(all(windows, any(target_vendor = "win7", getrandom_windows_legacy)))] {\n'
                '    mod windows7;\n'
                '    pub use windows7::*;\n'
                '} else if #[cfg(windows)] {\n'
                '    mod windows;\n'
                '}\n',
                encoding="utf-8",
            )
            (crate / ".cargo-checksum.json").write_text(
                json.dumps({"files": {"src/backends.rs": "oldhash"}, "package": "pkg"}),
                encoding="utf-8",
            )
            patched_crates = apply_win7_patches.patch_vendored_rust_crates(ff, False)
            self.assertEqual(len(patched_crates), 1)
            self.assertIn("} else if #[cfg(windows)] {\n    mod windows7;", (crate / "src/backends.rs").read_text(encoding="utf-8"))
            updated = json.loads((crate / ".cargo-checksum.json").read_text(encoding="utf-8"))
            self.assertEqual(
                updated["files"]["src/backends.rs"],
                apply_win7_patches.sha256_file(crate / "src/backends.rs"),
            )
            # Idempotent on second run
            self.assertEqual(apply_win7_patches.patch_vendored_rust_crates(ff, False), [])

    def test_pe64_win7_import_auditor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clean_exe = Path(tmp) / "konfox_clean.exe"
            clean_exe.write_bytes(
                build_synthetic_pe64(
                    [
                        ("KERNEL32.dll", ["CreateFileW", "GetSystemTimeAsFileTime", "AcquireSRWLockExclusive"]),
                        ("ADVAPI32.dll", ["SystemFunction036"]),
                    ]
                )
            )
            self.assertEqual(verify_win7_pe.audit_pe_file(clean_exe), [])

            broken_dll = Path(tmp) / "xul_broken.dll"
            broken_dll.write_bytes(
                build_synthetic_pe64(
                    [
                        ("bcryptprimitives.dll", ["ProcessPrng"]),
                        ("api-ms-win-core-synch-l1-2-0.dll", ["WaitOnAddress"]),
                        ("KERNEL32.dll", ["CreateFileW", "GetTempPath2W"]),
                        ("CfgMgr32.dll", ["CM_Register_Notification"]),
                    ]
                )
            )
            findings = verify_win7_pe.audit_pe_file(broken_dll)
            self.assertEqual(len(findings), 4, f"Unexpected findings: {findings}")
            joined = "\n".join(findings)
            self.assertIn("bcryptprimitives.dll", joined)
            self.assertIn("api-ms-win-core-synch-l1-2-0.dll", joined)
            self.assertIn("GetTempPath2W", joined)
            self.assertIn("CM_Register_Notification", joined)

            # Verify expanded Win8+ API-set allowlist & newly added Win8+ APIs
            pathcch_dll = Path(tmp) / "widget_broken.dll"
            pathcch_dll.write_bytes(
                build_synthetic_pe64(
                    [
                        ("api-ms-win-core-path-l1-1-0.dll", ["PathCchCanonicalize"]),
                        ("api-ms-win-core-memory-l1-1-5.dll", ["VirtualAlloc2"]),
                        ("KERNEL32.dll", ["GetCurrentPackageFullName", "CopyFile2"]),
                        ("api-ms-win-crt-runtime-l1-1-0.dll", ["_initterm"]),
                        ("api-ms-win-core-synch-l1-1-0.dll", ["Sleep"]),
                    ]
                )
            )
            findings2 = verify_win7_pe.audit_pe_file(pathcch_dll)
            self.assertEqual(len(findings2), 4, f"Unexpected findings: {findings2}")
            joined2 = "\n".join(findings2)
            self.assertIn("api-ms-win-core-path-l1-1-0.dll", joined2)
            self.assertIn("api-ms-win-core-memory-l1-1-5.dll", joined2)
            self.assertIn("GetCurrentPackageFullName", joined2)
            self.assertIn("CopyFile2", joined2)

    def test_win7_all_new_pe_import_patches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            files = {
                "browser/app/winlauncher/moz.build": (
                    'OS_LIBS += [\n    "ole32",\n    "runtimeobject",\n    "shlwapi",\n]\n'
                ),
                "browser/app/winlauncher/LauncherProcessWin.cpp": (
                    "    ComPtr<IAppInstanceStatics> appInstanceStatics;\n"
                    "    HRESULT hr = GetActivationFactory(\n"
                    "        HStringReference(RuntimeClass_Windows_ApplicationModel_AppInstance)\n"
                    "            .Get(),\n"
                    "        appInstanceStatics.GetAddressOf());\n"
                    "  LONG rc = GetCurrentPackageFullName(&length, NULL);\n"
                ),
                "browser/components/shell/WindowsUserChoice.cpp": (
                    "  UINT32 pfnLen = 0;\n"
                    "  LONG rv = GetCurrentPackageFullName(&pfnLen, nullptr);\n"
                    "  NS_ENSURE_TRUE(rv != APPMODEL_ERROR_NO_PACKAGE, NS_ERROR_FAILURE);\n\n"
                    "  auto pfn = std::make_unique<wchar_t[]>(pfnLen);\n"
                    "  rv = GetCurrentPackageFullName(&pfnLen, pfn.get());\n"
                ),
                "toolkit/mozapps/defaultagent/SetDefaultBrowser.cpp": (
                    "  UINT32 pfnLen = 0;\n"
                    "  bool inMsix =\n"
                    "      GetCurrentPackageFullName(&pfnLen, nullptr) != APPMODEL_ERROR_NO_PACKAGE;\n"
                ),
                "security/sandbox/chromium/sandbox/win/src/process_mitigations.cc": (
                    "    if (!::GetProcessMitigationPolicy(::GetCurrentProcess(),\n"
                    "                                      ProcessMitigationOptionsMask,\n"
                    "                                      &mitigations, mits_size)) {\n"
                    "      NOTREACHED();\n"
                    "    }\n"
                    "  PCHECK(::SetProcessMitigationPolicy(policy, lpBuffer, dwLength))\n"
                    '      << "SetProcessMitigationPolicy failed with Policy: " << policy;\n'
                    "  if (flags & MITIGATION_DLL_SEARCH_ORDER) {\n"
                    "    if (!::SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)) {\n"
                    "      return false;\n"
                    "    }\n\n"
                    "    applied_flags |= MITIGATION_DLL_SEARCH_ORDER;\n"
                    "  }\n"
                    "    if (!::SetThreadInformation(::GetCurrentThread(), ThreadDynamicCodePolicy,\n"
                    "                                &thread_policy, sizeof(thread_policy))) {\n"
                    "      return false;\n"
                    "    }\n"
                ),
                "security/sandbox/chromium/base/win/win_util.cc": (
                    "    if (::GetProcessMitigationPolicy(GetCurrentProcess(),\n"
                    "                                     ProcessSystemCallDisablePolicy, &policy,\n"
                    "                                     sizeof(policy))) {\n"
                ),
                "security/sandbox/chromium/base/time/time_win.cc": (
                    "  ::GetSystemTimePreciseAsFileTime(&ft);\n"
                ),
                "mozglue/misc/moz.build": '    OS_LIBS += ["dbghelp", "oleaut32", "ole32", "mincore"]\n',
                "mozglue/misc/Futex_windows.cpp": "return ::WaitOnAddress(&mValue, &aExpected, 4, 0);\n",
                "mozglue/misc/AwakeTimeStamp.cpp": (
                    "AwakeTimeStamp AwakeTimeStamp::Now() {\n"
                    "  ULONGLONG interrupt_time;\n"
                    "  QueryUnbiasedInterruptTimePrecise(&interrupt_time);\n\n"
                    "  return AwakeTimeStamp(interrupt_time / kHNSperUS);\n"
                    "}\n"
                ),
                "third_party/angle/src/common/SimpleMutex.h": (
                    "#    elif defined(ANGLE_PLATFORM_WINDOWS) && !defined(ANGLE_ENABLE_WINDOWS_UWP) && \\\n"
                    "        !defined(ANGLE_WINDOWS_NO_FUTEX)\n"
                    "// Windows has futexes since version 8, which is already end of life (let alone older versions).\n"
                    "// Assume support.\n"
                    "#        define ANGLE_USE_FUTEX 1\n"
                ),
                "widget/windows/moz.build": 'OS_LIBS += [\n    "pathcch",\n    "shcore",\n    "winmm",\n]\n',
                "widget/windows/WinUtils.cpp": (
                    "float WinUtils::MonitorDPI(HMONITOR aMonitor) {\n"
                    "  UINT dpiX, dpiY = 96;\n"
                    "  GetDpiForMonitor(aMonitor ? aMonitor : GetPrimaryMonitor(), MDT_EFFECTIVE_DPI,\n"
                    "                   &dpiX, &dpiY);\n"
                    "  return dpiY;\n"
                    "}\n"
                    "bool WinUtils::CanonicalizePath(nsAString& aPath) {\n"
                    "  wchar_t tempPath[MAX_PATH + 1];\n"
                    "  HRESULT hr = PathCchCanonicalize(tempPath, std::size(tempPath),\n"
                    "                                   (char16ptr_t)PromiseFlatString(aPath).get());\n"
                    "  if (FAILED(hr)) {\n"
                    "    return false;\n"
                    "  }\n"
                ),
                "toolkit/mozapps/update/common/moz.build": '    OS_LIBS += [\n        "pathcch",\n        "shell32",\n    ]\n',
                "toolkit/mozapps/update/common/updatecommon.cpp": (
                    "  if (FAILED(PathCchCanonicalize(canonicalPath, MAXPATHLEN, testPath))) {\n"
                ),
                "third_party/libwebrtc/modules/desktop_capture/desktop_capture_gn/moz.build": '    "shcore",\n',
                "third_party/libwebrtc/webrtc_gn/moz.build": '    "shcore",\n',
                "third_party/libwebrtc/modules/desktop_capture/win/screen_capture_utils.cc": (
                    "  HRESULT hr = ::GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &dpi_x, &dpi_y);\n"
                ),
                "third_party/libwebrtc/modules/desktop_capture/win/dxgi_output_duplicator.cc": (
                    "  HRESULT hr = GetScaleFactorForMonitor(monitor_, &device_scale_factor);\n"
                ),
                "third_party/libwebrtc/modules/desktop_capture/win/wgc_capture_session.cc": (
                    "  HRESULT scale_factor_hr =\n"
                    "      GetScaleFactorForMonitor(monitor_.value(), &device_scale_factor);\n"
                    "    HRESULT hr =\n"
                    "        GetScaleFactorForMonitor(monitor_.value(), &device_scale_factor);\n"
                ),
                "hal/windows/WindowsHeterogeneousCpuInfo.cpp": (
                    "  ULONG returnedLength;\n"
                    "  GetSystemCpuSetInformation(NULL, 0, &returnedLength, NULL, 0);\n\n"
                    "  if (!returnedLength) {\n"
                    "    return Nothing();\n"
                    "  }\n\n"
                    "  AutoTArray<uint8_t, 1024> cpuSets;\n\n"
                    "  cpuSets.SetLength(returnedLength);\n\n"
                    "  if (!GetSystemCpuSetInformation(\n"
                    "          reinterpret_cast<SYSTEM_CPU_SET_INFORMATION*>(cpuSets.Elements()),\n"
                    "          returnedLength, &returnedLength, NULL, 0)) {\n"
                ),
                "js/src/vm/Time.cpp": "  GetSystemTimePreciseAsFileTime(&ft);\n",
                "tools/profiler/public/ETWTools.h": "#  include <TraceLoggingProvider.h>\n",
                "third_party/llama.cpp/ggml/src/ggml-cpu/ggml-cpu-c.c": (
                    "        if (!SetThreadInformation(GetCurrentThread(), ThreadPowerThrottling, &t, sizeof(t))) {\n"
                    '            GGML_LOG_DEBUG("failed to disable thread power throttling %d : (%d)\\n", prio, (int) GetLastError());\n'
                    "            return false;\n"
                    "        }\n"
                ),
            }
            for rel, content in files.items():
                p = ff / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            self.assertEqual(len(apply_win7_patches.patch_winlauncher_and_appmodel(ff, False)), 4)
            self.assertEqual(len(apply_win7_patches.patch_chromium_sandbox_win7(ff, False)), 3)
            self.assertEqual(len(apply_win7_patches.patch_mozglue_futex_and_mincore(ff, False)), 3)
            self.assertEqual(len(apply_win7_patches.patch_angle_futex(ff, False)), 1)
            self.assertEqual(len(apply_win7_patches.patch_shcore_and_pathcch(ff, False)), 9)
            self.assertEqual(len(apply_win7_patches.patch_cpu_sets_win7(ff, False)), 1)
            self.assertEqual(len(apply_win7_patches.patch_precise_time_win7(ff, False)), 1)
            self.assertEqual(len(apply_win7_patches.patch_etw_tracelogging_win7(ff, False)), 1)
            self.assertEqual(len(apply_win7_patches.patch_llama_cpp_win7(ff, False)), 1)

            # Spot-check critical outputs
            self.assertNotIn('"mincore"', (ff / "mozglue/misc/moz.build").read_text(encoding="utf-8"))
            self.assertNotIn('"runtimeobject"', (ff / "browser/app/winlauncher/moz.build").read_text(encoding="utf-8"))
            futex_out = (ff / "mozglue/misc/Futex_windows.cpp").read_text(encoding="utf-8")
            self.assertIn("SleepConditionVariableSRW", futex_out)
            self.assertIn("bool FutexImpl<T>::wake()", futex_out)
            self.assertNotIn("void FutexImpl<T>::wake()", futex_out)
            awake_out = (ff / "mozglue/misc/AwakeTimeStamp.cpp").read_text(encoding="utf-8")
            self.assertIn("QueryUnbiasedInterruptTime(&interrupt_time)", awake_out)
            self.assertIn('"QueryUnbiasedInterruptTimePrecise"', awake_out)
            self.assertNotIn("  QueryUnbiasedInterruptTimePrecise(&interrupt_time)", awake_out)
            self.assertIn("pQueryUnbiasedInterruptTimePrecise(&interrupt_time)", awake_out)
            self.assertIn("TLG_HAVE_EVENT_SET_INFORMATION 2", (ff / "tools/profiler/public/ETWTools.h").read_text(encoding="utf-8"))
            winutils_out = (ff / "widget/windows/WinUtils.cpp").read_text(encoding="utf-8")
            self.assertIn('"PathCanonicalizeW"', winutils_out)
            self.assertNotIn("::PathCanonicalizeW", winutils_out)
            self.assertIn("SystemDPI()", winutils_out)
            updatecommon_out = (ff / "toolkit/mozapps/update/common/updatecommon.cpp").read_text(encoding="utf-8")
            self.assertIn('"PathCanonicalizeW"', updatecommon_out)
            self.assertNotIn("::PathCanonicalizeW", updatecommon_out)

            # All 9 transforms must be idempotent on a second pass
            self.assertEqual(apply_win7_patches.patch_winlauncher_and_appmodel(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_chromium_sandbox_win7(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_mozglue_futex_and_mincore(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_angle_futex(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_shcore_and_pathcch(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_cpu_sets_win7(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_precise_time_win7(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_etw_tracelogging_win7(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_llama_cpp_win7(ff, False), [])

    def test_msvc1444_vsix_extraction_and_overlay(self) -> None:
        import io
        import os
        import zipfile

        with tempfile.TemporaryDirectory() as tmp:
            vs = Path(tmp) / "vs"
            (vs / "Windows Kits/10/Include/10.0.28000.0/um").mkdir(parents=True)
            (vs / "Windows Kits/10/Include/10.0.28000.0/um/Windows.h").write_text("// sdk\n", encoding="utf-8")

            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("Contents/VC/Tools/MSVC/14.44.35207/include/vector", "// stl\n")
                zf.writestr("Contents/VC/Tools/MSVC/14.44.35207/include/yvals.h", "// hdr\n")
                zf.writestr("Contents/VC/Tools/MSVC/14.44.35207/include/vcruntime.h", "// hdr\n")
                zf.writestr("Contents/VC/Tools/MSVC/14.44.35207/atlmfc/include/atlbase.h", "// atl\n")
                zf.writestr("Contents/VC/Tools/MSVC/14.44.35207/atlmfc/lib/x64/ATLS.lib", b"LIB")
                zf.writestr("Contents/VC/Tools/MSVC/14.44.35207/lib/x64/LIBCMT.lib", b"LIB")
                zf.writestr("Contents/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/cl.exe", b"MZ")
                for dll in install_msvc1444_win7.REQUIRED_REDIST_DLLS:
                    zf.writestr(
                        f"Contents/VC/Redist/MSVC/14.44.35211/x64/Microsoft.VC143.CRT/{dll}",
                        b"MZ",
                    )
                zf.writestr("_rels/.rels", "ignored")

            extracted = install_msvc1444_win7.extract_vc_vsix(buf.getvalue(), vs)
            self.assertEqual(extracted, 11)
            # Missing oldnames.lib / msvcrt.lib (from CRT.x64.Store.base) -> MUST be False!
            self.assertFalse(install_msvc1444_win7.is_already_msvc1444(vs))

            # Now extract the remaining dynamic CRT libs (simulating CRT.x64.Store.base)
            buf2 = io.BytesIO()
            with zipfile.ZipFile(buf2, "w") as zf:
                for lib in install_msvc1444_win7.REQUIRED_X64_LIBS:
                    zf.writestr(f"Contents/VC/Tools/MSVC/14.44.35207/lib/x64/{lib.upper()}", b"LIB")
            install_msvc1444_win7.extract_vc_vsix(buf2.getvalue(), vs)
            self.assertTrue(install_msvc1444_win7.is_already_msvc1444(vs))

            # .lib must be lowercased; .exe must be executable
            self.assertTrue((vs / "VC/Tools/MSVC/14.44.35207/lib/x64/oldnames.lib").is_file())
            self.assertTrue((vs / "VC/Tools/MSVC/14.44.35207/lib/x64/libcmt.lib").is_file())
            self.assertTrue((vs / "VC/Tools/MSVC/14.44.35207/atlmfc/lib/x64/atls.lib").is_file())
            cl_exe = vs / "VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/cl.exe"
            self.assertTrue(bool(os.stat(cl_exe).st_mode & 0o111))

            overlay_path = install_msvc1444_win7.regenerate_overlay_yaml(vs)
            overlay = json.loads(overlay_path.read_text(encoding="utf-8"))
            self.assertFalse(overlay["case-sensitive"])
            root_names = {r["name"] for r in overlay["roots"]}
            self.assertIn("VC/Tools/MSVC/14.44.35207/include", root_names)
            self.assertIn("Windows Kits/10/Include/10.0.28000.0/um", root_names)

    def test_release10_win7_runtime_patches_and_idempotency(self) -> None:
        import hashlib

        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            ff.mkdir(parents=True)
            (ff / "mach").write_text("#!/bin/sh\n", encoding="utf-8")

            # Seed minimal snippets for Steps 16-24
            files = {
                "browser/app/firefox.exe.manifest": (
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<assembly><assemblyIdentity name="Firefox"/>'
                    "<description>Firefox</description>"
                    '<dependentAssembly><assemblyIdentity name="mozglue"/></dependentAssembly>'
                    '<application><supportedOS Id="{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"/></application>'
                    "</assembly>\n"
                ),
                "third_party/rust/windows-core/src/imp/bindings.rs": (
                    'windows_link::link!("combase.dll" "system" fn CoIncrementMTAUsage(pcookie : *mut CO_MTA_USAGE_COOKIE) -> HRESULT);\n'
                    'windows_link::link!("combase.dll" "system" fn CoTaskMemAlloc(cb : usize) -> *mut core::ffi::c_void);\n'
                    'windows_link::link!("combase.dll" "system" fn CoTaskMemFree(pv : *const core::ffi::c_void));\n'
                ),
                "third_party/rust/windows-core/src/imp/marshaler.rs": (
                    'windows_link::link!("combase.dll" "system" fn CoCreateFreeThreadedMarshaler(punkouter: *mut c_void, ppunkmarshal: *mut *mut c_void) -> HRESULT);\n'
                ),
                "third_party/rust/windows-core/src/imp/com_bindings.rs": (
                    '    windows_core::link!("combase.dll" "system" fn RoGetAgileReference(options : AgileReferenceOptions, riid : *const windows_core::GUID, punk : * mut core::ffi::c_void, ppagilereference : *mut * mut core::ffi::c_void) -> windows_core::HRESULT);\n'
                    "    unsafe {\n"
                    "        let mut result__ = core::mem::zeroed();\n"
                    "        RoGetAgileReference(options, riid, punk.param().abi(), &mut result__)\n"
                    "            .and_then(|| windows_core::Type::from_abi(result__))\n"
                    "    }\n"
                ),
                "third_party/rust/windows-link/src/lib.rs": (
                    '#[cfg(all(windows, target_arch = "x86"))]\n'
                    "#[macro_export]\n"
                    "macro_rules! link {\n"
                    "    ($library:literal $abi:literal $($link_name:literal)? fn $($function:tt)*) => (\n"
                    '        #[link(name = $library, kind = "raw-dylib", modifiers = "+verbatim", import_name_type = "undecorated")]\n'
                    "        extern $abi {\n"
                    "            $(#[link_name=$link_name])?\n"
                    "            pub fn $($function)*;\n"
                    "        }\n"
                    "    )\n"
                    "}\n\n"
                    '#[cfg(all(windows, not(target_arch = "x86")))]\n'
                    "#[macro_export]\n"
                    "macro_rules! link {\n"
                    "    ($library:literal $abi:literal $($link_name:literal)? fn $($function:tt)*) => (\n"
                    '        #[link(name = $library, kind = "raw-dylib", modifiers = "+verbatim")]\n'
                    "        extern $abi {\n"
                    "            $(#[link_name=$link_name])?\n"
                    "            pub fn $($function)*;\n"
                    "        }\n"
                    "    )\n"
                    "}\n"
                ),
                "third_party/rust/windows-sys/src/Windows/Win32/System/Com/mod.rs": (
                    'windows_link::link!("combase.dll" "system" fn CoTaskMemAlloc(cb : usize) -> *mut core::ffi::c_void);\n'
                ),
                "ipc/mscom/AgileReference.cpp": (
                    '#include "mozilla/mscom/AgileReference.h"\n'
                    '#include "mozilla/Assertions.h"\n'
                    "HRESULT AgileReference_CreateImpl(RefPtr<IAgileReference>& aRefPtr, REFIID riid,\n"
                    "                                  IUnknown* aObject) {\n"
                    "  MOZ_ASSERT(aObject);\n"
                    "  MOZ_ASSERT(IsCOMInitializedOnCurrentThread());\n"
                    "  return ::RoGetAgileReference(AGILEREFERENCE_DEFAULT, riid, aObject,\n"
                    "                               getter_AddRefs(aRefPtr));\n"
                    "}\n"
                ),
                "js/src/jit/ProcessExecutableMemory.cpp": (
                    'extern "C" NTSYSAPI DWORD NTAPI RtlAddGrowableFunctionTable(\n'
                    "    PVOID* DynamicTable, PRUNTIME_FUNCTION FunctionTable, DWORD EntryCount,\n"
                    "    DWORD MaximumEntryCount, ULONG_PTR RangeBase, ULONG_PTR RangeEnd);\n"
                    "    DWORD result = RtlAddGrowableFunctionTable(\n"
                    "        &r->dynamicTable, &r->runtimeFunction, 1, 1, (ULONG_PTR)p,\n"
                    "        (ULONG_PTR)p + bytes - pageSize);\n"
                    "    if (result != S_OK) {\n"
                    "      return false;\n"
                    "    }\n"
                ),
                "widget/windows/ToastNotification.cpp": (
                    '#include "ToastNotification.h"\n'
                    "nsresult ToastNotification::Init() {\n"
                    "  return NS_OK;\n"
                    "}\n"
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
                    "  LONG success = GetCurrentApplicationUserModelId(&len, buffer.Elements());\n"
                    "  return success == ERROR_SUCCESS;\n"
                    "}\n"
                ),
                "widget/windows/nsWindow.cpp": (
                    "  if (!sWinCloakEventHook) {}\n"
                    "        (void)NS_WARN_IF(\n"
                    "            GetCurrentApplicationUserModelId(&maxLength, aumid.get()));\n"
                ),
                "mfbt/RandomNum.cpp": (
                    "  static const mozilla::StaticDynamicallyLinkedFunctionPtr<BOOL(WINAPI*)(\n"
                    "      PBYTE, SIZE_T)>\n"
                    '      pProcessPrng(L"bcryptprimitives.dll", "ProcessPrng");\n'
                    "  return pProcessPrng && !!pProcessPrng(static_cast<PBYTE>(aBuffer), aLength);\n"
                ),
                "security/sandbox/chromium/base/rand_util_win.cc": (
                    "decltype(&ProcessPrng) GetProcessPrng() {\n"
                    '  HMODULE hmod = LoadLibraryW(L"bcryptprimitives.dll");\n'
                    "  CHECK(hmod);\n"
                    "  decltype(&ProcessPrng) process_prng_fn =\n"
                    "      reinterpret_cast<decltype(&ProcessPrng)>(\n"
                    '          GetProcAddress(hmod, "ProcessPrng"));\n'
                    "  CHECK(process_prng_fn);\n"
                    "  return process_prng_fn;\n"
                    "}\n"
                ),
                "gfx/config/gfxConfigManager.cpp": (
                    '#ifdef XP_WIN\n#  include "mozilla/gfx/DeviceManagerDx.h"\n#endif\n'
                    "  mFeatureWrDComp->EnableByDefault();\n"
                ),
                "gfx/thebes/DeviceManagerDx.cpp": (
                    '#include "DeviceManagerDx.h"\n'
                    "  mFeatureLevels.AppendElement(D3D_FEATURE_LEVEL_11_1);\n"
                ),
                "mozglue/misc/WindowsDpiInitialization.cpp": (
                    "  } else {\n"
                    "    DynamicallyLinkedFunctionPtr<SetProcessDpiAwarenessType> f;\n"
                    "    return WindowsDpiInitializationResult::Success;\n"
                    "  }\n"
                    "}\n"
                ),
                "xpcom/base/AvailableMemoryTracker.cpp": (
                    "#if defined(XP_WIN)\n#endif\n"
                    "void nsJemallocFreeDirtyPagesRunnable::OptimizeSystemHeap() {\n"
                    "}\n"
                ),
            }
            for rel, content in files.items():
                p = ff / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            for crate, rels in (
                ("third_party/rust/windows-core", ["src/imp/bindings.rs", "src/imp/marshaler.rs", "src/imp/com_bindings.rs"]),
                ("third_party/rust/windows-link", ["src/lib.rs"]),
                ("third_party/rust/windows-sys", ["src/Windows/Win32/System/Com/mod.rs"]),
            ):
                cdir = ff / crate
                ck = {r: hashlib.sha256((cdir / r).read_bytes()).hexdigest() for r in rels}
                (cdir / ".cargo-checksum.json").write_text(json.dumps({"files": ck}), encoding="utf-8")

            # Seed a mock bootstrapped ~/.mozbuild/windows-rs directory too
            winrs = Path(tmp) / "windows-rs"
            winrs_com = winrs / "src/Windows/Win32/System/Com/mod.rs"
            winrs_com.parent.mkdir(parents=True, exist_ok=True)
            winrs_com.write_text(
                'windows_core::link!("combase.dll" "system" fn CoCreateFreeThreadedMarshaler(a: *mut core::ffi::c_void));\n'
                'windows_core::link!("combase.dll" "system" fn CoTaskMemAlloc(cb: usize) -> *mut core::ffi::c_void);\n'
                'windows_core::link!("combase.dll" "system" fn CoTaskMemFree(pv: *const core::ffi::c_void));\n',
                encoding="utf-8",
            )

            # Pass 1: apply every new step
            self.assertEqual(len(apply_win7_patches.patch_konfox_app_manifest(ff, False)), 1)
            self.assertEqual(len(apply_win7_patches.patch_combase_and_agile_reference(ff, False)), 9)
            self.assertEqual(len(apply_win7_patches.patch_bootstrapped_windows_rs(winrs, False)), 1)
            self.assertEqual(len(apply_win7_patches.patch_jit_unwind_win7(ff, False)), 1)
            self.assertEqual(len(apply_win7_patches.patch_aumid_dynamic_load(ff, False)), 2)
            self.assertEqual(len(apply_win7_patches.patch_win7_prng_fallbacks(ff, False)), 2)
            self.assertEqual(len(apply_win7_patches.patch_graphics_win7(ff, False)), 2)
            self.assertEqual(len(apply_win7_patches.patch_winrt_and_widget_win7(ff, False)), 1)
            self.assertEqual(len(apply_win7_patches.patch_memory_tracker_win7(ff, False)), 1)

            # Verify outputs
            self.assertIn('name="Konfox"', (ff / "browser/app/konfox.exe.manifest").read_text())
            self.assertNotIn('link!("combase.dll"', (ff / "third_party/rust/windows-core/src/imp/bindings.rs").read_text())
            self.assertNotIn('link!("combase.dll"', (ff / "third_party/rust/windows-core/src/imp/com_bindings.rs").read_text())
            self.assertIn('name = "ole32.dll"', (ff / "third_party/rust/windows-link/src/lib.rs").read_text())
            self.assertNotIn('link!("combase.dll"', winrs_com.read_text())
            self.assertIn("GitAgileReference", (ff / "ipc/mscom/AgileReference.cpp").read_text())
            self.assertIn("RtlInstallFunctionTableCallback", (ff / "js/src/jit/ProcessExecutableMemory.cpp").read_text())
            self.assertNotIn("GetCurrentApplicationUserModelId(", (ff / "widget/windows/ToastNotification.cpp").read_text())
            self.assertIn("SystemFunction036", (ff / "mfbt/RandomNum.cpp").read_text())
            self.assertIn("KonfoxWin7RtlGenRandom", (ff / "security/sandbox/chromium/base/rand_util_win.cc").read_text())
            self.assertIn("FEATURE_FAILURE_WIN7_NO_DCOMP", (ff / "gfx/config/gfxConfigManager.cpp").read_text())
            self.assertIn("SetProcessDPIAware", (ff / "mozglue/misc/WindowsDpiInitialization.cpp").read_text())

            # Pass 2: all steps must be 100% idempotent
            self.assertEqual(apply_win7_patches.patch_konfox_app_manifest(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_combase_and_agile_reference(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_bootstrapped_windows_rs(winrs, False), [])
            self.assertEqual(apply_win7_patches.patch_jit_unwind_win7(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_aumid_dynamic_load(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_win7_prng_fallbacks(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_graphics_win7(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_winrt_and_widget_win7(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_memory_tracker_win7(ff, False), [])

    def test_verify_win7_pe_catches_combase_aumid_jit_websocket_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            # 1. Polluted xul.dll with combase.dll + AUMID + RtlAddGrowableFunctionTable
            bad_xul = tdir / "xul.dll"
            bad_xul.write_bytes(
                build_synthetic_pe64([
                    ("combase.dll", ["CoTaskMemAlloc", "RoGetAgileReference"]),
                    ("kernel32.dll", ["GetCurrentApplicationUserModelId"]),
                    ("ntdll.dll", ["RtlAddGrowableFunctionTable"]),
                    ("winhttp.dll", ["WinHttpWebSocketSend"]),
                ])
            )
            findings = verify_win7_pe.audit_pe_file(bad_xul)
            joined = "\n".join(findings)
            self.assertIn("combase.dll", joined)
            self.assertIn("GetCurrentApplicationUserModelId", joined)
            self.assertIn("RtlAddGrowableFunctionTable", joined)
            self.assertIn("WinHttpWebSocketSend", joined)

            # 2. konfox.exe missing RT_MANIFEST -> FAIL
            no_manifest = tdir / "konfox.exe"
            no_manifest.write_bytes(build_synthetic_pe64([("kernel32.dll", ["CreateFileW"])]))
            m_findings = verify_win7_pe.audit_pe_file(no_manifest)
            self.assertTrue(any("[MANIFEST]" in f for f in m_findings), m_findings)

            # 3. konfox.exe WITH embedded Win7 RT_MANIFEST + mozglue -> PASS
            manifest_xml = (
                b'<assembly><dependentAssembly><assemblyIdentity name="mozglue"/>'
                b'</dependentAssembly><supportedOS Id="{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"/></assembly>'
            )
            no_manifest.write_bytes(build_synthetic_pe64([("kernel32.dll", ["CreateFileW"])]) + manifest_xml)
            self.assertEqual(verify_win7_pe.audit_pe_file(no_manifest), [])

    def test_win7_browsing_titlebar_icons_and_ai_removal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            ff.mkdir(parents=True)
            (ff / "mach").write_text("#!/bin/sh\n", encoding="utf-8")

            files = {
                "security/sandbox/chromium/sandbox/win/src/process_mitigations.cc": (
                    "  if (flags & MITIGATION_DLL_SEARCH_ORDER) {\n"
                    "    if (!::SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)) {\n"
                    "      return false;\n"
                    "    }\n"
                    "  }\n"
                    "void ConvertProcessMitigationsToComponentFilter(MitigationFlags flags,\n"
                    "                                                COMPONENT_FILTER* filter) {\n"
                    "  filter->ComponentFlags = 0;\n"
                    "  if (flags & MITIGATION_KTM_COMPONENT) {\n"
                    "    filter->ComponentFlags = COMPONENT_KTM;\n"
                    "  }\n"
                    "}\n"
                ),
                "security/sandbox/chromium/sandbox/win/src/startup_information_helper.cc": (
                    "  if (component_filter_.ComponentFlags) {\n"
                    "    if (!startup_info_.UpdateProcThreadAttribute(\n"
                    "            PROC_THREAD_ATTRIBUTE_COMPONENT_FILTER, &component_filter_,\n"
                    "            sizeof(component_filter_)) &&\n"
                    "        ::GetLastError() != ERROR_NOT_SUPPORTED) {\n"
                    "      return false;\n"
                    "    }\n"
                    "  }\n"
                ),
                "ipc/mscom/ProcessRuntime.cpp": (
                    '#include "mozilla/WindowsProcessMitigations.h"\n'
                    "  if (aProcessCategory == ProcessCategory::GeckoBrowserParent) {\n"
                    "    ::CreateWellKnownSid(WinBuiltinAnyPackageSid, nullptr, &s, &sz);\n"
                    "  }\n"
                    "  bool haveAppContainerSid =\n"
                    "      ::GetTokenInformation(processToken, TokenAppContainerSid, info, len, &len);\n"
                ),
                "ipc/glue/SharedMemoryPlatform_windows.cpp": (
                    '#include "nsDebug.h"\n'
                    "  ACL dacl;\n\n"
                    "  if (aFreezable) {\n"
                    "        NS_WARN_IF(!::SetSecurityDescriptorDacl(&sd, TRUE, &dacl, FALSE))) {\n"
                    "      return Nothing();\n"
                    "    }\n"
                    "  }\n\n"
                    "  auto handle = MozCreateFileMappingW(psa, PAGE_READWRITE, 0,\n"
                    "                                      static_cast<DWORD>(aSize), nullptr);\n"
                ),
                "netwerk/socket/neqo_glue/src/lib.rs": (
                    '            .pmtud_iface_mtu(cfg!(not(target_os = "openbsd")))\n'
                ),
                "browser/themes/windows/browser.css": (
                    "  &::before {\n"
                    "    display: inline-block;\n"
                    "    content: inherit;\n"
                    "\n"
                    "    &:-moz-locale-dir(rtl) {\n"
                    "      transform: scaleX(-1);\n"
                    "    }\n"
                    "  }\n"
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
                    "}\n"
                ),
                "browser/components/preferences/preferences.xhtml": (
                    '<html:moz-page-nav-button id="category-ai-features"\n'
                    '        view="paneAi">\n'
                ),
                "browser/components/preferences/preferences.js": (
                    "  ai: {\n"
                    "    visible: () =>\n"
                    '      Services.prefs.getBoolPref("browser.preferences.aiControls", false),\n'
                    "  },\n"
                ),
                "browser/components/sidebar/SidebarManager.sys.mjs": (
                    'const DEFAULT_LAUNCHER_TOOLS =\n'
                    '  "opentabs,bookmarks,aichat,history,syncedtabs,passwords";\n'
                ),
                "modules/libpref/init/all.js": (
                    'pref("extensions.ml.enabled", true);\n'
                    'pref("browser.ai.control.default", "available");\n'
                    'pref("browser.ml.enable", true);\n'
                ),
                "browser/app/profile/firefox.js": (
                    'pref("browser.preferences.aiControls", true);\n'
                    'pref("browser.ml.chat.enabled", true);\n'
                    'pref("browser.tabs.groups.smart.enabled", true);\n'
                ),
                "modules/libpref/init/StaticPrefList.yaml": (
                    "- name: browser.smartwindow.aitab.enabled\n"
                    "  type: bool\n"
                    "  value: @IS_NIGHTLY_BUILD@\n"
                ),
            }
            for rel, content in files.items():
                p = ff / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            self.assertEqual(len(apply_win7_patches.patch_chromium_sandbox_runtime_win7(ff, False)), 2)
            self.assertEqual(len(apply_win7_patches.patch_ipc_and_networking_win7(ff, False)), 2)
            self.assertEqual(len(apply_win7_patches.patch_win7_titlebar_icons(ff, False)), 1)
            self.assertEqual(len(apply_win7_patches.patch_remove_ai_features(ff, False)), 6)

            # Verify key outcomes
            self.assertIn("WIN10_20H1", (ff / "security/sandbox/chromium/sandbox/win/src/process_mitigations.cc").read_text(encoding="utf-8"))
            self.assertIn("ERROR_INVALID_PARAMETER", (ff / "security/sandbox/chromium/sandbox/win/src/startup_information_helper.cc").read_text(encoding="utf-8"))
            self.assertIn("appContainersSupported", (ff / "ipc/mscom/ProcessRuntime.cpp").read_text(encoding="utf-8"))
            self.assertNotIn("MozSharedMem_", (ff / "ipc/glue/SharedMemoryPlatform_windows.cpp").read_text(encoding="utf-8"))
            self.assertIn('target_os = "windows"', (ff / "netwerk/socket/neqo_glue/src/lib.rs").read_text(encoding="utf-8"))

            bcss = (ff / "browser/themes/windows/browser.css").read_text(encoding="utf-8")
            self.assertIn("mask-image: url(\"data:image/svg+xml", bcss)
            self.assertNotIn("\\e921", bcss)
            self.assertNotIn("\\e8bb", bcss)

            self.assertIn('hidden="true"', (ff / "browser/components/preferences/preferences.xhtml").read_text(encoding="utf-8"))
            self.assertIn("visible: () => false,", (ff / "browser/components/preferences/preferences.js").read_text(encoding="utf-8"))
            self.assertNotIn("aichat", (ff / "browser/components/sidebar/SidebarManager.sys.mjs").read_text(encoding="utf-8"))
            self.assertIn('pref("browser.ai.control.default", "blocked");', (ff / "modules/libpref/init/all.js").read_text(encoding="utf-8"))
            self.assertIn('pref("browser.preferences.aiControls", false);', (ff / "browser/app/profile/firefox.js").read_text(encoding="utf-8"))

            # Verify branding prefs disable all AI controls & features
            brand_prefs = (ROOT / "branding/konfox/pref/firefox-branding.js").read_text(encoding="utf-8")
            self.assertIn('pref("browser.preferences.aiControls", false);', brand_prefs)
            self.assertIn('pref("browser.ai.control.default", "blocked");', brand_prefs)
            self.assertIn('pref("browser.ml.enable", false);', brand_prefs)
            self.assertIn('pref("browser.ml.chat.enabled", false);', brand_prefs)

            # Pass 2: 100% idempotent
            self.assertEqual(apply_win7_patches.patch_chromium_sandbox_runtime_win7(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_ipc_and_networking_win7(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_win7_titlebar_icons(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_remove_ai_features(ff, False), [])

    def test_win7_run13_runtime_hang_and_crash_fixes(self) -> None:
        """Verify Run #13 fixes for Win7 browsing hang, initial crash, zombie exit, and freezes."""
        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            files = {
                "mozglue/misc/Futex_windows.cpp": "return ::WaitOnAddress(&mValue, &aExpected, 4, 0);\n",
                "intl/locale/windows/OSPreferences_win.cpp": (
                    '#include "OSPreferences.h"\n'
                    "  if (SUCCEEDED(RoGetActivationFactory(\n"
                    "          HStringReference(\n"
                    "              RuntimeClass_Windows_System_UserProfile_GlobalizationPreferences)\n"
                    "              .Get(),\n"
                ),
                "toolkit/xre/nsEmbedFunctions.cpp": (
                    '#  include "WinUtils.h"\n'
                    "  if (aChildData->sandboxTargetServices) {\n"
                    "    SandboxTarget::Instance()->SetTargetServices(\n"
                    "        aChildData->sandboxTargetServices);\n"
                    "  }\n"
                ),
                "widget/windows/WinRegistry.cpp": (
                    '#include "WinRegistry.h"\n'
                    "  DWORD flags = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_ATTRIBUTES |\n"
                    "                REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_SECURITY |\n"
                    "                REG_NOTIFY_THREAD_AGNOSTIC;\n"
                ),
                "toolkit/system/windowsproxy/WindowsInternetFunctionsWrapper.cpp": (
                    "    if (!InternetQueryOptionW(nullptr, INTERNET_OPTION_PER_CONNECTION_OPTION,\n"
                    "                              &list, &size)) {\n"
                    '      LOG(("ReadAllOptionsLocked: InternetQueryOptionW failed"));\n'
                    "      return NS_ERROR_FAILURE;\n"
                    "    }\n"
                ),
                "ipc/mscom/Utils.cpp": (
                    '#include "mozilla/mscom/Utils.h"\n'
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
                    "  }\n"
                ),
                "third_party/rust/quinn-udp/src/windows.rs": (
                    "                    if code == WinSock::WSAENOPROTOOPT\n"
                    "                    || code == WinSock::WSAEOPNOTSUPP\n"
                    "            max_gso_segments: AtomicUsize::new(max_gso_segments(&*socket.0)),\n"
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
                    "    }\n"
                ),
                "third_party/rust/quinn-udp/.cargo-checksum.json": (
                    '{"files":{"src/windows.rs":"0000"},"package":null}'
                ),
            }
            for rel, content in files.items():
                p = ff / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            self.assertEqual(len(apply_win7_patches.patch_mozglue_futex_and_mincore(ff, False)), 1)
            self.assertEqual(len(apply_win7_patches.patch_winrt_and_widget_win7(ff, False)), 2)
            self.assertEqual(len(apply_win7_patches.patch_ipc_and_networking_win7(ff, False)), 4)

            futex_code = "\n".join(
                l for l in (ff / "mozglue/misc/Futex_windows.cpp").read_text(encoding="utf-8").splitlines()
                if not l.lstrip().startswith("//")
            )
            self.assertNotIn("LoadLibrary", futex_code)
            self.assertNotIn("InitOnceExecuteOnce", futex_code)
            self.assertIn('GetModuleHandleW(L"kernelbase.dll")', futex_code)

            self.assertIn("mozilla::IsWin8OrLater()", (ff / "intl/locale/windows/OSPreferences_win.cpp").read_text(encoding="utf-8"))
            self.assertIn("mozilla::RandomUint64OrDie()", (ff / "toolkit/xre/nsEmbedFunctions.cpp").read_text(encoding="utf-8"))
            self.assertIn("flags |= REG_NOTIFY_THREAD_AGNOSTIC;", (ff / "widget/windows/WinRegistry.cpp").read_text(encoding="utf-8"))
            self.assertIn("INTERNET_PER_CONN_FLAGS;", (ff / "toolkit/system/windowsproxy/WindowsInternetFunctionsWrapper.cpp").read_text(encoding="utf-8"))
            self.assertIn("CreateStreamOnHGlobal", (ff / "ipc/mscom/Utils.cpp").read_text(encoding="utf-8"))
            quinn_text = (ff / "third_party/rust/quinn-udp/src/windows.rs").read_text(encoding="utf-8")
            self.assertIn("WinSock::WSAEINVAL", quinn_text)
            self.assertIn("socket.0.send_to(transmit.contents, &daddr)", quinn_text)
            cs = json.loads((ff / "third_party/rust/quinn-udp/.cargo-checksum.json").read_text(encoding="utf-8"))
            self.assertNotEqual(cs["files"]["src/windows.rs"], "0000")

            # Pass 2: 100% idempotent
            self.assertEqual(apply_win7_patches.patch_mozglue_futex_and_mincore(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_winrt_and_widget_win7(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_ipc_and_networking_win7(ff, False), [])

    def test_run14_win7_winrt_sandbox_loader_net_fixes(self):
        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp)
            files = {
                "third_party/rust/windows-core/src/imp/bindings.rs": (
                    'windows_link::link!("combase.dll" "system" fn CoIncrementMTAUsage(pcookie : *mut CO_MTA_USAGE_COOKIE) -> HRESULT);\n'
                    'windows_link::link!("combase.dll" "system" fn CoTaskMemAlloc(cb : usize) -> *mut core::ffi::c_void);\n'
                    'windows_link::link!("combase.dll" "system" fn CoTaskMemFree(pv : *const core::ffi::c_void));\n'
                    'windows_link::link!("api-ms-win-core-winrt-l1-1-0.dll" "system" fn RoGetActivationFactory(activatableclassid : HSTRING, iid : *const GUID, factory : *mut *mut core::ffi::c_void) -> HRESULT);\n'
                ),
                "third_party/rust/windows-core/.cargo-checksum.json": (
                    '{"files":{"src/imp/bindings.rs":"0000"},"package":null}'
                ),
                "security/sandbox/chromium/sandbox/win/src/window.cc": (
                    '#include "base/win/security_descriptor.h"\n'
                    "  if (sd->dacl() && sd->dacl()->is_null()) {\n"
                    "    sd->SetDaclEntry(base::win::WellKnownSid::kAllApplicationPackages,\n"
                    "                     base::win::SecurityAccessMode::kGrant, GENERIC_ALL, 0);\n"
                    "  }\n"
                ),
                "security/sandbox/win/src/sandboxbroker/sandboxBroker.cpp": (
                    "static sandbox::ResultCode AddWin32kLockdownConfig(\n"
                    "    sandbox::TargetConfig* aConfig) {\n"
                    "  return sandbox::SBOX_ALL_OK;\n"
                    "}\n"
                    "static sandbox::ResultCode AddCigToConfig(\n"
                    "    sandbox::TargetConfig* aConfig, bool aAlwaysProxyBinDirLoading = false) {\n"
                    "  return sandbox::SBOX_ALL_OK;\n"
                    "}\n"
                    "void SandboxBroker::SetSecurityLevelForContentProcess(int32_t aSandboxLevel, bool aIsFileProcess) {\n"
                    "  MOZ_RELEASE_ASSERT(aSandboxLevel >= 1,\n"
                    '                     "Should not be called with aSandboxLevel < 1");\n'
                    "  // Add the policy for the client side of the crash server pipe.\n"
                    "  result = config->AllowFileAccess(sandbox::FileSemantics::kAllowAny,\n"
                    '                                   L"\\\\??\\\\pipe\\\\gecko-crash-server-pipe.*");\n'
                    "}\n"
                    "void SandboxBroker::SetSecurityLevelForGPUProcess(int32_t aSandboxLevel) {\n"
                    "  if (aSandboxLevel >= 2) {\n"
                    "    if (UseFontFileRule()) {\n"
                    "    }\n"
                    "  }\n"
                    "}\n"
                    "bool SandboxBroker::SetSecurityLevelForGMPlugin(GMPSandboxKind aGMPSandboxKind) {\n"
                    "  if (StaticPrefs::security_sandbox_gmp_win32k_disable() &&\n"
                    "      aGMPSandboxKind != Widevine && aGMPSandboxKind != Clearkey &&\n"
                    "      aGMPSandboxKind != Fake) {\n"
                    "    return true;\n"
                    "  }\n"
                    "  return true;\n"
                    "}\n"
                ),
                "security/sandbox/chromium/sandbox/win/src/target_process.cc": (
                    '#include "base/win/current_module.h"\n'
                    "  if (startup_info->has_extended_startup_info())\n"
                    "    flags |= EXTENDED_STARTUPINFO_PRESENT;\n"
                ),
                "security/sandbox/chromium/sandbox/win/src/win_utils.cc": (
                    "decltype(&ProcessPrng) GetProcessPrng() {\n"
                    '  HMODULE hmod = LoadLibraryW(L"bcryptprimitives.dll");\n'
                    "  CHECK(hmod);\n"
                    "  decltype(&ProcessPrng) process_prng_fn =\n"
                    "      reinterpret_cast<decltype(&ProcessPrng)>(\n"
                    '          GetProcAddress(hmod, "ProcessPrng"));\n'
                    "  CHECK(process_prng_fn);\n"
                    "  return process_prng_fn;\n"
                    "}\n"
                ),
                "security/sandbox/chromium/base/win/win_util.cc": (
                    "    PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY policy = {};\n"
                    "    if (::GetProcessMitigationPolicy(GetCurrentProcess(),\n"
                    "                                     ProcessSystemCallDisablePolicy, &policy,\n"
                    "                                     sizeof(policy))) {\n"
                    "      return policy.DisallowWin32kSystemCalls == 0;\n"
                    "    }\n"
                ),
                "security/sandbox/chromium/base/threading/platform_thread_win.cc": (
                    "    [[maybe_unused]] const BOOL memory_priority_success =\n"
                    "        SetThreadInformation(platform_handle, ::ThreadMemoryPriority,\n"
                    "                             &memory_priority, sizeof(memory_priority));\n"
                    "  [[maybe_unused]] const BOOL success = ::SetThreadInformation(\n"
                    "      thread_handle.platform_handle(), ::ThreadPowerThrottling,\n"
                    "      &thread_power_throttling_state, sizeof(thread_power_throttling_state));\n"
                ),
                "browser/components/shell/rust/shell_windows/src/taskbar/shortcut.rs": (
                    "use windows::{\n"
                    "    core::{Error as WinError, Interface, PCWSTR},\n"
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
                    "    },\n"
                    "};\n"
                    "    let appdata_folder = UserDataPaths::GetDefault()\n"
                    "        .and_then(|paths| paths.RoamingAppData())\n"
                    "        .map(|path| PathBuf::from(path.to_os_string()))\n"
                    "        .map_err(IsPinnedError::GetAppData)?;\n"
                    "        let mut aumid = [0u16; APPLICATION_USER_MODEL_ID_MAX_LENGTH as usize];\n"
                    "        // SAFETY: `propvar` pointer derived from a reference.\n"
                    "        unsafe { PropVariantToString(&*pv, &mut aumid) }?;\n\n"
                    "        // Strip the trailing nulls, including the null terminator.\n"
                    "        let aumid = aumid.split(|&c| c == 0).next().unwrap_or(&[]);\n"
                ),
                "browser/components/migration/MSMigrationUtils.sys.mjs": (
                    'import { ctypes } from "resource://gre/modules/ctypes.sys.mjs";\n'
                    "  get exists() {\n"
                    "    // check if there are passwords available for migration.\n"
                    "    return this.migrate(() => {}, true);\n"
                    "  },\n"
                ),
                "xpcom/base/nsWindowsHelpers.h": (
                    "HMODULE inline LoadLibrarySystem32(LPCWSTR aModule) {\n"
                    "  return LoadLibraryExW(aModule, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);\n"
                    "}\n"
                ),
                "browser/app/nsBrowserApp.cpp": (
                    '  ::LoadLibraryExW(L"cryptbase.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);\n'
                ),
                "xpcom/threads/TimerThreadMonitor_windows.cpp": (
                    '#include "mozilla/Assertions.h"\n'
                    "      mHiResTimer(CreateWaitableTimerEx(nullptr, nullptr,\n"
                    "                                        CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,\n"
                    "                                        TIMER_ALL_ACCESS)),\n"
                    "      mLoResTimer(CreateWaitableTimerEx(nullptr, nullptr, 0, TIMER_ALL_ACCESS)),\n"
                    "  [[maybe_unused]] const BOOL ok = SetWaitableTimerEx(\n"
                    "      timer, &dueTime, 0, nullptr, nullptr, nullptr, timerTolerance);\n"
                ),
                "toolkit/xre/nsAppRunner.cpp": (
                    '#  include "mozilla/WindowsDllBlocklist.h"\n'
                    "#  if defined(MOZ_SANDBOX)\n"
                    "  mAppData->sandboxBrokerServices = aConfig.sandboxBrokerServices;\n"
                    "#  endif  // defined(MOZ_SANDBOX)\n"
                ),
                "third_party/rust/quinn-udp/src/windows.rs": (
                    "        let v6only = unsafe {\n"
                    "            get_socket_option::<u32>(&*socket.0, WinSock::IPPROTO_IPV6, WinSock::IPV6_V6ONLY as _)\n"
                    "        }?;\n"
                    "                    if code == WinSock::WSAENOPROTOOPT\n"
                    "                    || code == WinSock::WSAEOPNOTSUPP\n"
                    "            set_socket_option(\n"
                    "                &*socket.0,\n"
                    "                WinSock::IPPROTO_IPV6,\n"
                    "                WinSock::IPV6_DONTFRAG,\n"
                    "                OPTION_ON,\n"
                    "            )?;\n"
                    "            max_gso_segments: AtomicUsize::new(max_gso_segments(&*socket.0)),\n"
                    "    pub fn gro_segments(&self) -> usize {\n"
                    "        // Arbitrary reasonable value inspired by Linux and msquic\n"
                    "        64\n"
                    "    }\n"
                ),
                "third_party/rust/quinn-udp/.cargo-checksum.json": (
                    '{"files":{"src/windows.rs":"0000"},"package":null}'
                ),
            }
            for rel, content in files.items():
                p = ff / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            self.assertEqual(len(apply_win7_patches.patch_combase_and_agile_reference(ff, False)), 2)
            self.assertEqual(len(apply_win7_patches.patch_chromium_sandbox_runtime_win7(ff, False)), 6)
            self.assertEqual(len(apply_win7_patches.patch_winrt_and_widget_win7(ff, False)), 6)
            self.assertEqual(len(apply_win7_patches.patch_ipc_and_networking_win7(ff, False)), 1)

            bindings = (ff / "third_party/rust/windows-core/src/imp/bindings.rs").read_text(encoding="utf-8")
            self.assertIn("pub unsafe fn RoGetActivationFactory", bindings)
            self.assertNotIn('link!("api-ms-win-core-winrt-l1-1-0.dll"', bindings)
            wc_cs = json.loads((ff / "third_party/rust/windows-core/.cargo-checksum.json").read_text(encoding="utf-8"))
            self.assertNotEqual(wc_cs["files"]["src/imp/bindings.rs"], "0000")

            self.assertIn("ALL APPLICATION PACKAGES SID", (ff / "security/sandbox/chromium/sandbox/win/src/window.cc").read_text(encoding="utf-8"))
            sb = (ff / "security/sandbox/win/src/sandboxbroker/sandboxBroker.cpp").read_text(encoding="utf-8")
            self.assertIn("aSandboxLevel = 6;", sb)
            self.assertIn(r'\Device\KsecDD', sb)
            self.assertIn("FOLDERID_Fonts", sb)
            self.assertIn("CREATE_BREAKAWAY_FROM_JOB", (ff / "security/sandbox/chromium/sandbox/win/src/target_process.cc").read_text(encoding="utf-8"))
            self.assertIn("KonfoxRtlGenRandomAdapter", (ff / "security/sandbox/chromium/sandbox/win/src/win_utils.cc").read_text(encoding="utf-8"))
            self.assertIn("pGetProcessMitigationPolicy", (ff / "security/sandbox/chromium/base/win/win_util.cc").read_text(encoding="utf-8"))
            self.assertEqual((ff / "security/sandbox/chromium/base/threading/platform_thread_win.cc").read_text(encoding="utf-8").count("pSetThreadInformation"), 6)

            sc = (ff / "browser/components/shell/rust/shell_windows/src/taskbar/shortcut.rs").read_text(encoding="utf-8")
            self.assertIn("SHGetFolderPathW(", sc)
            self.assertNotIn("UserDataPaths::", sc)
            self.assertIn("VT_LPWSTR", sc)
            self.assertIn('isPlatformAndVersionAtLeast("win", "6.2")', (ff / "browser/components/migration/MSMigrationUtils.sys.mjs").read_text(encoding="utf-8"))
            self.assertIn("ConstructSystem32Path", (ff / "xpcom/base/nsWindowsHelpers.h").read_text(encoding="utf-8"))
            self.assertIn('::LoadLibraryW(L"cryptbase.dll");', (ff / "browser/app/nsBrowserApp.cpp").read_text(encoding="utf-8"))
            self.assertIn("CreateWaitableTimerW(nullptr, FALSE, nullptr)", (ff / "xpcom/threads/TimerThreadMonitor_windows.cpp").read_text(encoding="utf-8"))
            self.assertIn("mozilla::RandomUint64OrDie()", (ff / "toolkit/xre/nsAppRunner.cpp").read_text(encoding="utf-8"))

            qu = (ff / "third_party/rust/quinn-udp/src/windows.rs").read_text(encoding="utf-8")
            self.assertIn("let v6only = if is_ipv6 {", qu)
            self.assertIn("if !is_ecn_unsupported(&e)", qu)
            self.assertIn("Windows 7 does not support UDP GRO.", qu)

            # Branding pref check
            branding_js = (
                Path(__file__).resolve().parent.parent
                / "branding/konfox/pref/firefox-branding.js"
            ).read_text(encoding="utf-8")
            self.assertIn('pref("network.proxy.detect_system_proxy_changes", false);', branding_js)

            # Pass 2: 100% idempotent
            self.assertEqual(apply_win7_patches.patch_combase_and_agile_reference(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_chromium_sandbox_runtime_win7(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_winrt_and_widget_win7(ff, False), [])
            self.assertEqual(apply_win7_patches.patch_ipc_and_networking_win7(ff, False), [])

    def test_step28_profile_launcher_and_telemetry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            files = {
                "browser/app/winlauncher/LauncherProcessWin.cpp": (
                    "Maybe<int> LauncherMain(int& argc, wchar_t* argv[]) {\n"
                    "  // Called from the launcher process *and* the browser process.\n"
                    "  EnablePreferLoadFromSystem32IfCompatible();\n"
                    "  return Nothing();\n"
                    "}\n"
                ),
                "browser/moz.configure": (
                    'imply_option("MOZ_APP_VENDOR", "Mozilla")\n'
                    'imply_option("MOZ_APP_ID", "{ec8030f7-c20a-464f-9b0e-13a3a9e97384}")\n'
                ),
                "mozglue/misc/PreXULSkeletonUI.cpp": (
                    "  std::wstring profileDbPath(roamingAppData.get());\n"
                    "  profileDbPath.append(\n"
                    '      L"\\\\" MOZ_APP_VENDOR L"\\\\" MOZ_APP_BASENAME L"\\\\profiles.ini");\n'
                ),
                "toolkit/crashreporter/crash_helper_server/src/logging/env.rs": (
                    '        } else if #[cfg(target_os = "windows")] {\n'
                    '            Some(home_dir.join("AppData").join("Roaming").join(config::MOZ_APP_VENDOR).join(config::MOZ_APP_BASENAME))\n'
                    "        }\n"
                ),
                "xpcom/build/LateWriteChecks.cpp": (
                    "void InitLateWriteChecks() {\n"
                    "  sLateWriteObserver = nullptr;\n"
                    "}\n\n"
                    "void BeginLateWriteChecks() {\n"
                    "  if (sLateWriteObserver) {}\n"
                    "}\n"
                ),
                "toolkit/components/telemetry/core/Telemetry.cpp": (
                    "NS_IMETHODIMP\n"
                    "TelemetryImpl::SetCanRecordBase(bool canRecord) {\n"
                    "  mCanRecordBase = canRecord;\n"
                    "  return NS_OK;\n"
                    "}\n\n"
                    "NS_IMETHODIMP\n"
                    "TelemetryImpl::SetCanRecordExtended(bool canRecord) {\n"
                    "  mCanRecordExtended = canRecord;\n"
                    "  return NS_OK;\n"
                    "}\n"
                ),
                "toolkit/components/glean/xpcom/FOG.cpp": (
                    "void FOG::Shutdown() {\n"
                    "  MOZ_ASSERT(XRE_IsParentProcess());\n"
                    "\n"
                    "  if (mIsShutdown) {\n"
                    "    return;\n"
                    "  }\n"
                    "\n"
                    "  UnregisterWeakMemoryReporter(this);\n"
                    "  glean::impl::fog_shutdown();\n"
                    "}\n\n"
                    "NS_IMETHODIMP\n"
                    "FOG::InitializeFOG(const nsACString& aDataPathOverride,\n"
                    "                   const nsACString& aAppIdOverride,\n"
                    "                   const bool aDisableInternalPings) {\n"
                    "  MOZ_ASSERT(XRE_IsParentProcess());\n"
                    "  gInitializeCalled = true;\n"
                    "  return NS_OK;\n"
                    "}\n"
                ),
                "toolkit/library/rust/gkrust-features.mozbuild": (
                    'if not CONFIG["MOZILLA_OFFICIAL"]:\n'
                    '    gkrust_features += ["glean_disable_upload"]\n'
                ),
            }
            for rel, content in files.items():
                p = ff / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            touched = apply_win7_patches.patch_konfox_profile_launcher_and_telemetry(ff, False)
            self.assertEqual(len(touched), 8)

            self.assertIn("if (!mozilla::IsWin8OrLater())", (ff / "browser/app/winlauncher/LauncherProcessWin.cpp").read_text(encoding="utf-8"))
            bm = (ff / "browser/moz.configure").read_text(encoding="utf-8")
            self.assertIn('imply_option("MOZ_APP_VENDOR", "Konfox")', bm)
            self.assertIn('imply_option("MOZ_APP_PROFILE", "Konfox")', bm)
            self.assertIn('L"\\\\" MOZ_APP_BASENAME L"\\\\profiles.ini"', (ff / "mozglue/misc/PreXULSkeletonUI.cpp").read_text(encoding="utf-8"))
            self.assertNotIn("MOZ_APP_VENDOR", (ff / "toolkit/crashreporter/crash_helper_server/src/logging/env.rs").read_text(encoding="utf-8"))
            lwc = (ff / "xpcom/build/LateWriteChecks.cpp").read_text(encoding="utf-8")
            self.assertIn("never write Telemetry.LateWriteFinal-* files", lwc)
            self.assertIn("never register late-write IO interposer", lwc)
            tel = (ff / "toolkit/components/telemetry/core/Telemetry.cpp").read_text(encoding="utf-8")
            self.assertEqual(tel.count("[Könfox] Telemetry completely disabled."), 2)
            fog = (ff / "toolkit/components/glean/xpcom/FOG.cpp").read_text(encoding="utf-8")
            self.assertIn("sKonfoxFogSkipped = true;", fog)
            self.assertIn("if (sKonfoxFogSkipped)", fog)
            gkr = (ff / "toolkit/library/rust/gkrust-features.mozbuild").read_text(encoding="utf-8")
            self.assertNotIn('if not CONFIG["MOZILLA_OFFICIAL"]:', gkr)
            self.assertIn('gkrust_features += ["glean_disable_upload"]', gkr)

            # Check mozconfigs and branding prefs
            root = Path(__file__).resolve().parent.parent
            for mc_name in ("mozconfigs/konfox-fast-win64.mozconfig", "mozconfigs/konfox-nightly-win64.mozconfig"):
                mc = (root / mc_name).read_text(encoding="utf-8")
                self.assertIn("ac_add_options --disable-launcher-process", mc)
                self.assertIn("ac_add_options --disable-legacy-profile-creation", mc)
                self.assertIn("ac_add_options MOZ_TELEMETRY_REPORTING=", mc)

            bjs = (root / "branding/konfox/pref/firefox-branding.js").read_text(encoding="utf-8")
            for key in (
                'pref("network.http.http3.enable", true);',
                'pref("browser.launcherProcess.enabled", false);',
                'pref("datareporting.policy.dataSubmissionEnabled", false);',
                'pref("datareporting.healthreport.uploadEnabled", false);',
                'pref("toolkit.telemetry.enabled", false);',
                'pref("toolkit.telemetry.unified", false);',
                'pref("toolkit.shutdown.lateWriteChecksStage", 0);',
            ):
                self.assertIn(key, bjs)

            # Pass 2: 100% idempotent
            self.assertEqual(apply_win7_patches.patch_konfox_profile_launcher_and_telemetry(ff, False), [])

    def test_run16_win7_tab_crash_and_network_fixes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            files = {
                "security/sandbox/win/src/sandboxbroker/sandboxBroker.cpp": (
                    "#ifdef MOZ_THUNDERBIRD\n"
                    "  // In Thunderbird, mInitDllBlocklistOOP is null, so InitDllBlocklistOOP would\n"
                    "  // hit MOZ_RELEASE_ASSERT.\n"
                    "  constexpr bool isThunderbird = true;\n"
                    "#else\n"
                    "  constexpr bool isThunderbird = false;\n"
                    "#endif\n\n"
                    "  if (!isThunderbird &&\n"
                    "      XRE_GetChildProcBinPathType(aProcessType) == BinPathType::Self) {\n"
                    "    // oop\n"
                    "  } else {\n"
                    "    // Load the child executable as a datafile so that we can examine its\n"
                    "    // headers without doing a full load with dependencies and such.\n"
                    "  }\n"
                    "bool BuildUtilitySandbox(sandbox::TargetConfig* config, const UtilitySandboxProps& us) {\n"
                    "  result = config->SetTokenLevel(us.mInitialTokenLevel, us.mDelayedTokenLevel);\n"
                    "  SANDBOX_ENSURE_SUCCESS(\n"
                    "      result,\n"
                    '      "SetTokenLevel should never fail with these arguments, what happened?");\n'
                    "  if (us.mDelayedIntegrityLevel != sandbox::INTEGRITY_LEVEL_LAST) {\n"
                    "    config->SetDelayedIntegrityLevel(us.mDelayedIntegrityLevel);\n"
                    "  }\n"
                    "  // Add the policy for the client side of the crash server pipe.\n"
                    "  result = config->AllowFileAccess(sandbox::FileSemantics::kAllowAny,\n"
                    '                                   L"\\\\??\\\\pipe\\\\gecko-crash-server-pipe.*");\n'
                    "  return true;\n"
                    "}\n"
                    "bool SandboxBroker::SetSecurityLevelForGMPlugin(GMPSandboxKind aGMPSandboxKind) {\n"
                    "  // The Widevine CDM on Windows can only load at USER_RESTRICTED\n"
                    "  auto level = (aGMPSandboxKind == Widevine) ? sandbox::USER_RESTRICTED\n"
                    "                                             : sandbox::USER_LOCKDOWN;\n"
                    "  result = config->SetTokenLevel(sandbox::USER_RESTRICTED_SAME_ACCESS, level);\n"
                    "  config->SetDelayedIntegrityLevel(sandbox::INTEGRITY_LEVEL_UNTRUSTED);\n"
                    "  // Add the policy for the client side of the crash server pipe.\n"
                    "  result = config->AllowFileAccess(sandbox::FileSemantics::kAllowAny,\n"
                    '                                   L"\\\\??\\\\pipe\\\\gecko-crash-server-pipe.*");\n'
                    "  return true;\n"
                    "}\n"
                ),
                "toolkit/xre/dllservices/mozglue/WindowsStackWalkInitialization.cpp": (
                    '#include "mozilla/WindowsProcessMitigations.h"\n'
                    '    if (!stub_LdrResolveDelayLoadedAPI.Set(NtDllIntercept,\n'
                    '                                           "LdrResolveDelayLoadedAPI",\n'
                    '                                           &patched_LdrResolveDelayLoadedAPI)) {\n'
                    "      installedAll = false;\n"
                    "    }\n"
                    "MFBT_API\n"
                    "bool CollectStackWalkLocks(Array<void*, 2>& aStackWalkLocks) {\n"
                    "  return true;\n"
                    "}\n"
                ),
            }
            for rel, content in files.items():
                p = ff / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            touched = apply_win7_patches.patch_chromium_sandbox_runtime_win7(ff, False)
            self.assertEqual(len(touched), 2)

            sb = (ff / "security/sandbox/win/src/sandboxbroker/sandboxBroker.cpp").read_text(encoding="utf-8")
            self.assertIn("#if defined(MOZ_THUNDERBIRD) || !defined(MOZ_LAUNCHER_PROCESS)", sb)
            self.assertIn("if (mozilla::IsWin8OrLater() && !isThunderbird &&", sb)
            self.assertIn("} else if (mozilla::IsWin8OrLater() && !isThunderbird) {", sb)
            self.assertIn("win7DelayedToken = sandbox::USER_LIMITED;", sb)
            self.assertIn("win7DelayedIL = sandbox::INTEGRITY_LEVEL_LOW;", sb)
            self.assertIn("mozilla::IsWin8OrLater() ? sandbox::INTEGRITY_LEVEL_UNTRUSTED", sb)
            self.assertEqual(sb.count(r'LR"(\Device\KsecDD)"'), 2)

            wsw = (ff / "toolkit/xre/dllservices/mozglue/WindowsStackWalkInitialization.cpp").read_text(encoding="utf-8")
            self.assertIn('#include "mozilla/WindowsVersion.h"', wsw)
            self.assertIn("if (mozilla::IsWin8OrLater() &&", wsw)
            self.assertIn("if (!mozilla::IsWin8OrLater()) {\n    return false;\n  }", wsw)

            # Pass 2: 100% idempotent
            self.assertEqual(apply_win7_patches.patch_chromium_sandbox_runtime_win7(ff, False), [])

    def test_run17_branding_urls_icons_and_sfx_patching(self) -> None:
        brand_dir = ROOT / "branding" / "konfox"

        # 1. Verify all website / release URLs point to github.com/gthzee/konfox/releases
        #    and no fake konfox-browser URLs remain anywhere in branding/konfox/
        for p in brand_dir.rglob("*"):
            if p.is_file() and p.suffix in (".nsi", ".js", ".ftl", ".properties", ".sh", ".svg", ".css"):
                txt = p.read_text(encoding="utf-8")
                self.assertNotIn("konfox-browser", txt, f"Stale fake URL in {p}")

        nsi = (brand_dir / "branding.nsi").read_text(encoding="utf-8")
        self.assertIn('!define URLInfoAbout          "https://github.com/gthzee/konfox/releases"', nsi)
        self.assertIn('!define HelpLink              "https://github.com/gthzee/konfox/releases"', nsi)
        self.assertIn('!define URLManualDownload "https://github.com/gthzee/konfox/releases"', nsi)
        self.assertIn('!define CertNameDownload   "Könfox Project"', nsi)
        self.assertIn('!define CertIssuerDownload "Könfox Project"', nsi)

        bjs = (brand_dir / "pref" / "firefox-branding.js").read_text(encoding="utf-8")
        self.assertNotIn("Ko" + "enfox", bjs)
        self.assertIn('pref("app.update.url.manual", "https://github.com/gthzee/konfox/releases");', bjs)
        self.assertIn('pref("app.releaseNotesURL.aboutDialog", "https://github.com/gthzee/konfox/releases");', bjs)
        self.assertIn('pref("network.http.http3.enable", true);', bjs)

        # 2. Verify NSIS BMP headers (24-bit uncompressed RGB) & exact pixel dimensions
        for fname, exp_w, exp_h in (
            ("wizWatermark.bmp", 164, 314),
            ("wizHeader.bmp", 150, 57),
            ("wizHeaderRTL.bmp", 150, 57),
        ):
            raw = (brand_dir / fname).read_bytes()
            self.assertEqual(raw[:2], b"BM", f"{fname} must be BMP")
            w, h, _planes, bpp, comp = struct.unpack_from("<iiHHI", raw, 18)
            self.assertEqual((w, abs(h), bpp, comp), (exp_w, exp_h, 24, 0), f"Bad BMP header in {fname}")

        # 3. Verify all Windows .ico files parse cleanly and have required resolutions
        for fname, exp_sizes in (
            ("firefox.ico", {(16, 16), (32, 32), (48, 48), (256, 256)}),
            ("pbmode.ico", {(16, 16), (32, 32), (48, 48), (256, 256)}),
            ("setup.ico", {(16, 16), (32, 32), (48, 48), (256, 256)}),
            ("document.ico", {(16, 16), (32, 32), (48, 48), (256, 256)}),
            ("document_pdf.ico", {(16, 16), (32, 32), (48, 48), (256, 256)}),
            ("firefox64.ico", {(16, 16), (32, 32), (48, 48), (64, 64)}),
        ):
            entries = apply_branding._parse_ico((brand_dir / fname).read_bytes())
            self.assertEqual(set(entries.keys()), exp_sizes, f"Unexpected sizes in {fname}")
        # setup.ico 256px PNG must fit inside upstream 7zSD.Win32.sfx RT_ICON #4 slot (43,467 bytes)
        setup_entries = apply_branding._parse_ico((brand_dir / "setup.ico").read_bytes())
        self.assertLessEqual(len(setup_entries[(256, 256)][2]), 43467)

        # 4. Build a minimal synthetic PE with .rsrc RT_ICON #1..4 & RT_GROUP_ICON #1
        #    and verify apply_branding() installs setup.ico and patches 7zSD.Win32.sfx cleanly
        def build_synthetic_sfx_pe() -> bytes:
            rsrc_rva = 0x2000
            rsrc_off = 0x400
            # Build 3-level .rsrc: Root(2 types: 3, 14) -> Name dirs -> Lang dirs -> Data entries
            # Lay out slots big enough to hold 16/32/48/256 icons
            slot_caps = [1320, 5160, 11560, 43467]
            rsrc = bytearray(0x10000)

            def write_dir(off: int, entries: list[tuple[int, int]]) -> None:
                struct.pack_into("<IIHHHH", rsrc, off, 0, 0, 0, 0, 0, len(entries))
                for idx, (k, v) in enumerate(entries):
                    struct.pack_into("<II", rsrc, off + 16 + idx * 8, k, v)

            # Root at 0x000: RT_ICON(3) -> dir 0x040, RT_GROUP_ICON(14) -> dir 0x0A0
            write_dir(0x000, [(3, 0x80000040), (14, 0x800000A0)])
            # RT_ICON IDs 1..4 -> lang dirs at 0x100, 0x120, 0x140, 0x160
            write_dir(0x040, [(i + 1, 0x80000000 | (0x100 + i * 0x20)) for i in range(4)])
            # RT_GROUP_ICON ID 1 -> lang dir at 0x180
            write_dir(0x0A0, [(1, 0x80000180)])
            # Lang dirs -> data entries at 0x200 + i*0x10, group at 0x240
            for i in range(4):
                write_dir(0x100 + i * 0x20, [(1033, 0x200 + i * 0x10)])
            write_dir(0x180, [(1033, 0x240)])

            # Place icon slots starting at 0x400 inside .rsrc
            cur = 0x400
            dims = [16, 32, 48, 256]
            grp_blob = bytearray(struct.pack("<HHH", 0, 1, 4))
            for i, (dim, cap) in enumerate(zip(dims, slot_caps)):
                struct.pack_into("<IIII", rsrc, 0x200 + i * 0x10, rsrc_rva + cur, cap, 0, 0)
                rsrc[cur : cur + cap] = b"\xAA" * cap
                wb = 0 if dim == 256 else dim
                grp_blob.extend(struct.pack("<BBBBHHIH", wb, wb, 0, 0, 1, 32, cap, i + 1))
                cur += cap
            grp_off_in_rsrc = cur
            struct.pack_into("<IIII", rsrc, 0x240, rsrc_rva + grp_off_in_rsrc, len(grp_blob), 0, 0)
            rsrc[grp_off_in_rsrc : grp_off_in_rsrc + len(grp_blob)] = grp_blob

            # Construct minimal PE32 header with 1 section (.rsrc)
            hdr = bytearray(rsrc_off)
            hdr[:2] = b"MZ"
            pe_off = 0x80
            struct.pack_into("<I", hdr, 0x3C, pe_off)
            hdr[pe_off : pe_off + 4] = b"PE\x00\x00"
            struct.pack_into("<HHIIIHH", hdr, pe_off + 4, 0x014C, 1, 0, 0, 0, 0xE0, 0x0102)
            opt_off = pe_off + 24
            struct.pack_into("<H", hdr, opt_off, 0x010B)  # PE32 magic
            sec_off = opt_off + 0xE0
            hdr[sec_off : sec_off + 5] = b".rsrc"
            struct.pack_into("<IIII", hdr, sec_off + 8, len(rsrc), rsrc_rva, len(rsrc), rsrc_off)
            raw_pe = bytearray(hdr + rsrc)
            cs = apply_branding._compute_pe_checksum(raw_pe, opt_off + 64)
            struct.pack_into("<I", raw_pe, opt_off + 64, cs)
            return bytes(raw_pe)

        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            (ff / "browser/branding/nightly/content").mkdir(parents=True)
            (ff / "browser/branding/nightly/firefox.ico").write_bytes(b"OLD_NIGHTLY_ICO")
            (ff / "toolkit/mozapps/installer/windows/nsis").mkdir(parents=True)
            (ff / "toolkit/mozapps/installer/windows/nsis/setup.ico").write_bytes(b"OLD_SETUP_ICO")
            sfx = ff / "other-licenses/7zstub/firefox/7zSD.Win32.sfx"
            sfx.parent.mkdir(parents=True)
            sfx.write_bytes(build_synthetic_sfx_pe())

            out = apply_branding.apply_branding(ff, brand_dir, rasterize=True)
            # Branding icons copied intact and NOT clobbered
            self.assertEqual((out / "firefox.ico").read_bytes(), (brand_dir / "firefox.ico").read_bytes())
            self.assertEqual((out / "pbmode.ico").read_bytes(), (brand_dir / "pbmode.ico").read_bytes())
            self.assertEqual((out / "wizWatermark.bmp").read_bytes(), (brand_dir / "wizWatermark.bmp").read_bytes())
            self.assertEqual((out / "wizHeader.bmp").read_bytes(), (brand_dir / "wizHeader.bmp").read_bytes())
            self.assertEqual((out / "wizHeaderRTL.bmp").read_bytes(), (brand_dir / "wizHeaderRTL.bmp").read_bytes())
            self.assertFalse((out / "setup.ico").exists())

            # NSIS setup.ico replaced
            self.assertEqual(
                (ff / "toolkit/mozapps/installer/windows/nsis/setup.ico").read_bytes(),
                (brand_dir / "setup.ico").read_bytes(),
            )

            # 7zSD.Win32.sfx patched with valid PE checksum and PNG 256px payload
            patched_pe = sfx.read_bytes()
            cs_off = 0x80 + 24 + 64
            stored_cs = struct.unpack_from("<I", patched_pe, cs_off)[0]
            self.assertEqual(stored_cs, apply_branding._compute_pe_checksum(patched_pe, cs_off))
            self.assertIn(setup_entries[(256, 256)][2], patched_pe)

            # Re-running apply_branding() is idempotent on already-patched SFX
            apply_branding.apply_branding(ff, brand_dir, rasterize=True)

    def test_run17_settings_ui_cleanup_and_idempotency(self) -> None:
        # 1. Verify sponsor-removal & moreFromMozilla=false prefs in firefox-branding.js
        bjs = (ROOT / "branding/konfox/pref/firefox-branding.js").read_text(encoding="utf-8")
        for pref_line in (
            'pref("network.http.http3.enable", true);',
            'pref("browser.newtabpage.activity-stream.showSponsored", false);',
            'pref("browser.newtabpage.activity-stream.system.showSponsored", false);',
            'pref("browser.newtabpage.activity-stream.showSponsoredTopSites", false);',
            'pref("browser.newtabpage.activity-stream.showSponsoredCheckboxes", false);',
            'pref("browser.topsites.contile.enabled", false);',
            'pref("browser.urlbar.suggest.quicksuggest.sponsored", false);',
            'pref("browser.preferences.moreFromMozilla", false);',
        ):
            self.assertIn(pref_line, bjs)

        # 2. Exercise all 8 files in Step 29 and verify exact edits & idempotency
        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            files = {
                "browser/extensions/newtab/lib/ActivityStream.sys.mjs": (
                    "function showSpocs({ geo }) {\n  return true;\n}\n"
                    '    "showSponsored",\n    {\n      title: "User pref for sponsored Pocket content",\n      value: true,\n    },\n'
                    '    "showSponsoredTopSites",\n    {\n      title: "Show sponsored top sites",\n      value: true,\n    },\n'
                    '    "showSponsoredCheckboxes",\n    {\n      title:\n'
                    '        "\'Support Firefox\' pref on \'about:settings#home\' page. Toggles all sponsored results on and off at the same time",\n'
                    "      value: true,\n    },\n"
                ),
                "browser/extensions/newtab/lib/AboutPreferences.sys.mjs": (
                    '      id: "supportFirefox",\n'
                    '      pref: "browser.newtabpage.activity-stream.showSponsoredCheckboxes",\n'
                    '      id: "sponsoredShortcuts",\n'
                    '      pref: "browser.newtabpage.activity-stream.showSponsoredTopSites",\n'
                    '      id: "sponsoredStories",\n'
                    '      pref: "browser.newtabpage.activity-stream.showSponsored",\n'
                    '      deps: ["systemTopstories", "stories"],\n'
                    "      visible: ({ systemTopstories }) => !!systemTopstories.value,\n"
                    '      id: "supportFirefoxPromo",\n'
                    '      deps: ["supportFirefox"],\n'
                ),
                "browser/components/preferences/config/search.mjs": (
                    '  id: "firefoxSuggestSponsored",\n'
                    '  pref: "browser.urlbar.suggest.quicksuggest.sponsored",\n'
                    "  deps: [\n"
                    '    "firefoxSuggestAll",\n'
                    '    "quickSuggestEnabledPref",\n'
                    '    "quickSuggestSettingsUiPref",\n'
                    '    "nimbusListener",\n'
                    "  ],\n"
                    "  visible: determineSuggestionSettingsVisibility,\n"
                ),
                "browser/components/preferences/config/default-browser.mjs": (
                    '      imagesrc: "chrome://global/skin/illustrations/kit-happy.svg",\n'
                    '      imagedisplay: "cover",\n'
                    '      imagesrc: "chrome://global/skin/illustrations/kit-concerned.svg",\n'
                    '      imagedisplay: "cover",\n'
                ),
                "browser/components/shell/CustomIconManager.sys.mjs": (
                    "export const ICON_CATALOG = Object.freeze({\n"
                    "  default: Object.freeze({ iconResourceId: 0 }),\n"
                    "  retro2004: Object.freeze({ iconResourceId: 1100 }),\n"
                    "  kit: Object.freeze({ iconResourceId: 1107, gated: true }),\n"
                    "});\n"
                ),
                "browser/components/preferences/preferences.js": (
                    'const CONFIG_PANES = Object.freeze({\n'
                    '  about: {\n'
                    '    l10nId: "about-firefox-header",\n'
                    '    iconSrc: "chrome://browser/skin/sidebar/firefox.svg",\n'
                    '    groupIds: ["updates", "support", "newsletter"],\n'
                    '    groupIds: ["notificationsEntry", "permissions", "dataCollection"],\n'
                    '    visible: () => NimbusFeatures.moreFromMozilla.getVariable("enabled"),\n'
                    '        groupIds: ["browserIconBasic", "browserIconBonus"],\n'
                    '  });\n'
                    '  if (redesignEnabled) {\n'
                    '      SettingPaneManager.registerPane("browserIcon", {\n'
                    '        parent: "appearance",\n'
                    '        iconSrc: "chrome://browser/skin/sidebar/firefox.svg",\n'
                    '        groupIds: ["browserIconBasic", "browserIconBonus"],\n'
                    '        module: "chrome://browser/content/preferences/config/browser-icon.mjs",\n'
                    '      });\n'
                    '  }\n'
                ),
                "browser/components/preferences/config/appearance.mjs": (
                    '  browserIconEntry: {\n'
                    '    l10nId: "appearance-browser-icon-entry-group",\n'
                    '    iconSrc: "chrome://browser/skin/sidebar/firefox.svg",\n'
                    '    headingLevel: 2,\n'
                    '    controlAttrs: { badge: "new" },\n'
                    '  },\n'
                ),
                "browser/components/preferences/preferences.xhtml": (
                    '      <html:moz-page-nav-button id="category-about-firefox"\n'
                    '        view="paneAbout"\n'
                    '        iconsrc="chrome://browser/skin/sidebar/firefox.svg"\n'
                    '        data-l10n-id="pane-about-firefox-title">\n'
                    "      </html:moz-page-nav-button>\n"
                    '      <html:moz-page-nav-button id="category-more-from-mozilla"\n'
                    '        hidden="true"\n'
                    '        view="paneMoreFromMozilla">\n'
                    "      </html:moz-page-nav-button>\n"
                    '      <html:moz-page-nav-button id="helpButton"\n'
                    '        slot="secondary-nav"\n'
                    '        support-page="preferences"\n'
                    '        data-l10n-id="help-button-label2">\n'
                    "      </html:moz-page-nav-button>\n"
                ),
                "browser/base/content/aboutDialog.xhtml": (
                    '                <label id="aboutDialogHelpLink" is="text-link" data-l10n-id="aboutdialog-help-user"/>\n'
                ),
            }
            for rel, content in files.items():
                p = ff / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            touched = apply_win7_patches.patch_konfox_settings_and_ui_cleanup(ff, False)
            self.assertEqual(len(touched), 12)

            self.assertIn("return false;", (ff / "browser/extensions/newtab/lib/ActivityStream.sys.mjs").read_text())
            self.assertEqual((ff / "browser/extensions/newtab/lib/AboutPreferences.sys.mjs").read_text().count("visible: () => false,"), 4)
            self.assertIn("visible: () => false,", (ff / "browser/components/preferences/config/search.mjs").read_text())
            db = (ff / "browser/components/preferences/config/default-browser.mjs").read_text()
            self.assertNotIn("kit-happy.svg", db)
            self.assertNotIn("kit-concerned.svg", db)
            self.assertEqual(db.count('imagesrc: "chrome://branding/content/about-logo.svg"'), 2)
            cim = (ff / "browser/components/shell/CustomIconManager.sys.mjs").read_text()
            self.assertIn('preview: "chrome://branding/content/icon64.png"', cim,
                          "the picker's Default item keeps the colorful icon preview")
            self.assertNotIn("icon64-contrast", cim)
            self.assertNotIn("retro2004", cim)
            self.assertNotIn("kit:", cim)
            pjs = (ff / "browser/components/preferences/preferences.js").read_text()
            self.assertIn('groupIds: ["updates"]', pjs)
            self.assertIn('groupIds: ["notificationsEntry", "permissions"]', pjs)
            self.assertIn("visible: () => false,", pjs)
            self.assertIn('groupIds: ["browserIconBasic"]', pjs)
            # About pane + Browser-icon sub-pane icons -> contrast Könfox
            # icon (Settings-only, 29i/29l).
            self.assertEqual(
                pjs.count('iconSrc: "chrome://branding/content/icon64-contrast.png"'), 2)
            self.assertNotIn("chrome://browser/skin/sidebar/firefox.svg", pjs)
            # The "Browser icon" entry icon beside the label (29k).
            app = (ff / "browser/components/preferences/config/appearance.mjs").read_text()
            self.assertIn('iconSrc: "chrome://branding/content/icon64-contrast.png"', app)
            self.assertNotIn("chrome://browser/skin/sidebar/firefox.svg", app)
            px = (ff / "browser/components/preferences/preferences.xhtml").read_text()
            self.assertNotIn('id="helpButton"', px)
            self.assertIn('style="display: none;"', px)
            self.assertIn('iconsrc="chrome://branding/content/icon64-contrast.png"', px)
            self.assertNotIn("chrome://browser/skin/sidebar/firefox.svg", px)
            self.assertIn('hidden="true"', (ff / "browser/base/content/aboutDialog.xhtml").read_text())

            # Pass 2: 100% idempotent
            self.assertEqual(apply_win7_patches.patch_konfox_settings_and_ui_cleanup(ff, False), [])

    def test_run17_company_about_dialog_and_mascot_kit_everywhere(self) -> None:
        brand_dir = ROOT / "branding" / "konfox"
        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            files = {
                "browser/installer/windows/nsis/shared.nsh": (
                    '    ${WriteRegStr2} $RegHive "$0" "Publisher" "Mozilla" 0\n'
                ),
                "browser/locales/en-US/installer/custom.ftl": (
                    "un-survey-checkbox-label = Tell Mozilla why you uninstalled { $BrandShortName }\n"
                ),
                "browser/installer/windows/nsis/uninstaller.nsi": (
                    '!define URLUninstallSurvey "https://qsurvey.mozilla.com/s3/FF-Desktop-Post-Uninstall?channel=${UpdateChannel}&version=${AppVersion}&osversion="\n'
                ),
                "browser/installer/windows/nsis/maintenanceservice_installer.nsi": (
                    '!define CompanyName "Mozilla Corporation"\n'
                ),
                "browser/app/module.ver": "WIN32_MODULE_COMPANYNAME=Mozilla Corporation\n",
                "browser/app/pbproxy/module.ver": "WIN32_MODULE_COMPANYNAME=Mozilla Corporation\n",
                "browser/app/splash.rc": (
                    "IDI_APPICON ICON FIREFOX_ICO\n"
                    "IDI_CUSTOM_RETRO2004 ICON CUSTOM_RETRO2004_ICO\n"
                    "IDI_CUSTOM_RETRO2017 ICON CUSTOM_RETRO2017_ICO\n"
                    "IDI_CUSTOM_PRIDE ICON CUSTOM_PRIDE_ICO\n"
                    "IDI_CUSTOM_MINIMAL_DARK ICON CUSTOM_MINIMAL_DARK_ICO\n"
                    "IDI_CUSTOM_MINIMAL_LIGHT ICON CUSTOM_MINIMAL_LIGHT_ICO\n"
                    "IDI_CUSTOM_PIXELATED ICON CUSTOM_PIXELATED_ICO\n"
                    "IDI_CUSTOM_MOMO ICON CUSTOM_MOMO_ICO\n"
                    "IDI_CUSTOM_KIT ICON CUSTOM_KIT_ICO\n"
                ),
                "browser/base/content/aboutDialog.xhtml": (
                    '            <description class="text-blurb" id="communityExperimentalDesc" data-l10n-id="community-exp">\n'
                    '              <label is="text-link" href="https://www.mozilla.org/" data-l10n-name="community-exp-mozillaLink"/>\n'
                    '              <label is="text-link" href="about:credits" data-l10n-name="community-exp-creditsLink"/>\n'
                    "            </description>\n"
                    '          <description class="text-blurb" id="communityDesc" data-l10n-id="community-2">\n'
                    '            <label is="text-link" href="https://www.mozilla.org/" data-l10n-name="community-mozillaLink"/>\n'
                    '            <label is="text-link" href="about:credits" data-l10n-name="community-creditsLink"/>\n'
                    "          </description>\n"
                    '    <vbox id="bottomBox">\n'
                    '      <hbox pack="center">\n'
                    '        <label is="text-link" class="bottom-link" useoriginprincipal="true" href="about:license" data-l10n-id="bottomLinks-license"/>\n'
                    '        <label is="text-link" class="bottom-link" href="https://www.mozilla.org/about/legal/terms/firefox/" data-l10n-id="bottom-links-terms"/>\n'
                    '        <label is="text-link" class="bottom-link" href="https://www.mozilla.org/privacy/firefox/" data-l10n-id="bottom-links-privacy"/>\n'
                    "      </hbox>\n"
                    '      <description id="trademark" data-l10n-id="trademarkInfo"></description>\n'
                    "    </vbox>\n"
                ),
                "browser/locales/en-US/browser/aboutDialog.ftl": (
                    "warningDesc-version = { -brand-short-name } is experimental and may be unstable.\n"
                    'community-exp = <label data-l10n-name="community-exp-mozillaLink">{ -vendor-short-name }</label> is a <label data-l10n-name="community-exp-creditsLink">global community</label> working together to keep the Web open, public and accessible to all.\n'
                    'community-2 = { -brand-short-name } is designed by <label data-l10n-name="community-mozillaLink">{ -vendor-short-name }</label>, a <label data-l10n-name="community-creditsLink">global community</label> working together to keep the Web open, public and accessible to all.\n'
                    'helpus = Want to help? <label data-l10n-name="helpus-donateLink">Make a donation</label> or <label data-l10n-name="helpus-getInvolvedLink">get involved!</label>\n'
                    'helpus-referrals2 = Want to help? <label data-l10n-name="helpus-donateLink">Make a donation</label>, <label data-l10n-name="helpus-shareFirefoxLink">share { -brand-product-name }</label>, or <label data-l10n-name="helpus-getInvolvedLink">get involved!</label>\n'
                ),
            }
            for rel, content in files.items():
                p = ff / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            # Seed representative Kit mascot SVGs + non-kit SVG
            mascot_svgs = [
                "browser/base/content/kit-signed-out.svg",
                "toolkit/themes/shared/extensions/kit-addons.svg",
                "toolkit/themes/shared/extensions/kit-themes.svg",
                "toolkit/themes/shared/illustrations/kit-happy.svg",
                "browser/themes/shared/sidebar/kit-tabs-devices.svg",
                "browser/themes/shared/addons/extensions-panel-empty-onboarding.svg",
                "browser/themes/shared/addons/extensions-panel-empty.svg",
            ]
            for rel in mascot_svgs:
                p = ff / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("<svg>KIT</svg>", encoding="utf-8")
            wk = ff / "browser/themes/shared/webkit-keep.svg"
            wk.parent.mkdir(parents=True, exist_ok=True)
            wk.write_text("<svg>KEEP</svg>", encoding="utf-8")

            touched = apply_win7_patches.patch_konfox_company_and_about_dialog(ff, False)
            self.assertEqual(len(touched), 9)
            self.assertIn('"Publisher" "${CompanyName}" 0', (ff / "browser/installer/windows/nsis/shared.nsh").read_text())
            self.assertIn("Tell Könfox Project why you uninstalled", (ff / "browser/locales/en-US/installer/custom.ftl").read_text())
            # module.ver must be Latin-1 (0xF6 for 'ö'), never UTF-8 mojibake (0xC3 0xB6)
            for ver_rel in ("browser/app/module.ver", "browser/app/pbproxy/module.ver"):
                raw = (ff / ver_rel).read_bytes()
                self.assertIn(b"WIN32_MODULE_COMPANYNAME=K\xf6nfox Project", raw)
                self.assertNotIn(b"K\xc3\xb6nfox", raw)
            splash = (ff / "browser/app/splash.rc").read_text(encoding="utf-8")
            self.assertNotIn("CUSTOM_RETRO2004_ICO", splash)
            self.assertNotIn("CUSTOM_KIT_ICO", splash)
            self.assertEqual(splash.count("ICON FIREFOX_ICO"), 9)
            adx = (ff / "browser/base/content/aboutDialog.xhtml").read_text()
            self.assertNotIn("community-exp-mozillaLink", adx)
            self.assertNotIn("community-creditsLink", adx)
            self.assertNotIn("bottomLinks-license", adx)
            self.assertNotIn("bottom-links-terms", adx)
            self.assertNotIn("bottom-links-privacy", adx)
            adftl = (ff / "browser/locales/en-US/browser/aboutDialog.ftl").read_text()
            self.assertIn("Want to help Mozilla to continue their work?", adftl)
            self.assertIn("independent and experimental Windows 7 build", adftl)
            self.assertIn("independent project working independently", adftl)
            self.assertNotIn("community-exp-mozillaLink", adftl)
            self.assertEqual(apply_win7_patches.patch_konfox_company_and_about_dialog(ff, False), [])

            # Mascot Kit replacement everywhere
            replaced = apply_branding.replace_mascot_kit_everywhere(ff, brand_dir)
            self.assertEqual(set(replaced), set(mascot_svgs))
            logo_bytes = (brand_dir / "content/about-logo.svg").read_bytes()
            for rel in mascot_svgs:
                self.assertEqual((ff / rel).read_bytes(), logo_bytes)
            self.assertEqual(wk.read_text(), "<svg>KEEP</svg>")

    def test_installer_setup_ico_rgba_and_sfx_version_info(self) -> None:
        setup_ico = ROOT / "branding" / "konfox" / "setup.ico"
        entries = apply_branding._parse_ico(setup_ico.read_bytes())
        self.assertEqual(set(entries.keys()), {(16, 16), (32, 32), (48, 48), (256, 256)})
        _pl, bpp, png256 = entries[(256, 256)]
        self.assertEqual(bpp, 32)
        self.assertTrue(png256.startswith(b"\x89PNG\r\n\x1a\n"))
        w, h, bit_depth, color_type = struct.unpack_from(">IIBB", png256, 16)
        self.assertEqual((w, h, bit_depth, color_type), (256, 256, 8, 6))
        self.assertLessEqual(len(png256), 43467)

        # Verify VS_VERSION_INFO node alignment and size budget (<= 628B SFX slot)
        fixed_info = struct.pack("<I", 0xFEEF04BD) + b"\x00" * 48
        str_nodes = [
            apply_branding._make_ver_node(k, (v + "\0").encode("utf-16le"), 1)
            for k, v in (
                ("CompanyName", "Könfox Project"),
                ("FileDescription", "Könfox Nightly Installer"),
                ("FileVersion", "18.05"),
                ("LegalCopyright", "Könfox Project"),
                ("ProductName", "Könfox Nightly"),
                ("ProductVersion", "18.05"),
            )
        ]
        st_node = apply_branding._make_ver_node("040904B0", b"", 0, str_nodes)
        sfi_node = apply_branding._make_ver_node("StringFileInfo", b"", 0, [st_node])
        tr_node = apply_branding._make_ver_node("Translation", struct.pack("<HH", 0x0409, 0x04B0), 0)
        vfi_node = apply_branding._make_ver_node("VarFileInfo", b"", 0, [tr_node])
        ver_blob = apply_branding._make_ver_node("VS_VERSION_INFO", fixed_info, 0, [sfi_node, vfi_node])
        self.assertLessEqual(len(ver_blob), 628)
        self.assertIn("Könfox Nightly Installer".encode("utf-16le"), ver_blob)
        self.assertNotIn("Firefox".encode("utf-16le"), ver_blob)
        self.assertNotIn("Mozilla".encode("utf-16le"), ver_blob)

    def test_step31_ux_and_amo_compat(self) -> None:
        brand_dir = ROOT / "branding" / "konfox"
        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            files = {
                "browser/moz.configure": (
                    'imply_option("MOZ_APP_VENDOR", "Mozilla")\n'
                    'imply_option("MOZ_APP_ID", "{ec8030f7-c20a-464f-9b0e-13a3a9e97384}")\n'
                ),
                "netwerk/protocol/http/nsHttpHandler.cpp": (
                    "                         mCompatDevice.Length() + mDeviceModelId.Length() + 13);\n"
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
                    "  }\n"
                ),
                "browser/base/content/appmenu-viewcache.inc.xhtml": (
                    '      <toolbarbutton id="appMenu-report-broken-site-button"\n'
                    '                     class="subviewbutton subviewbutton-nav"\n'
                    '                     data-l10n-id="appmenuitem-report-broken-site"\n'
                    '                     closemenu="none"\n'
                    '                     disabled="true"\n'
                    '                     command="cmd_reportBrokenSite"/>\n'
                ),
                "browser/themes/shared/tabbrowser/tab-groups-list.css": (
                    ".tab-groups-list-empty-state-header {\n  font-size: larger;\n}\n"
                ),
                "browser/themes/shared/illustrations/tab-groups.svg": "<svg>KIT_TAB_GROUPS</svg>",
                "browser/components/tabbrowser/content/tab-hover-preview.mjs": (
                    "  activate(tabOrGroup) {\n"
                    "    if (lazy.Tabbrowser.isTab(tabOrGroup)) {\n"
                    "      // Don't activate tab preview if hovering over the note icon\n"
                    "    }\n"
                    "  }\n"
                    "  #maybeRequestThumbnail() {\n"
                    "    let tab = this.#tab;\n"
                    "  }\n"
                    "  get #displayPids() {\n"
                    "    const pids = this.win.gBrowser.getTabPids(this.#tab);\n"
                    "    if (!pids.length) {\n"
                    '      return "";\n'
                    "    }\n"
                    "\n"
                    '    let pidLabel = pids.length > 1 ? "pids" : "pid";\n'
                    '    return `${pidLabel}: ${pids.join(", ")}`;\n'
                    "  }\n"
                    "  async #updatePreview(tab = null) {\n"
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
                    "    }\n"
                    "  }\n"
                ),
                "browser/themes/shared/tabbrowser/tab-hover-preview.css": (
                    "#tab-preview-panel {\n"
                    "  --panel-width: 280px;\n"
                    "}\n"
                    ".tab-preview-pid-activeness {\n"
                    "  color: var(--text-color-deemphasized);\n"
                    "  display: flex;\n"
                    "  justify-content: space-between;\n"
                    "}\n"
                ),
                "browser/components/tabbrowser/Tabbrowser.sys.mjs": (
                    "  getTabTooltip(tab, includeLabel = true) {\n"
                    "    let labelArray = [];\n"
                    "    if (includeLabel) {\n"
                    "      labelArray.push(\n"
                    '        Tabbrowser.#fullLabels.get(tab) || tab.getAttribute("label")\n'
                    "      );\n"
                    "    }\n"
                    '    return labelArray.join("\\n");\n'
                    "  }\n"
                    "  createTooltip(event) {\n"
                    "      if (lazy.showTabCardPreview) {\n"
                    "        event.preventDefault();\n"
                    "        return;\n"
                    "      }\n"
                    "      tooltip.label = this.getTabTooltip(tab, true);\n"
                    "  }\n"
                ),
            }
            for rel, content in files.items():
                p = ff / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            touched = apply_win7_patches.patch_konfox_ux_and_amo_compat(ff, False)
            self.assertEqual(len(touched), 7)
            self.assertIn('imply_option("MOZ_APP_UA_NAME", "Konfox")', (ff / "browser/moz.configure").read_text())
            hh_cpp = (ff / "netwerk/protocol/http/nsHttpHandler.cpp").read_text()
            self.assertIn("if (!isFirefox && mCompatFirefoxEnabled && !mAppName.IsEmpty())", hh_cpp)
            self.assertIn("if (!isFirefox && !mCompatFirefoxEnabled)", hh_cpp)
            self.assertIn('style="display: none;"', (ff / "browser/base/content/appmenu-viewcache.inc.xhtml").read_text())
            self.assertIn(".tab-groups-list-empty-state-image", (ff / "browser/themes/shared/tabbrowser/tab-groups-list.css").read_text())
            thp = (ff / "browser/components/tabbrowser/content/tab-hover-preview.mjs").read_text()
            self.assertIn("if (!lazy.prefDisplayThumbnail)", thp)
            self.assertIn("URL+PID-only tab hover", thp)
            self.assertIn("this.#displayURI;", thp)
            self.assertIn("Services.appinfo.processID", thp)
            thp_css = (ff / "browser/themes/shared/tabbrowser/tab-hover-preview.css").read_text()
            self.assertIn("--panel-width: auto;", thp_css)
            self.assertIn(".tab-preview-title,", thp_css)
            self.assertNotIn(".tab-preview-uri,", thp_css)
            tb = (ff / "browser/components/tabbrowser/Tabbrowser.sys.mjs").read_text()
            self.assertIn("URL+PID-only tab tooltip", tb)
            self.assertIn("browser.tabs.hoverPreview.showThumbnails", tb)
            self.assertIn("uriSpec", tb)
            # Idempotent
            self.assertEqual(apply_win7_patches.patch_konfox_ux_and_amo_compat(ff, False), [])

            # Tab Groups mascot SVG replaced with Könfox logo
            replaced = apply_branding.replace_mascot_kit_everywhere(ff, brand_dir)
            self.assertIn("browser/themes/shared/illustrations/tab-groups.svg", replaced)
            self.assertEqual(
                (ff / "browser/themes/shared/illustrations/tab-groups.svg").read_bytes(),
                (brand_dir / "content/about-logo.svg").read_bytes(),
            )

            # Branding prefs check
            bjs = (brand_dir / "pref/firefox-branding.js").read_text(encoding="utf-8")
            self.assertIn('pref("general.useragent.compatMode.firefox", true);', bjs)
            self.assertIn('pref("network.http.http3.enable", true);', bjs)
            self.assertIn('pref("browser.tabs.hoverPreview.showThumbnails", true);', bjs)

    def test_win7_mfcdm_delayload_and_release_assets(self) -> None:
        """Verify Bug 1889169 Win8+ userenv.dll fix, delay-load PE audit, and 3-file release assets."""
        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            sb = ff / "security/sandbox/win/src/sandboxbroker/sandboxBroker.cpp"
            sb.parent.mkdir(parents=True, exist_ok=True)
            sb.write_text(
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
                "}\n",
                encoding="utf-8",
            )
            touched = apply_win7_patches.patch_chromium_sandbox_runtime_win7(ff, False)
            self.assertIn("security/sandbox/win/src/sandboxbroker/sandboxBroker.cpp", touched)
            patched = sb.read_text(encoding="utf-8")
            self.assertNotIn("::DeriveAppContainerSidFromAppContainerName(", patched)
            self.assertNotIn("::GetAppContainerFolderPath(", patched)
            self.assertIn("DeriveAppContainerSidFn", patched)
            self.assertIn("GetAppContainerFolderPathFn", patched)
            self.assertEqual(apply_win7_patches.patch_chromium_sandbox_runtime_win7(ff, False), [])

        # Delay-load auditor must flag Bug 1889169 userenv.dll Win8+ symbols by default
        self.assertIn(
            "DeriveAppContainerSidFromAppContainerName",
            verify_win7_pe.FORBIDDEN_DELAYLOAD_APIS_WIN7.get("userenv.dll", {}),
        )
        self.assertIn(
            "GetAppContainerFolderPath",
            verify_win7_pe.FORBIDDEN_DELAYLOAD_APIS_WIN7.get("userenv.dll", {}),
        )

        # Release workflow must auto-generate out/changes.txt via generate_changes.py
        # and publish only installer.exe, .zip, and out/changes.txt
        wf_text = (ROOT / ".github/workflows/build-konfox.yml").read_text(encoding="utf-8")
        self.assertNotIn("SHA256SUMS.txt", wf_text)
        self.assertNotIn("win7-pe-audit.txt", wf_text)
        self.assertIn("scripts/generate_changes.py", wf_text)
        self.assertIn("out/changes.txt", wf_text)

        # Verify generate_changes.py produces valid release notes offline with zero external deps
        sys.path.insert(0, str(ROOT / "scripts"))
        import generate_changes
        with tempfile.TemporaryDirectory() as tmp2:
            fake_ff = Path(tmp2) / "firefox"
            (fake_ff / "browser/config").mkdir(parents=True)
            (fake_ff / "browser/config/version_display.txt").write_text("159.0a1\n", encoding="utf-8")
            out_txt = generate_changes.generate_changes_text(
                konfox_dir=ROOT,
                firefox_dir=fake_ff,
                firefox_ref="main",
                firefox_sha="deadbeef1234567890",
                rust_version="1.94.0",
                build_number="25",
                offline=True,
            )
            self.assertIn("Könfox Nightly — Build #25", out_txt)
            self.assertIn("Firefox Version: 159.0a1", out_txt)
            self.assertIn("mozilla-firefox/firefox@deadbeef12 (main)", out_txt)
            self.assertIn("Rust (Win7-patched): 1.94.0", out_txt)
            self.assertIn("== Upstream Mozilla Firefox Changes (only related to Könfox) ==", out_txt)
            self.assertNotIn("== Könfox Changes", out_txt)
            self.assertNotIn("latest 40 commits", out_txt)

        # Verify relevance filter keeps desktop Windows/Gecko changes and drops unrelated platforms/features
        self.assertTrue(generate_changes.is_konfox_relevant_commit("Bug 2044103 - Polyfill avar v2 for DirectWrite web fonts r=jfkthame"))
        self.assertTrue(generate_changes.is_konfox_relevant_commit("Bug 2098621 - Run the initial ScrollToRef from a script runner r=emilio"))
        self.assertFalse(generate_changes.is_konfox_relevant_commit("Bug 2044103 - Polyfill avar v2 for Core Text web fonts r=jfkthame"))
        self.assertFalse(generate_changes.is_konfox_relevant_commit("Bug 2044103 - Polyfill avar v2 for FreeType web fonts r=jfkthame"))
        self.assertFalse(generate_changes.is_konfox_relevant_commit("Bug 2100046: Keep kiosk windows in fullscreen on macOS r=mac-reviewers"))
        self.assertFalse(generate_changes.is_konfox_relevant_commit("Bug 2027947 - Load absolute icon paths in nsWindow::SetIcon on GTK r=gtk-reviewers"))
        self.assertFalse(generate_changes.is_konfox_relevant_commit("Bug 2099889 - Enable DDR telemetry on Nightly r=necko-reviewers"))
        self.assertFalse(generate_changes.is_konfox_relevant_commit("Bug 2098883 [wpt PR 65834] - Test Trusted Types a=testonly"))
        self.assertFalse(generate_changes.is_konfox_relevant_commit("Bug 2094444 - Add a -moz-windows-11 media feature r=dshin"))
        self.assertFalse(generate_changes.is_konfox_relevant_commit("Bug 2099183 - Use futexes on Darwin"))
        self.assertFalse(generate_changes.is_konfox_relevant_commit("Bug 2099897 - Create proxy classes of PangoAttrList and PangoAttrIterator"))
        self.assertFalse(generate_changes.is_konfox_relevant_commit("Bug 2095812 - Fix the optimized_task_graph_new_config dependencies"))
        self.assertFalse(generate_changes.is_konfox_relevant_commit("Bug 2100090 - Add seasonal wallpaper feature callout images to New Tab"))
        self.assertFalse(generate_changes.is_konfox_relevant_commit("Bug 2099368 - Land strings for holiday promo CFR"))
        self.assertFalse(generate_changes.is_konfox_relevant_commit("Bug 2098109 - Create new homepage trending searches related regression UI tests"))
        self.assertFalse(generate_changes.is_konfox_relevant_commit("Bug 2099178 - Fix the address bar docs and comments"))
        self.assertFalse(generate_changes.is_konfox_relevant_commit("Bug 2099965 - Unship allow_old_setParameters on release"))

    def test_ux_polish_neterror_release_body_and_hevc_decoder(self) -> None:
        """Verify hover checkbox wording, hidden Share ideas under Help, neterror logo replacement,
        exact GitHub Release body line, and HEVC (H.265) software decoder wiring + libde265 config."""
        import ast

        # 1. GitHub Release body wording
        wf_text = (ROOT / ".github/workflows/build-konfox.yml").read_text(encoding="utf-8")
        self.assertNotIn("Automated Linux -> Windows 7 SP1 x64 cross-compile of ", wf_text)
        self.assertIn(
            "**Könfox Nightly** (based on `mozilla-firefox/firefox@${{ steps.changes.outputs.firefox_rev }}`, "
            "built with Win7-patched Rust `${{ needs.build-patched-rust.outputs.rust_version }}`).",
            wf_text,
        )

        # 2. Branding prefs enable HEVC playback/streaming + WebCodecs H.265
        brand_dir = ROOT / "branding/konfox"
        bjs = (brand_dir / "pref/firefox-branding.js").read_text(encoding="utf-8")
        self.assertIn('pref("media.hevc.enabled", true);', bjs)
        self.assertIn('pref("dom.media.webcodecs.h265.enabled", true);', bjs)

        # 3. setup_libde265 config.h & moz.build sanity (no #define HAVE_ARM32 0 trap!)
        sys.path.insert(0, str(ROOT / "scripts"))
        import setup_libde265

        cfg_h = setup_libde265._generate_config_h()
        self.assertNotIn("HAVE_ARM32", cfg_h.replace("`#ifdef HAVE_ARM32`", ""))
        self.assertIn("#  define HAVE_SSE4_1 1", cfg_h)
        ast.parse(setup_libde265._generate_moz_build(), filename="libde265/moz.build")

        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            files = {
                "browser/locales/en-US/browser/preferences/preferences.ftl": (
                    "settings-tabs-show-image-in-preview =\n"
                    "    .label = Show an image preview when you hover on a tab\n"
                    "    .accessKey = h\n"
                ),
                "browser/base/content/browser-menubar.inc.xhtml": (
                    '      <menuitem id="feedbackPage"\n'
                    '                data-l10n-id="menu-help-share-ideas"\n'
                    '                appmenu-data-l10n-id="appmenu-help-share-ideas"/>\n'
                ),
                "toolkit/themes/shared/illustrations/no-connection.svg": "<svg>kit</svg>",
                "toolkit/themes/shared/illustrations/security-error.svg": "<svg>kit</svg>",
                "toolkit/themes/shared/illustrations/error-malformed-url.svg": "<svg>kit</svg>",
                "dom/media/platforms/moz.build": (
                    'DIRS += ["agnostic/bytestreams", "agnostic/eme", "agnostic/gmp", "omx"]\n'
                    'EXPORTS += [\n'
                    '    "agnostic/AOMDecoder.h",\n'
                    '    "agnostic/DAV1DDecoder.h",\n'
                    ']\n'
                    'UNIFIED_SOURCES += [\n'
                    '    "agnostic/AOMDecoder.cpp",\n'
                    '    "agnostic/DAV1DDecoder.cpp",\n'
                    ']\n'
                ),
                "dom/media/platforms/agnostic/AgnosticDecoderModule.cpp": (
                    '#include "DAV1DDecoder.h"\n'
                    '#include "VPXDecoder.h"\n'
                    "enum class DecoderType {\n"
                    "  AV1,\n"
                    "  VPX,\n"
                    "};\n"
                    "static bool IsAvailableInDefault(DecoderType type) {\n"
                    "  switch (type) {\n"
                    "    case DecoderType::AV1:\n"
                    "      return StaticPrefs::media_av1_enabled();\n"
                    "    case DecoderType::VPX:\n"
                    "      return true;\n"
                    "    default:\n"
                    "      return false;\n"
                    "  }\n"
                    "}\n"
                    "static bool IsAvailableInRdd(DecoderType type) {\n"
                    "  switch (type) {\n"
                    "    case DecoderType::AV1:\n"
                    "      return StaticPrefs::media_av1_enabled();\n"
                    "    case DecoderType::VPX:\n"
                    "      return StaticPrefs::media_rdd_vpx_enabled();\n"
                    "    default:\n"
                    "      return false;\n"
                    "  }\n"
                    "}\n"
                    "bool supports =\n"
                    "      (AOMDecoder::IsAV1(mimeType) && IsAvailable(DecoderType::AV1)) ||\n"
                    "      (VPXDecoder::IsVPX(mimeType) && IsAvailable(DecoderType::VPX));\n"
                    "  if (VPXDecoder::IsVPX(aParams.mConfig.mMimeType)) {\n"
                    "    m = new VPXDecoder(aParams);\n"
                    "  }\n"
                ),
                "dom/media/ipc/RemoteMediaManagerChild.cpp": (
                    "#if defined(XP_WIN)\n"
                    "        if (aLocation == RemoteMediaIn::UtilityProcess_MFMediaEngineCDM ||\n"
                    "            aLocation == RemoteMediaIn::GpuProcess) {\n"
                    "          // No software support in most cases for HEVC so guess hardware.\n"
                    "          return {media::DecodeSupport::HardwareDecode};\n"
                    "        }\n"
                    "        return {};\n"
                    "#else\n"
                ),
                "dom/media/platforms/wrappers/MediaChangeMonitor.cpp": (
                    "  bool IsHardwareAccelerated(nsACString& aFailureReason) const override {\n"
                    "    // We only support HEVC via hardware decoding.\n"
                    "    return true;\n"
                    "  }\n"
                ),
                "dom/media/webcodecs/WebCodecsUtils.cpp": (
                    "bool IsOnLinux() {\n"
                    "#if defined(XP_LINUX)\n"
                    "  return true;\n"
                    "#else\n"
                    "  return false;\n"
                    "#endif\n"
                    "}\n"
                    "      // H265 is supported only on MacOS in Nightly for now.\n"
                    "      return StaticPrefs::dom_media_webcodecs_h265_enabled() &&\n"
                    "             StaticPrefs::media_hevc_enabled() && (IsOnMacOS() || IsOnLinux());\n"
                ),
            }
            for rel, content in files.items():
                p = ff / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            # Step 31: hover label + hidden feedbackPage
            t31 = apply_win7_patches.patch_konfox_ux_and_amo_compat(ff, False)
            self.assertIn("browser/locales/en-US/browser/preferences/preferences.ftl", t31)
            self.assertIn("browser/base/content/browser-menubar.inc.xhtml", t31)
            self.assertIn(
                "Show URL and PID preview when you hover on a tab",
                (ff / "browser/locales/en-US/browser/preferences/preferences.ftl").read_text(encoding="utf-8"),
            )
            mb_txt = (ff / "browser/base/content/browser-menubar.inc.xhtml").read_text(encoding="utf-8")
            self.assertIn('id="feedbackPage"\n                hidden="true"', mb_txt)
            self.assertEqual(apply_win7_patches.patch_konfox_ux_and_amo_compat(ff, False), [])

            # Neterror Kit SVGs replaced with Könfox logo
            replaced = apply_branding.replace_mascot_kit_everywhere(ff, brand_dir)
            logo_bytes = (brand_dir / "content/about-logo.svg").read_bytes()
            for svg_rel in (
                "toolkit/themes/shared/illustrations/no-connection.svg",
                "toolkit/themes/shared/illustrations/security-error.svg",
                "toolkit/themes/shared/illustrations/error-malformed-url.svg",
            ):
                self.assertIn(svg_rel, replaced)
                self.assertEqual((ff / svg_rel).read_bytes(), logo_bytes)

            # Step 32: dry-run without network + real file edits with pre-staged sentinel
            lib_dir = ff / "dom/media/platforms/agnostic/libde265"
            (lib_dir / "libde265").mkdir(parents=True, exist_ok=True)
            (lib_dir / "libde265/de265.cc").write_text("// stub\n", encoding="utf-8")
            (lib_dir / "config.h").write_text(cfg_h, encoding="utf-8")
            (lib_dir / "libde265/de265-version.h").write_text(
                setup_libde265._generate_version_h(), encoding="utf-8"
            )
            (lib_dir / "moz.build").write_text(
                setup_libde265._generate_moz_build(), encoding="utf-8"
            )
            (lib_dir / ".konfox-libde265-version").write_text(
                f"{setup_libde265.LIBDE265_VERSION}:{setup_libde265.LIBDE265_SHA256}\n",
                encoding="utf-8",
            )

            t32 = apply_win7_patches.patch_hevc_software_decoder(ff, False)
            self.assertIn("dom/media/platforms/agnostic/HEVCDecoder.h", t32)
            self.assertIn("dom/media/platforms/agnostic/HEVCDecoder.cpp", t32)
            self.assertIn("dom/media/platforms/moz.build", t32)
            self.assertIn("dom/media/platforms/agnostic/AgnosticDecoderModule.cpp", t32)
            self.assertIn("dom/media/ipc/RemoteMediaManagerChild.cpp", t32)
            self.assertIn("dom/media/platforms/wrappers/MediaChangeMonitor.cpp", t32)
            self.assertIn("dom/media/webcodecs/WebCodecsUtils.cpp", t32)
            ast.parse((ff / "dom/media/platforms/moz.build").read_text(encoding="utf-8"))
            self.assertEqual(apply_win7_patches.patch_hevc_software_decoder(ff, False), [])
            self.assertIn(
                "static bool IsOnWindows()",
                (ff / "dom/media/webcodecs/WebCodecsUtils.cpp").read_text(encoding="utf-8"),
            )

            # Strict Mozilla mozbuild sandbox verification (obsolete CONFIG keys,
            # StrictOrderingOnAppendList with key=str.lower, unique object basenames,
            # SOURCES[f].flags membership, and FINAL_LIBRARY).
            class _StrictSortedList(list):
                def __iadd__(self, other):
                    lst = list(other)
                    srtd = sorted(lst, key=str.lower)
                    if srtd != lst:
                        raise AssertionError(
                            f"moz.build list is not sorted (key=str.lower): {lst} != {srtd}"
                        )
                    super().extend(lst)
                    return self

            class _FlagsObj:
                def __init__(self):
                    self.flags = []

            class _StrictSources(_StrictSortedList):
                def __init__(self):
                    super().__init__()
                    self._flags = {}

                def __getitem__(self, name):
                    if name not in self:
                        raise KeyError(f"File not in SOURCES: {name!r}")
                    return self._flags.setdefault(name, _FlagsObj())

            class _HierarchicalExports(_StrictSortedList):
                def __init__(self):
                    super().__init__()
                    self._subs = {}

                def __getattr__(self, name):
                    return self._subs.setdefault(name, _HierarchicalExports())

                def __setattr__(self, name, val):
                    if name.startswith("_"):
                        super().__setattr__(name, val)
                    else:
                        self._subs[name] = val

            class _StrictConfig(dict):
                def __getitem__(self, key):
                    if key == "CPU_ARCH":
                        raise RuntimeError("CPU_ARCH is obsolete. Use TARGET_CPU instead.")
                    return self.get(key)

            def _exec_mozbuild(mb_path: Path):
                ns = {
                    "CONFIG": _StrictConfig({
                        "OS_TARGET": "WINNT",
                        "OS_ARCH": "WINNT",
                        "TARGET_CPU": "x86_64",
                        "CC_TYPE": "clang-cl",
                    }),
                    "DEFINES": {},
                    "EXPORTS": _HierarchicalExports(),
                    "LOCAL_INCLUDES": [],
                    "DIRS": [],
                    "SOURCES": _StrictSources(),
                    "UNIFIED_SOURCES": _StrictSources(),
                    "CFLAGS": [],
                    "CXXFLAGS": [],
                    "FINAL_LIBRARY": None,
                    "AllowCompilerWarnings": lambda: None,
                }
                exec(compile(mb_path.read_text(encoding="utf-8"), str(mb_path), "exec"), ns, ns)
                return ns

            ns_plat = _exec_mozbuild(ff / "dom/media/platforms/moz.build")
            self.assertIn("agnostic/libde265", ns_plat["DIRS"])
            self.assertIn("agnostic/HEVCDecoder.cpp", ns_plat["SOURCES"])
            self.assertIn("agnostic/HEVCDecoder.h", ns_plat["EXPORTS"])

            ns_lib = _exec_mozbuild(lib_dir / "moz.build")
            self.assertEqual(ns_lib["FINAL_LIBRARY"], "xul")
            self.assertEqual(len(ns_lib["SOURCES"]), 40)
            obj_stems = [Path(s).stem for s in ns_lib["SOURCES"]]
            self.assertEqual(len(obj_stems), len(set(obj_stems)))
            self.assertEqual(len(ns_lib["SOURCES"]._flags), 4)
            self.assertEqual(
                list(ns_lib["EXPORTS"]._subs["libde265"]),
                ["libde265/de265-version.h", "libde265/de265.h"],
            )

    def test_step35_nsis_uninstall_data_options(self) -> None:
        """Step 35: keep/delete profile page, remove-everything mode, safety."""
        import subprocess

        # Anchor excerpts copied verbatim from upstream uninstaller.nsi /
        # nsis.py, so the patch is exercised against the real anchor text.
        nsi_pristine = (
            "!include shared.nsh\n"
            "!include uninstaller_helpers.nsh\n"
            "\n"
            "; Helper macros for ui callbacks. Insert these after shared.nsh\n"
            "!insertmacro OnEndCommon\n"
            "!insertmacro UninstallOnInitCommon\n"
            "\n"
            "; Custom Uninstall Confirm Page\n"
            "UninstPage custom un.preConfirm\n"
            "\n"
            "; Remove Files Page\n"
            "!insertmacro MUI_UNPAGE_INSTFILES\n"
            "\n"
            "Function un.onInit\n"
            '  !insertmacro InitInstallOptionsFile "unconfirm.ini"\n'
            "FunctionEnd\n"
            "\n"
            'Section "Uninstall"\n'
            "  Call un.UninstallServiceIfNotUsed\n"
            '    liteFirewallW::RemoveRule "$INSTDIR\\${FileMainEXE}" "${BrandShortName} ($INSTDIR)"\n'
            "  ${EndIf}\n"
            "SectionEnd\n"
        )
        staging_pristine = (
            "_INSTALLER_BASE_FILES = (\n"
            '    "nsis/uninstaller.nsi",\n'
            '    "nsis/uninstaller_helpers.nsh",\n'
            ")\n"
        )
        ftl_pristine = (
            "private-browsing-shortcut-title = { $BrandShortName } Private Browsing\n"
        )

        with tempfile.TemporaryDirectory() as td:
            F = Path(td)
            rel_nsi = "browser/installer/windows/nsis/uninstaller.nsi"
            rel_ftl = "browser/locales/en-US/installer/custom.ftl"
            rel_stg = "python/mozbuild/mozbuild/nsis.py"
            for rel, body in ((rel_nsi, nsi_pristine), (rel_ftl, ftl_pristine),
                              (rel_stg, staging_pristine)):
                d = F / rel
                d.parent.mkdir(parents=True, exist_ok=True)
                d.write_text(body, encoding="utf-8")

            touched = apply_win7_patches.patch_nsis_uninstall_data_options(F, dry_run=False)
            self.assertEqual(len(touched), 4, touched)

            # dry-run must not write anything
            before = (F / rel_nsi).read_text(encoding="utf-8")
            again = apply_win7_patches.patch_nsis_uninstall_data_options(F, dry_run=True)
            self.assertEqual(again, [], "step 35 must be idempotent")
            self.assertEqual((F / rel_nsi).read_text(encoding="utf-8"), before)
            self.assertEqual(
                apply_win7_patches.patch_nsis_uninstall_data_options(F, dry_run=False), [],
                "step 35 must be idempotent",
            )

            patched = (F / rel_nsi).read_text(encoding="utf-8")
            for needle in (
                "!include konfox-uninstall-data.nsh",
                "UninstPage custom un.preRemoveData un.leaveRemoveData",
                'InitInstallOptionsFile "unremovedata.ini"',
                "Call un.KonfoxInitRemovalOptions",
                "Call un.KonfoxParseRemovalArgs",
                "Call un.KonfoxRemoveSelectedData",
            ):
                self.assertIn(needle, patched)

            # Ordering: confirm -> remove-data -> instfiles; removal runs last.
            self.assertLess(patched.index("UninstPage custom un.preConfirm"),
                            patched.index("UninstPage custom un.preRemoveData"))
            self.assertLess(patched.index("UninstPage custom un.preRemoveData"),
                            patched.index("MUI_UNPAGE_INSTFILES"))
            self.assertLess(patched.index("Call un.UninstallServiceIfNotUsed"),
                            patched.index("Call un.KonfoxRemoveSelectedData"))

            # Staging manifest must list the include, or makensis cannot find it.
            self.assertIn('"nsis/konfox-uninstall-data.nsh"',
                          (F / rel_stg).read_text(encoding="utf-8"))

            # Fluent strings appended, and the upstream string left intact.
            ftl = (F / rel_ftl).read_text(encoding="utf-8")
            self.assertIn("private-browsing-shortcut-title", ftl)
            self.assertIn("konfox-remove-data-title", ftl)
            self.assertIn("konfox-remove-confirm", ftl)

            # The staged include is byte-identical to the shipped source.
            self.assertEqual(
                (F / "browser/installer/windows/nsis/konfox-uninstall-data.nsh").read_bytes(),
                (ROOT / "scripts/nsis_sources/konfox-uninstall-data.nsh").read_bytes(),
            )

            # Safety auditor accepts the real thing.
            checker = ROOT / "scripts/check_uninstall_data_safety.py"
            inc = F / "browser/installer/windows/nsis/konfox-uninstall-data.nsh"
            r = subprocess.run([sys.executable, str(checker), str(inc), str(F / rel_nsi)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

            # ...and rejects an attempt to delete a real Firefox profile.
            bad = inc.read_text(encoding="utf-8").replace(
                '    RMDir /r "$APPDATA\\Konfox"',
                '    RMDir /r "$APPDATA\\Konfox"\n    RMDir /r "$APPDATA\\Mozilla\\Firefox"',
                1,
            )
            self.assertNotEqual(bad, inc.read_text(encoding="utf-8"))
            inc.write_text(bad, encoding="utf-8")
            r = subprocess.run([sys.executable, str(checker), str(inc), str(F / rel_nsi)],
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0,
                                "auditor must reject deleting a real Firefox profile")

    def test_step36_konfox_app_identity(self) -> None:
        """Step 36: no Firefox identity left, and NSIS/runtime stay in sync."""
        import subprocess

        # Anchor excerpts copied verbatim from the upstream files step 36 edits.
        files = {
            "browser/installer/windows/nsis/defines.nsi.in": (
                '!define AppName               "Firefox"\n'
                '!define DDEApplication        "Firefox"\n'
                '!define AppRegName            "Firefox"\n'
                '!define BrandProductName      "Firefox"\n'
            ),
            "browser/installer/windows/nsis/installer.nsi": (
                'Name "${BrandFullName}"\n'
                '  InstallDir "$PROGRAMFILES64\\${BrandFullName}\\"\n'
                '  InstallDir "$PROGRAMFILES32\\${BrandFullName}\\"\n'
                '  ${AddDisabledDDEHandlerValues} "FirefoxHTML-$AppUserModelID" "$2" '
                '"$8,${IDI_DOCUMENT_ZERO_BASED}" \\\n'
                '                                 "${AppRegName} HTML Document" ""\n'
                '  ${AddDisabledDDEHandlerValues} "FirefoxPDF-$AppUserModelID" "$2" x\n'
                '  ${AddDisabledDDEHandlerValues} "FirefoxURL-$AppUserModelID" "$2" y\n'
                '  ${CleanMaintenanceServiceLogs} "Mozilla\\Firefox"\n'
                '  WriteRegDWORD HKCU "Software\\Mozilla\\${AppName}\\Installer\\$AppUserModelID" \\\n'
            ),
            "browser/installer/windows/nsis/uninstaller.nsi": (
                '  ${un.CleanMaintenanceServiceLogs} "Mozilla\\Firefox"\n'
                '  ${un.RegCleanAppHandler} "FirefoxHTML-$AppUserModelID"\n'
                '  ${un.RegCleanAppHandler} "FirefoxPDF-$AppUserModelID"\n'
                '  ${un.RegCleanAppHandler} "FirefoxURL-$AppUserModelID"\n'
                '  WriteRegStr HKCU "Software\\Mozilla\\Firefox" "Uninstalled-${UpdateChannel}" "True"\n'
            ),
            "browser/installer/windows/nsis/shared.nsh": (
                '  ${AddAssociationIfNoneExist} ".avif" "FirefoxHTML$5"\n'
                '      ${InitHashAppModelId} "$INSTDIR" "Software\\Mozilla\\${AppName}\\TaskBarIDs"\n'
                '!macro RemoveDeprecatedKeys\n'
                '  ; Remove protocol handler registry keys added by the MS shim\n'
                '  DeleteRegKey HKLM "Software\\Classes\\Firefox.URL"\n'
                '  DeleteRegKey HKCU "Software\\Classes\\Firefox.URL"\n'
                '!macroend\n'
            ),
            "browser/installer/windows/nsis/uninstaller_helpers.nsh": (
                '    Delete /REBOOTOK "$0\\Mozilla\\Firefox\\postSigningData"\n'
            ),
            "browser/installer/windows/nsis/stub.nsh": (
                '!define DefaultInstDir32bit "$PROGRAMFILES32\\${BrandFullName}"\n'
                '!define DefaultInstDir64bit "$PROGRAMFILES64\\${BrandFullName}"\n'
                '  ${If} ${FileExists} "$0\\Mozilla\\Firefox"\n'
                '    ReadINIStr $1 "$APPDATA\\Mozilla\\Firefox\\profiles.ini" "Profile$0" "Path"\n'
                '    StrCpy $INSTDIR "$0\\${BrandFullName}\\"\n'
            ),
            "toolkit/mozapps/installer/windows/nsis/common.nsh": (
                '  ${If} ${FileExists} "$APPDATA\\Mozilla\\Firefox\\installs.ini"\n'
            ),
            "browser/components/shell/WindowsDefaultBrowser.cpp": (
                '#define APP_REG_NAME_BASE L"Firefox-"\n'
            ),
            "browser/components/shell/nsWindowsShellService.cpp": (
                '        CheckProgIDExists(FormatProgID(L"FirefoxURL", aumid.get()).get()) &&\n'
                '        CheckProgIDExists(FormatProgID(L"FirefoxHTML", aumid.get()).get()) &&\n'
                '        CheckProgIDExists(FormatProgID(L"FirefoxPDF", aumid.get()).get());\n'
            ),
            "python/mozbuild/mozbuild/nsis.py": (
                '_INSTALLER_BASE_FILES = (\n'
                '    "nsis/uninstaller.nsi",\n'
                ')\n'
            ),
            # Step 37 counterparts. The identity checker enforces the NSIS <->
            # runtime coupling for the registry root as well, so a tree that has
            # had step 36 applied must also carry these.
            "browser/installer/windows/nsis/installer_helpers.nsh": (
                '  ${GetFirstInstallPath} "Software\\Mozilla\\${BrandFullNameInternal}" ${Result}\n'
            ),
            "browser/installer/windows/nsis/telemetry.nsh": (
                '  ReadRegDWORD $0 HKCU "Software\\Mozilla\\${BrandFullNameInternal}" \\\n'
            ),
            "widget/windows/WinTaskbar.cpp": (
                '    regKey.AssignLiteral("Software\\\\Mozilla\\\\");\n'
            ),
            "browser/components/ReinstallCheck.sys.mjs": (
                '    let uninstalledValue = lazy.WindowsRegistry.readRegKey(\n'
                '      Ci.nsIWindowsRegKey.ROOT_KEY_CURRENT_USER,\n'
                '      "Software\\\\Mozilla\\\\Firefox",\n'
                '      `Uninstalled-${updateChannel}`\n'
                '    );\n'
                '    let removalSuccessful = lazy.WindowsRegistry.removeRegKey(\n'
                '      Ci.nsIWindowsRegKey.ROOT_KEY_CURRENT_USER,\n'
                '      "Software\\\\Mozilla\\\\Firefox",\n'
                '      `Uninstalled-${updateChannel}`\n'
                '    );\n'
            ),
            "browser/components/installerprefs/InstallerPrefs.sys.mjs": (
                '    return `Software\\\\${vendor}\\\\${app}\\\\Installer\\\\${installHash}`;\n'
            ),
            "toolkit/components/utils/WindowsInstallsInfo.sys.mjs": (
                '    const subKeyName = `Software\\\\Mozilla\\\\${Services.appinfo.name}\\\\TaskBarIDs`;\n'
            ),
            "browser/moz.configure": (
                'imply_option("MOZ_APP_VENDOR", "Mozilla")\n'
            ),
        }
        with tempfile.TemporaryDirectory() as td:
            F = Path(td)
            for rel, body in files.items():
                d = F / rel
                d.parent.mkdir(parents=True, exist_ok=True)
                d.write_text(body, encoding="utf-8")

            touched = apply_win7_patches.patch_konfox_app_identity(F, dry_run=False)
            self.assertEqual(len(touched), 11, touched)
            self.assertEqual(apply_win7_patches.patch_konfox_app_identity(F, dry_run=False), [],
                             "step 36 must be idempotent")
            # Step 28b owns MOZ_APP_VENDOR; step 37's root depends on it.
            apply_win7_patches.patch_konfox_profile_launcher_and_telemetry(F, dry_run=False)
            t37 = apply_win7_patches.patch_konfox_registry_root(F, dry_run=False)
            self.assertTrue(t37)
            self.assertEqual(apply_win7_patches.patch_konfox_registry_root(F, dry_run=False), [],
                             "step 37 must be idempotent")
            self.assertEqual(apply_win7_patches.patch_konfox_app_identity(F, dry_run=False), [],
                             "step 36 must stay idempotent after step 37")

            # No functional Firefox identity token anywhere.
            for rel in files:
                if rel.endswith("nsis.py"):
                    continue
                body = (F / rel).read_text(encoding="utf-8")
                for tok in ("FirefoxHTML", "FirefoxPDF", "FirefoxURL", "Firefox.URL"):
                    self.assertNotIn(tok, body, f"{rel} still contains {tok}")
                self.assertNotIn("Mozilla\\Firefox", body,
                                 f"{rel} still points at a Firefox path")

            # The four defines.
            d = (F / "browser/installer/windows/nsis/defines.nsi.in").read_text(encoding="utf-8")
            for name in ("AppName", "AppRegName", "DDEApplication", "BrandProductName"):
                self.assertRegex(d, rf'!define\s+{name}\s+"Konfox"')

            # Default install paths are internal identity: the ASCII
            # ${BrandFullNameInternal}; display strings keep ${BrandFullName}.
            inst = (F / "browser/installer/windows/nsis/installer.nsi").read_text(encoding="utf-8")
            self.assertIn(r'InstallDir "$PROGRAMFILES64\${BrandFullNameInternal}\"', inst)
            self.assertIn(r'InstallDir "$PROGRAMFILES32\${BrandFullNameInternal}\"', inst)
            self.assertNotIn(r'InstallDir "$PROGRAMFILES64\${BrandFullName}\"', inst)
            self.assertNotIn(r'InstallDir "$PROGRAMFILES32\${BrandFullName}\"', inst)
            self.assertIn('Name "${BrandFullName}"', inst,
                          "display strings must keep ${BrandFullName}")
            stub = (F / "browser/installer/windows/nsis/stub.nsh").read_text(encoding="utf-8")
            self.assertIn(r'!define DefaultInstDir32bit "$PROGRAMFILES32\${BrandFullNameInternal}"', stub)
            self.assertIn(r'!define DefaultInstDir64bit "$PROGRAMFILES64\${BrandFullNameInternal}"', stub)
            self.assertIn(r'StrCpy $INSTDIR "$0\${BrandFullNameInternal}\"', stub)

            # Runtime must match NSIS.
            self.assertIn('#define APP_REG_NAME_BASE L"Konfox-"',
                          (F / "browser/components/shell/WindowsDefaultBrowser.cpp").read_text(encoding="utf-8"))
            shell = (F / "browser/components/shell/nsWindowsShellService.cpp").read_text(encoding="utf-8")
            for b in ("KonfoxURL", "KonfoxHTML", "KonfoxPDF"):
                self.assertIn(f'FormatProgID(L"{b}"', shell)

            # Data dirs are the single-component Konfox root; after step 37 the
            # registry root is Software\Konfox\Konfox.
            self.assertIn(r"$APPDATA\Konfox\installs.ini",
                          (F / "toolkit/mozapps/installer/windows/nsis/common.nsh").read_text(encoding="utf-8"))
            un_body = (F / "browser/installer/windows/nsis/uninstaller.nsi").read_text(encoding="utf-8")
            self.assertIn(r'"Software\Konfox\Konfox" "Uninstalled-${UpdateChannel}"', un_body)
            self.assertNotIn(r"Software\Mozilla", un_body)

            # Legacy cleanup staged, included, and called from both sides.
            inc = F / "browser/installer/windows/nsis/konfox-legacy-identity.nsh"
            self.assertTrue(inc.is_file())
            self.assertEqual(inc.read_bytes(),
                             (ROOT / "scripts/nsis_sources/konfox-legacy-identity.nsh").read_bytes())
            shared = (F / "browser/installer/windows/nsis/shared.nsh").read_text(encoding="utf-8")
            self.assertIn("!include konfox-legacy-identity.nsh", shared)
            self.assertIn('!insertmacro KonfoxCleanLegacyIdentity ""', shared)
            self.assertIn('!insertmacro KonfoxCleanLegacyIdentity "un."',
                          (F / "browser/installer/windows/nsis/uninstaller.nsi").read_text(encoding="utf-8"))
            self.assertIn('"nsis/konfox-legacy-identity.nsh"',
                          (F / "python/mozbuild/mozbuild/nsis.py").read_text(encoding="utf-8"))

            # The identity checker accepts the result...
            checker = ROOT / "scripts/check_app_identity.py"
            r = subprocess.run([sys.executable, str(checker), str(F)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

            # ...and rejects renaming only the NSIS side.
            wdb = F / "browser/components/shell/WindowsDefaultBrowser.cpp"
            wdb.write_text('#define APP_REG_NAME_BASE L"Firefox-"\n', encoding="utf-8")
            r = subprocess.run([sys.executable, str(checker), str(F)],
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0,
                                "checker must catch a one-sided rename")


    def test_step37_konfox_registry_root(self) -> None:
        r"""Step 37: every registry root becomes Software\Konfox\Konfox."""
        # Upstream excerpts, one per registry shape step 37 has to move.
        files = {
            "browser/installer/windows/nsis/defines.nsi.in": (
                '!define AppName               "Konfox"\n'
                '!define MOZ_LAUNCHER_SUBKEY "Software\\Mozilla\\${AppName}\\Launcher"\n'
            ),
            "browser/installer/windows/nsis/installer.nsi": (
                '  ${InitHashAppModelId} "$INSTDIR" "Software\\Mozilla\\${AppName}\\TaskBarIDs"\n'
                '  ${RegCleanMain} "Software\\Mozilla"\n'
                '  ReadRegStr $0 HKLM "Software\\mozilla.org\\Mozilla" "CurrentVersion"\n'
                '  WriteRegDWORD HKCU "Software\\Mozilla\\${AppName}\\Installer\\$AppUserModelID" \\\n'
            ),
            "browser/installer/windows/nsis/uninstaller.nsi": (
                '!define MaintUninstallKey \\\n'
                '  "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\MozillaMaintenanceService"\n'
                'Function un.UninstallServiceIfNotUsed\n'
                '  Push $0\n'
                'FunctionEnd\n'
                '  EnumRegKey $1 HKLM "Software\\Mozilla\\MaintenanceService" $0\n'
                '  DeleteRegValue HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Run" "Mozilla-${AppName}-$AppUserModelID"\n'
                '  WriteRegStr HKCU "Software\\Mozilla\\Konfox" "Uninstalled-${UpdateChannel}" "True"\n'
            ),
            "browser/installer/windows/nsis/shared.nsh": (
                '  StrCpy $0 "Software\\Mozilla\\${BrandFullNameInternal}\\${AppVersion}$3 (${ARCH} ${AB_CD})\\Main"\n'
                '  WriteRegDWORD HKLM "Software\\Mozilla\\MaintenanceService" "Attempted" 1\n'
            ),
            "browser/installer/windows/nsis/installer_helpers.nsh": (
                '  ${GetFirstInstallPath} "Software\\Mozilla\\${BrandFullNameInternal}" ${Result}\n'
            ),
            "browser/installer/windows/nsis/uninstaller_helpers.nsh": (
                '  ${InitHashAppModelId} "$INSTDIR" "Software\\Mozilla\\${AppName}\\TaskBarIDs"\n'
            ),
            "browser/installer/windows/nsis/stub.nsh": (
                '  ${GetSingleInstallPath} "Software\\Mozilla\\${BrandFullNameInternal}" $0\n'
            ),
            "browser/installer/windows/nsis/telemetry.nsh": (
                '  ReadRegDWORD $0 HKCU "Software\\Mozilla\\${BrandFullNameInternal}" \\\n'
            ),
            "toolkit/mozapps/installer/windows/nsis/common.nsh": (
                '      EnumRegValue $1 HKCU "Software\\Mozilla\\${AppName}\\Notification Helper" $0\n'
            ),
            "widget/windows/WinTaskbar.cpp": (
                '    regKey.AssignLiteral("Software\\\\Mozilla\\\\");\n'
            ),
            "browser/components/ReinstallCheck.sys.mjs": (
                '    let uninstalledValue = lazy.WindowsRegistry.readRegKey(\n'
                '      Ci.nsIWindowsRegKey.ROOT_KEY_CURRENT_USER,\n'
                '      "Software\\\\Mozilla\\\\Firefox",\n'
                '      `Uninstalled-${updateChannel}`\n'
                '    );\n'
                '    let removalSuccessful = lazy.WindowsRegistry.removeRegKey(\n'
                '      Ci.nsIWindowsRegKey.ROOT_KEY_CURRENT_USER,\n'
                '      "Software\\\\Mozilla\\\\Firefox",\n'
                '      `Uninstalled-${updateChannel}`\n'
                '    );\n'
            ),
            "toolkit/components/utils/WindowsInstallsInfo.sys.mjs": (
                '    const subKeyName = `Software\\\\Mozilla\\\\${Services.appinfo.name}\\\\TaskBarIDs`;\n'
            ),
            "toolkit/mozapps/update/common/pathhash.cpp": (
                '      L"SOFTWARE\\\\Mozilla\\\\"\n'
            ),
            "toolkit/mozapps/update/common/commonupdatedir.cpp": (
                '  regPath.AutoAllocAndAssignSprintf(L"SOFTWARE\\\\Mozilla\\\\%S\\\\TaskBarIDs",\n'
            ),
            "toolkit/mozapps/update/common/updatehelper.h": (
                '#  define BASE_SERVICE_REG_KEY L"SOFTWARE\\\\Mozilla\\\\MaintenanceService"\n'
            ),
            "toolkit/mozapps/update/UpdateService.sys.mjs": (
                '      "SOFTWARE\\\\Mozilla\\\\MaintenanceService",\n'
                '      "SOFTWARE\\\\Mozilla\\\\" + Services.appinfo.name + "\\\\32to64DidMigrate";\n'
            ),
            "toolkit/mozapps/update/UpdateTelemetry.sys.mjs": (
                '        "SOFTWARE\\\\Mozilla\\\\MaintenanceService",\n'
            ),
        }
        with tempfile.TemporaryDirectory() as td:
            F = Path(td)
            for rel, body in files.items():
                d = F / rel
                d.parent.mkdir(parents=True, exist_ok=True)
                d.write_text(body, encoding="utf-8")

            touched = apply_win7_patches.patch_konfox_registry_root(F, dry_run=False)
            self.assertEqual(len(touched), len(files), touched)
            self.assertEqual(apply_win7_patches.patch_konfox_registry_root(F, dry_run=False), [],
                             "step 37 must be idempotent")

            # No Mozilla-rooted registry path survives anywhere.
            for rel in files:
                body = (F / rel).read_text(encoding="utf-8")
                self.assertNotIn("Software\\Mozilla", body, rel)
                self.assertNotIn("SOFTWARE\\Mozilla", body, rel)
                self.assertNotIn("Software\\mozilla.org", body, rel)
                self.assertNotIn("MozillaMaintenanceService", body, rel)

            un = (F / "browser/installer/windows/nsis/uninstaller.nsi").read_text(encoding="utf-8")
            # The marker lands where ReinstallCheck.sys.mjs reads it.
            self.assertIn(r'"Software\Konfox\Konfox" "Uninstalled-${UpdateChannel}"', un)
            # The service uninstaller must never run: Könfox has no service.
            self.assertRegex(un, r"Function un\.UninstallServiceIfNotUsed\n(?:  ;[^\n]*\n)*  Return\n")
            self.assertIn(r"Uninstall\KonfoxMaintenanceService", un)
            self.assertIn(r'"Konfox-${AppName}-$AppUserModelID"', un)

            # Runtime uses the literal root; MOZ_APP_VENDOR is NOT defined in
            # widget/windows/moz.build and does not compile there.
            wt = (F / "widget/windows/WinTaskbar.cpp").read_text(encoding="utf-8")
            self.assertIn(r'regKey.AssignLiteral("Software\\Konfox\\");', wt)
            self.assertNotIn("MOZ_APP_VENDOR", wt)
            rc = (F / "browser/components/ReinstallCheck.sys.mjs").read_text(encoding="utf-8")
            self.assertIn(r"`Software\\${Services.appinfo.vendor}\\${AppConstants.MOZ_APP_NAME}`", rc)
            self.assertEqual(rc.count("regPath,"), 2, "read and clear must use one key")
            self.assertIn(r"`Software\\${Services.appinfo.vendor}\\${Services.appinfo.name}\\TaskBarIDs`",
                          (F / "toolkit/components/utils/WindowsInstallsInfo.sys.mjs").read_text(encoding="utf-8"))
            us = (F / "toolkit/mozapps/update/UpdateService.sys.mjs").read_text(encoding="utf-8")
            self.assertIn(r'"SOFTWARE\\" + Services.appinfo.vendor + "\\" + '
                          r'Services.appinfo.name + "\\32to64DidMigrate"', us)

            # The legacy include carries the guarded marker cleanup.
            inc = (ROOT / "scripts/nsis_sources/konfox-legacy-identity.nsh").read_text(encoding="utf-8")
            self.assertIn('${If} $KonfoxForeignFirefox != "1"', inc)
            self.assertIn(r'DeleteRegValue HKCU "Software\Mozilla\Firefox" "Uninstalled-${UpdateChannel}"', inc)
            for name in ("Mozilla Firefox", "Nightly", "Firefox Developer Edition"):
                self.assertIn(rf'"Software\Mozilla\{name}" "CurrentVersion"', inc)

    def test_run39_search_engines_brandings_and_contrast_icon(self) -> None:
        """Step 39 + branding additions: no Wikipedia/Perplexity in 'Additional
        search engines', Firefox Home/Labs renamed, contrast icon picker."""
        import subprocess

        # --- 1. brandings.ftl: the two brand terms renamed -----------------
        ftl = (
            " #-comment\n"
            "-monitor-brand-name = Firefox Monitor\n"
            "\n"
            "# ”Home\" can be localized, “Firefox” must be treated as a brand\n"
            "# and kept in English.\n"
            "-firefox-home-brand-name = Firefox Home\n"
            "\n"
            "# Firefox Labs is the name for a page in Settings.\n"
            "-firefoxlabs-brand-name = Firefox Labs\n"
        )
        # --- 2. browser-icon picker: jar.mn + CustomIconManager ------------
        jar_mn = (
            "browser.jar:\n"
            "% content branding %content/branding/ contentaccessible=yes\n"
            "  content/branding/about-logo.png\n"
            "  content/branding/about-wordmark.svg\n"
            "  content/branding/document.ico                  (../document.ico)\n"
            "  content/branding/icon64.png                    (../default64.png)\n"
        )
        cim = (
            "export const ICON_CATALOG = Object.freeze({\n"
            "  default: Object.freeze({\n"
            "    iconResourceId: 0,\n"
            '    preview: "chrome://branding/content/icon64.png",\n'
            '    l10nId: "appearance-browser-icon-default",\n'
            "  }),\n"
            "  kit: Object.freeze({ iconResourceId: 1107, gated: true }),\n"
            "});\n"
        )
        # --- 3. search engine filter: upstream anchor excerpt --------------
        selector = (
            "import { RemoteSettings } from 'resource://services-settings/remote-settings.sys.mjs';\n"
            "\n"
            "class SearchEngineSelector {\n"
            "  #getConfigurationPromise = null;\n"
            "  #configuration = null;\n"
            "\n"
            "  async #getConfiguration(firstTime = true) {\n"
            "    return [];\n"
            "  }\n"
            "\n"
            "  async getEngineConfiguration(skipSetSearchConfigForSchemaTests = false) {\n"
            "    if (this.#getConfigurationPromise) {\n"
            "      return this.#getConfigurationPromise;\n"
            "    }\n"
            "\n"
            "    this.#getConfigurationPromise = this.#getConfiguration();\n"
            "    this.#configuration = await this.#getConfigurationPromise;\n"
            "    this.#getConfigurationPromise = null;\n"
            "\n"
            "    if (!this.#configuration?.length) {\n"
            '      throw new Error("Failed to get engine data from Remote Settings");\n'
            "    }\n"
            "  }\n"
            "}\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            for rel, body in {
                "toolkit/locales/en-US/toolkit/branding/brandings.ftl": ftl,
                "browser/branding/konfox/content/jar.mn": jar_mn,
                "browser/components/shell/CustomIconManager.sys.mjs": cim,
                "toolkit/components/search/SearchEngineSelector.sys.mjs": selector,
            }.items():
                p = ff / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(body, encoding="utf-8")

            # Branding-side renames.
            t = apply_branding.patch_brandings_ftl(ff)
            self.assertEqual(t, ["toolkit/locales/en-US/toolkit/branding/brandings.ftl"])
            out = (ff / "toolkit/locales/en-US/toolkit/branding/brandings.ftl").read_text(encoding="utf-8")
            self.assertIn("-firefox-home-brand-name = Könfox Nightly", out)
            self.assertIn("-firefoxlabs-brand-name = Könfox Labs", out)
            self.assertIn("-monitor-brand-name = Firefox Monitor", out,
                          "unrelated brand terms must stay untouched")
            self.assertNotIn("= Firefox Home", out)
            self.assertNotIn("= Firefox Labs", out)
            self.assertEqual(apply_branding.patch_brandings_ftl(ff), [],
                             "brandings.ftl rename must be idempotent")

            # Contrast (black & white) icon asset registration. The picker's
            # "Default" item keeps the colorful icon preview; only the asset
            # is registered here (Settings chrome uses it via steps 29i-29l).
            t2 = apply_branding.patch_browser_icon_contrast(ff)
            self.assertEqual(t2, ["browser/branding/konfox/content/jar.mn"])
            jar_out = (ff / "browser/branding/konfox/content/jar.mn").read_text(encoding="utf-8")
            self.assertIn("  content/branding/icon64-contrast.png", jar_out)
            cim_out = (ff / "browser/components/shell/CustomIconManager.sys.mjs").read_text(encoding="utf-8")
            self.assertIn('preview: "chrome://branding/content/icon64.png",', cim_out,
                          "the picker's Default item keeps the colorful icon preview")
            self.assertNotIn("icon64-contrast", cim_out)
            self.assertEqual(apply_branding.patch_browser_icon_contrast(ff), [],
                             "contrast-icon patch must be idempotent")

            # Step 39: Wikipedia & Perplexity filtered from the engine list.
            t3 = apply_win7_patches.patch_konfox_search_engines(ff, dry_run=False)
            self.assertEqual(t3, ["toolkit/components/search/SearchEngineSelector.sys.mjs"])
            sel_out = (ff / "toolkit/components/search/SearchEngineSelector.sys.mjs").read_text(encoding="utf-8")
            self.assertIn('config.identifier !== "perplexity"', sel_out)
            self.assertIn('!String(config.identifier ?? "").startsWith("wikipedia")', sel_out)
            self.assertIn("this.#getConfigurationPromise = null;", sel_out,
                          "surrounding code must stay intact")
            self.assertEqual(apply_win7_patches.patch_konfox_search_engines(ff, dry_run=False), [],
                             "step 39 must be idempotent")

            # The patched selector must still be valid ES module syntax.
            r = subprocess.run(
                ["node", "--input-type=module", "--check"],
                input=sel_out, capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)

            # The filter drops exactly the targeted records and keeps the rest.
            harness = (
                sel_out.split("// [Könfox] Wikipedia & Perplexity removed")[1]
                .split("this.#getConfigurationPromise = null;")[0]
            )
            node_js = (
                "const filter = (configs) => configs.filter(\n"
                + harness.split("this.#configuration.filter(")[1]
                + "\n"
                "const data = [\n"
                '  { recordType: "availableLocales" },\n'
                '  { recordType: "engine", identifier: "wikipedia" },\n'
                '  { recordType: "engine", identifier: "wikipedia-ru" },\n'
                '  { recordType: "engine", identifier: "perplexity" },\n'
                '  { recordType: "engine", identifier: "google" },\n'
                '  { recordType: "engine", identifier: "ddg" },\n'
                "];\n"
                "const kept = filter(data).map(c => c.identifier ?? c.recordType);\n"
                'console.log(JSON.stringify(kept));\n'
            )
            r2 = subprocess.run(["node", "--input-type=module", "--eval", node_js],
                                capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(json.loads(r2.stdout.strip()),
                             ["availableLocales", "google", "ddg"])

        # --- 4. step 39 is wired into main() -------------------------------
        aw = (ROOT / "scripts/apply_win7_patches.py").read_text(encoding="utf-8")
        self.assertIn("patch_konfox_search_engines(args.firefox_dir, args.dry_run)", aw)

    @unittest.skipUnless(PIL_AVAILABLE, "Pillow (PIL) not installed; icon-asset checks skipped")
    def test_brand_icon_assets_contrast_vs_colorful(self) -> None:
        """The Settings-only contrast (black & white) Könfox icon exists and is
        truly monochrome, while the general brand logo (About dialog, Kit
        mascot replacements, promos) keeps the original colorful design."""
        from PIL import Image

        def assert_monochrome_white_glyph(path: Path, size: tuple[int, int]) -> None:
            im = Image.open(path).convert("RGBA")
            self.assertEqual(im.size, size)
            px = list(im.getdata())
            opaque = [p for p in px if p[3] > 128]
            self.assertTrue(opaque, f"{path.name} has no opaque pixels")
            max_chroma = max(max(p[0], p[1], p[2]) - min(p[0], p[1], p[2]) for p in opaque)
            self.assertLessEqual(max_chroma, 8, f"{path.name} is not black & white")
            bright = sum(1 for p in opaque if min(p[:3]) >= 200)
            self.assertGreater(bright, len(opaque) * 0.25,
                               f"{path.name} has no white glyph body")

        def assert_colorful(path: Path, size: tuple[int, int]) -> None:
            im = Image.open(path).convert("RGBA")
            self.assertEqual(im.size, size)
            opaque = [p for p in im.getdata() if p[3] > 128]
            self.assertTrue(opaque, f"{path.name} has no opaque pixels")
            max_chroma = max(max(p[0], p[1], p[2]) - min(p[0], p[1], p[2]) for p in opaque)
            self.assertGreaterEqual(max_chroma, 40,
                                    f"{path.name} lost its original colors")

        assert_monochrome_white_glyph(
            ROOT / "branding/konfox/content/icon64-contrast.png", (64, 64))
        assert_colorful(
            ROOT / "branding/konfox/content/about-logo.png", (192, 192))
        assert_colorful(
            ROOT / "branding/konfox/content/about-logo@2x.png", (384, 384))

    def test_step40_proton_ui_forced(self) -> None:
        """Step 40: Nova redesign disabled & locked off; classic Proton UI is
        the only UI. The Nova-only about:addons themes picker is disabled."""
        fxjs_body = (
            "# Some header\n"
            'pref("browser.uidensity.customizeTip", 1);\n'
            "\n"
            "// Global Nova redesign enabled pref\n"
            'pref("browser.nova.enabled", true, locked);\n'
            "\n"
            "// Whether the Nova Themes picker should be enabled in the about:addons page.\n"
            "// (needs also browser.nova.enabled for the Nova Themes picker to be shown\n"
            "// in the about:addons page.)\n"
            'pref("browser.aboutaddons.novaThemesPickerEnabled", true);\n'
            "\n"
            'pref("browser.someother.pref", true);\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            p = ff / "browser/app/profile/firefox.js"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(fxjs_body, encoding="utf-8")

            touched = apply_win7_patches.patch_konfox_proton_ui(ff, dry_run=False)
            self.assertEqual(touched, ["browser/app/profile/firefox.js"])

            out = p.read_text(encoding="utf-8")
            self.assertIn('pref("browser.nova.enabled", false, locked);', out)
            self.assertNotIn('pref("browser.nova.enabled", true, locked);', out)
            self.assertIn("[Könfox] Proton UI forced", out)
            self.assertIn('pref("browser.aboutaddons.novaThemesPickerEnabled", false);', out)
            self.assertNotIn('pref("browser.aboutaddons.novaThemesPickerEnabled", true);', out)
            self.assertIn('pref("browser.someother.pref", true);', out,
                          "unrelated prefs must stay untouched")
            self.assertEqual(apply_win7_patches.patch_konfox_proton_ui(ff, dry_run=False), [],
                             "step 40 must be idempotent")

            # Missing anchor -> warning path, no change.
            p.write_text("// no nova pref in this tree\n", encoding="utf-8")
            self.assertEqual(apply_win7_patches.patch_konfox_proton_ui(ff, dry_run=False), [])

        # Normalization is regex-based: any upstream variant is forced to
        # false + locked (future-proof rejection of Nova).
        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "firefox"
            p = ff / "browser/app/profile/firefox.js"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(
                "// Global Nova redesign enabled pref\n"
                'pref("browser.nova.enabled", true);\n'
                'pref("browser.aboutaddons.novaThemesPickerEnabled", true, sticky);\n',
                encoding="utf-8",
            )
            apply_win7_patches.patch_konfox_proton_ui(ff, dry_run=False)
            out = p.read_text(encoding="utf-8")
            self.assertIn('pref("browser.nova.enabled", false, locked);', out)
            self.assertNotIn('pref("browser.nova.enabled", true);', out)
            self.assertIn(
                'pref("browser.aboutaddons.novaThemesPickerEnabled", false);', out)

        # Step 40 is wired into main(), whose Nova gate self-heals (enforce,
        # never fail), and build.sh enforces the patched tree.
        aw = (ROOT / "scripts/apply_win7_patches.py").read_text(encoding="utf-8")
        self.assertIn("patch_konfox_proton_ui(args.firefox_dir, args.dry_run)", aw)
        self.assertIn("from check_proton_ui import enforce_tree", aw)
        self.assertIn("Proton-only UI verified (Nova fully rejected).", aw)
        self.assertNotIn("it must never fail \n", aw)  # wording sanity
        gate = aw.split("Proton UI enforcement")[1]
        self.assertNotIn("return 1", gate.split("return 0")[0],
                         "the Nova gate must never fail the build")
        bs = (ROOT / "build.sh").read_text(encoding="utf-8")
        self.assertIn('check_proton_ui.py" "$FIREFOX_DIR"', bs)
        self.assertIn("never fails on Nova", bs)
        # Branding prefs carry the fallback default.
        bjs = (ROOT / "branding/konfox/pref/firefox-branding.js").read_text(encoding="utf-8")
        self.assertIn('pref("browser.nova.enabled", false);', bjs)
        self.assertIn(
            'pref("browser.aboutaddons.novaThemesPickerEnabled", false);', bjs)
        # The release body no longer advertises Nova UI.
        wf = (ROOT / ".github/workflows/build-konfox.yml").read_text(encoding="utf-8")
        self.assertIn("- Proton UI", wf)
        self.assertNotIn("- Nova UI", wf)

    def test_proton_ui_audit_rejects_nova(self) -> None:
        """The Nova audit refuses any tree that could ship Nova UI, including
        future upstream Nova prefs defaulting to true."""
        import check_proton_ui

        good = (
            "// Global Nova redesign enabled pref\n"
            'pref("browser.nova.enabled", false, locked);\n'
            "// [Könfox] Nova Themes picker disabled (Proton UI forced).\n"
            'pref("browser.aboutaddons.novaThemesPickerEnabled", false);\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            def tree(fxjs_body: str) -> Path:
                ff = Path(tmp) / "t"
                if ff.exists():
                    import shutil
                    shutil.rmtree(ff)
                p = ff / "browser/app/profile/firefox.js"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(fxjs_body, encoding="utf-8")
                return ff

            # R1/R2/R3 all satisfied -> clean.
            self.assertEqual(check_proton_ui.audit_tree(tree(good)), [])

            # R2: Nova re-enabled anywhere -> rejected.
            problems = check_proton_ui.audit_tree(tree(
                good + '\npref("browser.nova.enabled", true, locked);\n'))
            self.assertTrue(any("browser.nova.enabled" in p for p in problems))

            # R3: a *future* Nova pref defaulting to true -> rejected.
            problems = check_proton_ui.audit_tree(tree(
                good + '\npref("browser.nova.titlebarGradient", true);\n'))
            self.assertTrue(
                any("defaults to true" in p and "titlebarGradient" in p
                    for p in problems))

            # R4: pref definition (or classic UI) removed upstream -> loud.
            problems = check_proton_ui.audit_tree(tree(
                'pref("browser.unrelated", true);\n'))
            self.assertTrue(any("no browser.nova" in p for p in problems))
            ff = Path(tmp) / "t2"
            (ff / "browser").mkdir(parents=True, exist_ok=True)
            problems = check_proton_ui.audit_tree(ff)
            self.assertTrue(any("missing" in p for p in problems))

        # The build gate self-heals: enforcement fixes every Nova pref and
        # never fails the build.
        aw = (ROOT / "scripts/apply_win7_patches.py").read_text(encoding="utf-8")
        self.assertIn("enforce_tree(args.firefox_dir)", aw)

        with tempfile.TemporaryDirectory() as tmp:
            # A future upstream tree with a re-enabled Nova pref and a brand
            # new Nova feature pref defaulting to true: enforcement fixes
            # both, the audit then passes, and the build continues.
            ff = Path(tmp) / "future"
            p = ff / "browser/app/profile/firefox.js"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(
                "// Global Nova redesign enabled pref\n"
                'pref("browser.nova.enabled", true, locked);\n'
                'pref("browser.nova.titlebarGradient", true);\n',
                encoding="utf-8",
            )
            fixed, problems = check_proton_ui.enforce_tree(ff)
            self.assertEqual(problems, [],
                             "enforcement must make the tree Proton-only")
            self.assertTrue(any("browser.nova.enabled" in f for f in fixed))
            self.assertTrue(any("titlebarGradient" in f for f in fixed))
            out = p.read_text(encoding="utf-8")
            self.assertIn('pref("browser.nova.enabled", false, locked);', out)
            self.assertIn('pref("browser.nova.titlebarGradient", false);', out)
            # Idempotent: a second enforcement run changes nothing.
            fixed2, problems2 = check_proton_ui.enforce_tree(ff)
            self.assertEqual((fixed2, problems2), ([], []))

            # Upstream removed the definition entirely (classic UI deletion):
            # enforcement re-adds it disabled+locked and the build continues.
            ff2 = Path(tmp) / "removed"
            p2 = ff2 / "browser/app/profile/firefox.js"
            p2.parent.mkdir(parents=True, exist_ok=True)
            p2.write_text('pref("browser.unrelated", true);\n', encoding="utf-8")
            fixed3, problems3 = check_proton_ui.enforce_tree(ff2)
            self.assertEqual(problems3, [])
            self.assertTrue(any("re-added missing" in f for f in fixed3))
            out3 = p2.read_text(encoding="utf-8")
            self.assertIn('pref("browser.nova.enabled", false, locked);', out3)
            self.assertIn("[Könfox] Proton UI forced", out3)
            fixed4, _ = check_proton_ui.enforce_tree(ff2)
            self.assertEqual(fixed4, [])

        # Standalone invocation exits 0 (success) even on a messy tree, and
        # with live pref gates present it reports the enforced happy path.
        import subprocess
        messy = Path(tempfile.mkdtemp()) / "messy"
        (messy / "browser/app/profile").mkdir(parents=True)
        (messy / "browser/themes/shared").mkdir(parents=True)
        (messy / "browser/app/profile/firefox.js").write_text(
            'pref("browser.nova.enabled", true, locked);\n'
            'pref("browser.nova.somethingElse", true, locked);\n',
            encoding="utf-8")
        (messy / "browser/themes/shared/theme.css").write_text(
            '@media (-moz-pref("browser.nova.enabled")) { #x { y: z; } }\n',
            encoding="utf-8")
        r = subprocess.run([sys.executable, str(ROOT / "scripts/check_proton_ui.py"),
                            str(messy)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS", r.stdout)
        self.assertIn("1 live upstream pref gate(s)", r.stdout)

    def test_proton_pref_gate_tripwire(self) -> None:
        """The pref-gate tripwire measures whether upstream still *reads*
        browser.nova.enabled: >0 = enforced pref controls the UI; 0 = Mozilla
        stripped the classic-UI gates and an older firefox_ref is needed.
        Informational only - the build never fails on it."""
        import check_proton_ui

        with tempfile.TemporaryDirectory() as tmp:
            ff = Path(tmp) / "tree"
            (ff / "browser/app/profile").mkdir(parents=True)
            (ff / "browser/themes/shared").mkdir(parents=True)
            (ff / "toolkit/themes").mkdir(parents=True)
            (ff / "browser/app/profile/firefox.js").write_text(
                "// Global Nova redesign enabled pref\n"
                'pref("browser.nova.enabled", false, locked);\n'
                "// a comment mentioning browser.nova.enabled must not count\n",
                encoding="utf-8")
            (ff / "browser/themes/shared/theme.css").write_text(
                "@media (-moz-pref(\"browser.nova.enabled\")) {\n"
                "  #tabbrowser-tabs { --tab-border-radius: 8px; }\n"
                "}\n",
                encoding="utf-8")
            (ff / "toolkit/themes/panel.css").write_text(
                "/* -moz-pref(\"browser.nova.enabled\") in a CSS comment */\n",
                encoding="utf-8")

            gates, samples = check_proton_ui.count_pref_gates(ff)
            self.assertEqual(gates, 1)
            self.assertEqual(len(samples), 1)
            self.assertTrue(samples[0].endswith("theme.css:1"))

            # Definition-only tree (or pref removed upstream): zero gates.
            (ff / "browser/themes/shared/theme.css").unlink()
            gates2, _ = check_proton_ui.count_pref_gates(ff)
            self.assertEqual(gates2, 0)

            # The gate report is wired into the patcher's build gate and the
            # standalone enforcer, always as information (never failure).
            aw = (ROOT / "scripts/apply_win7_patches.py").read_text(encoding="utf-8")
            self.assertIn("count_pref_gates(args.firefox_dir)", aw)
            cp = (ROOT / "scripts/check_proton_ui.py").read_text(encoding="utf-8")
            self.assertIn("count_pref_gates", cp)
            self.assertIn("--firefox-ref", cp)
            # The policy is enforced, validated and verified by SCRIPT, not
            # documentation: the enforcer self-test proves every branch of
            # the policy works on synthetic trees. CI runs it directly.
            import subprocess
            r = subprocess.run(
                [sys.executable, str(ROOT / "scripts/check_proton_ui.py"), "--self-test"],
                capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("PASS", r.stdout)
            self.assertIn("policy enforcement validated", r.stdout)

    def test_no_patch_introduces_a_macro_the_tu_may_not_receive(self) -> None:
        r"""Regression: the reported build failure must be impossible to reintroduce.

        widget/windows/WinTaskbar.cpp used MOZ_APP_VENDOR, but that macro is a
        per-directory DEFINES entry added only by mozglue/misc, toolkit/xre,
        backgroundtasks and defaultagent - not by widget/windows/moz.build - and
        it is absent from mozilla-config.h.in. The build failed with
        "error: expected ')'".
        """
        import subprocess as sp

        # Drive the real patcher over a minimal tree, then assert the result.
        with tempfile.TemporaryDirectory() as td:
            F = Path(td)
            wt = F / "widget/windows/WinTaskbar.cpp"
            wt.parent.mkdir(parents=True)
            wt.write_text(
                '    regKey.AssignLiteral("Software\\\\Mozilla\\\\");\n'
                '    AppendASCIItoUTF16(appName, regKey);\n'
                '    regKey.AppendLiteral("\\\\TaskBarIDs");\n',
                encoding="utf-8",
            )
            apply_win7_patches.patch_konfox_registry_root(F, dry_run=False)
            body = wt.read_text(encoding="utf-8")

        # 1. the patched file must not reference the macro at all
        self.assertNotIn(
            "MOZ_APP_VENDOR", body,
            "WinTaskbar.cpp must not use MOZ_APP_VENDOR; widget/windows/moz.build "
            "does not define it",
        )
        # 2. it must use the literal vendor, with the app half from GetName()
        self.assertIn(r'regKey.AssignLiteral("Software\\Konfox\\");', body)
        self.assertIn("AppendASCIItoUTF16(appName, regKey)", body)

        # 3. the gate must actually reject a tree that reintroduces it
        with tempfile.TemporaryDirectory() as td2:
            pristine = Path(td2) / "pristine"
            broken = Path(td2) / "broken"
            for root_dir in (pristine, broken):
                d = root_dir / "widget/windows"
                d.mkdir(parents=True)
                d.joinpath("WinTaskbar.cpp").write_text(
                    '    regKey.AssignLiteral("Software\\\\Konfox\\\\");\n',
                    encoding="utf-8",
                )
            (broken / "widget/windows/WinTaskbar.cpp").write_text(
                '    regKey.AssignLiteral("Software\\\\" MOZ_APP_VENDOR "\\\\");\n',
                encoding="utf-8",
            )
            r = sp.run(
                ["python3", str(ROOT / "scripts/check_patch_only_strings.py"),
                 str(pristine), str(broken)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(r.returncode, 0,
                                "the macro gate must reject MOZ_APP_VENDOR")
            self.assertIn("MOZ_APP_VENDOR", r.stdout)

    def test_no_branding_pref_can_disconnect_the_browser(self) -> None:
        r"""Build #38 shipped with the network apparently off after a fresh install.

        The compiled defaults in that build were the upstream ones
        (network.manage-offline-status=true, network.proxy.type=5), so the shipped
        branding file must now set them to safe values explicitly. Absence is not
        safe: absence means the upstream default applies.
        """
        import subprocess as sp

        gate = ROOT / "scripts/check_branding_prefs.py"

        # 1. the fork's own branding file must pass
        r = sp.run(["python3", str(gate), str(ROOT)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout[-800:])
        self.assertIn("no branding pref can disconnect", r.stdout)

        # 2. the prefs that made #38 look offline must be set explicitly
        brand = (ROOT / "branding/konfox/pref/firefox-branding.js").read_text(encoding="utf-8")
        self.assertIn('pref("network.proxy.type", 0);', brand)
        self.assertIn('pref("network.manage-offline-status", false);', brand)
        self.assertIn('pref("network.proxy.enable_wpad_over_dhcp", false);', brand)
        self.assertIn('pref("network.proxy.system_wpad.allowed", false);', brand)

        # 3. the gate must reject a file that omits them (= upstream defaults)
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "branding/konfox/pref"
            d.mkdir(parents=True)
            (d / "firefox-branding.js").write_text(
                'pref("network.http.http3.enable", false);\n', encoding="utf-8")
            r2 = sp.run(["python3", str(gate), td], capture_output=True, text=True)
            self.assertNotEqual(r2.returncode, 0,
                                "absence of the offline prefs must fail the gate")
            self.assertIn("network.manage-offline-status", r2.stdout)

        # 4. and it must reject the dangerous explicit values
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "branding/konfox/pref"
            d.mkdir(parents=True)
            (d / "firefox-branding.js").write_text(
                'pref("network.proxy.type", 5);\n'
                'pref("network.manage-offline-status", true);\n', encoding="utf-8")
            r3 = sp.run(["python3", str(gate), td], capture_output=True, text=True)
            self.assertNotEqual(r3.returncode, 0, "dangerous values must be rejected")

    def test_step38_ui_http3_mobile_promo_and_private_icon(self) -> None:
        r"""Step 38: re-enable HTTP/3, hide the mobile promo, recolour private mode.

        The mobile promo must be hidden rather than deleted: browser-sync.js calls
        PanelMultiView.getViewNode() for it and sets .hidden, so a missing node
        throws. The private-browsing SVG hard-codes its fill and has no
        context-fill, so CSS cannot recolour it.
        """
        import subprocess as sp

        # 1. HTTP/3 enabled in the shipped branding prefs
        brand = (ROOT / "branding/konfox/pref/firefox-branding.js").read_text(encoding="utf-8")
        self.assertIn('pref("network.http.http3.enable", true);', brand)
        self.assertNotIn('pref("network.http.http3.enable", false);', brand)

        files = {
            "browser/base/content/appmenu-viewcache.inc.xhtml": (
                '        <toolbarbutton id="PanelUI-fxa-menu-get-firefox-mobile"\n'
                '                       class="subviewbutton subviewbutton-iconic"\n'
                '                       data-l10n-id="fxa-menu-get-firefox-mobile"\n'
                '                       hidden="true"/>\n'
            ),
            "toolkit/themes/shared/icons/indicator-private-browsing.svg": (
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20">\n'
                '  <circle fill="#8000D7" cx="10" cy="10" r="9.5"/>\n'
                '  <path fill="#FFFFFF" d="M1"/>\n'
                '  <path fill="#8000D7" d="M6.625 8.553c"/>\n'
                '  <path fill="#8000D7" d="M13.375 8.553c"/>\n'
                '</svg>\n'
            ),
            "browser/themes/shared/privatebrowsing/pbm-logo.svg": (
                '<svg xmlns="http://www.w3.org/2000/svg">\n'
                '  <circle cx="24" cy="24" r="24" fill="context-fill #7338e2"/>\n'
                '  <stop offset="1" stop-color="#d7bfff"/>\n'
                '</svg>\n'
            ),
        }
        with tempfile.TemporaryDirectory() as td:
            F = Path(td)
            for rel, body in files.items():
                d = F / rel
                d.parent.mkdir(parents=True, exist_ok=True)
                d.write_text(body, encoding="utf-8")

            # The step-38 edits live in patch_konfox_ux_and_amo_compat.
            apply_win7_patches.patch_konfox_ux_and_amo_compat(F, dry_run=False)

            gate = ROOT / "scripts/check_ui_changes.py"
            r = sp.run(["python3", str(gate), str(F), str(ROOT)],
                       capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout[-900:])

            # the node must survive with the id intact
            appmenu = (F / "browser/base/content/appmenu-viewcache.inc.xhtml").read_text(encoding="utf-8")
            self.assertIn('id="PanelUI-fxa-menu-get-firefox-mobile"', appmenu)
            self.assertIn("display: none", appmenu)

            svg = (F / "toolkit/themes/shared/icons/indicator-private-browsing.svg").read_text(encoding="utf-8")
            self.assertNotIn("#8000D7", svg)
            self.assertEqual(svg.count("#C4362F"), 3)

    def test_private_browsing_exe_icon_is_distinct(self) -> None:
        r"""pbmode.ico must not be a copy of firefox.ico.

        pbmode.ico is compiled into private_browsing.exe (pbproxy.rc
        IDI_APPICON) and is IDI_PBMODE in splash.rc, i.e. resource index 5 of
        konfox.exe, which BrowserContentHandler.sys.mjs uses to draw a private
        window's taskbar icon. It shipped byte-identical to firefox.ico, so a
        private window was indistinguishable from a normal one.

        Deliberately narrow: reads bytes and parses the ICONDIR with `struct`.
        No Pillow, no subprocess, no helper script - CI installs no Python
        packages, and a check that needs one fails there while everything else
        passes.
        """
        import struct

        brand = ROOT / "branding/konfox"
        pairs = [
            ("pbmode.ico", "firefox.ico"),
            ("PrivateBrowsing_70.png", "VisualElements_70.png"),
            ("PrivateBrowsing_150.png", "VisualElements_150.png"),
        ]
        for private, app in pairs:
            pf, af = brand / private, brand / app
            self.assertTrue(pf.is_file(), f"{private} missing")
            self.assertTrue(af.is_file(), f"{app} missing")
            self.assertNotEqual(
                pf.read_bytes(), af.read_bytes(),
                f"{private} is byte-identical to {app}; a private window would "
                "be indistinguishable from a normal one")

        # The .ico must keep the container Mozilla ships: 4 entries, 32bpp,
        # planes=1, contiguous. A naive rebuild writes planes=0 and PNG
        # everywhere, which is a different (malformed) artefact.
        raw = (brand / "pbmode.ico").read_bytes()
        reserved, ico_type, count = struct.unpack_from("<HHH", raw, 0)
        self.assertEqual((reserved, ico_type), (0, 1))
        self.assertEqual(count, 4)

        sizes, prev_end = [], 6 + 16 * count
        for i in range(count):
            (wb, _hb, _c, _r, planes, bits, size,
             off) = struct.unpack_from("<BBBBHHII", raw, 6 + i * 16)
            sizes.append(256 if wb == 0 else wb)
            self.assertEqual(planes, 1)
            self.assertEqual(bits, 32)
            self.assertEqual(off, prev_end, "entries must stay contiguous")
            self.assertGreater(size, 0)
            prev_end = off + size
        self.assertEqual(prev_end, len(raw), "no trailing bytes")
        self.assertEqual(sorted(sizes), [16, 32, 48, 256])


if __name__ == "__main__":
    unittest.main(verbosity=2)
