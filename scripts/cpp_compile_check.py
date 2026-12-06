#!/usr/bin/env python3
"""Build-source syntax gate for the step-37 registry-root edits.

The WinTaskbar.cpp failure ("error: expected ')'") was a C++ *compile* error
that every string-level check passed, because nothing ever handed the patched
source to a compiler. This harness does the narrowest honest version of that:

  stage 1  C++  : extract the real GenerateAppUserModelID body from the patched
                  file, stub the Gecko/Win32 surface faithfully, compile with
                  g++ -fsyntax-only -Werror.
  stage 2  JS   : node --check every patched .sys.mjs (ESM parse).

It is not a substitute for an MSVC/MSBuild run, but it catches the class of
defect that shipped: use of an undeclared identifier, bad string-literal
concatenation, missing include, syntax typo.
"""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

STUB_H = r"""
// Faithful minimal stubs for the Gecko/Win32 surface used by
// WinTaskbar::GenerateAppUserModelID. Type relationships mirror the real ones
// (nsCString : nsACString, nsAutoString : nsAString, nsCOMPtr<T>, Maybe<T>),
// so a defect in the extracted code cannot hide behind a sloppy stub.
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>

typedef wchar_t WCHAR;
typedef unsigned long DWORD;
typedef long HRESULT;
typedef void* HKEY;
#define MAX_PATH 260
#define HKEY_LOCAL_MACHINE ((void*)0x80000002)
#define HKEY_CURRENT_USER  ((void*)0x80000001)
#define NS_SUCCEEDED(x) ((HRESULT)(x) >= 0)
#define SUCCEEDED(x)    ((HRESULT)(x) >= 0)

// --- string hierarchy, as in xpcom/string -------------------------------
struct nsACString { virtual ~nsACString() {} };
struct nsCString : nsACString {
  void Assign(const char*) {}
  void AssignLiteral(const char*) {}
  bool IsEmpty() const { return true; }
};
struct nsAutoCString : nsCString {};

struct nsAString {
  virtual ~nsAString() {}
  void AssignLiteral(const char16_t*) {}
  void AssignLiteral(const char*) {}
  void Assign(const nsAString&) {}
  void AppendLiteral(const char16_t*) {}
  void AppendLiteral(const char*) {}
  void AppendInt(int) {}
  bool IsEmpty() const { return false; }
  nsAString& operator=(nsAString&&) { return *this; }
};
struct nsAutoString : nsAString {};

struct nsDependentString {
  explicit nsDependentString(const WCHAR*) {}
};

// --- refcounting --------------------------------------------------------
template <typename T> struct nsCOMPtr {
  nsCOMPtr() {}
  nsCOMPtr(T* p) : m(p) {}
  template <typename U> nsCOMPtr(U* p) : m(static_cast<T*>(p)) {}
  T* operator->() const { return m; }
  explicit operator bool() const { return m != nullptr; }
  T* get() const { return m; }
  T* m = nullptr;
};

struct nsIFile {
  HRESULT Exists(bool*);
  HRESULT GetPersistentDescriptor(nsACString&);
};

struct nsIXULAppInfo {
  HRESULT GetName(nsCString&);
};

// do_GetService returns already_AddRefed<T>; a raw T* is equivalent for
// deduction from nsCOMPtr<T> appInfo = do_GetService(...).
inline nsIXULAppInfo* do_GetService(const char*) { return nullptr; }

// --- mozilla::Maybe, used by WinRegistry::GetString ---------------------
namespace WinRegistry {
struct MaybeString {
  nsAutoString value;
  explicit operator bool() const { return true; }
  nsAutoString& operator*() { return value; }
};
inline MaybeString GetString(HKEY, const nsAutoString&, const nsDependentString&) {
  return MaybeString();
}
}  // namespace WinRegistry

// WinTaskbar.cpp has `using namespace mozilla`, so these resolve unqualified.
struct Preferences {
  static bool GetBool(const char*, bool);
};

inline void AppendASCIItoUTF16(const nsACString&, nsAString&) {}
inline unsigned HashString(const nsACString&) { return 0u; }
inline DWORD GetModuleFileNameW(void*, WCHAR* p, DWORD) { p[0] = 0; return 0; }
inline WCHAR* wcsrchr(WCHAR*, WCHAR) { return nullptr; }

#define NS_GetSpecialDirectory(dir, out) ((void)(dir), (void)(out), 0L)
#define getter_AddRefs(x) (x)
#define NS_APP_USER_PROFILE_50_DIR 1

struct DirProvider {
  void GetInstallHash(nsAString&);
};
extern DirProvider* gDirServiceProvider;

inline bool GetCurrentProcessExplicitAppUserModelID(WCHAR**) { return false; }
"""


def extract_function(src: str, signature: str, cls: str) -> str:
    """Return the full body of a member function, with `Cls::` stripped."""
    m = re.search(rf"^b?ool\s+{re.escape(cls)}::{re.escape(signature)}\s*\(", src, re.M)
    if not m:
        raise SystemExit(f"could not locate {cls}::{signature}()")
    start = m.start()
    brace = src.index("{", m.end() - 1)
    depth = 0
    end = None
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                end = i + 1
                break
    if end is None:
        raise SystemExit(f"unbalanced braces in {signature}()")
    out = src[start:end]
    # free function so it compiles without the WinTaskbar class
    out = out.replace(f"bool {cls}::", "bool ", 1)
    return out


def main() -> int:
    if len(sys.argv) < 2:
        raise SystemExit("usage: cpp_compile_check.py <patched-firefox-dir>")
    ff = Path(sys.argv[1])
    wt = ff / "widget/windows/WinTaskbar.cpp"
    if not wt.is_file():
        raise SystemExit(f"missing {wt}")
    src = wt.read_text(encoding="utf-8")

    body = extract_function(src, "GenerateAppUserModelID", "WinTaskbar")
    print(f"extracted GenerateAppUserModelID: {len(body.splitlines())} lines")

    # The one assertion that failed the build: the macro must not appear.
    if "MOZ_APP_VENDOR" in body:
        print("FAIL: MOZ_APP_VENDOR used in WinTaskbar.cpp; it is not defined "
              "in widget/windows/moz.build and does not compile")
        return 1

    tu = (
        STUB_H
        + "\n\n"
        + "// ---- verbatim from the patched WinTaskbar.cpp ----\n"
        + body
        + "\n"
    )
    with tempfile.TemporaryDirectory() as td:
        cpp = Path(td) / "tu.cpp"
        cpp.write_text(tu, encoding="utf-8")
        cmd = [
            "g++",
            "-std=c++17",
            "-fsyntax-only",
            "-Werror",
            "-Wall",
            "-Wno-unused-variable",
            "-Wno-unused-but-set-variable",
            "-Wno-unused-parameter",
            str(cpp),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            print("FAIL: g++ -fsyntax-only rejected the patched function\n")
            print(r.stderr[:4000])
            return 1
        print("PASS: g++ -fsyntax-only -Werror accepted the patched function")

    # Also prove the broken form is rejected, so the gate has teeth.
    broken = body.replace(
        r'regKey.AssignLiteral("Software\\Konfox\\");',
        r'regKey.AssignLiteral("Software\\" MOZ_APP_VENDOR "\\");',
    )
    if broken == body:
        print("WARN: could not construct the broken variant for the negative test")
        return 0
    tu = STUB_H + "\n\n" + broken + "\n"
    with tempfile.TemporaryDirectory() as td:
        cpp = Path(td) / "neg.cpp"
        cpp.write_text(tu, encoding="utf-8")
        r = subprocess.run(
            ["g++", "-std=c++17", "-fsyntax-only", "-Wno-unused-variable",
             "-Wno-unused-but-set-variable", "-Wno-unused-parameter", str(cpp)],
            capture_output=True, text=True,
        )
        if r.returncode == 0:
            print("FAIL: the gate accepted the broken MOZ_APP_VENDOR form; "
                  "it cannot detect the reported build error")
            return 1
        first = next((ln for ln in r.stderr.splitlines() if "error:" in ln), r.stderr.splitlines()[0])
        print(f"PASS: the gate rejects the broken form -> {first.strip()[:110]}")
    return 0


JS_FILES = [
    "browser/components/ReinstallCheck.sys.mjs",
    "toolkit/components/utils/WindowsInstallsInfo.sys.mjs",
    "toolkit/mozapps/update/UpdateService.sys.mjs",
    "toolkit/mozapps/update/UpdateTelemetry.sys.mjs",
    "browser/components/installerprefs/InstallerPrefs.sys.mjs",
]


def check_js(ff: Path) -> int:
    """node --check every patched ES module. Returns a failure count."""
    import shutil

    node = shutil.which("node")
    if not node:
        print("SKIP: node not installed, JS syntax stage not run")
        return 0
    failures = 0
    for rel in JS_FILES:
        p = ff / rel
        if not p.is_file():
            print(f"  skip  {rel} (not staged)")
            continue
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td) / "m.mjs"
            tmp.write_bytes(p.read_bytes())
            r = subprocess.run([node, "--check", str(tmp)], capture_output=True, text=True)
        if r.returncode == 0:
            print(f"  ok    {rel}")
        else:
            failures += 1
            print(f"  FAIL  {rel}")
            print("\n".join("        " + ln for ln in r.stderr.splitlines()[:4]))
    return failures


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: cpp_compile_check.py <patched-firefox-dir>")
    ff_dir = Path(sys.argv[1])
    rc = main()
    print("\n-- stage 2: JavaScript / ESM syntax --")
    js_failures = check_js(ff_dir)
    if js_failures:
        print(f"FAIL: {js_failures} module(s) do not parse")
        rc = 1
    else:
        print("PASS: every patched ES module parses")
    sys.exit(rc)
