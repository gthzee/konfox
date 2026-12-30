# Könfox Nightly

**Könfox Nightly** is an independent, experimental **Windows 7 SP1 x64** build toolchain, patchset, and branding overlay based on **Mozilla Firefox Nightly** source code.

It cross-compiles modern Firefox Nightly on a **Linux x86_64** host into a standalone Windows 7 SP1 x64 portable archive (`.zip`) and Windows installer (`.installer.exe`), keeping the Windows content sandbox enabled and verifying every built PE binary for Windows 7 compatibility before deployment.

Prebuilt binaries are published on [GitHub Releases](https://github.com/gthzee/konfox/releases).

---

## What This Repository Contains

This repository does not redistribute full Firefox or Rust source trees. Instead, it provides a reproducible, self-contained build pipeline that fetches upstream source code and applies targeted Windows 7 SP1 x64 compatibility patches, privacy/UI cleanups, and Könfox branding at build time:

| Path | Description |
| :--- | :--- |
| `build.sh` | End-to-end, stage-resumable Linux-to-Windows cross-compilation orchestrator. |
| `scripts/patch_rust_win7.py` | Version-agnostic Rust source patcher that builds a Windows 7–safe `x86_64-pc-windows-msvc` standard library without breaking the Linux host toolchain. |
| `scripts/install_msvc1444_win7.py` | Installs the Windows 7–compatible MSVC v14.44 CRT/SDK overlay into Mozilla's bootstrapped sysroot. |
| `scripts/apply_win7_patches.py` | Surgical Python patcher for Windows 7 SP1 x64 runtime compatibility (PE subsystem `6.01`, dynamic loading of Win8+/Win10+ APIs, Win7 futex/mutex/PRNG/JIT/sandbox/Direct3D fallbacks, Win7 titlebar captions, isolated `AppData\Konfox` profile storage, telemetry & AI feature removal, and UI/About cleanups). |
| `scripts/apply_branding.py` | Generates `browser/branding/konfox/`, installs Könfox icons into NSIS (`setup.ico`) and the 7-Zip SFX installer stub (`RT_ICON` + `RT_VERSION`), and replaces Mozilla mascot artwork with Könfox branding. |
| `scripts/verify_win7_pe.py` | Automated PE32+ static import & manifest auditor that scans every built `.exe` and `.dll` on Linux to catch unsupported Windows 8+/10+ API imports before testing on Windows 7. |
| `branding/konfox/` | Könfox icons (`.ico`, `.png`, `.svg`), installer bitmaps (`.bmp`), locales (`brand.ftl`, `brand.properties`), and default preferences (`firefox-branding.js`). |
| `mozconfigs/` | Build configurations for fast iteration (`konfox-fast-win64.mozconfig`) and LTO-optimized builds (`konfox-nightly-win64.mozconfig`). |
| `patches/` | Optional ordered `git` patch queue (`patches/series`) for extra manual overrides. |
| `tests/test_konfox_toolchain.py` | Automated unit test suite covering the Rust patcher, Win7 patcher, branding pipeline, PE icon/version patching, and PE32+ import auditor. |

---

## Highlights

- **Strict Windows 7 SP1 x64 Target:** Built specifically for 64-bit Windows 7 SP1 (`subsystem 6.01`) with the Chromium/Gecko content sandbox kept enabled.
- **Automated Static PE Verification:** Every compiled `.exe` and `.dll` is audited automatically after packaging (`scripts/verify_win7_pe.py`) to detect Windows 8+/10+ imports (such as `combase.dll`, `api-ms-win-core-synch-l1-2-0.dll`, `WaitOnAddress`, `ProcessPrng`, etc.) before touching a Windows 7 machine.
- **Isolated Profile & Clean Defaults:** Uses its own `Könfox` profile directory, disables Mozilla telemetry/auto-updates (so upstream updates never overwrite a Windows 7 build), disables HTTP/3 (unsupported on Windows 7), and removes bundled AI/ML features and sponsored content.
- **Native Könfox Branding:** Dedicated `browser/branding/konfox` assets across the browser, installer, uninstaller, `private_browsing.exe`, and executable metadata.

---

## Building Locally (Linux x86_64 / WSL2)

### System Requirements

- **OS:** Linux x86_64 (Ubuntu 22.04/24.04, Debian 12+, Arch, Fedora, or WSL2)
- **RAM:** 16 GB minimum (32 GB recommended; add 16–24 GB swap on 16 GB systems, or 32+ GB RAM for `--profile release` cross-LTO builds)
- **Disk Space:** ~80 GB free (Firefox checkout, Rust checkout, `~/.mozbuild` SDK/toolchain, and object directory)

### Install Host Dependencies (Debian / Ubuntu)

```bash
sudo apt update && sudo apt install -y \
  git python3 python3-pip curl msitools cmake ninja-build \
  nsis p7zip-full zip xz-utils zstd build-essential pkg-config \
  librsvg2-bin imagemagick \
  libc6-i386 lib32gcc-s1 lib32stdc++6 lib32atomic1 lib32z1
```

> The 32-bit compatibility libraries (`libc6-i386`, `lib32*`) are required by Mozilla's bootstrapped Wine environment used to run `midl.exe` during cross-compilation.

### Run the Built-In Self-Tests

Verify all patchers, branding tools, and the PE32+ auditor before starting a build:

```bash
python3 tests/test_konfox_toolchain.py
```

### Full Local Build

1. **Fast-iteration build** (recommended for development and testing):
   ```bash
   chmod +x build.sh
   ./build.sh --profile fast all
   ```

2. **Optimized release build** (enables cross-language LTO; reuses the already-built Win7 Rust toolchain with `--skip-rust`):
   ```bash
   ./build.sh --profile release --skip-rust all
   ```

Built deliverables are written to `out/`:
- `out/konfox-*.en-US.win64.installer.exe` — Windows 7 SP1 x64 installer
- `out/konfox-*.en-US.win64.zip` — Portable archive

### Resumable Build Stages & Options

You can run individual stages when iterating on patches or upstream Nightly updates:

```bash
./build.sh check       # Verify Linux host tools, 32-bit loader, RAM, and disk space
./build.sh fetch       # Shallow-clone mozilla-firefox/firefox (main by default)
./build.sh bootstrap   # Fetch clang-cl, lld-link, and Windows SDK / MSVC sysroot
./build.sh rust        # Build Linux-hosted rustc + Win7-safe x86_64-pc-windows-msvc std
./build.sh patch       # Apply Könfox Nightly branding + Windows 7 SP1 x64 patches
./build.sh build       # Cross-compile Könfox Nightly
./build.sh package     # Package .zip and Windows .installer.exe into out/
./build.sh verify      # Run PE32+ Windows 7 import audit on every .exe and .dll
```

Common flags:
- `--profile fast|release` — Select fast build (default) or cross-LTO release build.
- `--skip-rust` — Reuse the existing patched Rust toolchain in `--rust-dist`.
- `--low-disk` — Prune downloaded toolchain archives to reduce disk usage.
- `--firefox-ref REF` — Build a specific branch, tag, or commit of `mozilla-firefox/firefox` (default: `main`).
- `--rust-version X.Y.Z` — Override the auto-detected Rust version.
- `--work-dir DIR` — Custom working directory for checkouts and build output (default: `./work`).

---

## Installing & Testing on Windows 7 SP1 x64

1. Ensure **Windows 7 SP1 (64-bit)** is updated with the standard SHA-2 / Universal CRT updates (KB2999226 / KB4474419).
2. Run **`konfox-*.en-US.win64.installer.exe`** (or extract **`konfox-*.en-US.win64.zip`** for portable use).
3. Open `about:support` to verify:
   - **Name:** `Könfox Nightly`
   - **Sandbox Content Process Level:** Enabled (`> 0`)
4. If a future upstream Nightly introduces a new Windows 8+/10+ API call, `./build.sh verify` (`scripts/verify_win7_pe.py`) reports the exact binary, DLL, and symbol name on Linux so it can be patched cleanly before deploying to Windows 7.

---

## Proton-Only UI Policy (Nova UI refused)

Könfox follows the same mission as its Windows 7 patches: **from "unsupported" back to "supported."** Mozilla's *Nova* redesign (Firefox 157+) replaced the classic, lighter **Proton** UI and was made mandatory (pref locked) in Firefox 162 — and Mozilla plans to delete the classic UI code entirely. Nova's gradients, rounded/layered compositing and heavier repaint behavior cost GPU/CPU that middle- and low-end machines do not have.

Könfox builds therefore **never ship Nova UI**, enforced at three levels — and the build always *succeeds* (it never fails because of Nova):

1. **Pref hardening (step 40 + self-healing enforcement).** `browser.nova.enabled` is normalized to `false, locked` no matter what value/flags upstream gives it, and the Nova Themes picker is disabled. `locked` keeps Nimbus rollouts and `about:config` from re-enabling Nova.
2. **Self-healing enforcement (`scripts/check_proton_ui.py`).** After patching (and again in `build.sh`'s patch stage), *every* `browser.nova*` pref that defaults to `true` — including brand-new future Nova feature prefs — is force-disabled in the tree; if upstream deletes the pref definition, it is re-added disabled & locked. Anything unenforceable is a loud **warning**, never a build failure.
3. **Pref-gate tripwire.** The build reports how many live upstream code paths still *read* `browser.nova.enabled`. If that count reaches zero (Mozilla stripped the classic-UI pref gates), the warning says exactly what to do: pin an older `--firefox-ref` to keep the classic Proton UI fully supported.

The same philosophy as the Win7 patcher: upstream deprecates it, Könfox patches it back to supported.

---

## Credits & Acknowledgments

- **[Mozilla](https://www.mozilla.org/) & Firefox Contributors** — For developing and maintaining Firefox Nightly, Gecko, and SpiderMonkey under the [Mozilla Public License 2.0 (MPL-2.0)](https://www.mozilla.org/en-US/MPL/2.0/).
- **[Rust](https://www.rust-lang.org/) & Windows 7 Target Contributors** — For maintaining the upstream `target_vendor = "win7"` standard library compatibility code (which `scripts/patch_rust_win7.py` builds upon) and the `getrandom` crate's Windows 7 backend.
- **[e3kskoy7wqk/Firefox-for-windows-7](https://github.com/e3kskoy7wqk/Firefox-for-windows-7)** — For pioneering work and public documentation on patching Rust's `win7` stdlib guards and identifying Windows 8+/10+ API regressions in modern Firefox; our independent Python patchers (`scripts/patch_rust_win7.py` and `scripts/apply_win7_patches.py`) were inspired in part by those techniques.
- **[Eclipse-Community/r3dfox](https://github.com/Eclipse-Community/r3dfox)** — For public Windows 7 Gecko compatibility research and runtime findings (including Windows 7 timer/synchronization notes referenced in `scripts/apply_win7_patches.py`).
- **Open-Source Toolchain Projects** — [LLVM / Clang / LLD](https://llvm.org/), [NSIS](https://nsis.sourceforge.io/), [7-Zip](https://www.7-zip.org/), [Wine](https://www.winehq.org/), and [Python](https://www.python.org/).

---

## Disclaimer & License

**Könfox Project** is an independent, experimental project and is **not** affiliated with, endorsed by, or sponsored by the Mozilla Foundation or Mozilla Corporation. Mozilla and Firefox are trademarks of the Mozilla Foundation.

The build scripts, patches, and configuration files in this repository are provided under the **Mozilla Public License 2.0 (MPL-2.0)** to remain compatible with upstream Firefox source code.
