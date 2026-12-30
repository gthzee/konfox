#!/usr/bin/env python3
r"""Refuse Nova UI: enforce a Proton-only Firefox tree (self-healing).

Könfox ships ONLY the classic Proton UI (middle/low-end machines: Nova's
gradient / rounded / layered compositing costs GPU and CPU that low-end
hardware does not have). The build must always SUCCEED without Nova UI, so
this tool never fails the build: it *enforces* the Proton-only pref surface
in place, then re-audits and reports.

Enforcement (applied to browser/ + toolkit/ *.js pref files):

  E1  every pref("browser.nova.enabled", ...) statement is normalized to
      pref("browser.nova.enabled", false, locked);
      (false + locked: Nimbus rollouts and about:config cannot re-enable
      Nova; already-canonical statements are left untouched)
  E2  any other pref("browser.nova*", ...) statement that defaults to true
      is flipped to false - future Nova feature prefs are force-disabled
      the moment they appear upstream
  E3  if browser/app/profile/firefox.js no longer defines
      browser.nova.enabled at all (upstream removed the pref together with
      the classic UI code), the definition is re-added as false + locked
      (harmless if upstream no longer reads it) and a warning is printed:
      pin an older --firefox-ref to keep receiving the classic UI.

After enforcement the tree is re-audited; anything unenforceable is
reported as a WARNING. The build continues and never fails because of Nova.

Usage:
    python3 scripts/check_proton_ui.py <firefox-dir>   enforce + audit a tree
    python3 scripts/check_proton_ui.py --self-test     validate the policy
                                                       enforcement itself

Exit codes: 0 = Proton-only enforced (or warned) / self-test passed;
            1 = self-test failed; 2 = usage/missing path.
"""
import re
import sys
from pathlib import Path

NOVA_PREF_RE = re.compile(r'pref\("browser\.nova')
ENABLED_FORCED = 'pref("browser.nova.enabled", false, locked);'
ENABLED_STMT_RE = re.compile(
    r'pref\("browser\.nova\.enabled",\s*(?:true|false)[^;]*\);')
PICKER_FORCED = 'pref("browser.aboutaddons.novaThemesPickerEnabled", false);'
PICKER_STMT_RE = re.compile(
    r'pref\("browser\.aboutaddons\.novaThemesPickerEnabled",'
    r"\s*(?:true|false)[^;]*\);")
OTHER_TRUE_RE = re.compile(
    r'(pref\("browser\.nova(?!\.enabled)[^"]*",\s*)true\b')
PROTON_MARKER = "[Könfox] Proton UI forced"

FX_REL = "browser/app/profile/firefox.js"

# Upstream code files that *read* browser.nova.enabled (CSS -moz-pref gates,
# JS getBoolPref calls, ...). The pref definition itself is not a gate. When
# this count reaches 0 upstream has stripped the classic-UI pref gates and
# the enforced pref is inert - the tripwire that says "pin an older
# firefox_ref to keep Proton supported" (the build still never fails).
GATE_CODE_EXTS = {".css", ".js", ".mjs", ".xhtml", ".xul", ".html"}


def count_pref_gates(firefox_dir: Path) -> tuple[int, list[str]]:
    """Count non-definition, non-comment code usages of browser.nova.enabled
    across browser/ + toolkit/. Returns (count, sample relative paths)."""
    gates = 0
    samples: list[str] = []
    for root in ("browser", "toolkit"):
        base = firefox_dir / root
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if p.suffix not in GATE_CODE_EXTS:
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = p.relative_to(firefox_dir).as_posix()
            for lineno, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if (stripped.startswith(("//", "/*", "*"))
                        or "browser.nova.enabled" not in line):
                    continue
                # The pref *definition* statement is not a gate. (Note:
                # NOVA_PREF_RE alone would also match -moz-pref( gates.)
                if re.match(r'\s*pref\(', line):
                    continue
                gates += 1
                if len(samples) < 5:
                    samples.append(f"{rel}:{lineno}")
    return gates, samples


def _nova_pref_files(firefox_dir: Path) -> dict[str, str]:
    """rel path -> text for every browser/ + toolkit/ .js file that mentions
    a browser.nova* pref."""
    files: dict[str, str] = {}
    for root in ("browser", "toolkit"):
        base = firefox_dir / root
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*.js")):
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if NOVA_PREF_RE.search(text):
                files[p.relative_to(firefox_dir).as_posix()] = text
    return files


def audit_tree(firefox_dir: Path) -> list[str]:
    """Return a list of problems; empty means the tree is Proton-only."""
    problems: list[str] = []
    files = _nova_pref_files(firefox_dir)

    fx = firefox_dir / FX_REL
    if not fx.is_file():
        problems.append(
            f"{FX_REL} missing - cannot enforce Proton UI. If Mozilla removed "
            "the Nova pref and the classic UI code, pin an older firefox_ref.")
    elif not any(rel == FX_REL for rel in files):
        problems.append(
            f"{FX_REL}: no browser.nova enabled pref definition found - "
            "cannot enforce Proton UI (pin an older firefox_ref).")

    for rel, text in files.items():
        for lineno, line in enumerate(text.splitlines(), 1):
            if not NOVA_PREF_RE.search(line):
                continue
            if '"browser.nova.enabled"' in line:
                if "false" not in line or "locked" not in line:
                    problems.append(
                        f"{rel}:{lineno}: browser.nova.enabled must be "
                        f'"{ENABLED_FORCED}" (found: {line.strip()})')
            elif '"browser.aboutaddons.novaThemesPickerEnabled"' in line:
                if re.search(r",\s*true\b", line):
                    problems.append(
                        f"{rel}:{lineno}: Nova Themes picker pref must "
                        f"default to false (found: {line.strip()})")
            elif re.search(r",\s*true\b", line):
                problems.append(
                    f"{rel}:{lineno}: Nova pref defaults to true - a Nova "
                    "code path could appear. Proton-only builds refuse "
                    f"this: {line.strip()}")

    return problems


def enforce_tree(firefox_dir: Path) -> tuple[list[str], list[str]]:
    """
    Force the Proton-only pref surface in place. Returns (fixed, problems):
    `fixed` describes every rewrite performed (empty on an enforced tree),
    `problems` lists anything that could not be enforced automatically.
    The caller must treat problems as warnings - never as build failures.
    """
    fixed: list[str] = []
    files = _nova_pref_files(firefox_dir)

    for rel, text in sorted(files.items()):
        patched = text

        # E1: normalize every browser.nova.enabled statement (skip ones that
        # are already canonical so repeated runs change nothing).
        def _repl_enabled(m: re.Match) -> str:
            stmt = m.group(0)
            if stmt == ENABLED_FORCED:
                return stmt
            if PROTON_MARKER in text:
                return ENABLED_FORCED
            return (
                "// " + PROTON_MARKER + ": Nova disabled & locked off - the\n"
                "// classic Proton layers are selected by this pref; locked\n"
                "// so Nimbus/about:config cannot re-enable Nova.\n"
                + ENABLED_FORCED
            )

        new_text = ENABLED_STMT_RE.sub(_repl_enabled, patched)
        if new_text != patched:
            enabled_before = len(ENABLED_STMT_RE.findall(patched))
            fixed.append(
                f"{rel}: normalized {enabled_before} browser.nova.enabled "
                "statement(s) to false, locked")
            patched = new_text

        # E1b: normalize the Nova-only about:addons themes picker statement.
        def _repl_picker(m: re.Match) -> str:
            stmt = m.group(0)
            if stmt == PICKER_FORCED:
                return stmt
            if PROTON_MARKER in text:
                return PICKER_FORCED
            return (
                "// [Könfox] Nova Themes picker disabled (Proton UI forced).\n"
                + PICKER_FORCED
            )

        new_text = PICKER_STMT_RE.sub(_repl_picker, patched)
        if new_text != patched:
            fixed.append(
                f"{rel}: normalized novaThemesPickerEnabled statement(s) "
                "to false")
            patched = new_text

        # E2: flip any other browser.nova* pref that defaults to true.
        flipped_names = re.findall(
            r'pref\("browser\.nova(?!\.enabled)([^"]*)"', patched)
        new_text, n = OTHER_TRUE_RE.subn(r"\1false", patched)
        if n:
            names = ", ".join("browser.nova" + name for name in flipped_names[:6])
            fixed.append(
                f"{rel}: force-disabled {n} other browser.nova* pref(s) "
                f"that defaulted to true ({names})")
            patched = new_text

        if patched != text:
            (firefox_dir / rel).write_text(patched, encoding="utf-8")

    # E3: the definition vanished upstream - re-add it (harmless if dead).
    fx = firefox_dir / FX_REL
    if fx.is_file():
        fx_text = fx.read_text(encoding="utf-8", errors="replace")
        if not ENABLED_STMT_RE.search(fx_text):
            block = (
                "\n\n// " + PROTON_MARKER + ": upstream no longer defines\n"
                "// browser.nova.enabled; re-added disabled & locked so the\n"
                "// classic Proton layers stay selected for as long as they\n"
                "// ship. If the UI looks like Nova, pin an older --firefox-ref.\n"
                + ENABLED_FORCED + "\n"
            )
            fx.write_text(fx_text.rstrip("\n") + block, encoding="utf-8")
            fixed.append(
                f"{FX_REL}: re-added missing browser.nova.enabled definition "
                "as false, locked (upstream removed it)")

    return fixed, audit_tree(firefox_dir)


def self_test() -> int:
    """
    Verify the Proton-only policy enforcement itself on synthetic mini-trees.
    The policy lives in scripts, not documentation: this proves - without any
    repo file other than this script - that every branch of the enforcer
    works (variant normalization, future-pref flipping, deleted-definition
    recovery, idempotency, gate counting).
    """
    import tempfile

    failures: list[str] = []

    def make_tree(base: Path, fx: str, css: str = "") -> Path:
        d = base / "t"
        (d / "browser/app/profile").mkdir(parents=True, exist_ok=True)
        (d / "browser/themes/shared").mkdir(parents=True, exist_ok=True)
        (d / "browser/app/profile/firefox.js").write_text(fx, encoding="utf-8")
        if css:
            (d / "browser/themes/shared/gate.css").write_text(css, encoding="utf-8")
        return d

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)

        # 1. Any variant form is normalized; the audit is clean afterwards.
        t = make_tree(
            root / "c1",
            "// Global Nova redesign enabled pref\n"
            'pref("browser.nova.enabled", true);\n'
            'pref("browser.aboutaddons.novaThemesPickerEnabled", true, sticky);\n')
        fixed, problems = enforce_tree(t)
        out = (t / "browser/app/profile/firefox.js").read_text(encoding="utf-8")
        if problems:
            failures.append("case1: audit not clean after variant normalization")
        if 'pref("browser.nova.enabled", false, locked);' not in out:
            failures.append("case1: browser.nova.enabled not normalized")
        if 'pref("browser.aboutaddons.novaThemesPickerEnabled", false);' not in out:
            failures.append("case1: themes picker not disabled")

        # 2. A future Nova pref defaulting to true is force-disabled.
        t = make_tree(
            root / "c2",
            'pref("browser.nova.enabled", false, locked);\n'
            'pref("browser.nova.someFutureFeature", true, locked);\n')
        fixed, problems = enforce_tree(t)
        out = (t / "browser/app/profile/firefox.js").read_text(encoding="utf-8")
        if problems or 'pref("browser.nova.someFutureFeature", false, locked);' not in out:
            failures.append("case2: future Nova pref not force-disabled")

        # 3. A deleted definition is re-added disabled & locked.
        t = make_tree(root / "c3", 'pref("browser.unrelated", true);\n')
        fixed, problems = enforce_tree(t)
        out = (t / "browser/app/profile/firefox.js").read_text(encoding="utf-8")
        if problems or ENABLED_FORCED not in out:
            failures.append("case3: deleted definition not re-added enforced")

        # 4. Enforcement is idempotent on an enforced tree.
        fixed2, problems2 = enforce_tree(t)
        if fixed2 or problems2:
            failures.append("case4: enforcement is not idempotent")

        # 5. Gate counting: live gates count; definitions & comments do not.
        t = make_tree(
            root / "c5",
            "// Global Nova redesign enabled pref\n"
            'pref("browser.nova.enabled", false, locked);\n'
            "// comment mentioning browser.nova.enabled must not count\n",
            '@media (-moz-pref("browser.nova.enabled")) { #x { y: z; } }\n'
            '/* comment -moz-pref("browser.nova.enabled") must not count */\n')
        gates, samples = count_pref_gates(t)
        if gates != 1:
            failures.append(f"case5: gate count {gates} != 1")

    if failures:
        print("FAIL - Proton UI policy self-test:")
        for f in failures:
            print("  x " + f)
        return 1
    print("PASS - Proton-only UI policy enforcement validated (5 cases).")
    return 0


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        return self_test()
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    firefox_dir = Path(sys.argv[1])
    if not firefox_dir.is_dir():
        print(f"FAIL: no such directory: {firefox_dir}")
        return 2

    fixed, problems = enforce_tree(firefox_dir)
    for item in fixed:
        print("[konfox-proton] enforced: " + item)
    if problems:
        print("\nWARNING - Nova UI could not be fully rejected by prefs; "
              "the build CONTINUES (never fails on Nova):")
        for p in problems:
            print("  x " + p)
        return 0

    gates, gate_samples = count_pref_gates(firefox_dir)
    if gates:
        print(
            f"PASS - Proton-only UI enforced; every browser.nova* pref is "
            f"disabled/locked and {gates} live upstream pref gate(s) "
            f"(e.g. {gate_samples[0]}) now select the classic Proton UI. "
            "Build continues."
        )
    else:
        print(
            "WARNING - Proton-only prefs are enforced, but no upstream code "
            "reads browser.nova.enabled anymore: Mozilla has stripped the "
            "classic-UI pref gates, so the enforced pref is inert and the UI "
            "may no longer honor it. The build CONTINUES; pin an older "
            "--firefox-ref to keep the classic Proton UI fully supported."
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
