#!/usr/bin/env python3
"""
Validate moz.build list ordering exactly as Mozilla's build system does.

Replicates python/mozbuild/mozbuild/util.py::StrictOrderingOnAppendList.ensure_sorted:

    srtd = sorted(l, key=lambda x: _first_element(x).lower())
    if srtd != l: raise UnsortedError(srtd, l)

and the fact that __iadd__ / extend / __init__ validate the INCOMING sequence,
i.e. every `VAR += [...]` block must be internally sorted (the accumulated
list across blocks need not be globally sorted).

Sorted-required variables (from frontend/context.py):
  SOURCES            -> StrictOrderingOnAppendListWithFlagsFactory  (sorted)
  UNIFIED_SOURCES    -> StrictOrderingOnAppendList                  (sorted)
  SOURCE_HEADERS     -> StrictOrderingOnAppendList                  (sorted)
  LOCAL_INCLUDES     -> StrictOrderingOnAppendList                  (sorted)
  EXPORTS[.sub]      -> HierarchicalStringList._strings             (sorted)
  GENERATED_SOURCES / HOST_SOURCES etc.                             (sorted)
NOT sorted-required:
  DIRS               -> ContextDerivedTypedList(SourcePath), base List
  OS_LIBS, USE_LIBS, DEFINES, CFLAGS ...

Usage: check_mozbuild_order.py <file.moz.build> [...]
Exit 0 = all sorted; exit 1 = at least one UnsortedError.
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

SORTED_VARS = {
    "SOURCES",
    "UNIFIED_SOURCES",
    "HOST_SOURCES",
    "GENERATED_SOURCES",
    "GENERATED_UNIFIED_SOURCES",
    "SOURCE_HEADERS",
    "LOCAL_INCLUDES",
    "EXPORTS",
    "HOST_LIBRARY_NAME",  # harmless if absent
}
# Variables explicitly NOT ordering-checked; listed for documentation.
UNSORTED_OK = {"DIRS", "OS_LIBS", "USE_LIBS", "CFLAGS", "CXXFLAGS", "LDFLAGS"}


def target_name(node: ast.AST) -> str | None:
    """Resolve `SOURCES` or `EXPORTS.ffvpx` to its root variable name."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return target_name(node.value)
    if isinstance(node, ast.Subscript):
        return target_name(node.value)
    return None


def literal_strings(node: ast.AST) -> list[str] | None:
    """Extract a plain list/tuple of string constants, else None."""
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    out: list[str] = []
    for el in node.elts:
        if isinstance(el, ast.Constant) and isinstance(el.value, str):
            out.append(el.value)
        elif isinstance(el, (ast.Tuple, ast.List)) and el.elts:
            first = el.elts[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                out.append(first.value)
            else:
                return None
        else:
            return None  # dynamic entry (comprehension, variable) -> skip
    return out


def ensure_sorted(items: list[str]) -> tuple[bool, int, str, str]:
    """Mozilla's exact check. Returns (ok, index, expected, got)."""
    srtd = sorted(items, key=lambda x: x.lower())
    if srtd == items:
        return True, -1, "", ""
    for i, orig in enumerate(items):
        if orig != srtd[i]:
            return False, i, srtd[i], orig
    return False, 0, "", ""


def check_file(path: Path) -> list[str]:
    src = path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        return [f"{path}: SYNTAX ERROR line {e.lineno}: {e.msg}"]

    problems: list[str] = []
    checked = 0

    class V(ast.NodeVisitor):
        nonlocal checked

        def _check(self, target: ast.AST, value: ast.AST, lineno: int, op: str):
            nonlocal checked
            name = target_name(target)
            if name not in SORTED_VARS:
                return
            items = literal_strings(value)
            if items is None or len(items) < 2:
                return
            checked += 1
            ok, i, expected, got = ensure_sorted(items)
            if not ok:
                problems.append(
                    f"{path}:{lineno}: UnsortedError in {name} {op} [...]\n"
                    f'    An attempt was made to add an unsorted sequence to a list. '
                    f"The incoming list is unsorted starting at element {i}. "
                    f'We expected "{expected}" but got "{got}"'
                )

        def visit_AugAssign(self, node: ast.AugAssign):
            if isinstance(node.op, ast.Add):
                self._check(node.target, node.value, node.lineno, "+=")
            self.generic_visit(node)

        def visit_Assign(self, node: ast.Assign):
            for t in node.targets:
                self._check(t, node.value, node.lineno, "=")
            self.generic_visit(node)

    V().visit(tree)
    if not problems:
        print(f"OK  {path}  ({checked} ordering-checked list blocks)")
    return problems


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    all_problems: list[str] = []
    for arg in sys.argv[1:]:
        p = Path(arg)
        if p.is_dir():
            for f in sorted(p.rglob("moz.build")):
                all_problems.extend(check_file(f))
        else:
            all_problems.extend(check_file(p))
    if all_problems:
        print("\n".join(all_problems))
        print(f"\nFAIL: {len(all_problems)} unsorted list block(s)")
        return 1
    print("\nPASS: every ordering-checked moz.build list is sorted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
