#!/usr/bin/env python3
"""Select the newest Rust toolchain Firefox policy says is already released."""

from __future__ import annotations

import argparse
import re
import sys
from datetime import date
from pathlib import Path


DEFAULT_RUST_VERSION = "1.100.0"
MONTHS = {
    "January": 1,
    "February": 2,
    "March": 3,
    "April": 4,
    "May": 5,
    "June": 6,
    "July": 7,
    "August": 8,
    "September": 9,
    "October": 10,
    "November": 11,
    "December": 12,
}


def parse_policy_release_date(value: str) -> date | None:
    match = re.fullmatch(r"(\d{4}) ([A-Za-z]+) (\d{1,2})", value.strip())
    if not match:
        return None
    year, month_name, day = match.groups()
    month = MONTHS.get(month_name)
    if month is None:
        return None
    try:
        return date(int(year), month, int(day))
    except ValueError:
        return None


def detect_rust_version(text: str, as_of: date | None = None) -> str:
    if as_of is None:
        as_of = date.today()

    candidates: list[tuple[date, str]] = []
    for line in text.splitlines():
        if not line.lstrip().startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) < 4:
            continue

        firefox_cell = cells[0]
        if not re.match(r"Firefox\s+\d+$", firefox_cell):
            continue

        rust_match = re.search(r"\bRust\s+([0-9]+\.[0-9]+\.[0-9]+)\b", cells[1])
        if not rust_match:
            continue

        release_date = parse_policy_release_date(cells[3])
        if release_date is not None and release_date <= as_of:
            candidates.append((release_date, rust_match.group(1)))

    if not candidates:
        return DEFAULT_RUST_VERSION
    return max(candidates, key=lambda candidate: candidate[0])[1]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("policy", nargs="?", type=Path)
    parser.add_argument("--as-of")
    args = parser.parse_args()

    as_of = date.fromisoformat(args.as_of) if args.as_of else date.today()
    text = args.policy.read_text(encoding="utf-8") if args.policy else sys.stdin.read()
    print(detect_rust_version(text, as_of))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
