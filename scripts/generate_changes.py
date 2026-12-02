#!/usr/bin/env python3
"""
generate_changes.py — Automatically generate release `changes.txt` containing
ONLY upstream mozilla-firefox/firefox changes relevant to Könfox (Windows 7
SP1 x64 desktop browser).

Zero third-party dependencies (Python stdlib only). Never fails a build if
offline or rate-limited; gracefully falls back to local git metadata.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import urllib.request
from pathlib import Path

UPSTREAM_REPO = "mozilla-firefox/firefox"

# Commits matching ANY of these patterns are unrelated to Könfox (Windows 7 x64
# desktop browser with AI/Telemetry/Pocket/Sponsors/Win11-only features removed)
# and are filtered out of `changes.txt`.
EXCLUDE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Non-Windows / mobile / non-x64 platforms
    re.compile(
        r"\b(macos|mac\s+os|os\s*x|cocoa|appkit|core\s*graphics|core\s*text|nswindow|metal\b|"
        r"ios\b|ipad|iphone|"
        r"android|fenix|fennec|focus\b|geckoview|mobile/|a-c\b|ac:|"
        r"linux|gtk\d?|wayland|x11|xwayland|pipewire|pulseaudio|alsa|dbus|flatpak|snapcraft|"
        r"freetype2?|fontconfig|"
        r"freebsd|openbsd|netbsd|solaris|haiku|"
        r"arm64|aarch64|armv7|riscv|loongarch|ppc64|s390x|mips\b|big[- ]endian)\b",
        re.IGNORECASE,
    ),
    # Windows 10/11-only features not supported on Windows 7 SP1
    re.compile(
        r"\b(win(?:dows)?[\s-]*(?:10|11)|msix|appx|uwp\b|winrt|taskbar\s+tabs?|appcontainer|"
        r"mica\b|acrylic|fluent\s+overlay|toast\s+notification|windows\s+app\s+sdk|"
        r"wsl\b|copilot)\b",
        re.IGNORECASE,
    ),
    # Features removed or disabled in Könfox
    re.compile(
        r"\b(telemetry|glean|nimbus|experimenter|asrouter|messaging[- ]system|normandy|"
        r"pocket|sponsored|spocs?|contile|quicksuggest|merino|unified\s*ads|"
        r"ai\s*chat|aichat|chatbot|smart\s*window|ml[- ]engine|onnx|llama|genai|"
        r"link\s*preview|translations?|bergamot|crash[- ]?report(?:er|ing)|socorro|"
        r"onboarding|about:welcome|firefox\s+view|firefox\s+backup|fxbackup|"
        r"fxa\b|firefox\s+accounts?|mozilla\s+vpn|relay\b|monitor\b|shopping|review\s*checker|"
        r"report\s+broken\s+site|tab\s+notes?|nova\b|profile\s*selector|"
        r"remote[- ]settings|newtab|activity[- ]stream|weather\s+widget)\b",
        re.IGNORECASE,
    ),
    # Test-only, CI, linting, docs, localization, and build-infra noise
    re.compile(
        r"(\[wpt\b|a=testonly|no\s+bug\b|"
        r"\b(mochitest|reftest|crashtest|xpcshell|web[- ]platform[- ]tests?|wpt[- ]|"
        r"marionette|webdriver|talos|raptor|browsertime|perftest|geckodriver|"
        r"taskcluster|treeherder|try[- ]?server|autoland|lando\b|phabricator|"
        r"eslint|prettier|clang[- ]format|ruff\b|flake8|mypy\b|lint(?:er|ing)?|"
        r"intermittent|disable\s+test|skip\s+test|test[- ]only|unit\s*test|"
        r"add\s+(?:[\w-]+\s+){0,3}tests?\b|tests?\s+for\b|tests?\s+that\b|fix\s+tests?\b|"
        r"update\s+mdn|jsdoc|storybook|mach\s+doc|docs?/|api\s+reference|document\s+\w+|"
        r"l10n|fluent\s+migration|"
        r"vendor\s+test|browser_[a-z0-9_]+\.js|test_[a-z0-9_]+\.(?:html|js|py|cpp))\b)",
        re.IGNORECASE,
    ),
    # Specific reviewers / components that are exclusively excluded
    re.compile(
        r"r=[^\n]*\b(android-reviewers|fenix-reviewers|geckoview-reviewers|"
        r"mac-reviewers|gtk-reviewers|glean-reviewers|telemetry-reviewers|"
        r"nimbus-reviewers|omc-reviewers|newtab-reviewers|ai-reviewers|"
        r"ml-reviewers|translations-reviewers|perftest-reviewers|"
        r"taskgraph-reviewers|firefox-build-system-reviewers|linter-reviewers)\b",
        re.IGNORECASE,
    ),
    # Clean out reverts / backouts / merge commits
    re.compile(r"^\s*(?:merge\b|backed\s+out\b|revert\b)", re.IGNORECASE),
)

# Clean trailing Mozilla review/metadata tags from commit subjects for readability
REVIEW_TAG_RE = re.compile(r"[\s,;]+(?:r|a|sr|rs)=[^\s]+.*$")


def is_konfox_relevant_commit(subject: str) -> bool:
    """Return True iff an upstream Firefox commit subject is relevant to Könfox."""
    s = subject.strip()
    if not s:
        return False
    for pat in EXCLUDE_PATTERNS:
        if pat.search(s):
            return False
    return True


def clean_subject(subject: str) -> str:
    s = subject.strip()
    s = REVIEW_TAG_RE.sub("", s).strip()
    return s.rstrip(".,;")


def _run_git(repo_dir: Path, *args: str) -> str:
    if not repo_dir or not (repo_dir / ".git").exists():
        return ""
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_dir), *args],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        return res.stdout.strip() if res.returncode == 0 else ""
    except Exception:
        return ""


def _gh_get_json(url: str, token: str | None = None) -> object | None:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "konfox-release-notes/1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return None


def _gh_get_text(url: str, token: str | None = None) -> str:
    headers = {"User-Agent": "konfox-release-notes/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except Exception:
        return ""


def find_previous_upstream_sha(konfox_repo: str | None, token: str | None) -> str | None:
    """
    Look up the most recent GitHub Release on `konfox_repo` and extract its
    upstream Firefox commit SHA (from attached changes.txt or release body).
    """
    if not konfox_repo:
        return None
    releases = _gh_get_json(
        f"https://api.github.com/repos/{konfox_repo}/releases?per_page=5",
        token=token,
    )
    if not isinstance(releases, list):
        return None

    sha_re = re.compile(r"mozilla-firefox/firefox@([0-9a-f]{7,40})\b", re.IGNORECASE)
    for rel in releases:
        if not isinstance(rel, dict) or rel.get("draft"):
            continue
        body = str(rel.get("body") or "")
        m = sha_re.search(body)
        if m:
            return m.group(1)
        for asset in rel.get("assets") or []:
            if isinstance(asset, dict) and asset.get("name") == "changes.txt":
                dl_url = asset.get("browser_download_url")
                if dl_url:
                    txt = _gh_get_text(str(dl_url), token=token)
                    m2 = sha_re.search(txt)
                    if m2:
                        return m2.group(1)
        return None
    return None


def fetch_relevant_upstream_commits(
    head_sha: str,
    prev_sha: str | None,
    firefox_dir: Path | None,
    token: str | None,
    limit: int = 40,
) -> list[str]:
    """
    Fetch upstream mozilla-firefox/firefox commits and keep ONLY those relevant
    to Könfox (Windows 7 SP1 x64 desktop browser).
    """
    raw_pairs: list[tuple[str, str]] = []

    if prev_sha and head_sha and not head_sha.startswith(prev_sha):
        cmp_data = _gh_get_json(
            f"https://api.github.com/repos/{UPSTREAM_REPO}/compare/{prev_sha}...{head_sha}",
            token=token,
        )
        if isinstance(cmp_data, dict) and isinstance(cmp_data.get("commits"), list):
            for item in reversed(cmp_data["commits"]):
                sha = str(item.get("sha") or "")[:10]
                msg = str((item.get("commit") or {}).get("message") or "").splitlines()[0]
                if sha and msg:
                    raw_pairs.append((sha, msg))

    if not raw_pairs:
        ref = head_sha or "main"
        # Fetch up to 100 recent upstream commits so plenty survive filtering
        data = _gh_get_json(
            f"https://api.github.com/repos/{UPSTREAM_REPO}/commits?sha={ref}&per_page=100",
            token=token,
        )
        if isinstance(data, list) and data:
            for item in data:
                sha = str(item.get("sha") or "")[:10]
                msg = str((item.get("commit") or {}).get("message") or "").splitlines()[0]
                if sha and msg:
                    raw_pairs.append((sha, msg))

    if not raw_pairs and firefox_dir:
        local_log = _run_git(firefox_dir, "log", "-n100", "--pretty=format:%h\t%s")
        for line in local_log.splitlines():
            if "\t" in line:
                sha, msg = line.split("\t", 1)
                raw_pairs.append((sha.strip(), msg.strip()))

    filtered: list[str] = []
    for sha, msg in raw_pairs:
        if not is_konfox_relevant_commit(msg):
            continue
        cleaned = clean_subject(msg)
        if cleaned:
            filtered.append(f"- {sha} {cleaned}")
            if len(filtered) >= limit:
                break

    if not filtered:
        return ["- No Könfox-relevant upstream changes detected in this range."]
    return filtered


def read_firefox_version(firefox_dir: Path | None) -> str:
    if not firefox_dir:
        return ""
    for rel in ("browser/config/version_display.txt", "browser/config/version.txt"):
        p = firefox_dir / rel
        if p.is_file():
            val = p.read_text(encoding="utf-8", errors="replace").strip()
            if val:
                return val
    return ""


def generate_changes_text(
    *,
    konfox_dir: Path | None = None,
    firefox_dir: Path | None = None,
    firefox_ref: str = "main",
    firefox_sha: str | None = None,
    rust_version: str = "",
    build_number: str = "",
    konfox_repo: str | None = None,
    token: str | None = None,
    offline: bool = False,
    upstream_limit: int = 40,
) -> str:
    _ = konfox_dir  # kept for CLI compatibility; Könfox repo git log is intentionally omitted
    head_sha = firefox_sha or (_run_git(firefox_dir, "rev-parse", "HEAD") if firefox_dir else "")
    short_sha = head_sha[:10] if head_sha else firefox_ref
    ff_version = read_firefox_version(firefox_dir)
    now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    if offline:
        up_commits: list[str] = []
        if firefox_dir:
            local_log = _run_git(firefox_dir, "log", "-n100", "--pretty=format:%h\t%s")
            for line in local_log.splitlines():
                if "\t" in line:
                    sha, msg = line.split("\t", 1)
                    if is_konfox_relevant_commit(msg):
                        up_commits.append(f"- {sha.strip()} {clean_subject(msg)}")
                        if len(up_commits) >= upstream_limit:
                            break
        if not up_commits:
            up_commits = ["- (offline build)"]
    else:
        prev_upstream_sha = find_previous_upstream_sha(konfox_repo, token)
        up_commits = fetch_relevant_upstream_commits(
            head_sha=head_sha,
            prev_sha=prev_upstream_sha,
            firefox_dir=firefox_dir,
            token=token,
            limit=upstream_limit,
        )

    title = f"Könfox Nightly — Build #{build_number}" if build_number else "Könfox Nightly"
    lines: list[str] = [
        title,
        "=" * len(title),
        f"Date (UTC): {now_utc}",
    ]
    if ff_version:
        lines.append(f"Firefox Version: {ff_version}")
    lines.append(f"Upstream Firefox: {UPSTREAM_REPO}@{short_sha} ({firefox_ref})")
    if rust_version:
        lines.append(f"Rust (Win7-patched): {rust_version}")

    lines.extend(
        [
            "",
            "== Upstream Mozilla Firefox Changes (only related to Könfox) ==",
            *up_commits,
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Auto-generate Könfox release changes.txt with Könfox-relevant upstream Firefox changes."
    )
    parser.add_argument("--output", type=Path, required=True, help="Output file path (e.g. out/changes.txt)")
    parser.add_argument("--konfox-dir", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--firefox-dir", type=Path, default=None)
    parser.add_argument("--firefox-ref", default="main")
    parser.add_argument("--firefox-sha", default=None)
    parser.add_argument("--rust-version", default="")
    parser.add_argument("--build-number", default="")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--limit", type=int, default=40)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or None
    text = generate_changes_text(
        konfox_dir=args.konfox_dir,
        firefox_dir=args.firefox_dir,
        firefox_ref=args.firefox_ref,
        firefox_sha=args.firefox_sha,
        rust_version=args.rust_version,
        build_number=args.build_number,
        konfox_repo=args.repo or None,
        token=token,
        offline=args.offline,
        upstream_limit=args.limit,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8")
    print(f"[konfox-changes] Generated {args.output} ({len(text)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
