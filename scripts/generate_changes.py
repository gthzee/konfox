#!/usr/bin/env python3
"""
generate_changes.py — Automatically generate release `changes.txt` from upstream
mozilla-firefox/firefox commits and Könfox repository commits.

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
import urllib.error
import urllib.request
from pathlib import Path

UPSTREAM_REPO = "mozilla-firefox/firefox"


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


def find_previous_upstream_sha(
    konfox_repo: str | None, token: str | None
) -> tuple[str | None, str | None]:
    """
    Look up the most recent GitHub Release on `konfox_repo` and extract its
    upstream Firefox commit SHA (from attached changes.txt or release body).
    Returns (prev_release_tag, prev_upstream_sha).
    """
    if not konfox_repo:
        return None, None
    releases = _gh_get_json(
        f"https://api.github.com/repos/{konfox_repo}/releases?per_page=5",
        token=token,
    )
    if not isinstance(releases, list):
        return None, None

    sha_re = re.compile(r"mozilla-firefox/firefox@([0-9a-f]{7,40})\b", re.IGNORECASE)
    for rel in releases:
        if not isinstance(rel, dict) or rel.get("draft"):
            continue
        tag = str(rel.get("tag_name") or "")
        body = str(rel.get("body") or "")
        m = sha_re.search(body)
        if m:
            return tag, m.group(1)
        for asset in rel.get("assets") or []:
            if isinstance(asset, dict) and asset.get("name") == "changes.txt":
                dl_url = asset.get("browser_download_url")
                if dl_url:
                    txt = _gh_get_text(str(dl_url), token=token)
                    m2 = sha_re.search(txt)
                    if m2:
                        return tag, m2.group(1)
        return tag, None
    return None, None


def fetch_upstream_commits(
    head_sha: str,
    prev_sha: str | None,
    firefox_dir: Path | None,
    token: str | None,
    limit: int = 50,
) -> tuple[str, list[str]]:
    """
    Fetch upstream mozilla-firefox/firefox commit summaries.
    Prefers exact range `prev_sha..head_sha` when available; otherwise fetches
    the latest commits up to `head_sha`.
    """
    commits: list[str] = []
    heading = f"Upstream Mozilla Firefox Changes (latest {limit} commits)"

    if prev_sha and head_sha and not head_sha.startswith(prev_sha):
        cmp_data = _gh_get_json(
            f"https://api.github.com/repos/{UPSTREAM_REPO}/compare/{prev_sha}...{head_sha}",
            token=token,
        )
        if isinstance(cmp_data, dict) and isinstance(cmp_data.get("commits"), list):
            raw_commits = cmp_data["commits"]
            total = int(cmp_data.get("total_commits") or len(raw_commits))
            heading = (
                f"Upstream Mozilla Firefox Changes "
                f"({prev_sha[:10]}..{head_sha[:10]}, {total} commit(s))"
            )
            # Show newest first, capped at `limit`
            for item in reversed(raw_commits[-limit:]):
                sha = str(item.get("sha") or "")[:10]
                msg = str((item.get("commit") or {}).get("message") or "").splitlines()[0]
                if sha and msg:
                    commits.append(f"- {sha} {msg}")
            if total > limit:
                commits.append(f"  ... and {total - limit} earlier upstream commit(s)")
            return heading, commits

    ref = head_sha or "main"
    data = _gh_get_json(
        f"https://api.github.com/repos/{UPSTREAM_REPO}/commits?sha={ref}&per_page={limit}",
        token=token,
    )
    if isinstance(data, list) and data:
        for item in data:
            sha = str(item.get("sha") or "")[:10]
            msg = str((item.get("commit") or {}).get("message") or "").splitlines()[0]
            if sha and msg:
                commits.append(f"- {sha} {msg}")
        return heading, commits

    # Offline fallback: whatever is in local firefox checkout
    if firefox_dir:
        local_log = _run_git(firefox_dir, "log", f"-n{limit}", "--pretty=format:- %h %s")
        if local_log:
            return "Upstream Mozilla Firefox Changes (local checkout)", local_log.splitlines()

    return heading, ["- (upstream commit log unavailable offline)"]


def collect_konfox_commits(
    repo_dir: Path, prev_tag: str | None, limit: int = 30
) -> tuple[str, list[str]]:
    if not prev_tag:
        prev_tag = _run_git(repo_dir, "describe", "--tags", "--abbrev=0", "HEAD~1") or None
    if prev_tag:
        log_out = _run_git(
            repo_dir, "log", f"{prev_tag}..HEAD", f"-n{limit}", "--pretty=format:- %h %s"
        )
        if log_out:
            return f"Könfox Changes (since {prev_tag})", log_out.splitlines()
        return f"Könfox Changes (since {prev_tag})", ["- No Könfox repo changes since previous build."]

    log_out = _run_git(repo_dir, "log", f"-n{limit}", "--pretty=format:- %h %s")
    if log_out:
        return "Könfox Recent Changes", log_out.splitlines()
    return "Könfox Recent Changes", []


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
    konfox_dir: Path,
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
    head_sha = firefox_sha or (_run_git(firefox_dir, "rev-parse", "HEAD") if firefox_dir else "")
    short_sha = head_sha[:10] if head_sha else firefox_ref
    ff_version = read_firefox_version(firefox_dir)
    now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    prev_tag: str | None = None
    prev_upstream_sha: str | None = None
    if not offline:
        prev_tag, prev_upstream_sha = find_previous_upstream_sha(konfox_repo, token)

    kf_heading, kf_commits = collect_konfox_commits(konfox_dir, prev_tag)
    if offline:
        up_heading = "Upstream Mozilla Firefox Changes (local checkout)"
        local_log = (
            _run_git(firefox_dir, "log", f"-n{upstream_limit}", "--pretty=format:- %h %s")
            if firefox_dir
            else ""
        )
        up_commits = local_log.splitlines() if local_log else ["- (offline build)"]
    else:
        up_heading, up_commits = fetch_upstream_commits(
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

    if kf_commits:
        lines.extend(["", f"== {kf_heading} ==", *kf_commits])

    if up_commits:
        lines.extend(["", f"== {up_heading} ==", *up_commits])

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Auto-generate Könfox release changes.txt from upstream Firefox + Könfox commits."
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
