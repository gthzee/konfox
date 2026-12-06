#!/usr/bin/env python3
"""
generate_changes.py — Automatically generate release `changes.txt` containing
ONLY NEW upstream mozilla-firefox/firefox changes relevant to Könfox (Windows 7
SP1 x64 desktop browser) since the previous published Könfox release.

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
import urllib.parse
import urllib.request
from pathlib import Path

UPSTREAM_REPO = "mozilla-firefox/firefox"

# Commits matching ANY of these patterns are unrelated to Könfox (Windows 7 x64
# desktop browser with AI/Telemetry/Pocket/Sponsors/Win11-only features removed)
# and are filtered out of `changes.txt`.
EXCLUDE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Non-Windows / mobile / non-x64 platforms
    re.compile(
        r"\b(macos|mac\s+os|os\s*x|darwin|cocoa|appkit|core\s*graphics|core\s*text|nswindow|metal\b|"
        r"ios\b|ipad|iphone|"
        r"android|fenix|fennec|focus\b|geckoview|mobile/|a-c\b|ac:|application-services|"
        r"linux|gtk\d?|wayland|x11|xwayland|pipewire|pulseaudio|alsa|dbus|flatpak|snapcraft|"
        r"freetype2?|fontconfig|pango\w*|"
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
        r"ai\s*chat|aichat|chatbot|smart\s*window|smart\s*tab\s*grouping|semantic\s*history|"
        r"ml[- ]engine|ml\s+runs?|onnx|llama|genai|inference\s+process|shared\s+embedder|"
        r"engine_run|engine_creation|model_download|model_deletion|flowId|"
        r"link\s*preview|translations?|bergamot|crash[- ]?report(?:er|ing)|socorro|"
        r"onboarding|about:welcome|firefox\s+view|firefox\s+backup|fxbackup|"
        r"fxa\b|firefox\s+accounts?|(?:mozilla\s+)?vpn\b|relay\b|monitor\b|shopping|review\s*checker|"
        r"report\s+broken\s+site|tab\s+notes?|nova\b|profile\s*selector|moz-promo|"
        r"remote[- ]settings|new\s*tab|activity[- ]stream|weather\s+widget|"
        r"feature\s+callouts?|cfr\b|holiday\s+promo|seasonal\s+\w*\s*wallpapers?|"
        r"trending\s+searches|about:logging|uploaded\s+profiles)\b",
        re.IGNORECASE,
    ),
    # Release-channel-only flags (Könfox tracks Nightly)
    re.compile(r"\bon\s+release\b", re.IGNORECASE),
    # Test-only, CI, linting, docs, localization, and build-infra noise
    re.compile(
        r"(\[wpt\b|a=testonly|no\s+bug\b|task_?graph|tgg_|"
        r"\b(mochitest|reftest|crashtest|xpcshell|web[- ]platform[- ]tests?|wpt[- ]|"
        r"marionette|webdriver|talos|raptor|browsertime|perftest|geckodriver|mockito|"
        r"taskcluster|treeherder|try[- ]?server|autoland|lando\b|phabricator|"
        r"eslint|prettier|clang[- ]format|ruff\b|flake8|mypy\b|lint(?:er|ing)?|"
        r"intermittent|disable\s+test|skip\s+test|test[- ]only|unit\s*test|ui\s+tests?|"
        r"add\s+(?:[\w-]+\s+){0,3}tests?\b|add\s+testcases?\b|tests?\s+for\b|tests?\s+that\b|fix\s+tests?\b|"
        r"update\s+mdn|jsdoc|storybook|mach\s+doc|docs?/|api\s+reference|document\s+\w+|"
        r"\bdocs\b|add\s+a\s+page\s+on\b|\bskill\b|l10n|fluent\s+migration|"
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
    return s.rstrip(".,;- ")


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


class _StripAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip Authorization header when redirecting across hosts (e.g. GitHub -> S3/Azure)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
            old_host = urllib.parse.urlparse(req.full_url).netloc.lower()
            new_host = urllib.parse.urlparse(newurl).netloc.lower()
            if old_host != new_host:
                new_req.remove_header("Authorization")
        return new_req


_OPENER = urllib.request.build_opener(_StripAuthRedirectHandler)


def _gh_get_json(url: str, token: str | None = None) -> object | None:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "konfox-release-notes/1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with _OPENER.open(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return None


def _gh_get_text(url: str, token: str | None = None, accept: str | None = None) -> str:
    headers = {"User-Agent": "konfox-release-notes/1.0"}
    if accept:
        headers["Accept"] = accept
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with _OPENER.open(req, timeout=20) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except Exception:
        return ""


def find_previous_release_info(
    konfox_repo: str | None, token: str | None
) -> tuple[str | None, str | None, str | None]:
    """
    Look up the most recent published GitHub Release on `konfox_repo` and extract:
      (prev_tag, prev_upstream_sha, prev_published_at)
    Uses `_StripAuthRedirectHandler` so downloading `changes.txt` never fails on
    cross-host redirects to `objects.githubusercontent.com`.
    """
    if not konfox_repo:
        return None, None, None
    releases = _gh_get_json(
        f"https://api.github.com/repos/{konfox_repo}/releases?per_page=5",
        token=token,
    )
    if not isinstance(releases, list):
        return None, None, None

    sha_re = re.compile(r"mozilla-firefox/firefox@([0-9a-f]{7,40})\b", re.IGNORECASE)
    for rel in releases:
        if not isinstance(rel, dict) or rel.get("draft"):
            continue
        tag = str(rel.get("tag_name") or "") or None
        published_at = str(rel.get("published_at") or rel.get("created_at") or "") or None
        body = str(rel.get("body") or "")
        m = sha_re.search(body)
        if m:
            return tag, m.group(1), published_at
        for asset in rel.get("assets") or []:
            if isinstance(asset, dict) and asset.get("name") == "changes.txt":
                # Prefer API asset URL when authenticated, fallback to public download URL
                asset_api_url = asset.get("url")
                dl_url = asset.get("browser_download_url")
                txt = ""
                if token and asset_api_url:
                    txt = _gh_get_text(
                        str(asset_api_url), token=token, accept="application/octet-stream"
                    )
                if not txt and dl_url:
                    txt = _gh_get_text(str(dl_url), token=None)
                m2 = sha_re.search(txt)
                if m2:
                    return tag, m2.group(1), published_at
        return tag, None, published_at
    return None, None, None


def fetch_relevant_upstream_commits(
    head_sha: str,
    prev_tag: str | None,
    prev_sha: str | None,
    prev_published_at: str | None,
    firefox_dir: Path | None,
    token: str | None,
    limit: int = 40,
) -> list[str]:
    """
    Fetch ONLY NEW upstream mozilla-firefox/firefox commits since the previous
    published Könfox release and keep ONLY those relevant to Könfox.
    """
    raw_pairs: list[tuple[str, str]] = []
    have_exact_range = False

    # 1. Exact commit-to-commit range against previous release's upstream SHA
    if prev_sha and head_sha:
        if head_sha.lower().startswith(prev_sha.lower()) or prev_sha.lower().startswith(head_sha.lower()):
            tag_note = f" ({prev_tag})" if prev_tag else ""
            return [f"- No new upstream Firefox changes since the previous release{tag_note}."]
        cmp_data = _gh_get_json(
            f"https://api.github.com/repos/{UPSTREAM_REPO}/compare/{prev_sha}...{head_sha}",
            token=token,
        )
        if isinstance(cmp_data, dict) and isinstance(cmp_data.get("commits"), list):
            have_exact_range = True
            for item in reversed(cmp_data["commits"]):
                sha = str(item.get("sha") or "")[:10]
                msg = str((item.get("commit") or {}).get("message") or "").splitlines()[0]
                if sha and msg:
                    raw_pairs.append((sha, msg))

    # 2. Timestamp range fallback if previous release had no SHA recorded
    if not have_exact_range and prev_published_at:
        ref = head_sha or "main"
        qs = urllib.parse.urlencode({"sha": ref, "since": prev_published_at, "per_page": 100})
        data = _gh_get_json(
            f"https://api.github.com/repos/{UPSTREAM_REPO}/commits?{qs}",
            token=token,
        )
        if isinstance(data, list):
            have_exact_range = True
            for item in data:
                sha = str(item.get("sha") or "")[:10]
                msg = str((item.get("commit") or {}).get("message") or "").splitlines()[0]
                if sha and msg:
                    raw_pairs.append((sha, msg))

    # 3. First-ever release (no prior release exists): fetch recent commits up to head
    if not have_exact_range and not raw_pairs:
        ref = head_sha or "main"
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

    if not have_exact_range and not raw_pairs and firefox_dir:
        local_log = _run_git(firefox_dir, "log", "-n100", "--pretty=format:%h\t%s")
        for line in local_log.splitlines():
            if "\t" in line:
                sha, msg = line.split("\t", 1)
                raw_pairs.append((sha.strip(), msg.strip()))

    filtered: list[str] = []
    seen_subjects: set[str] = set()
    for sha, msg in raw_pairs:
        if not is_konfox_relevant_commit(msg):
            continue
        cleaned = clean_subject(msg)
        if cleaned and cleaned not in seen_subjects:
            seen_subjects.add(cleaned)
            filtered.append(f"- {sha} {cleaned}")
            if len(filtered) >= limit:
                break

    if not filtered:
        tag_note = f" ({prev_tag})" if prev_tag else ""
        return [f"- No new Könfox-relevant upstream changes since the previous release{tag_note}."]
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
        prev_tag, prev_sha, prev_published_at = find_previous_release_info(konfox_repo, token)
        up_commits = fetch_relevant_upstream_commits(
            head_sha=head_sha,
            prev_tag=prev_tag,
            prev_sha=prev_sha,
            prev_published_at=prev_published_at,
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
        description="Auto-generate Könfox release changes.txt with NEW Könfox-relevant upstream Firefox changes."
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
