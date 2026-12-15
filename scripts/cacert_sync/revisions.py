"""Resolve the latest upstream content-addressed revision for each build.

A hard-coded revision is only an offline seed fallback; each build resolves the
current revision from the upstream feed, fetches content at that revision, and
records the exact revision used in ``evidence.json``.  Rollback protection and
persistent revision state were intentionally removed to keep the pipeline
stateless and focused on the latest upstream snapshot.
"""

from __future__ import annotations

import datetime
import re
from typing import Dict, Optional, Tuple

MOZILLA_LOG_URL = (
    "https://hg.mozilla.org/releases/mozilla-release/atom-log/tip/"
    "security/nss/lib/ckfw/builtins/certdata.txt"
)
# Gitiles refuses anonymous +log for a path (401), so resolve the file-specific
# commit from the GitHub mirror's atom feed.  The revision itself is then used
# against gitiles too, and the blob id is recomputed from the bytes.
CHROME_LOG_URL = (
    "https://github.com/chromium/chromium/commits/main/"
    "net/data/ssl/chrome_root_store/root_store.textproto.atom"
)
APPLE_LOG_URL = (
    "https://github.com/apple-oss-distributions/security_certificates/"
    "commits/main/certificates/roots.atom"
)

class RevisionError(ValueError):
    """Raised when a resolved revision is unusable."""


def _parse_iso(value: str) -> datetime.datetime:
    text = value.strip().replace("Z", "+00:00")
    parsed = datetime.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc)


def parse_hg_atom(text: str) -> Tuple[str, str]:
    """Return (changeset, committed_at) of the newest entry touching the file."""
    for entry in re.findall(r"<entry>(.*?)</entry>", text, re.DOTALL):
        match = re.search(r"#changeset-([0-9a-f]{40})", entry)
        updated = re.search(r"<updated>([^<]+)</updated>", entry)
        if match and updated:
            return match.group(1), updated.group(1)
    raise RevisionError("no changeset found in hg atom feed")


def parse_github_atom(text: str) -> Tuple[str, str]:
    """Return (commit, committed_at) of the newest entry in a GitHub atom feed."""
    for entry in re.findall(r"<entry>(.*?)</entry>", text, re.DOTALL):
        match = re.search(
            r"<id>tag:github\.com,2008:Grit::Commit/([0-9a-f]{40})</id>", entry
        )
        updated = re.search(r"<updated>([^<]+)</updated>", entry)
        if match and updated:
            return match.group(1), updated.group(1)
    raise RevisionError("no commit found in GitHub atom feed")


def _fetch_text(url: str) -> str:
    from .sources import http_get_bytes

    return http_get_bytes(url, timeout=60, max_bytes=5_000_000, retries=1).decode(
        "utf-8", errors="replace"
    )


def resolve_latest(source: str) -> Dict[str, str]:
    """Resolve the current official revision for one content-addressed source."""
    if source == "mozilla_nss":
        revision, committed_at = parse_hg_atom(_fetch_text(MOZILLA_LOG_URL))
        url = MOZILLA_LOG_URL
    elif source == "chrome_root_store":
        revision, committed_at = parse_github_atom(_fetch_text(CHROME_LOG_URL))
        url = CHROME_LOG_URL
    elif source == "apple_root_store":
        revision, committed_at = parse_github_atom(_fetch_text(APPLE_LOG_URL))
        url = APPLE_LOG_URL
    else:
        raise RevisionError(f"source {source!r} has no revision to resolve")
    return {"revision": revision, "committed_at": committed_at, "resolved_from": url}


def resolve_all(
    seeds: Dict[str, str],
    include_apple: bool = True,
) -> Tuple[Dict[str, Dict[str, str]], Dict[str, str]]:
    """Resolve every source, falling back to the seed revision when offline.

    Returns (resolved, failures).  A failure is not fatal: the build still uses
    a fixed revision, and the evidence records that resolution failed.
    """
    resolved: Dict[str, Dict[str, str]] = {}
    failures: Dict[str, str] = {}
    sources = ["mozilla_nss", "chrome_root_store"]
    if include_apple:
        sources.append("apple_root_store")

    for source in sources:
        try:
            entry = resolve_latest(source)
        except Exception as exc:
            failures[source] = f"{type(exc).__name__}: {exc}"
            seed = seeds.get(source, "")
            if seed:
                resolved[source] = {
                    "revision": seed,
                    "committed_at": "",
                    "resolved_from": "seed",
                }
            continue
        resolved[source] = entry
    return resolved, failures
