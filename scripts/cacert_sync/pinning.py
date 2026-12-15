"""Pinned upstream revisions.

Every upstream that publishes a content-addressed revision must be fetched by
that revision, never by a branch name.  A moving ref turns the evidence into a
statement about whatever the branch pointed at when the build ran, which cannot
be re-checked later.

Only the four certificate/revocation sources live here.  CCADB has no revision
to pin; it is covered by snapshot records plus RFC3161 timestamps instead.

Measured on 2026-12-14:

* Mozilla changeset 51de1218 serves certdata.txt with SHA-256
  6d177e33ab54b338edfee24dc3868585833636716a320a725137ab4a15927292 from both
  hg.mozilla.org and hg-edge.mozilla.org.
* Chromium commit 458f12a1 serves root_store.textproto as git blob
  a01872f9a137448d26065c32e1035373610fb0f4 and root_store.certs as blob
  d074dff60cee494c6c345eb17d78d038db79e0d4, identical on Gitiles and the
  GitHub mirror.
* Apple commit 686038f6 serves a 13,661,942-byte tarball with SHA-256
  be449bdec497e35e3cdd818405e3093a38296321732e9da33358a71381774b69, byte
  identical across fetches, 156 root certificates named by their SHA-256.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Tuple
from urllib.parse import urlparse

MOZILLA_CHANGESET = "51de121838451145b3e9c29d40ad8bbea66d32d6"
CHROME_COMMIT = "458f12a1b5c88d624ecb5ec738aa869c4bff39b6"
APPLE_COMMIT = "686038f6795fcc88f51b86f98f8286dadf678fc1"

MOZILLA_CERTDATA_PATH = "security/nss/lib/ckfw/builtins/certdata.txt"
CHROME_TEXT_PROTO_PATH = "net/data/ssl/chrome_root_store/root_store.textproto"
CHROME_CERTS_PATH = "net/data/ssl/chrome_root_store/root_store.certs"


@dataclass(frozen=True)
class UpstreamPin:
    """One upstream input and the revision that fixes it."""

    name: str
    kind: str  # "hg" | "git" | "signed-cab" | "unpinned"
    revision: str
    urls: Tuple[str, ...]
    note: str = ""


def _mozilla_urls_for(revision: str) -> Tuple[str, ...]:
    return (
        f"https://hg.mozilla.org/releases/mozilla-release/raw-file/{revision}/{MOZILLA_CERTDATA_PATH}",
        f"https://hg-edge.mozilla.org/releases/mozilla-release/raw-file/{revision}/{MOZILLA_CERTDATA_PATH}",
    )


def _chrome_textproto_urls_for(revision: str) -> Tuple[str, ...]:
    return (
        f"https://chromium.googlesource.com/chromium/src/+/{revision}/{CHROME_TEXT_PROTO_PATH}?format=TEXT",
        f"https://raw.githubusercontent.com/chromium/chromium/{revision}/{CHROME_TEXT_PROTO_PATH}",
    )


def _chrome_certs_urls_for(revision: str) -> Tuple[str, ...]:
    return (
        f"https://chromium.googlesource.com/chromium/src/+/{revision}/{CHROME_CERTS_PATH}?format=TEXT",
        f"https://raw.githubusercontent.com/chromium/chromium/{revision}/{CHROME_CERTS_PATH}",
    )


def _apple_urls_for(revision: str) -> Tuple[str, ...]:
    return (
        f"https://codeload.github.com/apple-oss-distributions/security_certificates/tar.gz/{revision}",
    )


def _mozilla_urls() -> Tuple[str, ...]:
    return _mozilla_urls_for(MOZILLA_CHANGESET)


def _chrome_textproto_urls() -> Tuple[str, ...]:
    return _chrome_textproto_urls_for(CHROME_COMMIT)


def _chrome_certs_urls() -> Tuple[str, ...]:
    return _chrome_certs_urls_for(CHROME_COMMIT)


def _apple_urls() -> Tuple[str, ...]:
    return _apple_urls_for(APPLE_COMMIT)


PINS: Dict[str, UpstreamPin] = {
    "mozilla_nss": UpstreamPin(
        name="mozilla_nss",
        kind="hg",
        revision=MOZILLA_CHANGESET,
        urls=_mozilla_urls(),
    ),
    "chrome_root_store": UpstreamPin(
        name="chrome_root_store",
        kind="git",
        revision=CHROME_COMMIT,
        urls=_chrome_textproto_urls() + _chrome_certs_urls(),
    ),
    "apple_root_store": UpstreamPin(
        name="apple_root_store",
        kind="git",
        revision=APPLE_COMMIT,
        urls=_apple_urls(),
    ),
    "windows_authroot": UpstreamPin(
        name="windows_authroot",
        kind="signed-cab",
        revision="",
        urls=(),
        note="CAB carries a PKCS#7 signature; the CDN URL is stable and the bytes are hashed.",
    ),
    "ccadb": UpstreamPin(
        name="ccadb",
        kind="unpinned",
        revision="",
        urls=(),
        note="No revision or signature; covered by snapshot hash + RFC3161 timestamp.",
    ),
    "onecrl": UpstreamPin(
        name="onecrl",
        kind="signed-collection",
        revision="",
        urls=(),
        note="Collection content signature (p384ecdsa) pins the payload cryptographically.",
    ),
}


MUTABLE_REF_PATTERNS = (
    re.compile(r"\+/main/"),
    re.compile(r"\+/refs/heads/"),
    re.compile(r"\+/master/"),
    re.compile(r"raw-file/default"),
    re.compile(r"/tar\.gz/refs/heads/"),
    re.compile(r"raw\.githubusercontent\.com/[^/]+/[^/]+/main/"),
    re.compile(r"/archive/refs/heads/"),
)


class MutableRefError(ValueError):
    """Raised when a pinned source URL still contains a moving reference."""


def mutable_ref_in(url: str) -> str:
    for pattern in MUTABLE_REF_PATTERNS:
        match = pattern.search(url)
        if match:
            return match.group(0)
    return ""


def assert_pinned_url(url: str) -> None:
    """Reject URLs that point at a branch instead of a revision."""
    found = mutable_ref_in(url)
    if found:
        raise MutableRefError(f"mutable ref {found!r} in upstream URL: {url}")


def revisions() -> Dict[str, str]:
    """Map source name to the pinned revision, for evidence documents."""
    return {name: pin.revision for name, pin in PINS.items() if pin.revision}


SOURCE_PATHS: Dict[str, Tuple[str, ...]] = {
    "mozilla_nss": (MOZILLA_CERTDATA_PATH,),
    "chrome_root_store": (CHROME_TEXT_PROTO_PATH, CHROME_CERTS_PATH),
    "apple_root_store": (),
}


def urls_for(source: str, revision: str) -> Tuple[str, ...]:
    """URLs that fetch *this* revision, not the seed.

    Resolution only means something if the fetched URL carries the resolved
    revision.  Keeping the URL pinned to a constant while recording a newer
    revision in the evidence would label the wrong bytes as reproducible.
    """
    effective = revision or PINS[source].revision
    if not effective:
        raise MutableRefError(f"source {source!r} needs a revision to build a URL")
    if not re.fullmatch(r"[0-9a-f]{40}", effective):
        raise MutableRefError(f"source {source!r} revision is not a full hash: {effective!r}")
    if source == "mozilla_nss":
        return _mozilla_urls_for(effective)
    if source == "chrome_root_store":
        return _chrome_textproto_urls_for(effective) + _chrome_certs_urls_for(effective)
    if source == "apple_root_store":
        return _apple_urls_for(effective)
    raise MutableRefError(f"source {source!r} has no URL builder")


def allowed_hosts(source: str) -> Tuple[str, ...]:
    pin = PINS.get(source)
    if not pin:
        return ()
    hosts = {urlparse(url).hostname for url in pin.urls if url}
    return tuple(sorted(host for host in hosts if host))


def assert_source_url(source: str, url: str) -> None:
    """Reject a URL that is not one of the pinned hosts for this source.

    Revision pinning only helps if the host is the official one: a self-chosen
    URL can serve any content while still containing a 40-character hash.
    """
    assert_pinned_url(url)
    hosts = allowed_hosts(source)
    if not hosts:
        return
    host = urlparse(url).hostname or ""
    if host not in hosts:
        raise MutableRefError(f"host {host!r} is not allowed for {source}: {hosts}")
