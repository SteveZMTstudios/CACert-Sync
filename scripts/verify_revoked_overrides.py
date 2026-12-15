#!/usr/bin/env python3
"""Fail when a mandatory revocation override disappears.

``revoked-overrides.txt`` can only add revocations: a deleted line silently
re-publishes a root that was deliberately withdrawn.  CI used to grep two of
the four eMudhra/emSign fingerprints, so removing the other two stayed green.
This check covers every mandatory entry and, when ``--blacklist`` is given,
verifies that the merge actually carried them into ``blacklist.txt`` (a line
that no longer parses is otherwise dropped without a trace).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Roots withdrawn on purpose; both files must keep them.
REQUIRED_SHA256 = {
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b": "emSign ECC Root CA - G3",
    "bc4d809b15189d78db3e1d8cf4f9726a795da1643ca5f1358e1ddb0edc0d7eb3": "emSign ECC Root CA - C3",
    "125609aa301da0a249b97a8239cb6a34216f44dcac9f3954b14292f2e8c8608f": "emSign Root CA - C1",
    "40f6af0346a99aa1cd1d555a4e9cce62c7f9634603ee406615833dc8c8d00367": "emSign Root CA - G1",
}


def _sha256_tokens(path: Path) -> set[str]:
    tokens: set[str] = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        entry = line.split("#", 1)[0].strip().lower()
        if entry.startswith("sha256:"):
            tokens.add(entry[len("sha256:") :].strip())
    return tokens


def check(overrides: Path, blacklist: Path | None = None) -> list[str]:
    if not overrides.is_file():
        return [f"missing overrides file: {overrides}"]
    override_tokens = _sha256_tokens(overrides)
    blacklist_tokens = None
    failures: list[str] = []
    if blacklist is not None:
        if not blacklist.is_file():
            failures.append(f"missing blacklist file: {blacklist}")
        else:
            blacklist_tokens = _sha256_tokens(blacklist)
    for fingerprint, label in sorted(REQUIRED_SHA256.items()):
        if fingerprint not in override_tokens:
            failures.append(
                f"revoked-overrides.txt is missing {fingerprint} ({label})"
            )
        if blacklist_tokens is not None and fingerprint not in blacklist_tokens:
            failures.append(f"blacklist.txt is missing merged override {fingerprint} ({label})")
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify that mandatory revocation overrides are still present"
    )
    parser.add_argument("overrides", nargs="?", default="revoked-overrides.txt")
    parser.add_argument(
        "--blacklist",
        default="",
        help="optional merged blacklist that must contain the same fingerprints",
    )
    args = parser.parse_args(argv)

    blacklist = Path(args.blacklist) if args.blacklist else None
    failures = check(Path(args.overrides), blacklist)
    if failures:
        for failure in failures:
            print(f"::error::{failure}", file=sys.stderr)
        return 1
    print(f"{len(REQUIRED_SHA256)} mandatory revocation overrides present")
    return 0


if __name__ == "__main__":
    sys.exit(main())
