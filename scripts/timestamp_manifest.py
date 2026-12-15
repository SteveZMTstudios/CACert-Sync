#!/usr/bin/env python3
"""Request an RFC 3161 timestamp for the import manifest and evidence digest."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cacert_sync.provenance import canonical_bytes, sha256_hex  # noqa: E402

AUTHORITY = "https://timestamp.digicert.com"


def _openssl(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=False, check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument("--authority", default=AUTHORITY)
    args = parser.parse_args()

    root = Path(args.root).resolve()
    provenance = root / "certs" / "provenance"
    evidence = provenance / "evidence.json"
    if not evidence.is_file():
        print("missing evidence.json", file=sys.stderr)
        return 1

    evidence_doc = json.loads(evidence.read_text(encoding="utf-8"))
    binding = {
        "authority": args.authority,
        "evidence_sha256": sha256_hex(evidence.read_bytes()),
        "run_id": str((evidence_doc.get("build") or {}).get("run_id") or ""),
        "source_commit": str((evidence_doc.get("build") or {}).get("source_commit") or ""),
    }
    binding_path = provenance / "timestamp-request.json"
    binding_path.write_bytes(canonical_bytes(binding) + b"\n")

    query_path = provenance / "timestamp.tsq"
    token_path = provenance / "timestamp.tsr"
    try:
        _openssl(
            [
                "openssl",
                "ts",
                "-query",
                "-data",
                str(binding_path),
                "-sha256",
                "-cert",
                "-out",
                str(query_path),
            ]
        )
    except Exception as exc:
        print(f"openssl ts -query failed: {exc}", file=sys.stderr)
        return 1

    try:
        response = requests.post(
            args.authority,
            data=query_path.read_bytes(),
            headers={
                "Content-Type": "application/timestamp-query",
                "Accept": "application/timestamp-reply",
            },
            timeout=60,
        )
        response.raise_for_status()
    except Exception as exc:
        print(f"timestamp authority request failed: {exc}", file=sys.stderr)
        return 1
    if not response.content:
        print("timestamp authority returned an empty response", file=sys.stderr)
        return 1
    token_path.write_bytes(response.content)
    query_path.unlink(missing_ok=True)

    ca_file = Path("/etc/ssl/certs/ca-certificates.crt")
    verify_args = [
        "openssl",
        "ts",
        "-verify",
        "-in",
        str(token_path),
        "-data",
        str(binding_path),
    ]
    if ca_file.is_file():
        verify_args += ["-CAfile", str(ca_file)]
    else:
        verify_args += ["-CApath", "/etc/ssl/certs"]
    verify = subprocess.run(verify_args, capture_output=True, text=False)
    if verify.returncode != 0:
        print(
            "timestamp token verification failed: "
            + verify.stderr.decode("utf-8", errors="replace"),
            file=sys.stderr,
        )
        return 1

    text = subprocess.run(
        ["openssl", "ts", "-reply", "-in", str(token_path), "-text"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    match = re.search(r"Time stamp:\s*(.+)", text)
    timestamp = match.group(1).strip() if match else ""

    metadata = {
        "schema": "cacert-sync/timestamp/v1",
        "authority": args.authority,
        "token": "certs/provenance/timestamp.tsr",
        "token_sha256": sha256_hex(token_path.read_bytes()),
        "binding": "certs/provenance/timestamp-request.json",
        "binding_sha256": sha256_hex(binding_path.read_bytes()),
        "timestamp": timestamp,
        "verified": True,
    }
    output = provenance / "timestamp.json"
    output.write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"timestamped {binding['evidence_sha256']} at {timestamp}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
