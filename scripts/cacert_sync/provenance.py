"""Cryptographic evidence and transparent-computing provenance for a build.

The module records *what bytes the build actually fetched*, over which TLS
session, and which PKCS#7 signatures were verified over those bytes.  The
resulting JSON document is written next to the published certificates,
attested by GitHub Actions, and linked from the public page so a third party
can re-check the chain of custody without trusting the repository owner.

Design rules:

* Evidence is append-only within one build and never edited afterwards.
* Every digest is lowercase hex SHA-256 unless the field says otherwise.
* The document is deterministic given the same inputs, so its digest is
  stable for attestation subjects.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import subprocess
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from cryptography import x509
from cryptography.hazmat.primitives import serialization

SCHEMA_ID = "cacert-sync.transparency/v1"


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def canonical_digest(value: Any) -> str:
    return sha256_hex(canonical_bytes(value))


def describe_certificate(cert: x509.Certificate) -> Dict[str, Any]:
    """Return stable, JSON-safe identity fields for an X.509 certificate."""
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    if not_before.tzinfo is None:
        not_before = not_before.replace(tzinfo=datetime.timezone.utc)
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=datetime.timezone.utc)
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "x").lower(),
        "not_before": not_before.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": not_after.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sha256": sha256_hex(cert.public_bytes(serialization.Encoding.DER)),
    }


def describe_tls_peer(sock: Any, connection: Any) -> Dict[str, Any]:
    """Describe the verified TLS peer of an HTTPS response, defensively.

    urllib3 exposes the live socket on the response's connection.  Connection
    pooling can release it early, so any missing attribute is reported as
    unavailable instead of failing the fetch.
    """
    info: Dict[str, Any] = {"available": False}
    try:
        if sock is None:
            info["reason"] = "socket unavailable"
            return info
        binary = sock.getpeercert(binary_form=True)
        if not binary:
            info["reason"] = "peer certificate unavailable"
            return info
        cert = x509.load_der_x509_certificate(binary)
        cipher = sock.cipher()
        info = {
            "available": True,
            "verified": bool(getattr(connection, "is_verified", False)),
            "protocol": sock.version(),
            "cipher": cipher[0] if cipher else None,
            "peer": describe_certificate(cert),
        }
    except Exception as exc:  # pragma: no cover - depends on live TLS stack
        info = {"available": False, "reason": type(exc).__name__}
    return info


class EvidenceRecorder:
    """Collect fetch and verification records for one build."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.fetches: List[Dict[str, Any]] = []
        self.verifications: Dict[str, Dict[str, Any]] = {}
        self.snapshots: Dict[str, Dict[str, Any]] = {}

    def reset(self) -> None:
        with self._lock:
            self.fetches.clear()
            self.verifications.clear()
            self.snapshots.clear()

    def record_fetch(self, record: Dict[str, Any]) -> None:
        with self._lock:
            self.fetches.append(record)

    def record_failure(
        self,
        url: str,
        attempt: int,
        error: str,
        fetched_at: Optional[str] = None,
    ) -> None:
        self.record_fetch(
            {
                "url": url,
                "fetched_at": fetched_at or utc_now_iso(),
                "attempt": attempt,
                "ok": False,
                "error": error,
            }
        )

    def record_verification(self, key: str, details: Dict[str, Any]) -> None:
        with self._lock:
            self.verifications[key] = details

    def record_snapshot(self, name: str, details: Dict[str, Any]) -> None:
        """Record what one upstream actually returned for this build.

        The import manifest answers "what did we publish"; snapshots answer
        "what did we receive".  Keeping them separate is what lets a third
        party tell an upstream omission from our own filtering.
        """
        with self._lock:
            self.snapshots[name] = details

    def success_for(self, url: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            for record in reversed(self.fetches):
                if record.get("url") == url and record.get("ok"):
                    return dict(record)
        return None

    def as_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "fetches": [dict(item) for item in self.fetches],
                "verifications": {key: dict(value) for key, value in self.verifications.items()},
                "snapshots": {key: dict(value) for key, value in self.snapshots.items()},
            }


EVIDENCE = EvidenceRecorder()


def github_build_info(root_dir: Path) -> Dict[str, Any]:
    """Describe the build environment without inventing values."""
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    bot_login = "github-actions[bot]"
    signer_login = ""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        server = os.environ.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
        run_id = os.environ.get("GITHUB_RUN_ID") or ""
        return {
            "environment": "github-actions",
            "repository": repository,
            "bot_login": bot_login,
            "signer_login": signer_login,
            "workflow": os.environ.get("GITHUB_WORKFLOW") or "",
            "workflow_ref": os.environ.get("GITHUB_WORKFLOW_REF") or "",
            "workflow_sha": os.environ.get("GITHUB_WORKFLOW_SHA") or "",
            "job": os.environ.get("GITHUB_JOB") or "",
            "event_name": os.environ.get("GITHUB_EVENT_NAME") or "",
            "logs_artifact": "logs",
            "run_id": run_id,
            "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT") or "",
            "run_url": f"{server}/{repository}/actions/runs/{run_id}" if run_id else "",
            "source_commit": os.environ.get("GITHUB_SHA") or "",
            "source_ref": os.environ.get("GITHUB_REF") or "",
            "actor": os.environ.get("GITHUB_ACTOR") or "",
        }

    commit = ""
    try:
        completed = subprocess.run(
            ["git", "-C", str(root_dir), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        commit = completed.stdout.strip() if completed.returncode == 0 else ""
    except Exception:
        commit = ""
    return {
        "environment": "local",
        "repository": repository,
        "bot_login": bot_login,
        "workflow": "",
        "job": "",
        "run_id": "",
        "run_attempt": "",
        "run_url": "",
        "source_commit": commit,
        "source_ref": "",
        "actor": "",
    }


def _iter_published_files(stage_certs: Path, stage_html: Path) -> Iterable[Path]:
    all_dir = stage_certs / "all"
    if all_dir.is_dir():
        for item in sorted(all_dir.rglob("*")):
            if item.is_file():
                yield item
    for name in (
        "index.json",
        "index.js",
        "catalog.xml",
        "catalog.xsl",
        "catalog.xsd",
        "catalog.html",
    ):
        candidate = stage_certs / name
        if candidate.is_file():
            yield candidate
    if stage_html.is_file():
        yield stage_html


def collect_artifacts(stage_certs: Path, stage_html: Path) -> List[Dict[str, Any]]:
    """Hash every aggregate artifact users download or execute."""
    root = stage_html.parent
    artifacts: List[Dict[str, Any]] = []
    for path in _iter_published_files(stage_certs, stage_html):
        relative = path.relative_to(root).as_posix()
        data = path.read_bytes()
        artifacts.append(
            {
                "path": relative,
                "bytes": len(data),
                "sha256": sha256_hex(data),
            }
        )
    return artifacts


def collect_named_artifacts(
    root_dir: Path, relative_paths: Sequence[str]
) -> List[Dict[str, Any]]:
    """Hash published files that live outside the staged certificate tree."""
    artifacts: List[Dict[str, Any]] = []
    for relative in relative_paths:
        path = root_dir / relative
        if not path.is_file():
            continue
        data = path.read_bytes()
        artifacts.append(
            {
                "path": relative,
                "bytes": len(data),
                "sha256": sha256_hex(data),
            }
        )
    return artifacts


def _library_lines(stage_certs: Path) -> List[str]:
    lines: List[str] = []
    for path in sorted(stage_certs.glob("*.crt")):
        if not path.is_file():
            continue
        lines.append(f"{sha256_hex(path.read_bytes())}  certs/{path.name}\n")
    return lines


def library_digest(stage_certs: Path) -> Dict[str, Any]:
    """Commit to every individual .crt without bloating the evidence file."""
    lines = _library_lines(stage_certs)
    payload = "".join(lines).encode("utf-8")
    return {"count": len(lines), "sha256": sha256_hex(payload)}


def artifacts_digest(artifacts: Sequence[Dict[str, Any]]) -> str:
    lines = [
        f"{item['path']}\x00{item['bytes']}\x00{item['sha256']}\n"
        for item in sorted(artifacts, key=lambda item: item["path"])
    ]
    return sha256_hex("".join(lines).encode("utf-8"))


def build_evidence_document(
    *,
    build: Dict[str, Any],
    sources: Sequence[Dict[str, Any]],
    artifacts: Sequence[Dict[str, Any]],
    library: Dict[str, Any],
    recorder: EvidenceRecorder,
    certificate_count: int,
    generated_at: Optional[str] = None,
    set_equality: Optional[Sequence[Dict[str, Any]]] = None,
    completeness: Optional[Dict[str, Any]] = None,
    inputs: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Assemble the published evidence document (without its own digest)."""
    recorded = recorder.as_dict()
    document: Dict[str, Any] = {
        "schema": SCHEMA_ID,
        "generated_at": generated_at or utc_now_iso(),
        "build": build,
        "certificate_count": certificate_count,
        "sources": list(sources),
        "fetches": recorded["fetches"],
        "verifications": recorded["verifications"],
        "snapshots": recorded["snapshots"],
        "artifacts": list(artifacts),
        "library": library,
        "artifacts_digest": "sha256:" + artifacts_digest(artifacts),
    }
    if set_equality is not None:
        document["set_equality"] = list(set_equality)
    if completeness is not None:
        document["completeness"] = dict(completeness)
    if inputs is not None:
        document["inputs"] = dict(inputs)
    document["evidence_digest"] = "sha256:" + canonical_digest(document)
    return document


def write_evidence(
    document: Dict[str, Any],
    output_dir: Path,
) -> Dict[str, str]:
    """Write the single evidence.json file and SHA256SUMS."""
    output_dir.mkdir(parents=True, exist_ok=True)
    evidence_path = output_dir / "evidence.json"
    payload = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    evidence_path.write_text(payload, encoding="utf-8")

    evidence_bytes = evidence_path.read_bytes()
    evidence_sha = sha256_hex(evidence_bytes)
    lines = [
        f"{item['sha256']}  {item['path']}" for item in document.get("artifacts", [])
    ]
    sums_path = output_dir / "SHA256SUMS"
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "evidence_path": str(evidence_path),
        "evidence_sha256": evidence_sha,
        "evidence_bytes": str(len(evidence_bytes)),
        "sha256sums_path": str(sums_path),
    }
