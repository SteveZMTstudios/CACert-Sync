"""CCADB snapshot parsing, count checks, and set comparison.

CCADB signs nothing.  The only statements this project may make about it are:

* "these are the bytes the endpoint returned at this time" (snapshot record),
* "relative to that snapshot, no record was silently dropped" (counts + ledger).

This module implements the second half.  It deliberately keeps raw rows instead
of collapsing them into a fingerprint list, so that every exclusion can be
traced back to a record id, a removal date, and an approval bug.
"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class IncompleteSnapshotError(ValueError):
    """Raised when a CCADB snapshot fails its own count invariants."""


def normalize_hex(value: str) -> str:
    text = (value or "").strip().replace(":", "").replace(" ", "").upper()
    return text


def is_valid_fingerprint(value: str) -> bool:
    return bool(_HEX64_RE.match(value or ""))


def _pick(row: Dict[str, str], *names: str) -> str:
    for name in names:
        if name in row and row[name]:
            return str(row[name]).strip()
    return ""


def _normalized_headers(fieldnames: Sequence[str]) -> Dict[str, str]:
    """Map case/space-insensitive header text to the real header."""
    return {" ".join(name.lower().split()): name for name in fieldnames}


def _pick_fuzzy(row: Dict[str, str], index: Dict[str, str], *names: str) -> str:
    for name in names:
        key = " ".join(name.lower().split())
        real = index.get(key)
        if real and row.get(real):
            return str(row[real]).strip()
    return ""


def _split_json_list(value: str) -> List[str]:
    if not value:
        return []
    text = value.strip()
    if not text.startswith("["):
        return [item.strip() for item in text.replace("\n", " ").split(",") if item.strip()]
    try:
        parsed = json.loads(text)
    except ValueError:
        return []
    if not isinstance(parsed, list):
        return []
    return [str(item).strip() for item in parsed if str(item).strip()]


DISTRUST_VALUES = frozenset({"distrusted", "not trusted", "blocked", "disabled", "removed"})
INCLUDED_VALUES = frozenset({"included", "trusted"})


def is_distrusted_status(value: str) -> bool:
    return (value or "").strip().lower() in DISTRUST_VALUES


def is_included_status(value: str) -> bool:
    return (value or "").strip().lower() in INCLUDED_VALUES


@dataclass(frozen=True)
class RemovedRecord:
    sha256: str
    subject_spki_sha256: str
    serial: str
    removal_bug: str
    approval_bug: str
    removed_at: str
    reason: str

    @property
    def evidence_level(self) -> str:
        """Governance trace is the only thing a removal row can offer."""
        if self.removal_bug or self.approval_bug:
            return "governance"
        return "unknown"


@dataclass(frozen=True)
class AllRecord:
    unique_id: str
    parent_unique_id: str
    sha256: str
    record_type: str
    revocation_status: str
    statuses: Dict[str, str] = field(default_factory=dict)
    purposes: Tuple[str, ...] = ()
    crl_urls: Tuple[str, ...] = ()

    @property
    def distrusted_everywhere(self) -> bool:
        values = [value for value in self.statuses.values() if value]
        if not values:
            return False
        return all(is_distrusted_status(value) for value in values) and not any(
            is_included_status(value) for value in values
        )


def parse_removed_csv_report(csv_text: str) -> Tuple[List[RemovedRecord], int]:
    """Parse the CCADB Removed report and count rows rejected for bad data.

    A non-empty row whose fingerprint is not 64 hex characters is returned in
    the dropped count instead of being silently skipped: dropping a removal row
    would republish a withdrawn root.
    """
    reader = csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff")))
    if not reader.fieldnames:
        raise IncompleteSnapshotError("CCADB Removed CSV has no header")
    index = _normalized_headers(reader.fieldnames)
    if "sha-256 fingerprint" not in index:
        raise IncompleteSnapshotError("CCADB Removed CSV missing 'SHA-256 Fingerprint' column")

    rows: List[RemovedRecord] = []
    dropped = 0
    for raw in reader:
        extra = raw.get(None)
        extra_values = extra if isinstance(extra, list) else []
        extra_nonblank = any(isinstance(value, str) and value.strip() for value in extra_values)
        header_values = [value for key, value in raw.items() if key is not None]
        header_nonblank = any(
            isinstance(value, str) and value.strip() for value in header_values
        )
        if not header_nonblank and not extra_nonblank:
            continue
        if extra_nonblank or any(not isinstance(value, str) for value in header_values):
            dropped += 1
            continue
        raw_sha = _pick_fuzzy(raw, index, "SHA-256 Fingerprint")
        sha256 = normalize_hex(raw_sha)
        if not is_valid_fingerprint(sha256):
            dropped += 1
            continue
        rows.append(
            RemovedRecord(
                sha256=sha256,
                subject_spki_sha256=normalize_hex(
                    _pick_fuzzy(raw, index, "Subject + SPKI SHA256", "Subject and SPKI SHA256")
                ),
                serial=normalize_hex(
                    _pick_fuzzy(raw, index, "Certificate Serial Number", "Serial Number")
                ),
                removal_bug=_pick_fuzzy(
                    raw, index, "Removal Bug No. or Date", "Removal Bug", "Removal Bug Number"
                ),
                approval_bug=_pick_fuzzy(
                    raw, index, "Approval Bug No. or Date", "Approval Bug", "Approval Bug Number"
                ),
                removed_at=_pick_fuzzy(raw, index, "Removal Date", "Date Removed"),
                reason=_pick_fuzzy(raw, index, "Comments", "Removal Reason"),
            )
        )
    return rows, dropped


def parse_removed_csv(csv_text: str) -> List[RemovedRecord]:
    """Parse the CCADB Removed report into typed rows."""
    rows, _dropped = parse_removed_csv_report(csv_text)
    return rows


def _require_column(index: Dict[str, str], label: str, candidates: Sequence[str]) -> None:
    """Fail closed when a security-relevant column disappears.

    A renamed status or capability column would otherwise parse to an empty
    string, which weakens distrust detection and purpose tagging without
    changing the row count.
    """
    if not any(" ".join(name.lower().split()) in index for name in candidates):
        raise IncompleteSnapshotError(
            f"CCADB AllRecords missing {label} column (looked for: {', '.join(candidates)})"
        )


def parse_all_records_csv_report(csv_text: str) -> Tuple[List[AllRecord], int]:
    """Parse CCADB AllCertificateRecords, counting rows rejected for bad data."""
    reader = csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff")))
    if not reader.fieldnames:
        raise IncompleteSnapshotError("CCADB AllRecords CSV has no header")
    index = _normalized_headers(reader.fieldnames)
    if "sha-256 fingerprint" not in index:
        raise IncompleteSnapshotError("CCADB AllRecords CSV missing 'SHA-256 Fingerprint' column")

    status_columns = (
        ("apple", ("Apple Status",)),
        ("chrome", ("Chrome Status", "Google Chrome Status")),
        ("microsoft", ("Microsoft Status",)),
        ("mozilla", ("Mozilla Status",)),
    )
    capability_columns = (
        ("tls", ("TLS Capable", "TLS Capable?")),
        ("codesign", ("Code Signing Capable", "Code Signing Capable?")),
        ("email", ("S/MIME Capable", "S/MIME Capable?")),
    )
    for _name, names in status_columns:
        _require_column(index, names[0], names)
    for _name, names in capability_columns:
        _require_column(index, names[0], names)
    _require_column(index, "Revocation Status", ("Revocation Status",))
    _require_column(
        index,
        "Certificate Record Type",
        ("CertificateRecordType", "Certificate Record Type"),
    )

    rows: List[AllRecord] = []
    dropped = 0
    for raw in reader:
        extra = raw.get(None)
        extra_values = extra if isinstance(extra, list) else []
        extra_nonblank = any(isinstance(value, str) and value.strip() for value in extra_values)
        header_values = [value for key, value in raw.items() if key is not None]
        header_nonblank = any(
            isinstance(value, str) and value.strip() for value in header_values
        )
        if not header_nonblank and not extra_nonblank:
            continue
        if extra_nonblank or any(not isinstance(value, str) for value in header_values):
            dropped += 1
            continue
        sha256 = normalize_hex(_pick_fuzzy(raw, index, "SHA-256 Fingerprint"))
        if not is_valid_fingerprint(sha256):
            dropped += 1
            continue
        statuses = {
            name: _pick_fuzzy(raw, index, *names) for name, names in status_columns
        }
        purposes = tuple(
            name
            for name, names in capability_columns
            if _pick_fuzzy(raw, index, *names).lower() in ("true", "yes", "1")
        )
        crl_urls = tuple(
            _split_json_list(
                _pick_fuzzy(
                    raw,
                    index,
                    "JSON Array of All Full CRL URLs",
                    "JSON Array of Partitioned CRLs",
                    "JSON Array of CRL URLs",
                    "Full CRL Issued By This CA",
                )
            )
        )
        rows.append(
            AllRecord(
                unique_id=_pick_fuzzy(
                    raw, index, "CCADBUniqueID", "CCADB Unique ID", "Salesforce Record ID"
                ),
                parent_unique_id=_pick_fuzzy(
                    raw,
                    index,
                    "ParentCCADBUniqueID",
                    "Parent CCADB Unique ID",
                    "Parent Salesforce Record ID",
                ),
                sha256=sha256,
                record_type=_pick_fuzzy(raw, index, "CertificateRecordType", "Certificate Record Type"),
                revocation_status=_pick_fuzzy(raw, index, "Revocation Status"),
                statuses=statuses,
                purposes=purposes,
                crl_urls=crl_urls,
            )
        )
    return rows, dropped


def parse_all_records_csv(csv_text: str) -> List[AllRecord]:
    """Parse CCADB AllCertificateRecords into typed rows."""
    rows, _dropped = parse_all_records_csv_report(csv_text)
    return rows


@dataclass(frozen=True)
class CountReport:
    """Evidence that a snapshot is internally complete."""

    label: str
    rows: int
    unique_ids: int
    unique_fingerprints: int
    expected_total: Optional[int] = None
    missing_ids: int = 0
    duplicate_ids: int = 0
    duplicate_fingerprints: int = 0
    dropped_rows: int = 0
    duplicates_forbidden: bool = False
    ids_required: bool = False

    @property
    def ok(self) -> bool:
        if self.rows <= 0:
            return False
        if self.missing_ids or self.duplicate_ids or self.dropped_rows:
            return False
        if self.duplicates_forbidden and self.duplicate_fingerprints:
            return False
        if self.ids_required and self.unique_ids != self.rows:
            return False
        if self.expected_total is not None and self.rows != self.expected_total:
            return False
        return True

    def as_dict(self) -> Dict[str, object]:
        return {
            "label": self.label,
            "rows": self.rows,
            "unique_ids": self.unique_ids,
            "unique_fingerprints": self.unique_fingerprints,
            "expected_total": self.expected_total,
            "missing_ids": self.missing_ids,
            "duplicate_ids": self.duplicate_ids,
            "duplicate_fingerprints": self.duplicate_fingerprints,
            "dropped_rows": self.dropped_rows,
            "duplicates_forbidden": self.duplicates_forbidden,
            "ids_required": self.ids_required,
            "ok": self.ok,
        }


def count_report(
    label: str,
    rows: Sequence[object],
    *,
    id_getter=lambda row: getattr(row, "unique_id", ""),
    fingerprint_getter=lambda row: getattr(row, "sha256", ""),
    expected_total: Optional[int] = None,
    dropped_rows: int = 0,
    duplicates_forbidden: bool = False,
    ids_required: bool = False,
) -> CountReport:
    """Summarize row/id/fingerprint counts for one snapshot."""
    ids = [id_getter(row) for row in rows]
    ids = [value for value in ids if value]
    fingerprints = [fingerprint_getter(row) for row in rows]
    fingerprints = [value for value in fingerprints if value]

    unique_ids = len(set(ids))
    duplicate_ids = len(ids) - unique_ids
    unique_fingerprints = len(set(fingerprints))
    duplicate_fingerprints = len(fingerprints) - unique_fingerprints
    missing_ids = 0
    if expected_total is not None and expected_total > 0:
        missing_ids = max(0, expected_total - len(rows))
    return CountReport(
        label=label,
        rows=len(rows),
        unique_ids=unique_ids,
        unique_fingerprints=unique_fingerprints,
        expected_total=expected_total,
        missing_ids=missing_ids,
        duplicate_ids=duplicate_ids,
        duplicate_fingerprints=duplicate_fingerprints,
        dropped_rows=dropped_rows,
        duplicates_forbidden=duplicates_forbidden,
        ids_required=ids_required,
    )


def require_counts(report: CountReport) -> None:
    """Fail closed when a snapshot contradicts its own counters."""
    if report.rows <= 0:
        raise IncompleteSnapshotError(f"{report.label}: snapshot returned 0 rows")
    if report.duplicate_ids:
        raise IncompleteSnapshotError(
            f"{report.label}: {report.duplicate_ids} duplicate record ids"
        )
    if report.dropped_rows:
        raise IncompleteSnapshotError(
            f"{report.label}: {report.dropped_rows} rows dropped for invalid data"
        )
    if report.duplicates_forbidden and report.duplicate_fingerprints:
        raise IncompleteSnapshotError(
            f"{report.label}: {report.duplicate_fingerprints} duplicate fingerprints"
        )
    if report.ids_required and report.unique_ids != report.rows:
        raise IncompleteSnapshotError(
            f"{report.label}: {report.rows - report.unique_ids} rows without a unique id"
        )
    if report.expected_total is not None and report.rows != report.expected_total:
        raise IncompleteSnapshotError(
            f"{report.label}: CSV has {report.rows} rows, upstream reports "
            f"{report.expected_total}"
        )


def diff_ids(previous: Iterable[str], current: Iterable[str]) -> Dict[str, List[str]]:
    """Compute the append-only ledger delta between two snapshots."""
    prev = {value for value in previous if value}
    cur = {value for value in current if value}
    return {"added": sorted(cur - prev), "removed": sorted(prev - cur)}


@dataclass(frozen=True)
class SetEquality:
    label: str
    missing: Tuple[str, ...]
    extra: Tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.missing and not self.extra

    def as_dict(self) -> Dict[str, object]:
        return {
            "label": self.label,
            "missing": list(self.missing),
            "extra": list(self.extra),
            "missing_count": len(self.missing),
            "extra_count": len(self.extra),
            "ok": self.ok,
        }


def compare_sets(label: str, expected: Iterable[str], published: Iterable[str]) -> SetEquality:
    """Bidirectional set comparison: nothing missing, nothing extra."""
    exp = {value.lower() for value in expected if value}
    pub = {value.lower() for value in published if value}
    return SetEquality(
        label=label,
        missing=tuple(sorted(exp - pub)),
        extra=tuple(sorted(pub - exp)),
    )


def fetch_ccadb_total(url: str, timeout: int = 60) -> Dict[str, object]:
    """Read the upstream record count from the first API page.

    One request only: CCADB asks consumers to stay at or below one call per day,
    so walking all 105 pages in every build would be abusive.  The count is
    enough to check the CSV snapshot; the records themselves come from the CSV.
    """
    from .sources import http_post_bytes

    raw, _headers = http_post_bytes(
        url, b"{}", timeout=timeout, snapshot="ccadb_api_total"
    )
    payload = json.loads(raw)
    meta = payload.get("Meta") or {}
    pagination = meta.get("Pagination") or {}
    total = pagination.get("TotalRecords")
    if not isinstance(total, int) or total <= 0:
        raise IncompleteSnapshotError("CCADB API did not report TotalRecords")
    return {
        "total_records": total,
        "total_pages": pagination.get("TotalPages"),
        "page_size": pagination.get("MaxPageSize"),
        "date_time": meta.get("Date/Time", ""),
    }


def load_total_cache(path) -> Optional[Dict[str, object]]:
    """Read the last CCADB count response, if any."""
    import json as _json
    from pathlib import Path as _Path

    file = _Path(path)
    if not file.is_file():
        return None
    try:
        payload = _json.loads(file.read_text(encoding="utf-8"))
    except Exception:
        return None
    return payload if isinstance(payload, dict) else None


def save_total_cache(path, info: Dict[str, object], fetched_at: str) -> None:
    """Persist the count response so retries do not exceed CCADB's rate advice."""
    import json as _json
    import os as _os
    from pathlib import Path as _Path

    file = _Path(path)
    file.parent.mkdir(parents=True, exist_ok=True)
    payload = dict(info)
    payload["fetched_at"] = fetched_at
    temp = file.with_suffix(file.suffix + ".tmp")
    temp.write_text(
        _json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    _os.replace(temp, file)


def cache_is_fresh(cache: Optional[Dict[str, object]], hours: int = 20) -> bool:
    import datetime as _dt

    if not cache or not cache.get("fetched_at"):
        return False
    try:
        fetched = _dt.datetime.fromisoformat(str(cache["fetched_at"]).replace("Z", "+00:00"))
    except ValueError:
        return False
    if fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=_dt.timezone.utc)
    age = _dt.datetime.now(_dt.timezone.utc) - fetched
    return _dt.timedelta(0) <= age < _dt.timedelta(hours=hours)


def build_ledger(
    previous: Optional[Dict[str, object]],
    ids: Iterable[str],
    removed_by_id: Dict[str, str],
    *,
    snapshot_sha256: str,
    recorded_at: str,
) -> Dict[str, object]:
    """Extend the append-only record-id ledger and verify every delta.

    ``removed_by_id`` maps a disappearing record id to the removal evidence
    (a Bugzilla URL or "crl:<url>").  A record that vanishes with no evidence
    is a build failure, not a warning.
    """
    current = sorted({value for value in ids if value})
    if previous and isinstance(previous.get("ids"), list):
        prev_ids = {str(value) for value in previous["ids"]}
    else:
        prev_ids = set()

    delta = diff_ids(prev_ids, current)
    unaccounted = [rid for rid in delta["removed"] if not removed_by_id.get(rid)]
    # New record ids are not automatically errors: they are classified by the
    # trust policy, which records whether the certificate was published or
    # excluded with a reason.  The ledger only proves nothing disappeared.
    added_unclassified: List[str] = []

    ledger: Dict[str, object] = {
        "snapshot_sha256": snapshot_sha256,
        "recorded_at": recorded_at,
        "count": len(current),
        "ids": current,
        "added": delta["added"],
        "removed": [
            {"id": rid, "evidence": removed_by_id.get(rid, "")} for rid in delta["removed"]
        ],
        "unaccounted_removals": unaccounted,
        "added_unclassified": added_unclassified,
        "ok": not unaccounted,
    }
    return ledger
