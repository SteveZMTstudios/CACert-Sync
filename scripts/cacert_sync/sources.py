"""Authoritative certificate trust store fetchers and parsers."""

from __future__ import annotations

import base64
import datetime
import hashlib
import io
import logging
import re
import tarfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Sequence, Set, Tuple

import requests

from .models import CertificateIdentity, SourceResult
from .provenance import EVIDENCE, describe_tls_peer, sha256_hex, utc_now_iso

logger = logging.getLogger("ca-cert-sync")

DEFAULT_USER_AGENT = "CACert-Sync/2.0 (+https://github.com/stevezmtstudios/CACert-Sync)"
_OCTET_RE = re.compile(r"\\([0-7]{1,3})")
_PEM_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\r\n]+?)\s*-----END CERTIFICATE-----",
    re.DOTALL,
)


def _http_get(
    url: str,
    timeout: int = 30,
    max_bytes: int = 20_000_000,
    retries: int = 2,
    record_evidence: bool = True,
    snapshot: Optional[str] = None,
    revision: str = "",
    expected_sha256: str = "",
    assert_pinned: bool = False,
    pin_source: str = "",
) -> Tuple[bytes, Dict[str, str]]:
    """Fetch URL over HTTP(S) with strict status, size, and retry bounds.

    Every successful fetch is appended to the build evidence log together with
    its SHA-256, size, response headers, and the verified TLS peer.  Failed
    attempts are recorded too, so a later fallback is visible in the evidence.

    When ``snapshot`` is given, the response is also recorded as a per-source
    snapshot: the bytes we received, from which URL, at which revision.  That
    is the record that separates "upstream omitted it" from "we dropped it".
    """
    if pin_source:
        from .pinning import assert_source_url

        assert_source_url(pin_source, url)
    elif assert_pinned:
        from .pinning import assert_pinned_url

        assert_pinned_url(url)
    last_err: Optional[Exception] = None
    headers = {"User-Agent": DEFAULT_USER_AGENT}
    for attempt in range(retries + 1):
        fetched_at = utc_now_iso()
        try:
            with requests.get(url, headers=headers, timeout=timeout, stream=True) as resp:
                resp.raise_for_status()
                raw = getattr(resp, "raw", None)
                connection = getattr(raw, "_connection", None) or getattr(raw, "connection", None)
                sock = getattr(connection, "sock", None)
                tls = (
                    describe_tls_peer(sock, connection)
                    if url.lower().startswith("https://")
                    else None
                )
                response_headers = {
                    key.lower(): value
                    for key, value in resp.headers.items()
                    if key.lower() in {"content-type", "content-length", "etag", "last-modified", "server"}
                }
                chunks: List[bytes] = []
                total = 0
                for chunk in resp.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(f"Response exceeded max_bytes ({max_bytes}) for {url}")
                    chunks.append(chunk)
                body = b"".join(chunks)
                declared = resp.headers.get("Content-Length")
                encoded = bool(resp.headers.get("Content-Encoding"))
                if declared and not encoded and declared.isdigit() and int(declared) != len(body):
                    raise ValueError(
                        f"truncated response for {url}: Content-Length {declared}, read {len(body)}"
                    )
                digest = sha256_hex(body)
                if expected_sha256 and digest != expected_sha256.lower():
                    raise ValueError(
                        f"pinned digest mismatch for {url}: got {digest}, expected {expected_sha256}"
                    )
                if record_evidence:
                    EVIDENCE.record_fetch(
                        {
                            "url": url,
                            "fetched_at": fetched_at,
                            "attempt": attempt + 1,
                            "ok": True,
                            "http_status": resp.status_code,
                            "http_version": getattr(raw, "version", None),
                            "bytes": len(body),
                            "sha256": digest,
                            "headers": response_headers,
                            "tls": tls,
                            "transport": "https" if url.lower().startswith("https://") else "http",
                        }
                    )
                if snapshot:
                    EVIDENCE.record_snapshot(
                        snapshot,
                        {
                            "url": url,
                            "method": "GET",
                            "revision": revision,
                            "fetched_at": fetched_at,
                            "bytes": len(body),
                            "sha256": digest,
                            "etag": response_headers.get("etag", ""),
                            "last_modified": response_headers.get("last-modified", ""),
                            "content_length": response_headers.get("content-length", ""),
                        },
                    )
                return body, response_headers
        except Exception as exc:
            last_err = exc
            if record_evidence:
                EVIDENCE.record_failure(url, attempt + 1, f"{type(exc).__name__}: {exc}", fetched_at)
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"Failed to fetch {url}: {last_err}") from last_err


def http_get_bytes(url: str, **kwargs) -> bytes:
    """Fetch bytes and discard the response headers."""
    body, _headers = _http_get(url, **kwargs)
    return body


def http_post_bytes(
    url: str,
    data: bytes,
    *,
    timeout: int = 60,
    max_bytes: int = 20_000_000,
    snapshot: Optional[str] = None,
    revision: str = "",
    retries: int = 2,
) -> Tuple[bytes, Dict[str, str]]:
    """POST and record the transaction like a GET.

    The CCADB record count is fetched with POST.  It must go through the same
    evidence path as every other input, otherwise the number that gates
    completeness comes from an unrecorded request.
    """
    import requests

    headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Content-Type": "application/json; charset=utf-8",
    }
    last_err: Optional[Exception] = None
    for attempt in range(retries + 1):
        fetched_at = utc_now_iso()
        try:
            with requests.post(
                url, data=data, headers=headers, timeout=timeout, stream=True
            ) as resp:
                resp.raise_for_status()
                raw = getattr(resp, "raw", None)
                connection = getattr(raw, "_connection", None) or getattr(raw, "connection", None)
                sock = getattr(connection, "sock", None)
                tls = (
                    describe_tls_peer(sock, connection)
                    if url.lower().startswith("https://")
                    else None
                )
                response_headers = {
                    key.lower(): value
                    for key, value in resp.headers.items()
                    if key.lower()
                    in {"content-type", "content-length", "etag", "last-modified", "server"}
                }
                chunks: List[bytes] = []
                total = 0
                for chunk in resp.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(f"Response exceeded max_bytes ({max_bytes}) for {url}")
                    chunks.append(chunk)
                body = b"".join(chunks)
                digest = sha256_hex(body)
                EVIDENCE.record_fetch(
                    {
                        "url": url,
                        "fetched_at": fetched_at,
                        "attempt": attempt + 1,
                        "ok": True,
                        "method": "POST",
                        "http_status": resp.status_code,
                        "bytes": len(body),
                        "sha256": digest,
                        "headers": response_headers,
                        "tls": tls,
                        "transport": "https" if url.lower().startswith("https://") else "http",
                    }
                )
                if snapshot:
                    EVIDENCE.record_snapshot(
                        snapshot,
                        {
                            "url": url,
                            "method": "POST",
                            "revision": revision,
                            "fetched_at": fetched_at,
                            "bytes": len(body),
                            "sha256": digest,
                            "etag": response_headers.get("etag", ""),
                            "last_modified": response_headers.get("last-modified", ""),
                            "content_length": response_headers.get("content-length", ""),
                        },
                    )
                return body, response_headers
        except Exception as exc:
            last_err = exc
            EVIDENCE.record_failure(
                url, attempt + 1, f"{type(exc).__name__}: {exc}", fetched_at
            )
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"Failed to POST {url}: {last_err}") from last_err


def http_get_bytes_with_headers(url: str, **kwargs) -> Tuple[bytes, Dict[str, str]]:
    """Fetch bytes together with the response headers (ETag, Last-Modified)."""
    return _http_get(url, **kwargs)


def _decode_octal_lines(lines: List[str]) -> bytes:
    out = bytearray()
    for line in lines:
        for match in _OCTET_RE.finditer(line):
            out.append(int(match.group(1), 8) & 0xFF)
    return bytes(out)


def _parse_nss_distrust_after(raw_bytes: bytes) -> Optional[datetime.datetime]:
    """Parse NSS CKA_NSS_SERVER_DISTRUST_AFTER (YYMMDDHHMMSSZ) into UTC datetime."""
    if not raw_bytes:
        return None
    text = raw_bytes.decode("ascii", errors="ignore").strip().rstrip("\x00")
    match = re.match(r"^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$", text)
    if not match:
        return None
    yy, mm, dd, hh, mi, ss = (int(x) for x in match.groups())
    year = 2000 + yy if yy < 70 else 1900 + yy
    return datetime.datetime(year, mm, dd, hh, mi, ss, tzinfo=datetime.timezone.utc)


def _min_distrust_dt(
    obj: Dict[str, object],
    trust_obj: Dict[str, object],
    attr_name: str,
) -> Optional[datetime.datetime]:
    candidates = []
    for candidate_obj in (obj, trust_obj):
        raw_val = candidate_obj.get(attr_name)
        if isinstance(raw_val, bytes):
            parsed_dt = _parse_nss_distrust_after(raw_val)
            if parsed_dt is not None:
                candidates.append(parsed_dt)
    return min(candidates) if candidates else None


def parse_mozilla_certdata_with_purposes(
    text: str,
    now: Optional[datetime.datetime] = None,
) -> Tuple[List[CertificateIdentity], Set[str], Dict[str, Set[str]]]:
    """Parse Mozilla NSS certdata.txt for TLS, S/MIME, and Code Signing trust bits."""
    utc_now = now or datetime.datetime.now(datetime.timezone.utc)
    if utc_now.tzinfo is None:
        utc_now = utc_now.replace(tzinfo=datetime.timezone.utc)

    objects: List[Dict[str, object]] = []
    current: Optional[Dict[str, object]] = None
    in_multiline: Optional[str] = None
    multiline_buf: List[str] = []

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if in_multiline is not None:
            if stripped == "END":
                if current is not None:
                    current[in_multiline] = _decode_octal_lines(multiline_buf)
                in_multiline = None
                multiline_buf = []
            else:
                multiline_buf.append(stripped)
            continue

        if stripped.startswith("CKA_CLASS "):
            if current is not None:
                objects.append(current)
            parts = stripped.split()
            current = {"CKA_CLASS": parts[-1]}
            continue

        if current is None:
            continue

        m_label = re.match(r'^CKA_LABEL\s+UTF8\s+"(.*)"$', stripped)
        if m_label:
            current["CKA_LABEL"] = m_label.group(1)
            continue

        if stripped.endswith("MULTILINE_OCTAL"):
            attr_name = stripped.split()[0]
            in_multiline = attr_name
            multiline_buf = []
            continue

        if stripped.startswith("CKA_TRUST_SERVER_AUTH "):
            current["CKA_TRUST_SERVER_AUTH"] = stripped.split()[-1]
            continue

        if stripped.startswith("CKA_TRUST_EMAIL_PROTECTION "):
            current["CKA_TRUST_EMAIL_PROTECTION"] = stripped.split()[-1]
            continue

        if stripped.startswith("CKA_TRUST_CODE_SIGNING "):
            current["CKA_TRUST_CODE_SIGNING"] = stripped.split()[-1]
            continue

        if stripped.startswith("CKA_NSS_MOZILLA_CA_POLICY "):
            current["CKA_NSS_MOZILLA_CA_POLICY"] = stripped.split()[-1]
            continue

    if current is not None:
        objects.append(current)

    cert_objs: List[Dict[str, object]] = []
    trust_by_issuer_serial: Dict[Tuple[bytes, bytes], Dict[str, object]] = {}
    trust_by_label: Dict[str, Dict[str, object]] = {}

    for obj in objects:
        cls_name = obj.get("CKA_CLASS")
        if cls_name == "CKO_CERTIFICATE" and isinstance(obj.get("CKA_VALUE"), bytes):
            cert_objs.append(obj)
        elif cls_name == "CKO_NSS_TRUST":
            issuer_b = obj.get("CKA_ISSUER")
            serial_b = obj.get("CKA_SERIAL_NUMBER")
            if isinstance(issuer_b, bytes) and isinstance(serial_b, bytes):
                trust_by_issuer_serial[(issuer_b, serial_b)] = obj
            label = obj.get("CKA_LABEL")
            if isinstance(label, str) and label:
                trust_by_label[label] = obj

    trusted: List[CertificateIdentity] = []
    distrusted_sha256: Set[str] = set()
    purposes_by_sha256: Dict[str, Set[str]] = {}

    for obj in cert_objs:
        der_bytes = obj["CKA_VALUE"]
        assert isinstance(der_bytes, bytes)
        try:
            identity = CertificateIdentity.from_der(der_bytes)
        except Exception:
            continue

        issuer_b = obj.get("CKA_ISSUER")
        serial_b = obj.get("CKA_SERIAL_NUMBER")
        trust_obj = None
        if isinstance(issuer_b, bytes) and isinstance(serial_b, bytes):
            trust_obj = trust_by_issuer_serial.get((issuer_b, serial_b))
        if trust_obj is None:
            label = obj.get("CKA_LABEL")
            if isinstance(label, str):
                trust_obj = trust_by_label.get(label)

        if trust_obj is None:
            continue

        server_trust = trust_obj.get("CKA_TRUST_SERVER_AUTH")
        email_trust = trust_obj.get("CKA_TRUST_EMAIL_PROTECTION")
        code_trust = trust_obj.get("CKA_TRUST_CODE_SIGNING")

        server_distrust_dt = _min_distrust_dt(obj, trust_obj, "CKA_NSS_SERVER_DISTRUST_AFTER")
        email_distrust_dt = _min_distrust_dt(obj, trust_obj, "CKA_NSS_EMAIL_DISTRUST_AFTER")

        purposes: Set[str] = set()
        if server_trust == "CKT_NSS_TRUSTED_DELEGATOR":
            if server_distrust_dt is None or utc_now < server_distrust_dt:
                purposes.add("tls")
        if email_trust == "CKT_NSS_TRUSTED_DELEGATOR":
            if email_distrust_dt is None or utc_now < email_distrust_dt:
                purposes.add("email")
        if code_trust == "CKT_NSS_TRUSTED_DELEGATOR":
            purposes.add("codesign")

        if purposes:
            trusted.append(identity)
            purposes_by_sha256[identity.sha256] = purposes
            continue

        explicitly_untrusted = any(
            t == "CKT_NSS_NOT_TRUSTED" for t in (server_trust, email_trust, code_trust)
        )
        past_distrust = (server_distrust_dt is not None and utc_now >= server_distrust_dt) or (
            email_distrust_dt is not None and utc_now >= email_distrust_dt
        )
        if explicitly_untrusted or past_distrust:
            distrusted_sha256.add(identity.sha256)

    return trusted, distrusted_sha256, purposes_by_sha256


def parse_mozilla_certdata(
    text: str,
    now: Optional[datetime.datetime] = None,
) -> Tuple[List[CertificateIdentity], Set[str]]:
    """Parse Mozilla NSS certdata.txt pairing certificate and trust objects."""
    trusted, distrusted, _ = parse_mozilla_certdata_with_purposes(text, now=now)
    return trusted, distrusted


def fetch_mozilla_certdata(
    urls: List[str],
    now: Optional[datetime.datetime] = None,
    revision: str = "",
) -> SourceResult:
    """Download and parse Mozilla NSS certdata.txt from a pinned changeset."""
    errors: List[str] = []
    for url in urls:
        try:
            raw = http_get_bytes(
                url,
                timeout=45,
                max_bytes=25_000_000,
                snapshot="mozilla_nss",
                revision=revision,
                pin_source="mozilla_nss",
            )
            text = raw.decode("utf-8", errors="replace")
            trusted, distrusted, purposes_by_sha256 = parse_mozilla_certdata_with_purposes(
                text, now=now
            )
            if not trusted:
                raise ValueError("Parsed 0 trusted certificates from Mozilla certdata.txt")
            return SourceResult(
                source="mozilla_nss",
                certs=trusted,
                ok=True,
                metadata={
                    "url": url,
                    "revision": revision,
                    "raw_sha256": sha256_hex(raw),
                    "raw_bytes": len(raw),
                    "distrusted_sha256": distrusted,
                    "purposes_by_sha256": purposes_by_sha256,
                },
            )
        except Exception as exc:
            errors.append(f"{url}: {exc}")

    return SourceResult(
        source="mozilla_nss",
        certs=[],
        ok=False,
        error="; ".join(errors),
    )


def _strip_proto_comments(text: str) -> str:
    """Remove protobuf text-format ``#`` comments that are outside strings."""
    out: List[str] = []
    in_string = False
    idx = 0
    length = len(text)
    while idx < length:
        ch = text[idx]
        if in_string:
            out.append(ch)
            if ch == "\\" and idx + 1 < length:
                out.append(text[idx + 1])
                idx += 2
                continue
            if ch == '"':
                in_string = False
            idx += 1
            continue
        if ch == "#":
            newline = text.find("\n", idx)
            if newline < 0:
                break
            out.append("\n")
            idx = newline + 1
            continue
        if ch == '"':
            in_string = True
        out.append(ch)
        idx += 1
    return "".join(out)


def _extract_brace_blocks(text: str, keyword: str) -> List[str]:
    """Extract top-level `{ ... }` blocks preceded by `<keyword>`.

    The scan that locates the keyword skips comments and strings, otherwise a
    comment mentioning `trust_anchors {` would swallow the next real block.
    """
    blocks: List[str] = []
    pattern = re.compile(rf"\b{re.escape(keyword)}\s*\{{")
    idx = 0
    length = len(text)
    in_string = False
    while idx < length:
        ch = text[idx]
        if in_string:
            if ch == "\\" and idx + 1 < length:
                idx += 2
                continue
            if ch == '"':
                in_string = False
            idx += 1
            continue
        if ch == "#":
            newline = text.find("\n", idx)
            idx = length if newline < 0 else newline + 1
            continue
        if ch == '"':
            in_string = True
            idx += 1
            continue
        match = pattern.match(text, idx)
        if not match:
            idx += 1
            continue
        brace_start = match.end() - 1
        depth = 0
        j = brace_start
        inner_string = False
        while j < length:
            inner = text[j]
            if inner_string:
                if inner == "\\" and j + 1 < length:
                    j += 2
                    continue
                if inner == '"':
                    inner_string = False
            elif inner == "#":
                newline = text.find("\n", j)
                if newline < 0:
                    j = length
                    continue
                j = newline + 1
                continue
            elif inner == '"':
                inner_string = True
            elif inner == "{":
                depth += 1
            elif inner == "}":
                depth -= 1
                if depth == 0:
                    blocks.append(text[brace_start + 1 : j])
                    idx = j + 1
                    break
            j += 1
        else:
            break
    return blocks


def _is_chrome_anchor_expired(block: str, now_ts: float) -> bool:
    """Return True only when all constraint paths in a trust_anchor are expired."""
    constraint_blocks = _extract_brace_blocks(block, "constraints")
    if not constraint_blocks:
        return False

    has_active_path = False
    has_sct_expiry = False
    for cblock in constraint_blocks:
        m_sct = re.search(r"sct_not_after_sec\s*:\s*(\d+)", cblock)
        if not m_sct:
            has_active_path = True
            continue
        has_sct_expiry = True
        if int(m_sct.group(1)) > now_ts:
            has_active_path = True

    return has_sct_expiry and not has_active_path


def parse_chrome_root_store_report(
    textproto_text: str,
    certs_text: str,
    now: Optional[datetime.datetime] = None,
) -> Tuple[List[CertificateIdentity], Set[str], int, int]:
    """Parse Chromium root_store and count anchors that could not be resolved.

    Returns (trusted, distrusted, missing_cert, blocks_without_hash).  Missing
    anchors are counted instead of silently skipped: a truncated
    root_store.certs would otherwise shrink the published set unnoticed.
    """
    utc_now = now or datetime.datetime.now(datetime.timezone.utc)
    if utc_now.tzinfo is None:
        utc_now = utc_now.replace(tzinfo=datetime.timezone.utc)
    now_ts = utc_now.timestamp()

    certs_by_sha256: Dict[str, CertificateIdentity] = {}
    for match in _PEM_RE.finditer(certs_text):
        pem_block = (
            "-----BEGIN CERTIFICATE-----\n"
            + match.group(1).strip()
            + "\n-----END CERTIFICATE-----\n"
        )
        try:
            identity = CertificateIdentity.from_pem(pem_block)
            certs_by_sha256[identity.sha256] = identity
        except Exception:
            continue

    trusted: List[CertificateIdentity] = []
    distrusted_sha256: Set[str] = set()
    seen: Set[str] = set()
    missing_cert = 0
    blocks_without_hash = 0

    for block in _extract_brace_blocks(textproto_text, "trust_anchors"):
        clean_block = _strip_proto_comments(block)
        m_hash = re.search(r'sha256_hex\s*:\s*"([0-9a-fA-F]{64})"', clean_block)
        if not m_hash:
            blocks_without_hash += 1
            continue
        sha256_hex = m_hash.group(1).lower()
        if sha256_hex in seen:
            continue
        seen.add(sha256_hex)

        if _is_chrome_anchor_expired(clean_block, now_ts):
            distrusted_sha256.add(sha256_hex)
            continue

        identity = certs_by_sha256.get(sha256_hex)
        if identity is not None:
            trusted.append(identity)
        else:
            missing_cert += 1

    return trusted, distrusted_sha256, missing_cert, blocks_without_hash


def parse_chrome_root_store(
    textproto_text: str,
    certs_text: str,
    now: Optional[datetime.datetime] = None,
) -> Tuple[List[CertificateIdentity], Set[str]]:
    """Parse Chromium root_store.textproto + root_store.certs.

    Only `trust_anchors` blocks are admitted; `additional_certs` (intermediate
    elision certificates) are excluded.
    """
    trusted, distrusted, _missing, _no_hash = parse_chrome_root_store_report(
        textproto_text, certs_text, now=now
    )
    return trusted, distrusted


def _decode_chrome_payload(url: str, raw: bytes) -> str:
    if "format=TEXT" in url:
        compact = re.sub(rb"\s+", b"", raw)
        return base64.b64decode(compact, validate=True).decode("utf-8", errors="replace")
    return raw.decode("utf-8", errors="replace")


def git_blob_sha1(data: bytes) -> str:
    """Git object id of a blob, the content address a commit pins it to."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def fetch_chrome_root_store(
    textproto_urls: str | List[str],
    certs_urls: str | List[str],
    now: Optional[datetime.datetime] = None,
    revision: str = "",
) -> SourceResult:
    """Download and parse Chrome Root Store with Gitiles + GitHub Raw mirror fallback."""
    tp_list = [textproto_urls] if isinstance(textproto_urls, str) else list(textproto_urls)
    cr_list = [certs_urls] if isinstance(certs_urls, str) else list(certs_urls)
    errors: List[str] = []

    for tp_url, cr_url in zip(tp_list, cr_list):
        try:
            tp_raw = http_get_bytes(
                tp_url,
                timeout=45,
                max_bytes=10_000_000,
                snapshot="chrome_root_store.textproto",
                revision=revision,
                pin_source="chrome_root_store",
            )
            cr_raw = http_get_bytes(
                cr_url,
                timeout=45,
                max_bytes=15_000_000,
                snapshot="chrome_root_store.certs",
                revision=revision,
                pin_source="chrome_root_store",
            )
            tp_text = _decode_chrome_payload(tp_url, tp_raw)
            cr_text = _decode_chrome_payload(cr_url, cr_raw)
            trusted, distrusted, missing_cert, no_hash = parse_chrome_root_store_report(
                tp_text, cr_text, now=now
            )
            if missing_cert or no_hash:
                raise ValueError(
                    "Chrome Root Store anchors could not be resolved: "
                    f"missing_cert={missing_cert} blocks_without_hash={no_hash}"
                )
            if not trusted:
                raise ValueError("Parsed 0 trusted certificates from Chrome Root Store")
            return SourceResult(
                source="chrome_root_store",
                certs=trusted,
                ok=True,
                metadata={
                    "url": tp_url,
                    "certs_url": cr_url,
                    "revision": revision,
                    "textproto_blob_sha1": git_blob_sha1(tp_text.encode("utf-8")),
                    "certs_blob_sha1": git_blob_sha1(cr_text.encode("utf-8")),
                    "textproto_sha256": sha256_hex(tp_raw),
                    "textproto_bytes": len(tp_raw),
                    "certs_sha256": sha256_hex(cr_raw),
                    "certs_bytes": len(cr_raw),
                    "distrusted_sha256": distrusted,
                },
            )
        except Exception as exc:
            errors.append(f"{tp_url}: {exc}")

    return SourceResult(
        source="chrome_root_store",
        certs=[],
        ok=False,
        error="; ".join(errors),
    )


def _fetch_verified_windows_crt(cert_cdn_base: str, sha1_hex: str) -> Optional[CertificateIdentity]:
    url = f"{cert_cdn_base.rstrip('/')}/{sha1_hex.upper()}.crt"
    # One CTL can reference hundreds of certificates; record the CTL signature
    # and a combined digest instead of hundreds of near-identical entries.
    der_bytes = http_get_bytes(
        url, timeout=20, max_bytes=1_000_000, retries=1, record_evidence=False
    )
    actual_sha1 = hashlib.sha1(der_bytes).hexdigest().lower()
    if actual_sha1 != sha1_hex.lower():
        raise ValueError(
            f"Windows CTL CDN hash mismatch for {sha1_hex}: got {actual_sha1}"
        )
    return CertificateIdentity.from_der(der_bytes)


def fetch_windows_authroot_certs(
    authroot_url: str,
    cert_cdn_base: str,
    known_certs_by_sha1: Optional[Dict[str, CertificateIdentity]] = None,
    trusted_root_certs: Optional[Sequence[CertificateIdentity]] = None,
    authroot_cab_bytes: Optional[bytes] = None,
    max_workers: int = 12,
) -> SourceResult:
    """Fetch & cryptographically verify Windows authrootstl.cab, then download incremental .crt files."""
    from .revocation import parse_windows_stl_hashes, verify_and_extract_cab_stl

    try:
        cab_bytes = (
            authroot_cab_bytes
            if authroot_cab_bytes is not None
            else http_get_bytes(authroot_url, timeout=30, max_bytes=10_000_000)
        )
        stl_bytes = verify_and_extract_cab_stl(
            cab_bytes, trusted_root_certs=trusted_root_certs
        )
        _, win_sha1, _ = parse_windows_stl_hashes(stl_bytes)
        if not win_sha1:
            raise ValueError("Parsed 0 SHA-1 entries from authroot.stl")

        known = known_certs_by_sha1 or {}
        certs: List[CertificateIdentity] = []
        missing_hashes: List[str] = []
        for sha1 in sorted(win_sha1):
            if sha1 in known:
                certs.append(known[sha1])
            else:
                missing_hashes.append(sha1)

        fetch_errors = 0
        if missing_hashes:
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                future_map = {
                    pool.submit(_fetch_verified_windows_crt, cert_cdn_base, sha1): sha1
                    for sha1 in missing_hashes
                }
                for fut in as_completed(future_map):
                    sha1 = future_map[fut]
                    try:
                        cert = fut.result()
                        if cert is not None:
                            certs.append(cert)
                    except Exception as exc:
                        fetch_errors += 1
                        logger.debug(f"Windows CTL CDN fetch skipped for {sha1}: {exc}")

        return SourceResult(
            source="windows_authroot",
            certs=certs,
            ok=True,
            metadata={
                "url": authroot_url,
                "authroot_cab_sha256": sha256_hex(cab_bytes),
                "authroot_cab_bytes": len(cab_bytes),
                "stl_hash_count": len(win_sha1),
                "stl_sha1_digest": hashlib.sha256(
                    "\n".join(sorted(win_sha1)).encode("ascii")
                ).hexdigest(),
                "cdn_fetched": len(missing_hashes) - fetch_errors,
                "cdn_errors": fetch_errors,
            },
        )
    except Exception as exc:
        return SourceResult(
            source="windows_authroot",
            certs=[],
            ok=False,
            error=str(exc),
        )


def parse_apple_tarball(tar_bytes: bytes, strict: bool = False) -> List[CertificateIdentity]:
    """Extract trusted root certificates from apple-oss-distributions/security_certificates tarball.

    Apple names each root file by its certificate SHA-256, so the file name is a
    self-check on the content.  With ``strict`` a name/content mismatch aborts
    the parse instead of being ignored.
    """
    certs: List[CertificateIdentity] = []
    seen_sha256: Set[str] = set()
    mismatches: List[str] = []
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            norm_path = member.name.replace("\\", "/")
            if "/certificates/roots/" not in norm_path and not norm_path.startswith("certificates/roots/"):
                continue
            basename = norm_path.rsplit("/", 1)[-1]
            if not basename or basename.startswith("."):
                continue
            fobj = tf.extractfile(member)
            if fobj is None:
                continue
            raw = fobj.read()
            if not raw:
                continue
            identity: Optional[CertificateIdentity] = None
            try:
                identity = CertificateIdentity.from_der(raw)
            except Exception:
                try:
                    identity = CertificateIdentity.from_pem(raw)
                except Exception:
                    identity = None
            if identity is not None and identity.sha256 not in seen_sha256:
                stem = basename.rsplit(".", 1)[0].lower()
                if len(stem) == 64 and stem != identity.sha256:
                    mismatches.append(f"{basename} -> {identity.sha256}")
                seen_sha256.add(identity.sha256)
                certs.append(identity)
    if strict and mismatches:
        raise ValueError(
            "Apple tarball filename/certificate hash mismatch: " + "; ".join(mismatches[:3])
        )
    return certs


def fetch_apple_root_store(tarball_url: str, revision: str = "") -> SourceResult:
    """Download and parse Apple security_certificates root store tarball."""
    try:
        tar_bytes = http_get_bytes(
            tarball_url,
            timeout=60,
            max_bytes=60_000_000,
            snapshot="apple_root_store",
            revision=revision,
            pin_source="apple_root_store",
        )
        certs = parse_apple_tarball(tar_bytes, strict=True)
        if not certs:
            raise ValueError("Parsed 0 certificates from Apple security_certificates tarball")
        return SourceResult(
            source="apple_root_store",
            certs=certs,
            ok=True,
            metadata={
                "url": tarball_url,
                "revision": revision,
                "tarball_sha256": sha256_hex(tar_bytes),
                "tarball_bytes": len(tar_bytes),
            },
        )
    except Exception as exc:
        return SourceResult(
            source="apple_root_store",
            certs=[],
            ok=False,
            error=str(exc),
        )
