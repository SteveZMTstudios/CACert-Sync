"""Authoritative certificate trust store fetchers and parsers."""

from __future__ import annotations

import base64
import datetime
import re
import time
from typing import Dict, List, Optional, Set, Tuple

import requests

from .models import CertificateIdentity, SourceResult

DEFAULT_USER_AGENT = "CACert-Sync/2.0 (+https://github.com/stevezmtstudios/CACert-Sync)"
_OCTET_RE = re.compile(r"\\([0-7]{1,3})")
_PEM_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\r\n]+?)\s*-----END CERTIFICATE-----",
    re.DOTALL,
)


def http_get_bytes(
    url: str,
    timeout: int = 30,
    max_bytes: int = 20_000_000,
    retries: int = 2,
) -> bytes:
    """Fetch URL over HTTP(S) with strict status, size, and retry bounds."""
    last_err: Optional[Exception] = None
    headers = {"User-Agent": DEFAULT_USER_AGENT}
    for attempt in range(retries + 1):
        try:
            with requests.get(url, headers=headers, timeout=timeout, stream=True) as resp:
                resp.raise_for_status()
                chunks: List[bytes] = []
                total = 0
                for chunk in resp.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(f"Response exceeded max_bytes ({max_bytes}) for {url}")
                    chunks.append(chunk)
                return b"".join(chunks)
        except Exception as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"Failed to fetch {url}: {last_err}") from last_err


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


def parse_mozilla_certdata(
    text: str,
    now: Optional[datetime.datetime] = None,
) -> Tuple[List[CertificateIdentity], Set[str]]:
    """Parse Mozilla NSS certdata.txt pairing certificate and trust objects.

    Only certificates whose paired CKO_NSS_TRUST object has
    CKA_TRUST_SERVER_AUTH == CKT_NSS_TRUSTED_DELEGATOR and whose
    CKA_NSS_SERVER_DISTRUST_AFTER (if set) is strictly in the future are
    returned as trusted. Explicitly untrusted or distrust-after-expired
    certificates are returned in the distrusted SHA-256 set.
    """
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
        # CKA_NSS_SERVER_DISTRUST_AFTER lives on CKO_CERTIFICATE in real Mozilla certdata.txt,
        # but check both obj and trust_obj (and take the earlier cutoff if both exist).
        distrust_candidates = []
        for candidate_obj in (obj, trust_obj):
            raw_val = candidate_obj.get("CKA_NSS_SERVER_DISTRUST_AFTER")
            if isinstance(raw_val, bytes):
                parsed_dt = _parse_nss_distrust_after(raw_val)
                if parsed_dt is not None:
                    distrust_candidates.append(parsed_dt)
        distrust_dt = min(distrust_candidates) if distrust_candidates else None

        if server_trust == "CKT_NSS_NOT_TRUSTED":
            distrusted_sha256.add(identity.sha256)
            continue

        if distrust_dt is not None and utc_now >= distrust_dt:
            distrusted_sha256.add(identity.sha256)
            continue

        if server_trust == "CKT_NSS_TRUSTED_DELEGATOR":
            trusted.append(identity)

    return trusted, distrusted_sha256


def fetch_mozilla_certdata(
    urls: List[str],
    now: Optional[datetime.datetime] = None,
) -> SourceResult:
    """Download and parse Mozilla NSS certdata.txt."""
    errors: List[str] = []
    for url in urls:
        try:
            raw = http_get_bytes(url, timeout=45, max_bytes=25_000_000)
            text = raw.decode("utf-8", errors="replace")
            trusted, distrusted = parse_mozilla_certdata(text, now=now)
            if not trusted:
                raise ValueError("Parsed 0 trusted certificates from Mozilla certdata.txt")
            return SourceResult(
                source="mozilla_nss",
                certs=trusted,
                ok=True,
                metadata={"url": url, "distrusted_sha256": distrusted},
            )
        except Exception as exc:
            errors.append(f"{url}: {exc}")

    return SourceResult(
        source="mozilla_nss",
        certs=[],
        ok=False,
        error="; ".join(errors),
    )


def _extract_brace_blocks(text: str, keyword: str) -> List[str]:
    """Extract top-level `{ ... }` blocks preceded by `<keyword>`."""
    blocks: List[str] = []
    pattern = re.compile(rf"\b{re.escape(keyword)}\s*\{{")
    pos = 0
    while True:
        match = pattern.search(text, pos)
        if not match:
            break
        brace_start = match.end() - 1
        depth = 0
        idx = brace_start
        in_string = False
        while idx < len(text):
            ch = text[idx]
            if ch == '"' and (idx == 0 or text[idx - 1] != "\\"):
                in_string = not in_string
            elif not in_string:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        blocks.append(text[brace_start + 1 : idx])
                        pos = idx + 1
                        break
            idx += 1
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


def parse_chrome_root_store(
    textproto_text: str,
    certs_text: str,
    now: Optional[datetime.datetime] = None,
) -> Tuple[List[CertificateIdentity], Set[str]]:
    """Parse Chromium root_store.textproto + root_store.certs.

    Only `trust_anchors` blocks are admitted; `additional_certs` (intermediate
    elision certificates) are excluded.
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

    for block in _extract_brace_blocks(textproto_text, "trust_anchors"):
        m_hash = re.search(r'sha256_hex\s*:\s*"([0-9a-fA-F]{64})"', block)
        if not m_hash:
            continue
        sha256_hex = m_hash.group(1).lower()
        if sha256_hex in seen:
            continue
        seen.add(sha256_hex)

        if _is_chrome_anchor_expired(block, now_ts):
            distrusted_sha256.add(sha256_hex)
            continue

        identity = certs_by_sha256.get(sha256_hex)
        if identity is not None:
            trusted.append(identity)

    return trusted, distrusted_sha256


def _decode_chrome_payload(url: str, raw: bytes) -> str:
    if "format=TEXT" in url:
        return base64.b64decode(raw).decode("utf-8", errors="replace")
    return raw.decode("utf-8", errors="replace")


def fetch_chrome_root_store(
    textproto_urls: str | List[str],
    certs_urls: str | List[str],
    now: Optional[datetime.datetime] = None,
) -> SourceResult:
    """Download and parse Chrome Root Store with Gitiles + GitHub Raw mirror fallback."""
    tp_list = [textproto_urls] if isinstance(textproto_urls, str) else list(textproto_urls)
    cr_list = [certs_urls] if isinstance(certs_urls, str) else list(certs_urls)
    errors: List[str] = []

    for tp_url, cr_url in zip(tp_list, cr_list):
        try:
            tp_raw = http_get_bytes(tp_url, timeout=45, max_bytes=10_000_000)
            cr_raw = http_get_bytes(cr_url, timeout=45, max_bytes=15_000_000)
            tp_text = _decode_chrome_payload(tp_url, tp_raw)
            cr_text = _decode_chrome_payload(cr_url, cr_raw)
            trusted, distrusted = parse_chrome_root_store(tp_text, cr_text, now=now)
            if not trusted:
                raise ValueError("Parsed 0 trusted certificates from Chrome Root Store")
            return SourceResult(
                source="chrome_root_store",
                certs=trusted,
                ok=True,
                metadata={"url": tp_url, "distrusted_sha256": distrusted},
            )
        except Exception as exc:
            errors.append(f"{tp_url}: {exc}")

    return SourceResult(
        source="chrome_root_store",
        certs=[],
        ok=False,
        error="; ".join(errors),
    )
