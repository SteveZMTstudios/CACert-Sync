"""Transactional staging builder and pre-publish security auditor."""

from __future__ import annotations

import datetime
import calendar
import hashlib
import logging
import os
import plistlib
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from asn1crypto import cms
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from lxml import etree

from .models import CertificateIdentity
from .ccadb import (
    cache_is_fresh,
    compare_sets,
    fetch_ccadb_total,
    load_total_cache,
    save_total_cache,
)
from .revisions import resolve_all
from .pinning import urls_for
from .provenance import (
    EVIDENCE,
    build_evidence_document,
    collect_artifacts,
    collect_named_artifacts,
    github_build_info,
    library_digest,
    write_evidence,
)
from .renderer import CATALOG_NAMESPACE, PageRenderer, validate_html401_transitional
from .revocation import (
    RevocationStore,
    verify_and_extract_cab_stl,
    verify_and_extract_cab_stl_details,
)
from .sources import (
    fetch_apple_root_store,
    fetch_chrome_root_store,
    fetch_mozilla_certdata,
    fetch_windows_authroot_certs,
    http_get_bytes,
)
from .trust import TrustPolicy, TrustStoreError

logger = logging.getLogger("ca-cert-sync")

_PEM_SPLIT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*[A-Za-z0-9+/=\r\n]+?\s*-----END CERTIFICATE-----",
    re.DOTALL,
)


def _add_months(day: datetime.date, months: int) -> datetime.date:
    month_index = day.month - 1 + months
    year = day.year + month_index // 12
    month = month_index % 12 + 1
    last_day = calendar.monthrange(year, month)[1]
    return datetime.date(year, month, min(day.day, last_day))


def compute_next_update_date(
    expiry_dates: Sequence[datetime.date],
    now: datetime.datetime,
    long_interval_months: int = 4,
    long_interval_target_months: int = 3,
) -> datetime.date:
    """Use the earliest certificate expiry, with a 3-month cadence for long-lived sets.

    If the earliest expiry is more than four months away, schedule a refresh in
    three months instead.  Expired certificates schedule a cleanup run for the
    next day; accepted certificates should normally make this branch unreachable.
    """
    if not expiry_dates:
        raise ValueError("cannot compute next update date without published certificates")
    today = now.date() if hasattr(now, "date") else now
    earliest = min(expiry_dates)
    if earliest <= today:
        return today + datetime.timedelta(days=1)
    if earliest > _add_months(today, long_interval_months):
        return _add_months(today, long_interval_target_months)
    return earliest


class BuildAuditError(RuntimeError):
    """Raised when staging output fails pre-publish security or HTML audit."""


def _run_openssl(args: List[str], verbose: bool = False) -> None:
    proc = subprocess.run(
        ["openssl", *args],
        capture_output=True,
        text=True,
        check=True,
    )
    if verbose and proc.stdout:
        logger.debug(proc.stdout.strip())


def build_aggregate_bundles(
    certs_dir: Path,
    authroot_url: Optional[str] = None,
    trusted_root_certs: Optional[Sequence[CertificateIdentity]] = None,
    authroot_cab_bytes: Optional[bytes] = None,
    verbose: bool = False,
) -> None:
    """Create certs/all/{cacerts.pem, cacerts.crt, cacerts.p12, cacert.der, authrootstl.cab}."""
    all_dir = certs_dir / "all"
    if all_dir.exists():
        shutil.rmtree(all_dir)
    all_dir.mkdir(parents=True, exist_ok=True)

    cert_files = sorted(certs_dir.glob("*.crt"))
    if not cert_files:
        raise BuildAuditError("No .crt files available to build aggregate bundles")

    cacerts_pem = all_dir / "cacerts.pem"
    cacerts_crt = all_dir / "cacerts.crt"
    cacerts_p12 = all_dir / "cacerts.p12"
    cacert_der = all_dir / "cacert.der"
    cacerts_mobileconfig = all_dir / "cacerts.mobileconfig"
    authroot_cab = all_dir / "authrootstl.cab"

    pem_parts: List[str] = []
    cert_identities: List[Tuple[Path, CertificateIdentity]] = []
    for cf in cert_files:
        content = cf.read_text(encoding="utf-8", errors="ignore").strip()
        if content:
            pem_parts.append(content)
            try:
                cert_identities.append((cf, CertificateIdentity.from_pem(content)))
            except Exception:
                pass
    cacerts_pem.write_text("\n\n".join(pem_parts) + "\n", encoding="utf-8")
    shutil.copy2(cacerts_pem, cacerts_crt)

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    payload_items = []
    seen_issuer_serial: set[Tuple[bytes, str]] = set()
    for cf, cert in cert_identities:
        # iOS Keychain (SecItemAdd) keys certificates by (Issuer, SerialNumber).
        # Including two certs with identical issuer+serial causes errSecDuplicateItem
        # and aborts the entire .mobileconfig installation on iOS 6+.
        key = (cert.issuer_der, cert.serial_hex)
        if key in seen_issuer_serial:
            continue
        seen_issuer_serial.add(key)
        payload_items.append(
            {
                "PayloadCertificateFileName": cf.name,
                "PayloadContent": cert.der,
                "PayloadDisplayName": cert.display_name,
                "PayloadIdentifier": f"top.stevezmt.cacert-sync.root.{cert.sha256[:16]}",
                "PayloadType": "com.apple.security.root",
                "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_URL, f"cacert-sync:{cert.sha256}")),
                "PayloadVersion": 1,
            }
        )
    mobileconfig_obj = {
        "PayloadContent": payload_items,
        "PayloadDisplayName": "CACert-Sync Trusted Root CAs",
        "PayloadDescription": (
            f"Trusted Root CA certificates aggregated by CACert-Sync "
            f"({len(payload_items)} roots, updated {now_utc.strftime('%Y-%m-%d %H:%M:%S UTC')})."
        ),
        "PayloadIdentifier": "top.stevezmt.cacert-sync.rootca",
        "PayloadScope": "System",
        "PayloadType": "Configuration",
        "PayloadUUID": str(
            uuid.uuid5(uuid.NAMESPACE_URL, f"cacert-sync:profile:{now_utc.strftime('%Y-%m-%d')}")
        ),
        "PayloadVersion": 1,
        "TargetDeviceType": 1,
    }
    cacerts_mobileconfig.write_bytes(plistlib.dumps(mobileconfig_obj, fmt=plistlib.FMT_XML, sort_keys=False))

    try:
        _run_openssl(
            [
                "pkcs12",
                "-export",
                "-nokeys",
                "-in",
                str(cacerts_pem),
                "-out",
                str(cacerts_p12),
                "-passout",
                "pass:",
                "-name",
                "CACert-Sync Root CAs",
            ],
            verbose=verbose,
        )
    except Exception as exc:
        logger.warning(f"生成 cacerts.p12 失败: {exc}")

    try:
        _run_openssl(
            [
                "crl2pkcs7",
                "-nocrl",
                "-certfile",
                str(cacerts_pem),
                "-outform",
                "DER",
                "-out",
                str(cacert_der),
            ],
            verbose=verbose,
        )
    except Exception as exc:
        raise BuildAuditError(
            f"cacert.der 必须由 crl2pkcs7 生成完整 PKCS#7；单证书回退无法通过聚合审计: {exc}"
        ) from exc

    if authroot_cab_bytes is not None:
        verify_and_extract_cab_stl(authroot_cab_bytes, trusted_root_certs=trusted_root_certs)
        authroot_cab.write_bytes(authroot_cab_bytes)
    elif authroot_url:
        try:
            cab_bytes = http_get_bytes(authroot_url, timeout=30, max_bytes=10_000_000)
            verify_and_extract_cab_stl(cab_bytes, trusted_root_certs=trusted_root_certs)
            authroot_cab.write_bytes(cab_bytes)
        except Exception as exc:
            raise BuildAuditError(f"authrootstl.cab 下载或签名校验失败: {exc}") from exc


def audit_staging(
    staging_certs_dir: Path,
    staging_html_path: Path,
    policy: TrustPolicy,
    min_certs: int = 100,
) -> Dict[str, int]:
    """Re-parse and audit staged artifacts before atomic publish."""
    pem_path = staging_certs_dir / "all" / "cacerts.pem"
    if not pem_path.exists():
        raise BuildAuditError("Staged cacerts.pem is missing")

    pem_text = pem_path.read_text(encoding="utf-8", errors="replace")
    pem_blocks = _PEM_SPLIT_RE.findall(pem_text)
    if len(pem_blocks) < min_certs:
        raise BuildAuditError(
            f"Staged certificate count {len(pem_blocks)} is below minimum {min_certs}"
        )

    for idx, block in enumerate(pem_blocks):
        cert = CertificateIdentity.from_pem(block)
        decision = policy.evaluate(cert)
        if not decision.trusted:
            raise BuildAuditError(
                f"Audit failed at cert #{idx} ({cert.display_name}, {cert.sha256}): {decision.reason}"
            )
        lower_subj = cert.full_subject.lower()
        if "emsign" in lower_subj or "emudhra" in lower_subj:
            raise BuildAuditError(
                f"Forbidden eMudhra/emSign certificate found in staged bundle: {cert.sha256}"
            )

    html_text = staging_html_path.read_text(encoding="utf-8")
    lower_html = html_text.lower()
    if "emsign" in lower_html or "emudhra" in lower_html:
        raise BuildAuditError("Forbidden eMudhra/emSign string found in staged index.html")

    html_errors = validate_html401_transitional(html_text)
    if html_errors:
        raise BuildAuditError(f"HTML 4.01 Transitional audit failed: {'; '.join(html_errors)}")

    required_artifacts = [
        staging_certs_dir / "all" / "cacerts.pem",
        staging_certs_dir / "all" / "cacerts.crt",
        staging_certs_dir / "all" / "cacerts.p12",
        staging_certs_dir / "all" / "cacert.der",
        staging_certs_dir / "all" / "cacerts.mobileconfig",
        staging_certs_dir / "all" / "authrootstl.cab",
        staging_certs_dir / "index.json",
        staging_certs_dir / "index.js",
        staging_certs_dir / "catalog.xml",
        staging_certs_dir / "catalog.xsl",
        staging_certs_dir / "catalog.xsd",
        staging_certs_dir / "catalog.html",
    ]
    for artifact in required_artifacts:
        if not artifact.exists() or artifact.stat().st_size == 0:
            raise BuildAuditError(f"Promised staged artifact missing or empty: {artifact.name}")

    catalog_xml_path = staging_certs_dir / "catalog.xml"
    catalog_xsd_path = staging_certs_dir / "catalog.xsd"
    try:
        catalog_schema = etree.XMLSchema(etree.parse(str(catalog_xsd_path)))
        catalog_doc = etree.parse(str(catalog_xml_path))
    except (etree.XMLSyntaxError, etree.XMLSchemaParseError) as exc:
        raise BuildAuditError(f"Static catalog XML/schema parse failed: {exc}") from exc
    if not catalog_schema.validate(catalog_doc):
        errors = "; ".join(str(err) for err in catalog_schema.error_log)
        raise BuildAuditError(f"Static catalog XSD validation failed: {errors}")
    catalog_root = catalog_doc.getroot()
    catalog_certs = catalog_root.findall(f"{{{CATALOG_NAMESPACE}}}certificate")
    if catalog_root.get("count") != str(len(catalog_certs)):
        raise BuildAuditError("Static catalog count attribute does not match certificate elements")

    _audit_aggregate_consistency(staging_certs_dir / "all", pem_blocks)

    return {"pem_count": len(pem_blocks)}


def _p12_cert_hashes(p12_path: Path) -> set[str]:
    """Extract SHA-256 hashes of all certificates inside a PKCS#12 bundle."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        out_path = Path(tmp_dir) / "certs.pem"
        args = [
            "pkcs12",
            "-in",
            str(p12_path),
            "-nokeys",
            "-passin",
            "pass:",
            "-out",
            str(out_path),
        ]
        try:
            _run_openssl(args)
        except Exception:
            try:
                _run_openssl(args + ["-legacy"])
            except Exception as exc:
                raise BuildAuditError(f"cacerts.p12 could not be read: {exc}") from exc
        pem_text = out_path.read_text(encoding="utf-8", errors="replace")
    hashes = set()
    for chunk in _PEM_SPLIT_RE.findall(pem_text):
        cert = x509.load_pem_x509_certificate(chunk.encode("ascii"))
        hashes.add(hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest())
    return hashes


def _audit_aggregate_consistency(all_dir: Path, pem_blocks: Sequence[str]) -> None:
    """Ensure every published aggregate contains exactly the staged certificates."""
    expected_by_key: Dict[Tuple[bytes, str], CertificateIdentity] = {}
    expected_hashes: set[str] = set()
    for block in pem_blocks:
        cert = CertificateIdentity.from_pem(block)
        expected_by_key.setdefault((cert.issuer_der, cert.serial_hex), cert)
        expected_hashes.add(cert.sha256)

    mobileconfig_path = all_dir / "cacerts.mobileconfig"
    try:
        profile = plistlib.loads(mobileconfig_path.read_bytes())
    except Exception as exc:
        raise BuildAuditError(f"cacerts.mobileconfig is not a readable plist: {exc}") from exc

    mobile_hashes = set()
    for item in profile.get("PayloadContent", []):
        der = item.get("PayloadContent")
        if not isinstance(der, bytes) or not der:
            raise BuildAuditError("cacerts.mobileconfig has an empty PayloadContent entry")
        mobile_hashes.add(hashlib.sha256(der).hexdigest())

    expected_mobile_hashes = {cert.sha256 for cert in expected_by_key.values()}
    if mobile_hashes != expected_mobile_hashes:
        missing = sorted(expected_mobile_hashes - mobile_hashes)
        extra = sorted(mobile_hashes - expected_mobile_hashes)
        raise BuildAuditError(
            "cacerts.mobileconfig does not match staged certificates "
            f"(missing={len(missing)}, extra={len(extra)}, "
            f"first_missing={missing[:3]}, first_extra={extra[:3]})"
        )

    p12_path = all_dir / "cacerts.p12"
    p12_hashes = _p12_cert_hashes(p12_path)
    if p12_hashes != expected_hashes:
        raise BuildAuditError(
            "cacerts.p12 does not match staged certificates "
            f"(missing={len(expected_hashes - p12_hashes)}, extra={len(p12_hashes - expected_hashes)})"
        )

    der_path = all_dir / "cacert.der"
    try:
        content_info = cms.ContentInfo.load(der_path.read_bytes())
        der_certs = content_info["content"]["certificates"]
        der_hashes = {
            hashlib.sha256(cert.chosen.dump()).hexdigest()
            for cert in der_certs
            if cert.name == "certificate"
        }
    except Exception as exc:
        raise BuildAuditError(f"cacert.der could not be parsed: {exc}") from exc
    if der_hashes != expected_hashes:
        raise BuildAuditError(
            "cacert.der does not match staged certificates "
            f"(missing={len(expected_hashes - der_hashes)}, extra={len(der_hashes - expected_hashes)})"
        )

    crt_path = all_dir / "cacerts.crt"
    crt_text = crt_path.read_text(encoding="utf-8", errors="replace")
    crt_hashes = {
        hashlib.sha256(
            x509.load_pem_x509_certificate(chunk.encode("ascii")).public_bytes(
                serialization.Encoding.DER
            )
        ).hexdigest()
        for chunk in _PEM_SPLIT_RE.findall(crt_text)
    }
    if crt_hashes != expected_hashes:
        raise BuildAuditError(
            "cacerts.crt does not match staged certificates "
            f"(missing={len(expected_hashes - crt_hashes)}, extra={len(crt_hashes - expected_hashes)})"
        )


def sync_template_assets(root_dir: Path) -> None:
    """Copy templates/assets/* to assets/."""
    src_dir = root_dir / "templates" / "assets"
    dst_dir = root_dir / "assets"
    if not src_dir.exists():
        return
    dst_dir.mkdir(parents=True, exist_ok=True)
    for item in src_dir.iterdir():
        if item.is_file():
            shutil.copy2(item, dst_dir / item.name)


def _atomic_replace_dir(staging_dir: Path, target_dir: Path) -> None:
    backup_dir = target_dir.parent / f".{target_dir.name}_backup_{os.getpid()}"
    if backup_dir.exists():
        shutil.rmtree(backup_dir)
    if target_dir.exists():
        os.replace(target_dir, backup_dir)
    try:
        os.replace(staging_dir, target_dir)
    except Exception:
        if backup_dir.exists() and not target_dir.exists():
            os.replace(backup_dir, target_dir)
        raise
    finally:
        if backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)


def _json_scalar_metadata(metadata: Dict[str, object]) -> Dict[str, object]:
    """Keep only JSON scalar metadata; sets/bytes stay out of the evidence file."""
    allowed: Dict[str, object] = {}
    for key, value in metadata.items():
        if value is None or isinstance(value, (str, int, float, bool)):
            allowed[key] = value
    return allowed


def _source_evidence(
    source_id: str,
    label: str,
    role: str,
    result,
    signature: Optional[Dict[str, object]] = None,
) -> Dict[str, object]:
    entry: Dict[str, object] = {
        "id": source_id,
        "label": label,
        "role": role,
        "ok": bool(result.ok),
        "certificates": len(result.certs),
        "metadata": _json_scalar_metadata(result.metadata),
    }
    if result.error:
        entry["error"] = result.error
    if signature:
        entry["signature"] = signature
    return entry


REVOCATION_VERIFICATION_KEYS = {"onecrl": "onecrl_signature"}
WINDOWS_VERIFICATION_FLAGS = (
    "message_digest_verified",
    "signature_verified",
    "chain_verified",
    "anchor_verified",
    "microsoft_organization_verified",
)


def _revocation_source_ok(
    key: str,
    rev_stats: Dict[str, object],
    verifications: Dict[str, object],
) -> bool:
    """Derive ``ok`` from what was verified, not from newly added rows.

    "Added" counts are zero on every steady-state build, so deriving ``ok``
    from them reported a healthy OneCRL/CCADB as failed while ``completeness``
    said the opposite.
    """
    if key == "onecrl":
        return bool(rev_stats.get("onecrl_signature_verified", False))
    if key == "ccadb_removed":
        return bool((rev_stats.get("ccadb_counts") or {}).get("ok", False))
    if key == "ccadb_all_v4":
        return bool(
            (rev_stats.get("ccadb_all_records_counts") or {}).get("ok", False)
        )
    if key == "windows_disallowed":
        details = verifications.get("windows_disallowed") or {}
        return all(bool(details.get(flag)) for flag in WINDOWS_VERIFICATION_FLAGS)
    return False


def _revocation_evidence(
    rev_stats: Dict[str, object],
) -> List[Dict[str, object]]:
    labels = {
        "onecrl": ("Mozilla OneCRL", "onecrl_added"),
        "ccadb_removed": ("CCADB Removed Certificates", "ccadb_added"),
        "ccadb_all_v4": ("CCADB All Certificate Records v4", "ccadb_v4_revoked_added"),
        "windows_disallowed": ("Microsoft Disallowed CTL", "windows_disallowed_added"),
    }
    digests = rev_stats.get("source_digests")
    if not isinstance(digests, dict):
        return []
    verifications = EVIDENCE.as_dict()["verifications"]
    entries: List[Dict[str, object]] = []
    for key, info in digests.items():
        if not isinstance(info, dict):
            continue
        label, count_key = labels.get(key, (key, ""))
        added = rev_stats.get(count_key, 0) if count_key else 0
        signature = verifications.get(REVOCATION_VERIFICATION_KEYS.get(key, key))
        entry: Dict[str, object] = {
            "id": key,
            "label": label,
            "role": "revocation",
            "ok": _revocation_source_ok(key, rev_stats, verifications),
            "metadata": {
                "url": info.get("url", ""),
                "sha256": info.get("sha256", ""),
                "bytes": info.get("bytes", 0),
                "entries_added": added,
            },
        }
        if signature:
            entry["signature"] = signature
        entries.append(entry)
    return entries


class CertificateSyncBuilder:
    """Transactional orchestrator for revocations -> trust policy -> staging -> audit -> publish."""

    def __init__(
        self,
        root_dir: Path,
        mozilla_urls: List[str],
        chrome_textproto_url: str | List[str],
        chrome_certs_url: str | List[str],
        onecrl_url: str,
        ccadb_csv_url: str,
        windows_disallowed_url: str,
        windows_authroot_url: Optional[str] = None,
        windows_cert_cdn_base: Optional[str] = None,
        apple_tarball_url: Optional[str] = None,
        ccadb_all_v4_url: Optional[str] = None,
        min_published_certs: int = 100,
        probe_endpoints: Optional[Sequence[str]] = None,
        direct_api_origin: str = "https://a2z.tools",
        direct_apis: Optional[Sequence[Dict[str, str]]] = None,
        onecrl_metadata_url: Optional[str] = None,
        onecrl_collection: str = "security-state/onecrl",
        onecrl_root_sha256: str = "",
        revisions: Optional[Dict[str, str]] = None,
        ccadb_total_url: Optional[str] = None,
    ) -> None:
        self.root_dir = root_dir
        self.mozilla_urls = mozilla_urls
        self.chrome_textproto_url = chrome_textproto_url
        self.chrome_certs_url = chrome_certs_url
        self.onecrl_url = onecrl_url
        self.ccadb_csv_url = ccadb_csv_url
        self.windows_disallowed_url = windows_disallowed_url
        self.windows_authroot_url = windows_authroot_url
        self.windows_cert_cdn_base = windows_cert_cdn_base
        self.apple_tarball_url = apple_tarball_url
        self.ccadb_all_v4_url = ccadb_all_v4_url
        self.min_published_certs = min_published_certs
        self.probe_endpoints = list(probe_endpoints) if probe_endpoints is not None else None
        self.direct_api_origin = direct_api_origin
        self.direct_apis = list(direct_apis) if direct_apis is not None else None
        self.onecrl_metadata_url = onecrl_metadata_url
        self.onecrl_collection = onecrl_collection
        self.onecrl_root_sha256 = onecrl_root_sha256
        self.revisions = dict(revisions or {})
        self.ccadb_total_url = ccadb_total_url

    def run(
        self,
        verbose: bool = False,
        now: Optional[datetime.datetime] = None,
        allow_stale_revocations: bool = False,
    ) -> Dict[str, object]:
        utc_now = now or datetime.datetime.now(datetime.timezone.utc)
        EVIDENCE.reset()

        # Resolve the latest upstream revision for this build. The resolved
        # value is recorded in evidence.json; config constants only seed
        # offline fallbacks.
        resolved, resolve_failures = resolve_all(
            self.revisions, include_apple=bool(self.apple_tarball_url)
        )
        if resolve_failures:
            logger.warning(f"部分上游 revision 解析失败，已回退 seed: {resolve_failures}")
        effective: Dict[str, str] = {}
        for source, entry in list(resolved.items()):
            entry = dict(entry)
            entry["source"] = source
            resolved[source] = entry
            if entry.get("revision"):
                effective[source] = entry["revision"]
        blacklist_path = self.root_dir / "blacklist.txt"
        overrides_path = self.root_dir / "revoked-overrides.txt"
        template_path = self.root_dir / "templates" / "index.html"

        # 1. Download the Microsoft AuthRoot CAB exactly once. Its DISALLOWED
        # FILETIME entries and its certificate list must come from the same
        # signed bytes, otherwise a failed download could let disabled roots
        # back in through the Windows source while the revocation set is empty.
        authroot_cab_bytes: Optional[bytes] = None
        authroot_used_local_fallback = False
        if self.windows_authroot_url:
            local_cab = self.root_dir / "certs" / "all" / "authrootstl.cab"
            try:
                downloaded = http_get_bytes(
                    self.windows_authroot_url,
                    timeout=30,
                    max_bytes=10_000_000,
                    snapshot="windows_authroot",
                )
            except Exception as download_exc:
                logger.warning(f"AuthRoot CAB 下载失败，尝试本地回退: {download_exc}")
                if not local_cab.exists():
                    raise BuildAuditError(
                        f"AuthRoot CAB 不可用且无本地回退，无法确定禁用根证书: {download_exc}"
                    ) from download_exc
                if not allow_stale_revocations:
                    raise BuildAuditError(
                        "AuthRoot CAB 下载失败；本地回退属于陈旧数据，必须显式传入 "
                        f"--allow-stale-revocations: {download_exc}"
                    ) from download_exc
                authroot_cab_bytes = local_cab.read_bytes()
                _stl, authroot_verify_details = verify_and_extract_cab_stl_details(authroot_cab_bytes)
                EVIDENCE.record_verification("windows_authroot", authroot_verify_details)
                authroot_used_local_fallback = True
            else:
                # A downloaded CAB that fails signature verification is a
                # security event, not a transient network error: never fall back.
                try:
                    _stl, authroot_verify_details = verify_and_extract_cab_stl_details(downloaded)
                except Exception as verify_exc:
                    raise BuildAuditError(
                        f"下载的 AuthRoot CAB 验签失败，拒绝使用本地回退: {verify_exc}"
                    ) from verify_exc
                EVIDENCE.record_verification("windows_authroot", authroot_verify_details)
                authroot_cab_bytes = downloaded

        # 2. Unconditionally sync revocations at the start of every build
        ccadb_expected_total: Optional[int] = None
        ccadb_total_source = ""
        if self.ccadb_total_url:
            cache_path = self.root_dir / ".github" / "ccadb-total.json"
            cached = load_total_cache(cache_path)
            if cache_is_fresh(cached, hours=1):
                ccadb_expected_total = int(cached["total_records"])
                ccadb_total_source = "cache"
                logger.info(f"CCADB 记录数来自缓存: {ccadb_expected_total}")
            else:
                try:
                    ccadb_total_info = fetch_ccadb_total(self.ccadb_total_url)
                    ccadb_expected_total = int(ccadb_total_info["total_records"])
                    ccadb_total_source = "api"
                    save_total_cache(
                        cache_path,
                        ccadb_total_info,
                        utc_now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    )
                    logger.info(f"CCADB 上游记录数: {ccadb_expected_total}")
                except Exception as exc:
                    logger.warning(f"CCADB 记录数读取失败（快照仍做行数/唯一性校验）: {exc}")

        rev_store = RevocationStore()
        rev_stats = rev_store.sync_from_upstreams(
            blacklist_path=blacklist_path,
            overrides_path=overrides_path,
            onecrl_url=self.onecrl_url,
            ccadb_csv_url=self.ccadb_csv_url,
            windows_disallowed_url=self.windows_disallowed_url,
            ccadb_all_v4_url=self.ccadb_all_v4_url,
            windows_authroot_url=self.windows_authroot_url,
            windows_authroot_cab_bytes=authroot_cab_bytes,
            windows_authroot_fallback_path=self.root_dir / "certs" / "all" / "authrootstl.cab",
            now=utc_now,
            allow_stale=allow_stale_revocations,
            onecrl_metadata_url=self.onecrl_metadata_url,
            onecrl_collection=self.onecrl_collection,
            onecrl_root_sha256=self.onecrl_root_sha256,
            ccadb_expected_total=ccadb_expected_total,
        )
        logger.info(f"吊销列表同步完成: {rev_stats}")
        for verification_key, verification_details in rev_store.last_verifications.items():
            EVIDENCE.record_verification(verification_key, verification_details)
        if authroot_used_local_fallback:
            rev_stats["degraded"] = True
            rev_stats.setdefault("errors", []).append("windows_authroot: local CAB fallback used")

        # 3. Fetch authoritative trust stores (Mozilla & Chrome primary fail-closed; Windows & Apple secondary)
        mozilla_revision = effective.get("mozilla_nss") or self.revisions.get("mozilla_nss", "")
        chrome_revision = effective.get("chrome_root_store") or self.revisions.get("chrome_root_store", "")
        mozilla_res = fetch_mozilla_certdata(
            list(urls_for("mozilla_nss", mozilla_revision)),
            now=utc_now,
            revision=mozilla_revision,
        )
        chrome_urls = list(urls_for("chrome_root_store", chrome_revision))
        chrome_res = fetch_chrome_root_store(
            [url for url in chrome_urls if "root_store.textproto" in url],
            [url for url in chrome_urls if "root_store.certs" in url],
            now=utc_now,
            revision=chrome_revision,
        )

        known_by_sha1: Dict[str, CertificateIdentity] = {}
        for cert in mozilla_res.certs + chrome_res.certs:
            known_by_sha1[cert.sha1] = cert

        secondary_sources = {}
        if self.windows_authroot_url and self.windows_cert_cdn_base:
            win_res = fetch_windows_authroot_certs(
                authroot_url=self.windows_authroot_url,
                cert_cdn_base=self.windows_cert_cdn_base,
                known_certs_by_sha1=known_by_sha1,
                trusted_root_certs=mozilla_res.certs + chrome_res.certs,
                authroot_cab_bytes=authroot_cab_bytes,
            )
            secondary_sources["windows"] = win_res
            if win_res.ok:
                for cert in win_res.certs:
                    known_by_sha1.setdefault(cert.sha1, cert)
                cdn_errors = int(win_res.metadata.get("cdn_errors") or 0)
                if cdn_errors:
                    rev_stats["degraded"] = True
                    rev_stats.setdefault("errors", []).append(
                        f"windows_authroot: {cdn_errors} certificate downloads failed"
                    )
            else:
                logger.warning(f"Windows AuthRoot 同步失败（跳过增量）: {win_res.error}")
                rev_stats["degraded"] = True
                rev_stats.setdefault("errors", []).append(
                    f"windows_authroot: {win_res.error}"
                )

        if self.apple_tarball_url:
            apple_revision = effective.get("apple_root_store") or self.revisions.get("apple_root_store", "")
            apple_res = fetch_apple_root_store(
                urls_for("apple_root_store", apple_revision)[0],
                revision=apple_revision,
            )
            secondary_sources["apple"] = apple_res
            if not apple_res.ok:
                logger.warning(f"Apple Root Store 同步失败（跳过增量）: {apple_res.error}")
                rev_stats["degraded"] = True
                rev_stats.setdefault("errors", []).append(f"apple_root_store: {apple_res.error}")

        policy = TrustPolicy(
            mozilla_result=mozilla_res,
            chrome_result=chrome_res,
            revocation_store=rev_store,
            secondary_sources=secondary_sources,
            now=utc_now,
        )
        win_cnt = len(secondary_sources["windows"].certs) if "windows" in secondary_sources else 0
        apple_cnt = len(secondary_sources["apple"].certs) if "apple" in secondary_sources else 0
        logger.info(
            f"权威信任库加载完成: Mozilla={len(mozilla_res.certs)}, Chrome={len(chrome_res.certs)}, Windows={win_cnt}, Apple={apple_cnt}"
        )

        # 3. Evaluate candidates and stage artifacts in an isolated directory
        accepted: List[Tuple[CertificateIdentity, Tuple[str, ...], Tuple[str, ...]]] = []
        rejected_counts: Dict[str, int] = {}

        for cert in policy.candidate_certs:
            decision = policy.evaluate(cert)
            if decision.trusted:
                accepted.append((cert, decision.sources, decision.purposes))
            else:
                rejected_counts[decision.reason] = rejected_counts.get(decision.reason, 0) + 1

        logger.info(f"信任策略评估完成: 通过={len(accepted)}, 拒绝统计={rejected_counts}")

        if len(accepted) < self.min_published_certs:
            raise TrustStoreError(
                f"Accepted certificate count {len(accepted)} < {self.min_published_certs}; aborting"
            )

        next_update = compute_next_update_date(
            [cert.not_after_dt.date() for cert, _sources, _purposes in accepted],
            utc_now,
        )

        recorded_verifications = EVIDENCE.as_dict()["verifications"]
        evidence_sources: List[Dict[str, object]] = [
            _source_evidence(
                "mozilla_nss", "Mozilla NSS certdata.txt", "primary", mozilla_res
            ),
            _source_evidence(
                "chrome_root_store", "Chrome Root Store", "primary", chrome_res
            ),
        ]
        if "windows" in secondary_sources:
            evidence_sources.append(
                _source_evidence(
                    "windows_authroot",
                    "Microsoft AuthRoot CTL",
                    "secondary",
                    secondary_sources["windows"],
                    signature=recorded_verifications.get("windows_authroot"),
                )
            )
        if "apple" in secondary_sources:
            evidence_sources.append(
                _source_evidence(
                    "apple_root_store",
                    "Apple Root Store",
                    "secondary",
                    secondary_sources["apple"],
                )
            )
        evidence_sources.extend(_revocation_evidence(rev_stats))

        with tempfile.TemporaryDirectory(prefix="cacert_stage_", dir=str(self.root_dir)) as stage_root:
            stage_path = Path(stage_root)
            stage_certs = stage_path / "certs"
            stage_certs.mkdir(parents=True, exist_ok=True)
            stage_html = stage_path / "index.html"
            stage_next_update = stage_path / "next-update.txt"
            stage_next_update.write_text(next_update.isoformat() + "\n", encoding="utf-8")

            for cert, _sources, _purposes in accepted:
                out_file = stage_certs / cert.normalized_filename()
                out_file.write_text(cert.pem, encoding="utf-8")

            build_aggregate_bundles(
                stage_certs,
                authroot_url=self.windows_authroot_url,
                trusted_root_certs=[cert for cert, _, _ in accepted],
                authroot_cab_bytes=authroot_cab_bytes,
                verbose=verbose,
            )

            renderer = PageRenderer(
                template_path,
                probe_endpoints=self.probe_endpoints,
                direct_api_origin=self.direct_api_origin,
                direct_apis=self.direct_apis,
            )
            renderer.render(
                accepted,
                output_html_path=stage_html,
                output_json_path=stage_certs / "index.json",
                output_js_path=stage_certs / "index.js",
                now=utc_now,
            )

            audit_stats = audit_staging(
                stage_certs,
                stage_html,
                policy=policy,
                min_certs=self.min_published_certs,
            )
            logger.info(f"发布前审计通过: {audit_stats}")

            # Fail closed if HTTPS provenance is incomplete: the published
            # claim is that every upstream byte came over a verified TLS
            # session, so a missing peer certificate is a build error.
            recorded_fetches = EVIDENCE.as_dict()["fetches"]
            missing_tls = [
                str(fetch.get("url"))
                for fetch in recorded_fetches
                if fetch.get("ok")
                and fetch.get("transport") == "https"
                and not (fetch.get("tls") or {}).get("available")
            ]
            unverified_tls = [
                str(fetch.get("url"))
                for fetch in recorded_fetches
                if fetch.get("ok")
                and fetch.get("transport") == "https"
                and (fetch.get("tls") or {}).get("available")
                and not (fetch.get("tls") or {}).get("verified")
            ]
            if missing_tls or unverified_tls:
                raise BuildAuditError(
                    "HTTPS 上游缺少可验证的 TLS 对端证据: "
                    f"missing={missing_tls[:3]} unverified={unverified_tls[:3]}"
                )

            artifacts = collect_artifacts(stage_certs, stage_html)
            # The page's own scripts and styles are part of the trust surface:
            # a modified verifier could simply lie. Publish their digests too.
            sync_template_assets(self.root_dir)
            required_assets = [
                "assets/ios6-settings.js",
                "assets/ios6-lang.js",
                "assets/ios6-legacy-polyfills.js",
                "assets/ios6-settings.css",
                "assets/vendor/xslt-polyfill.min.js",
                "assets/transparency-ok.svg",
                "assets/transparency-fail.svg",
                "assets/transparency-checking.svg",
                "assets/status-update.svg",
                "blacklist.txt",
                "authroot-disabled.txt",
            ]
            missing_assets = [
                path for path in required_assets if not (self.root_dir / path).is_file()
            ]
            if missing_assets:
                raise BuildAuditError(
                    "required published assets are missing: " + ", ".join(missing_assets)
                )
            artifacts.extend(
                collect_named_artifacts(
                    self.root_dir,
                    required_assets,
                )
            )
            artifacts.sort(key=lambda item: item["path"])

            # Bidirectional set equality: every accepted certificate must be on
            # disk, and nothing may appear on disk that the policy did not
            # accept.  This catches silent filtering in either direction.
            accepted_sha256 = {cert.sha256 for cert, _sources, _purposes in accepted}
            staged_sha256 = set()
            for path in stage_certs.glob("*.crt"):
                try:
                    staged_sha256.add(CertificateIdentity.from_pem(path.read_bytes()).sha256)
                except Exception as exc:
                    raise BuildAuditError(
                        f"staged certificate is not parseable: {path.name}: {exc}"
                    ) from exc
            set_equality = compare_sets("published", accepted_sha256, staged_sha256)
            if not set_equality.ok:
                raise BuildAuditError(
                    "发布集合与策略结果不一致: "
                    f"missing={list(set_equality.missing)[:3]} "
                    f"extra={list(set_equality.extra)[:3]}"
                )

            build_info = github_build_info(self.root_dir)
            build_info["revocation_degraded"] = bool(rev_stats.get("degraded"))
            build_info["revocation_errors"] = [
                str(error) for error in rev_stats.get("errors", [])
            ]
            build_info["pinned_revisions"] = dict(effective)
            build_info["upstream_revisions"] = resolved
            build_info["revision_resolution_failures"] = resolve_failures
            completeness = {
                "set_equality_ok": set_equality.ok,
                "accepted": len(accepted_sha256),
                "published": len(staged_sha256),
                "ccadb_removed_ok": bool(
                    (rev_stats.get("ccadb_counts") or {}).get("ok", False)
                ),
                "ccadb_all_records_ok": bool(
                    (rev_stats.get("ccadb_all_records_counts") or {}).get("ok", False)
                ),
                "onecrl_signature_verified": bool(
                    rev_stats.get("onecrl_signature_verified", False)
                ),
                "ccadb_expected_total": ccadb_expected_total,
                "ccadb_expected_total_source": ccadb_total_source,
                "revision_resolution_ok": not any(
                    source in resolve_failures
                    or resolved.get(source, {}).get("resolved_from") == "seed"
                    for source in ("mozilla_nss", "chrome_root_store")
                )
                and (
                    not self.apple_tarball_url
                    or (
                        "apple_root_store" not in resolve_failures
                        and resolved.get("apple_root_store", {}).get("resolved_from") != "seed"
                    )
                ),
                "revision_resolution_failures": dict(resolve_failures),
            }
            evidence_document = build_evidence_document(
                build=build_info,
                sources=evidence_sources,
                artifacts=artifacts,
                library=library_digest(stage_certs),
                recorder=EVIDENCE,
                certificate_count=len(accepted),
                generated_at=utc_now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                set_equality=[set_equality.as_dict()],
                completeness=completeness,
            )
            evidence_info = write_evidence(
                evidence_document, stage_certs / "provenance"
            )
            logger.info(
                f"透明计算证据已生成: {evidence_info['evidence_sha256']} "
                f"({len(artifacts)} artifacts)"
            )

            # 4. Atomic publish only after audit succeeds. next-update.txt is
            # staged and swapped with os.replace so a failure cannot leave a
            # half-written file behind.
            _atomic_replace_dir(stage_certs, self.root_dir / "certs")
            shutil.copy2(stage_html, self.root_dir / "index.html")
            next_update_tmp = self.root_dir / ".next-update.tmp"
            try:
                shutil.copy2(stage_next_update, next_update_tmp)
                os.replace(next_update_tmp, self.root_dir / "next-update.txt")
            finally:
                if next_update_tmp.exists():
                    next_update_tmp.unlink()

        return {
            "accepted": len(accepted),
            "rejected": rejected_counts,
            "revocation": rev_stats,
            "next_update": next_update.isoformat(),
            "evidence": evidence_info,
            "artifacts_digest": evidence_document["artifacts_digest"],
            "evidence_digest": evidence_document["evidence_digest"],
        }
