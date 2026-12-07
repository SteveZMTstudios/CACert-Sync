"""Transactional staging builder and pre-publish security auditor."""

from __future__ import annotations

import datetime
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

from .models import CertificateIdentity
from .renderer import PageRenderer, validate_html401_transitional
from .revocation import RevocationStore, verify_and_extract_cab_stl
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
        logger.warning(f"使用 PKCS7 生成 cacert.der 失败，回退单证书 DER: {exc}")
        _run_openssl(
            [
                "x509",
                "-in",
                str(cert_files[0]),
                "-outform",
                "DER",
                "-out",
                str(cacert_der),
            ],
            verbose=verbose,
        )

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
        staging_certs_dir / "catalog.html",
    ]
    for artifact in required_artifacts:
        if not artifact.exists() or artifact.stat().st_size == 0:
            raise BuildAuditError(f"Promised staged artifact missing or empty: {artifact.name}")

    return {"pem_count": len(pem_blocks)}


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

    def run(
        self,
        verbose: bool = False,
        now: Optional[datetime.datetime] = None,
        allow_stale_revocations: bool = False,
    ) -> Dict[str, object]:
        utc_now = now or datetime.datetime.now(datetime.timezone.utc)
        blacklist_path = self.root_dir / "blacklist.txt"
        overrides_path = self.root_dir / "revoked-overrides.txt"
        template_path = self.root_dir / "templates" / "index.html"

        # 1. Unconditionally sync revocations at the start of every build
        rev_store = RevocationStore()
        rev_stats = rev_store.sync_from_upstreams(
            blacklist_path=blacklist_path,
            overrides_path=overrides_path,
            onecrl_url=self.onecrl_url,
            ccadb_csv_url=self.ccadb_csv_url,
            windows_disallowed_url=self.windows_disallowed_url,
            ccadb_all_v4_url=self.ccadb_all_v4_url,
            allow_stale=allow_stale_revocations,
        )
        logger.info(f"吊销列表同步完成: {rev_stats}")

        # 2. Fetch authoritative trust stores (Mozilla & Chrome primary fail-closed; Windows & Apple secondary)
        mozilla_res = fetch_mozilla_certdata(self.mozilla_urls, now=utc_now)
        chrome_res = fetch_chrome_root_store(
            self.chrome_textproto_url, self.chrome_certs_url, now=utc_now
        )

        known_by_sha1: Dict[str, CertificateIdentity] = {}
        for cert in mozilla_res.certs + chrome_res.certs:
            known_by_sha1[cert.sha1] = cert

        secondary_sources = {}
        authroot_cab_bytes: Optional[bytes] = None
        if self.windows_authroot_url and self.windows_cert_cdn_base:
            win_res = fetch_windows_authroot_certs(
                authroot_url=self.windows_authroot_url,
                cert_cdn_base=self.windows_cert_cdn_base,
                known_certs_by_sha1=known_by_sha1,
                trusted_root_certs=mozilla_res.certs + chrome_res.certs,
            )
            secondary_sources["windows"] = win_res
            if win_res.ok:
                raw_cab = win_res.metadata.get("authroot_cab_bytes")
                if isinstance(raw_cab, bytes):
                    authroot_cab_bytes = raw_cab
                for cert in win_res.certs:
                    known_by_sha1.setdefault(cert.sha1, cert)
            else:
                logger.warning(f"Windows AuthRoot 同步失败（跳过增量）: {win_res.error}")

        if self.apple_tarball_url:
            apple_res = fetch_apple_root_store(self.apple_tarball_url)
            secondary_sources["apple"] = apple_res
            if not apple_res.ok:
                logger.warning(f"Apple Root Store 同步失败（跳过增量）: {apple_res.error}")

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

        with tempfile.TemporaryDirectory(prefix="cacert_stage_", dir=str(self.root_dir)) as stage_root:
            stage_path = Path(stage_root)
            stage_certs = stage_path / "certs"
            stage_certs.mkdir(parents=True, exist_ok=True)
            stage_html = stage_path / "index.html"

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

            # 4. Atomic publish only after audit succeeds
            sync_template_assets(self.root_dir)
            _atomic_replace_dir(stage_certs, self.root_dir / "certs")
            shutil.copy2(stage_html, self.root_dir / "index.html")

        return {
            "accepted": len(accepted),
            "rejected": rejected_counts,
            "revocation": rev_stats,
        }
