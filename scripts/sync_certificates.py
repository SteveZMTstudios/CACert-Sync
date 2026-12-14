#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
主证书同步脚本入口 - 委托 cacert_sync 深模块包执行安全采集、信任评估、审计与发布。
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).parent.absolute()
ROOT_DIR = SCRIPT_DIR.parent

for p in (str(SCRIPT_DIR), str(ROOT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import config  # noqa: E402
from cacert_sync.builder import (  # noqa: E402
    BuildAuditError,
    CertificateSyncBuilder,
    _audit_aggregate_consistency,
)
from cacert_sync.models import CertificateIdentity  # noqa: E402
from cacert_sync.provenance import (  # noqa: E402
    canonical_digest,
    library_digest,
    sha256_hex,
)
from cacert_sync.renderer import validate_html401_transitional  # noqa: E402
from cacert_sync.revocation import RevocationStore  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("ca-cert-sync")

_PEM_SPLIT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*[A-Za-z0-9+/=\r\n]+?\s*-----END CERTIFICATE-----",
    re.DOTALL,
)


def _audit_provenance(root_dir: Path) -> list[str]:
    """Recompute every digest in the published evidence document."""
    failures: list[str] = []
    evidence_path = root_dir / "certs" / "provenance" / "evidence.json"
    if not evidence_path.exists():
        return [f"provenance: 缺少 {evidence_path.relative_to(root_dir)}"]
    try:
        document = json.loads(evidence_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"provenance: evidence.json 无法解析: {exc}"]

    recorded_digest = document.pop("evidence_digest", "")
    expected_digest = "sha256:" + canonical_digest(document)
    if recorded_digest != expected_digest:
        failures.append(
            f"provenance: evidence_digest 不匹配 ({recorded_digest} != {expected_digest})"
        )

    current_library = library_digest(root_dir / "certs")
    if document.get("library") != current_library:
        failures.append("provenance: 证书库 library 摘要不匹配")

    for artifact in document.get("artifacts", []):
        relative = artifact.get("path", "")
        path = root_dir / relative
        if not relative or not path.is_file():
            failures.append(f"provenance: 产物缺失 {relative}")
            continue
        actual = sha256_hex(path.read_bytes())
        if actual != artifact.get("sha256"):
            failures.append(f"provenance: 产物摘要不匹配 {relative}")

    from cacert_sync.provenance import artifacts_digest

    expected_artifacts_digest = "sha256:" + artifacts_digest(document.get("artifacts", []))
    if document.get("artifacts_digest") != expected_artifacts_digest:
        failures.append("provenance: artifacts_digest 不匹配")

    sums_path = evidence_path.parent / "SHA256SUMS"
    if not sums_path.exists():
        failures.append("provenance: 缺少 SHA256SUMS")
    else:
        expected_sums = {
            f"{item.get('sha256')}  {item.get('path')}" for item in document.get("artifacts", [])
        }
        actual_sums = {
            line.strip() for line in sums_path.read_text(encoding="utf-8").splitlines() if line.strip()
        }
        if actual_sums != expected_sums:
            failures.append("provenance: SHA256SUMS 与 artifacts 不一致")

    library_path = evidence_path.parent / "library.sha256"
    expected_library_lines = [
        f"{sha256_hex(path.read_bytes())}  certs/{path.name}"
        for path in sorted((root_dir / "certs").glob("*.crt"))
        if path.is_file()
    ]
    if not library_path.exists():
        failures.append("provenance: 缺少 library.sha256")
    else:
        actual_library_lines = [
            line.strip()
            for line in library_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        if actual_library_lines != expected_library_lines:
            failures.append("provenance: library.sha256 与逐证书摘要不一致")

    digest_path = evidence_path.parent / "evidence.sha256"
    if not digest_path.exists():
        failures.append("provenance: 缺少 evidence.sha256")
    else:
        recorded = digest_path.read_text(encoding="utf-8").strip().split()
        actual_evidence_sha = sha256_hex(evidence_path.read_bytes())
        if not recorded or recorded[0] != actual_evidence_sha:
            failures.append("provenance: evidence.sha256 与 evidence.json 不一致")
    return failures


def run_audit_only(root_dir: Path) -> int:
    """Audit existing certs/all/cacerts.pem and index.html offline."""
    rev_store = RevocationStore()
    rev_store.load_file(root_dir / "blacklist.txt")
    rev_store.load_authroot_disabled_file(root_dir / "authroot-disabled.txt")
    rev_store.load_file(root_dir / "revoked-overrides.txt")
    pem_path = root_dir / "certs" / "all" / "cacerts.pem"
    if not pem_path.exists():
        logger.error(f"未找到 {pem_path}")
        return 1

    blocks = _PEM_SPLIT_RE.findall(pem_path.read_text(encoding="utf-8", errors="replace"))
    failures = []
    for block in blocks:
        cert = CertificateIdentity.from_pem(block)
        revoked, reason = rev_store.is_revoked(cert)
        if revoked:
            failures.append(f"{cert.display_name} ({cert.sha256}): {reason}")
        if "emsign" in cert.full_subject.lower() or "emudhra" in cert.full_subject.lower():
            failures.append(f"{cert.display_name} ({cert.sha256}): forbidden eMudhra/emSign")

    try:
        _audit_aggregate_consistency(root_dir / "certs" / "all", blocks)
    except Exception as exc:
        failures.append(f"aggregate mismatch: {exc}")

    failures.extend(
        _audit_provenance(root_dir) if (root_dir / "index.html").exists() else []
    )

    index_path = root_dir / "index.html"
    if index_path.exists():
        html_text = index_path.read_text(encoding="utf-8", errors="replace")
        if "emsign" in html_text.lower() or "emudhra" in html_text.lower():
            failures.append("index.html contains forbidden eMudhra/emSign")
        html_errors = validate_html401_transitional(html_text)
        for err in html_errors:
            failures.append(f"HTML 4.01 error: {err}")

    if failures:
        for f in failures:
            logger.error(f"审计失败: {f}")
        return 1

    logger.info(f"离线静态审计通过（检查了 {len(blocks)} 个证书的黑名单/overrides/AuthRoot 禁用/eMudhra 禁用及 index.html HTML 4.01 合规；不含上游在线白名单复检）")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="安全采集和同步 CA 根证书")
    parser.add_argument(
        "--clean",
        action="store_true",
        help="保留兼容参数（构建全程在隔离 staging 目录完成，审计通过后才原子替换）",
    )
    parser.add_argument("--noverbose", action="store_true", help="减少输出详细信息")
    parser.add_argument("-v", "--verbose", action="store_true", help="显示详细输出")
    parser.add_argument("--audit-only", action="store_true", help="仅运行离线静态审计（检查黑名单/overrides/eMudhra/HTML 4.01，不联网复检上游白名单）")
    parser.add_argument(
        "--allow-stale-revocations",
        action="store_true",
        help="当 OneCRL/CCADB 或 AuthRoot 禁用列表不可用且存在旧 blacklist.txt/authroot-disabled.txt 时允许降级使用（默认 fail-closed 中止）",
    )
    args = parser.parse_args()

    verbose = not args.noverbose or args.verbose
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)

    if args.audit_only:
        return run_audit_only(ROOT_DIR)

    builder = CertificateSyncBuilder(
        root_dir=ROOT_DIR,
        mozilla_urls=config.MOZILLA_CERTDATA_URLS,
        chrome_textproto_url=config.CHROME_ROOT_STORE_TEXTPROTO_URLS,
        chrome_certs_url=config.CHROME_ROOT_STORE_CERTS_URLS,
        onecrl_url=config.ONECRL_RECORDS_URL,
        ccadb_csv_url=config.CCADB_REMOVED_CSV_URL,
        windows_disallowed_url=config.WINDOWS_DISALLOWED_STL_URL,
        windows_authroot_url=config.WINDOWS_AUTHROOT_STL_URL,
        windows_cert_cdn_base=config.WINDOWS_CERT_CDN_BASE,
        apple_tarball_url=config.APPLE_SECURITY_CERTS_TARBALL_URL,
        ccadb_all_v4_url=config.CCADB_ALL_RECORDS_V4_URL,
        probe_endpoints=config.CHAIN_PROBE_ENDPOINTS,
        direct_api_origin=config.CHAIN_PROBE_DIRECT_API_ORIGIN,
        direct_apis=config.CHAIN_PROBE_DIRECT_APIS,
    )

    try:
        summary = builder.run(
            verbose=verbose,
            allow_stale_revocations=args.allow_stale_revocations,
        )
        logger.info(f"CA 证书同步完成: {summary}")
        return 0
    except BuildAuditError as exc:
        logger.error(f"发布前审计失败（原有输出未被修改）: {exc}")
        return 1
    except Exception as exc:
        logger.error(f"CA 证书同步失败（原有输出未被修改）: {exc}", exc_info=verbose)
        return 1


if __name__ == "__main__":
    sys.exit(main())
