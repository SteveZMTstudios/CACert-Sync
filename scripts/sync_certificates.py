#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
主证书同步脚本入口 - 委托 cacert_sync 深模块包执行安全采集、信任评估、审计与发布。
"""

from __future__ import annotations

import argparse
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
from cacert_sync.builder import BuildAuditError, CertificateSyncBuilder  # noqa: E402
from cacert_sync.models import CertificateIdentity  # noqa: E402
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


def run_audit_only(root_dir: Path) -> int:
    """Audit existing certs/all/cacerts.pem and index.html offline."""
    rev_store = RevocationStore()
    rev_store.load_file(root_dir / "blacklist.txt")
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

    logger.info(f"离线静态审计通过（检查了 {len(blocks)} 个证书的黑名单/overrides/eMudhra 禁用及 index.html HTML 4.01 合规；不含上游在线白名单复检）")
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
        help="当主要吊销源均失败且存在旧 blacklist.txt 时允许降级保留旧吊销列表（默认 fail-closed 中止）",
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
