#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
从 Mozilla certdata.txt 提取当前受 TLS 信任的根证书（复用 cacert_sync.sources.parse_mozilla_certdata）。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).parent.absolute()
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from cacert_sync.sources import parse_mozilla_certdata


def parse_args():
    parser = argparse.ArgumentParser(description="从 Mozilla certdata.txt 提取受信任根证书")
    parser.add_argument("--source", type=str, required=True, help="certdata.txt 文件路径")
    parser.add_argument("--destination", type=str, required=True, help="保存证书的目录")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    dest = Path(args.destination)
    dest.mkdir(parents=True, exist_ok=True)

    text = Path(args.source).read_text(encoding="utf-8", errors="replace")
    trusted_certs, distrusted = parse_mozilla_certdata(text)

    for cert in trusted_certs:
        out_path = dest / cert.normalized_filename()
        out_path.write_text(cert.pem, encoding="utf-8")

    print(
        f"成功提取 {len(trusted_certs)} 个受 TLS 信任的证书到 {dest}"
        f"（排除 {len(distrusted)} 个显式不信任/已过期的证书）"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
