# 证书收集系统的主要配置和设置

import os as _os
import sys as _sys

# 上游 revision 固定在 scripts/cacert_sync/pinning.py，配置只引用它，
# 避免两处各自维护 commit。
_SCRIPTS_DIR = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "scripts")
if _SCRIPTS_DIR not in _sys.path:
    _sys.path.insert(0, _SCRIPTS_DIR)

from cacert_sync.pinning import (  # noqa: E402
    APPLE_COMMIT,
    CHROME_COMMIT,
    MOZILLA_CHANGESET,
    PINS,
)
from cacert_sync.anchors import ONECRL_ROOT_SHA256 as _ONECRL_ROOT_SHA256  # noqa: E402

# 权威信任锚白名单源（Mozilla NSS 全用途 ∪ Chrome Root Store ∪ Windows AuthRoot ∪ Apple Root Store）
TRUST_ANCHOR_SOURCES = [
    "mozilla_nss",
    "chrome_root_store",
    "windows_authroot",
    "apple_root_store",
]

MOZILLA_CERTDATA_URLS = list(PINS["mozilla_nss"].urls)

CHROME_ROOT_STORE_TEXTPROTO_URLS = [
    url for url in PINS["chrome_root_store"].urls if "root_store.textproto" in url
]
CHROME_ROOT_STORE_CERTS_URLS = [
    url for url in PINS["chrome_root_store"].urls if "root_store.certs" in url
]
CHROME_ROOT_STORE_TEXTPROTO_URL = CHROME_ROOT_STORE_TEXTPROTO_URLS[0]
CHROME_ROOT_STORE_CERTS_URL = CHROME_ROOT_STORE_CERTS_URLS[0]

# 证书吊销更新源（一票否决）
ONECRL_RECORDS_URL = (
    "https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/onecrl/records"
)
ONECRL_COLLECTION_URL = (
    "https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/onecrl"
)
ONECRL_COLLECTION = "security-state/onecrl"
ONECRL_SIGNER_ROOT_SHA256 = _ONECRL_ROOT_SHA256
CCADB_REMOVED_CSV_URL = (
    "https://ccadb.my.salesforce-sites.com/mozilla/RemovedCACertificateReportCSVFormat"
)
# 注：ctldl.windowsupdate.com 的 HTTPS 存在 Akamai 证书域名不匹配，
# 需通过 HTTP 下载并在本地校验 CAB 头及内部 .stl 的 PKCS#7 签名结构。
WINDOWS_DISALLOWED_STL_URL = (
    "http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/disallowedcertstl.cab"
)
WINDOWS_AUTHROOT_STL_URL = (
    "http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/authrootstl.cab"
)
WINDOWS_CERT_CDN_BASE = (
    "http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en"
)
APPLE_SECURITY_CERTS_TARBALL_URL = PINS["apple_root_store"].urls[0]
CCADB_ALL_RECORDS_V4_URL = (
    "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatv4"
)
CCADB_ALL_RECORDS_V5_URL = (
    "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatV5"
)
CCADB_API_URL = (
    "https://ccadb.my.site.com/services/apexrest/v1/allcertificaterecords"
)

# 上游固定 revision（写入 evidence；空表示该源没有可固定的 revision）
PINNED_REVISIONS = {
    "mozilla_nss": MOZILLA_CHANGESET,
    "chrome_root_store": CHROME_COMMIT,
    "apple_root_store": APPLE_COMMIT,
}

BLACKLIST_SOURCES = [
    ONECRL_RECORDS_URL,
    CCADB_REMOVED_CSV_URL,
    CCADB_ALL_RECORDS_V4_URL,
    WINDOWS_DISALLOWED_STL_URL,
]

# 更新频率设置 (GitHub Actions 中保持半年度自动更迭，应急吊销由人工手动触发)
UPDATE_FREQUENCY = "semi-annual"

# HTML模板设置
TEMPLATE_DIR = "templates"
INDEX_TEMPLATE = "index.html"

# 证书存储设置
CERTS_DIR = "certs"
OVERRIDES_FILE = "revoked-overrides.txt"
BLACKLIST_FILE = "blacklist.txt"

# 项目元数据
METADATA = {
    "title": "CA证书库",
    "description": "提供最新的可信CA根证书的收集库",
    "github": "https://github.com/stevezmtstudios/cacert-sync",
    "version": "2.0.0",
}

# 导航上下文 (用于相对路径)
SITE_CONTEXT = {
    "assets_path": "assets",
    "certs_path": "certs",
}

# 证书链探测权威配置（单一来源，由 PageRenderer 统一注入 CSP、表单 action 与 certs/index.js）
CHAIN_PROBE_DIRECT_API_ORIGIN = "https://a2z.tools"
CHAIN_PROBE_DIRECT_APIS = [
    {"type": "a2z", "origin": "https://a2z.tools"},
    {"type": "domainee", "origin": "https://api.domainee.dev"},
    {"type": "trustico", "origin": "https://tools.trustico.com"},
    {"type": "certspotter", "origin": "https://api.certspotter.com"},
]
CHAIN_PROBE_ENDPOINTS = [
    "https://ca-check.cf.miniproj.stevezmt.top",
    "https://ca-check.aliyun.miniproj.stevezmt.top",
]
