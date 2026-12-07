# 证书收集系统的主要配置和设置

# 权威信任锚白名单源（Mozilla NSS 全用途 ∪ Chrome Root Store ∪ Windows AuthRoot ∪ Apple Root Store）
TRUST_ANCHOR_SOURCES = [
    "mozilla_nss",
    "chrome_root_store",
    "windows_authroot",
    "apple_root_store",
]

MOZILLA_CERTDATA_URLS = [
    "https://hg-edge.mozilla.org/releases/mozilla-release/raw-file/default/security/nss/lib/ckfw/builtins/certdata.txt",
    "https://hg.mozilla.org/releases/mozilla-release/raw-file/default/security/nss/lib/ckfw/builtins/certdata.txt",
]

CHROME_ROOT_STORE_TEXTPROTO_URL = (
    "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.textproto?format=TEXT"
)
CHROME_ROOT_STORE_CERTS_URL = (
    "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.certs?format=TEXT"
)
CHROME_ROOT_STORE_TEXTPROTO_URLS = [
    CHROME_ROOT_STORE_TEXTPROTO_URL,
    "https://raw.githubusercontent.com/chromium/chromium/main/net/data/ssl/chrome_root_store/root_store.textproto",
]
CHROME_ROOT_STORE_CERTS_URLS = [
    CHROME_ROOT_STORE_CERTS_URL,
    "https://raw.githubusercontent.com/chromium/chromium/main/net/data/ssl/chrome_root_store/root_store.certs",
]

# 证书吊销更新源（一票否决）
ONECRL_RECORDS_URL = (
    "https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/onecrl/records"
)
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
APPLE_SECURITY_CERTS_TARBALL_URL = (
    "https://codeload.github.com/apple-oss-distributions/security_certificates/tar.gz/refs/heads/main"
)
CCADB_ALL_RECORDS_V4_URL = (
    "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatv4"
)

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
