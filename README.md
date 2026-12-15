# CA 证书同步

定期从权威根证书库收集 CA 根证书，并保存为标准格式。本仓库通过 GitHub Actions 同步证书库（工作流**不再修改自身**，保留静态每月兜底 cron；日常由 Cloudflare Worker 每日检查 `next-update.txt` 或满 30 天后通过 `workflow_dispatch` 拉起），失败或降级时会通过 GitHub Issue 汇报。访问 [ca-update.stevezmt.top](https://ca-update.stevezmt.top) 查看并下载 CA 证书。

> [!CAUTION]
> 本项目收集并存储公开的 CA 证书，**由各权威上游来源对其有效性负责**。
> 导入未知来源的 CA 证书或使用过期的证书列表可能带来安全风险，包括但不限于网络流量被监视。

## 验证边界与透明计算

上游来源负责证书本身是否可信；本仓库只负责**完整、可审计地转述固定快照**：

- **单一凭证文件与 1:1 发布标签**：每次构建生成单一可签名证据文件 `certs/provenance/evidence.json`（含上游抓取 URL、revision、字节数、SHA-256、验签结果、`library` 逐证书摘要与产物摘要），配套 `certs/provenance/SHA256SUMS`、RFC 3161 时间戳（`timestamp.json` / `timestamp.tsr`）与 **GitHub Actions Build Provenance Attestations**。Release tag 采用完整 40 位提交哈希 **`commit-<sha>`**，同一提交不可构造第二个重复 tag。
- **浏览器端轻量核对（fail-closed）**：页面不加载 Sigstore/WebCrypto 验证库，保持纯 ES5 兼容 iOS 6；加载时核对本地 `evidence.json`、`attestation-url.txt`、`cacerts.pem`，并通过 Cloudflare Worker `/transparency` 校验最新发布 tag 严格匹配 `commit-<sha>`、与 `main` 最新提交对齐且附带 GitHub Attestation。校验节点不可达或任一项不符均判为未通过。
- **上游安全校验**：
  - 每次构建拉取 Mozilla NSS、Chrome Root Store 与 Apple Root Store 的最新固定 revision，并将实际使用的 revision 写入 `evidence.json`（无防回退状态机；解析失败回退 seed 时输出 CI 告警与 `[sync-degraded]` Issue）。
  - 对发布集合与策略结果执行双向集合比对，缺失或多余文件都会中止构建。
  - Mozilla / Chrome 显式 distrust 的根与 CCADB/Mozilla 已移除的根一律无条件拦截，不被滞后的 Windows CTL / Apple 列表放行。
  - 使用 Mozilla 内容签名（P-384 / SHA-384，锚定至 `root-ca-production-amo`）校验 OneCRL，验签失败即中止。
  - 对 CCADB 执行行数、唯一性与上游 `TotalRecords` 校验；发生降级时在 `evidence.json` 记录详情并触发 `[sync-degraded]` Issue。

下载从不被校验流程拦截：证书与聚合包链接始终直接可用。

## 功能

- 从多个权威信任源收集并交叉过滤 CA 根证书（涵盖 Web TLS、S/MIME 与代码签名等用途）：
  - Mozilla NSS `certdata.txt`（`CKA_TRUST_SERVER_AUTH` / `CKA_TRUST_EMAIL_PROTECTION` / `CKA_TRUST_CODE_SIGNING` 与 `DISTRUST_AFTER`）
  - Chrome Root Store (`trust_anchors`)
  - Microsoft Windows Trusted Root（`authrootstl.cab` PKCS#7 验签 + 官方 CDN SHA-1 逐张哈希校验）
  - Apple Root Store（`apple-oss-distributions/security_certificates`）
  - 吊销过滤：Mozilla OneCRL、CCADB `AllCertificateRecordsCSVFormatv4`、CCADB Removed、Windows Disallowed STL（PKCS#7 签名锚定至固定 Microsoft Root CA）、`revoked-overrides.txt`
- 自动生成聚合证书包（PEM / CRT / P12 / DER / Apple `.mobileconfig` 描述文件 / 已验签 `authrootstl.cab`）与 `certs/index.json`
- 提供严格 HTML 4.01 Transitional 页面，支持本地 PEM / 指纹匹配、证书链根证书补全与 Worker 检测
- 自动创建 GitHub Releases 归档并通过 GitHub Pages 发布

## 目录结构

- `/scripts`: 证书收集和处理脚本
- `/certs`: 最终的证书存储目录
- `/templates`: 网站模板
- `/.github/workflows`: GitHub Actions工作流配置

## 快速开始

### 在线访问
访问 [ca-update.stevezmt.top](https://ca-update.stevezmt.top) 查看并下载CA证书。

### 本地再部署（作为服务器）

1. 克隆仓库：
   ```bash
   git clone https://github.com/stevezmtstudios/cacert-sync.git
   cd cacert-sync
   ```

2. 运行安装脚本：
   ```bash
   ./install.sh
   ```

3. 使用命令行工具：
   ```bash
   # 激活虚拟环境
   source venv/bin/activate
   
   # 运行测试
   python scripts/cacert-cli.py test

   
   # 同步证书（仅需网络访问 Mozilla/Chrome/OneCRL/CCADB/Windows 上游源，无需 root 权限）
   python scripts/cacert-cli.py sync
   ```

### 使用GitHub Actions自动化

1. Fork这个仓库
2. 启用GitHub Actions
3. 启用GitHub Pages，使用`gh-pages`分支或`/docs`目录
4. 证书将自动每半年更新一次（支持 `workflow_dispatch` 手动应急触发）

## 证书链探测 Worker（可选）

仓库包含两个可选的证书链探测端点：

- `worker/ca-check`：Cloudflare Worker，支持直连 TLS → 上游 API → CT 历史
- `worker/esa-ca-check`：阿里云 ESA 边缘函数，支持上游 API → CT 历史

前端通过 `config.py` 的 `CHAIN_PROBE_ENDPOINTS` 调用这两个端点；不部署 Worker 时，前端仍会直接调用 a2z.tools 与 Cert Spotter。

### 上游 API Key

所有 Key 都是可选的。不配置也能工作，只是限额较低。

| 上游 | 环境变量 | 是否需要 Key | 申请方式 | 请求头 |
|---|---|---|---|---|
| A2Z Tools | `A2Z_API_KEY` | 可选 | 在 [a2z.tools/developers#keys](https://a2z.tools/developers#keys) 注册免费账号后创建；最多 5 个 Key。无 Key：10 次/分、100 次/天；有 Key：60 次/分、2,000 次/天 | `X-API-Key` |
| Cert Spotter (SSLMate) | `CERTSPOTTER_API_KEY` | 可选 | 先[注册](https://sslmate.com/signup?for=ct_search_api)，再到 [API Keys](https://sslmate.com/account/api_keys) 创建；免费额度 100 次/小时 | `Authorization: Bearer` |
| Domainee | `DOMAINEE_API_KEY` | 否 | 本项目使用的 `/v1/tools/ssl-check` 是免费无 Key 端点，无需注册；Domainee 的付费域名 API 与本端点无关 | 无 |
| Trustico Tools | `TRUSTICO_API_KEY` | 否 | [tools.trustico.com/api-docs](https://tools.trustico.com/api-docs) 明确 `Authentication: None`，不签发 Key | 无 |
| SSLtest | `SSLTEST_API_KEY` | 否 | [api.ssltest.com](https://api.ssltest.com/)：无需 Key、无需注册 | 无 |
| crt.sh | — | 否 | 公开 CT 查询，无 Key；仅由 Worker 服务端调用（crt.sh 不返回 CORS 头） | 无 |

注意：

- A2Z 的 REST API 要求 `X-API-Key`，不是 `Authorization: Bearer`；Worker 已按此配置。
- Cert Spotter 使用 `Authorization: Bearer <key>`。
- Domainee / Trustico / SSLtest 的免费端点不校验 Key；对应变量可以留空，填写也不会提高限额。
- 不要把 Key 写进前端 JS 或 `index.html`。A2Z 官方也明确要求不要在公开前端代码里放 Key。

### 配置 Key

Cloudflare Worker（生产）：先按下一节完成首次部署，再写入 Secret：

```bash
cd worker/ca-check
npx wrangler secret put A2Z_API_KEY
npx wrangler secret put CERTSPOTTER_API_KEY
```

阿里云 ESA：在函数的「构建信息 → 函数变量」中设置同名变量，详见下一节。

本地 `wrangler dev`：

```bash
cp .env.example worker/ca-check/.dev.vars
# 编辑 .dev.vars 填入 Key
cd worker/ca-check
npx wrangler dev --local
```

`.env` 与 `.dev.vars` 已被 `.gitignore` 忽略；仓库只提交 `.env.example`。

### 部署 Cloudflare Worker

前置条件：Node.js 18+、Cloudflare 账号。

```bash
npm install -g wrangler
wrangler login
```

首次部署：

```bash
cd worker/ca-check
npx wrangler deploy
```

部署成功后会输出 `https://cacert-sync-ca-check.<你的子域>.workers.dev`。首次部署后写入 Key：

```bash
npx wrangler secret put A2Z_API_KEY
npx wrangler secret put CERTSPOTTER_API_KEY
```

Secret 写入后立即生效，不需要再次 deploy。

验证：

```bash
curl https://cacert-sync-ca-check.<你的子域>.workers.dev/health
curl "https://cacert-sync-ca-check.<你的子域>.workers.dev/chain?host=example.com&mode=auto"
```

绑定自定义域名（可选）：

1. Cloudflare Dashboard → Workers & Pages → `cacert-sync-ca-check` → Settings → Domains & Routes → Add custom domain。
2. 域名必须在该 Cloudflare 账号中，例如 `ca-check.example.com`。
3. 绑定后把 `config.py` 的 `CHAIN_PROBE_ENDPOINTS` 改为新地址，并重新运行 `python scripts/cacert-cli.py sync` 生成页面。

也可以在 `worker/ca-check/wrangler.toml` 中声明：

```toml
routes = [
  { pattern = "ca-check.example.com", custom_domain = true }
]
```

### 部署阿里云 ESA 边缘函数

前置条件：已开通 ESA 的「函数和 Pages」；绑定自定义域名时，域名需已备案并接入 ESA。

ESA 控制台代码编辑器按单文件使用，而入口依赖 `worker/shared/chain_core.js`，先打包：

```bash
npx esbuild worker/esa-ca-check/index.js --bundle --format=esm --platform=neutral --outfile=dist/esa-ca-check.mjs
```

然后在 ESA 控制台：

1. 边缘计算和 AI → 函数和 Pages → 创建 → 函数模板 → Hello World，名称填 `cacert-sync-esa-ca-check`，提交。
2. 进入函数 → 代码，粘贴 `dist/esa-ca-check.mjs` 的内容，保存。
3. 用右侧调试面板请求 `/health` 和 `/chain?host=example.com&mode=auto`，确认返回。
4. 生成版本 → 部署 → 先发布测试环境，再发布生产环境。
5. 配置函数变量：应用的「构建信息」页 → 函数变量 → 添加 `A2Z_API_KEY`、`CERTSPOTTER_API_KEY`，敏感值勾选「加密存储」，并选择生产/测试环境。**新增或修改变量后必须重新生成版本并发布。**
6. 绑定域名：函数详情 → 域名 → 添加域名，按提示添加 CNAME；或在站点中配置路由。
7. 验证：

```bash
curl https://<你的 ESA 域名>/health
curl "https://<你的 ESA 域名>/chain?host=example.com&mode=auto"
```

注意事项：

- ESA 的 `fetch` 第三个参数才是 `env`（与 Cloudflare Workers 不同）；仓库已按此实现。
- ESA 单次执行最多 4 个子请求，网关等待上限 10 秒。上游池全部失败时可能超过这两个限制，建议 ESA 端点主要用于 `mode=api`，或按需精简上游列表。
- ESA 不支持 `mode=direct`（无 TCP Socket）。
- 多文件工程也可以使用 `esa-cli` 部署，但本仓库的控制台部署路径以单文件 bundle 为准。

## 手动触发更新

可以通过GitHub Actions页面手动触发更新流程。

## 浏览器兼容性

生成的网页采用 **HTML 4.01 Transitional + CSS3 渐进增强**（通过 W3C HTML 4.01 与 W3C CSS3 校验）：
- 现代浏览器 (Chrome, Firefox, Edge, Safari)：呈现完整拟物视觉与交互
- IE11 / IE10：使用 ES5 构建与 Promise/XHR polyfill，支持内联证书链检测；需要浏览器启用 TLS 1.2，并允许跨域 XHR
- IE9 及更旧、iOS 3 及更旧、Netscape：不保证内联 JavaScript 检测；仅保证内容可读，请使用服务端结果页或升级浏览器；服务端结果页本身需要设备支持 TLS 1.2
- 文本浏览器 (w3m, lynx)：内容结构完整可读，支持标准表单提交查询





