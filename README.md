# CA 证书同步

本项目定期从权威根证书库收集 CA 根证书，并保存为标准格式。仓库通过 GitHub Actions 同步证书库。你可以访问 [ca-update.stevezmt.top](https://ca-update.stevezmt.top) 查看并下载 CA 证书。

> [!WARNING]
> 本项目仅收集并存储公开的 CA 证书，由各权威上游来源对其有效性负责。
> 导入未知来源的 CA 证书或使用过期的证书列表会带来安全风险，包括但不限于网络流量被监视。

## 验证边界与透明计算

上游来源负责证书本身是否可信；本仓库只负责完整、可审计地转述固定快照：

- **单一凭证文件与 1:1 发布标签**：每次构建生成单一可签名证据文件 `certs/provenance/evidence.json`（包含上游抓取 URL、`revision`、字节数、SHA-256、验签结果、`library` 逐证书摘要与产物摘要），配套 `certs/provenance/SHA256SUMS`、RFC 3161 时间戳（`timestamp.json` 与 `timestamp.tsr`）以及 GitHub Actions Build Provenance Attestations。Release tag 采用完整 40 位提交哈希 `commit-`*`COMMIT_SHA`*，同一提交无法构造第二个重复 tag。
- **浏览器端轻量核对（fail-closed）**：页面不加载 Sigstore 或 WebCrypto 验证库，保持纯 ES5 兼容 iOS 6。加载时，页面会核对本地 `evidence.json`、`attestation-url.txt`、`cacerts.pem`，并通过 Cloudflare Worker `/transparency` 校验最新发布 tag 是否严格匹配 `commit-`*`COMMIT_SHA`*、与 `main` 最新提交对齐且附带 GitHub Attestation。校验节点不可达或任一项不符均判为未通过。
- **上游安全校验**：
  - 每次构建拉取 Mozilla NSS、Chrome Root Store 与 Apple Root Store 的最新固定 `revision`，并将实际使用的 `revision` 写入 `evidence.json`（无防回退状态机；解析失败回退 seed 时输出 CI 告警与 `[sync-degraded]` Issue）。
  - 对发布集合与策略结果执行双向集合比对，缺失或多余文件都会中止构建。
  - Mozilla 或 Chrome 显式 distrust 的根证书，以及 CCADB 或 Mozilla 已移除的根证书，一律无条件拦截，不被滞后的 Windows CTL 或 Apple 列表放行。
  - 使用 Mozilla 内容签名（P-384 / SHA-384，锚定至 `root-ca-production-amo`）校验 OneCRL，验签失败即中止。
  - 对 CCADB 执行行数、唯一性与上游 `TotalRecords` 校验；发生降级时在 `evidence.json` 中记录详情并触发 `[sync-degraded]` Issue。

校验流程不会拦截下载，证书与聚合包链接始终直接可用。

注：本项目所指“透明计算”是指力图完全公开证书收集、处理的发布过程和操作，并对证书的收集、处理和发布过程进行公开、可审计、可追溯、不可否认的验证。

## 核心功能

本项目提供以下功能：

- **多源收集与交叉过滤**：从多个权威信任源收集并交叉过滤 CA 根证书（涵盖 Web TLS、S/MIME 与代码签名等用途）：
  - Mozilla NSS `certdata.txt`（`CKA_TRUST_SERVER_AUTH`、`CKA_TRUST_EMAIL_PROTECTION`、`CKA_TRUST_CODE_SIGNING` 与 `DISTRUST_AFTER`）
  - Chrome Root Store（`trust_anchors`）
  - Microsoft Windows Trusted Root（`authrootstl.cab` PKCS#7 验签与官方 CDN SHA-1 逐张哈希校验）
  - Apple Root Store（`apple-oss-distributions/security_certificates`）
  - 吊销过滤：Mozilla OneCRL、CCADB `AllCertificateRecordsCSVFormatv4`、CCADB Removed、Windows Disallowed STL（PKCS#7 签名锚定至固定 Microsoft Root CA）以及 `revoked-overrides.txt`
- **自动生成聚合证书包**：生成 PEM、CRT、P12、DER、Apple `.mobileconfig` 描述文件、已验签 `authrootstl.cab` 与 `certs/index.json`。
- **静态兼容页面**：提供严格 HTML 4.01 Transitional 页面，支持本地 PEM 与指纹匹配、证书链根证书补全及 Worker 检测。
- **自动归档与发布**：自动创建 GitHub Releases 归档并通过 GitHub Pages 发布。

## 目录结构

仓库包含以下主要目录：

- `scripts/`：证书收集与处理脚本
- `certs/`：最终生成的证书与凭证存储目录
- `templates/`：网站模板
- `worker/`：可选的证书链探测 Worker 与边缘函数源码
- `.github/workflows/`：GitHub Actions 工作流配置

## 快速开始

### 在线访问

访问 [ca-update.stevezmt.top](https://ca-update.stevezmt.top) 查看并下载 CA 证书。

### 本地部署与同步

如需在本地部署并运行同步工具，请按以下步骤操作：

1. 克隆仓库并进入项目目录：

   ```bash
   git clone https://github.com/stevezmtstudios/cacert-sync.git
   cd cacert-sync
   ```

2. 运行安装脚本：

   ```bash
   ./install.sh
   ```

3. 激活虚拟环境并运行测试与同步（仅需网络访问 Mozilla、Chrome、OneCRL、CCADB 与 Windows 上游源，无需 root 权限）：

   ```bash
   source venv/bin/activate
   python scripts/cacert-cli.py test
   python scripts/cacert-cli.py sync
   ```

### 通过 GitHub Actions 自动同步

如需在自己的仓库中自动同步证书，请按以下步骤操作：

1. Fork 本仓库。
2. 在仓库中启用 GitHub Actions。
3. 启用 GitHub Pages，并将发布源设置为 `gh-pages` 分支或 `/docs` 目录。

工作流会在每月 1 日（`0 4 1 * *`）自动执行兜底同步；如果你配置了 Cloudflare Worker，Worker 会每日检查 `next-update.txt` 并在到期或满 30 天后通过 `workflow_dispatch` 触发更新。你也可以随时使用 `workflow_dispatch` 手动触发。

## 可选：部署证书链探测 Worker

仓库包含两个可选的证书链探测端点：

- `worker/ca-check`：Cloudflare Worker，支持直连 TLS → 上游 API → CT 历史。
- `worker/esa-ca-check`：阿里云 ESA 边缘函数，支持上游 API → CT 历史。

前端通过 `config.py` 中的 `CHAIN_PROBE_ENDPOINTS` 调用这两个端点。如果不部署 Worker，前端仍会直接调用 A2Z Tools 与 Cert Spotter。

### 配置上游 API Key

以下所有 API Key 均为可选配置；不配置时服务仍可运行，但请求限额较低：

| 上游 | 环境变量 | 是否需要 Key | 申请方式 | 请求头 |
|---|---|---|---|---|
| A2Z Tools | `A2Z_API_KEY` | 可选 | 在 [A2Z Tools 开发者页面](https://a2z.tools/developers#keys)注册免费账号后创建，最多 5 个 Key。无 Key 限额为 10 次/分、100 次/天；有 Key 为 60 次/分、2,000 次/天 | `X-API-Key` |
| Cert Spotter（SSLMate） | `CERTSPOTTER_API_KEY` | 可选 | 先在 [SSLMate 注册页面](https://sslmate.com/signup?for=ct_search_api)注册，再到 [SSLMate API Keys 页面](https://sslmate.com/account/api_keys)创建；免费额度 100 次/小时 | `Authorization: Bearer` |
| Domainee | `DOMAINEE_API_KEY` | 否 | 本项目使用的 `/v1/tools/ssl-check` 为免费无 Key 端点，无需注册；Domainee 的付费域名 API 与本端点无关 | 无 |
| Trustico Tools | `TRUSTICO_API_KEY` | 否 | [Trustico API 文档](https://tools.trustico.com/api-docs)明确 `Authentication: None`，不签发 Key | 无 |
| SSLtest | `SSLTEST_API_KEY` | 否 | [SSLtest API](https://api.ssltest.com/) 无需 Key 且无需注册 | 无 |
| crt.sh | — | 否 | 公开 CT 查询，无 Key；仅由 Worker 服务端调用（`crt.sh` 不返回 CORS 头） | 无 |

配置 Key 时请注意以下规则：

- A2Z Tools 的 REST API 要求使用 `X-API-Key` 请求头，而非 `Authorization: Bearer`；Worker 已按此配置。
- Cert Spotter 使用 `Authorization: Bearer `*`API_KEY`*。
- Domainee、Trustico Tools 与 SSLtest 的免费端点不校验 Key；对应变量可以留空，填写也不会提高限额。
- 切勿将 Key 写入前端 JS 或 `index.html`。A2Z Tools 官方也明确要求不要在公开前端代码中包含 Key。

### 部署 Cloudflare Worker

**前置条件**：已安装 Node.js 18+，并拥有 Cloudflare 账号。

1. 全局安装 `wrangler` 并登录：

   ```bash
   npm install -g wrangler
   wrangler login
   ```

2. 进入 `worker/ca-check` 目录并执行首次部署：

   ```bash
   cd worker/ca-check
   npx wrangler deploy
   ```

   部署成功后，终端会输出类似 `https://cacert-sync-ca-check.`*`SUBDOMAIN`*`.workers.dev` 的地址。

3. （可选）写入生产环境 Secret（写入后立即生效，无需重新部署）：

   ```bash
   npx wrangler secret put A2Z_API_KEY
   npx wrangler secret put CERTSPOTTER_API_KEY
   ```

4. 验证端点是否正常响应：

   ```bash
   curl https://cacert-sync-ca-check.SUBDOMAIN.workers.dev/health
   curl "https://cacert-sync-ca-check.SUBDOMAIN.workers.dev/chain?host=example.com&mode=auto"
   ```

   请将 `SUBDOMAIN` 替换为你的 Cloudflare Workers 子域。

如需在本地使用 `wrangler dev` 调试，可复制示例配置并启动本地服务：

```bash
cp .env.example worker/ca-check/.dev.vars
# 编辑 .dev.vars 填入 Key
cd worker/ca-check
npx wrangler dev --local
```

`.env` 与 `.dev.vars` 已被 `.gitignore` 忽略，仓库只提交 `.env.example`。

#### 可选：绑定自定义域名

**前置条件**：自定义域名（例如 `ca-check.example.com`）已托管在当前 Cloudflare 账号中。

1. 在 Cloudflare 控制台中依次打开 **Cloudflare Dashboard > Workers & Pages > `cacert-sync-ca-check` > Settings > Domains & Routes > Add custom domain**，添加你的自定义域名。

   你也可以在 `worker/ca-check/wrangler.toml` 中直接声明路由：

   ```toml
   routes = [
     { pattern = "ca-check.example.com", custom_domain = true }
   ]
   ```

2. 将 `config.py` 中的 `CHAIN_PROBE_ENDPOINTS` 更新为新地址，并运行 `python scripts/cacert-cli.py sync` 重新生成页面。

### 部署阿里云 ESA 边缘函数

**前置条件**：已开通阿里云 ESA 的**函数和 Pages**；如需绑定自定义域名，域名需已完成备案并接入 ESA。

由于 ESA 控制台代码编辑器按单文件运行，而入口文件依赖 `worker/shared/chain_core.js`，请先打包再部署：

1. 在项目根目录执行打包命令：

   ```bash
   npx esbuild worker/esa-ca-check/index.js --bundle --format=esm --platform=neutral --outfile=dist/esa-ca-check.mjs
   ```

2. 在阿里云 ESA 控制台依次打开 **边缘计算和 AI > 函数和 Pages > 创建 > 函数模板 > Hello World**，将名称设为 `cacert-sync-esa-ca-check` 并提交。
3. 进入函数的**代码**页面，粘贴 `dist/esa-ca-check.mjs` 的内容并保存。
4. 使用右侧调试面板分别请求 `/health` 和 `/chain?host=example.com&mode=auto`，确认返回正常。
5. 生成版本并部署：先发布到测试环境，验证无误后再发布到生产环境。
6. （可选）在应用的**构建信息 > 函数变量**中配置 `A2Z_API_KEY` 与 `CERTSPOTTER_API_KEY`，为敏感值勾选**加密存储**，并选择对应的生产或测试环境。新增或修改变量后，必须重新生成版本并发布才会生效。
7. 在函数详情页打开**域名 > 添加域名**，按提示添加 CNAME 记录，或在站点中配置路由。
8. 验证线上端点：

   ```bash
   curl https://ESA_DOMAIN/health
   curl "https://ESA_DOMAIN/chain?host=example.com&mode=auto"
   ```

   请将 `ESA_DOMAIN` 替换为你的 ESA 自定义域名。

部署阿里云 ESA 边缘函数时，请注意以下限制：

- ESA 的 `fetch` 第三个参数才是 `env`（与 Cloudflare Workers 不同），仓库代码已按此实现。
- ESA 单次执行最多发起 4 个子请求，网关等待上限为 10 秒。上游池全部失败时可能超过这两个限制，建议将 ESA 端点主要用于 `mode=api`，或按需精简上游列表。
- ESA 不支持 `mode=direct`（无 TCP Socket）。
- 多文件工程也可以使用 `esa-cli` 部署，但本仓库的控制台部署流程以单文件 bundle 为准。

## 手动触发更新

你可以随时在 GitHub 仓库的 **Actions** 页面选择 **CA Certificate Sync** 工作流，并通过 **Run workflow** 手动触发更新。

## 浏览器兼容性

生成的网页采用 HTML 4.01 Transitional 与 CSS3 渐进增强（已通过 W3C HTML 4.01 与 W3C CSS3 校验），各浏览器支持情况如下：

- **现代浏览器（Chrome、Firefox、Edge、Safari）**：呈现完整拟物视觉与交互。
- **IE 10 与 IE 11**：使用 ES5 构建与 Promise/XHR polyfill，支持内联证书链检测；需要浏览器启用 TLS 1.2 并允许跨域 XHR。
- **IE 9 及更旧版本、iOS 3 及更旧版本、Netscape**：不保证内联 JavaScript 检测，仅保证内容可读；请使用服务端结果页（要求设备支持 TLS 1.2）或升级浏览器。
- **文本浏览器（`w3m`、`lynx`）**：内容结构完整可读，支持标准表单提交查询。
