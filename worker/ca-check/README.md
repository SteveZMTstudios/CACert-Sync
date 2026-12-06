# CACert-Sync Cloudflare Worker (`/chain`)

固定语义的域名证书链探测端点，非通用 HTTP 代理。

## 端点

- `GET /chain?host=<hostname>&mode=<auto|direct|api|ct>&format=<json|html>`
- `GET /health`

## 探测顺序 (`mode=auto`)

1. `direct-tls`: 通过 `cloudflare:sockets` 发起纯 JS TLS 1.2 握手，从服务器 `Certificate` 消息中提取证书链（多数站点仅返回 leaf + 中间证书而不含自签名根；`mode=auto` 下若直连未返回自签名根，会自动回退至 `public-api`）。
2. `public-api`: 直连失败或未返回自签名根时，依次轮询实时 TLS 上游池：`a2z.tools` → `api.domainee.dev` → `tools.trustico.com` → `api.ssltest.com`。
3. `ct-history`: 回退至 `api.certspotter.com` → `crt.sh` CT 历史签发记录（明确标注 `confidence: "historical"`，不伪造根证书）。

## 可选 API Key 配置

可通过 `wrangler secret put <NAME>` 配置以下可选上游 Key（A2Z 使用 `X-API-Key`，Cert Spotter 使用 `Authorization: Bearer`；其余上游免费端点不需要 Key）：

- `A2Z_API_KEY` — 在 https://a2z.tools/developers#keys 注册免费账号后创建
- `CERTSPOTTER_API_KEY` — 在 https://sslmate.com/signup?for=ct_search_api 注册后，到 https://sslmate.com/account/api_keys 创建
- `DOMAINEE_API_KEY` — 免费端点无需 Key，留空即可
- `TRUSTICO_API_KEY` — 无认证，不签发 Key，留空即可
- `SSLTEST_API_KEY` — 无需 Key，留空即可

## 部署

```bash
cd worker/ca-check
npx wrangler deploy
```
