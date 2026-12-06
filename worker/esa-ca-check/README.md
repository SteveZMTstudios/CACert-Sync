# CACert-Sync 阿里云 ESA 边缘函数 (`/chain`)

与 `worker/ca-check` 共用完全一致的 `/chain` 响应契约，专为阿里云 ESA（仅支持 Fetch API、无裸 TCP Socket、单次最多 4 个子请求）设计。

## 端点

- `GET /chain?host=<hostname>&mode=<auto|api|ct>&format=<json|html>`
- `GET /health`

## 限制说明

- 不支持 `mode=direct`（ESA 平台不提供 TCP Socket API）。
- `mode=auto` 下依次轮询实时 TLS 上游池（`a2z.tools` → `api.domainee.dev` → `tools.trustico.com` → `api.ssltest.com`），失败后回退 `api.certspotter.com` → `crt.sh` CT 历史记录。
- 支持在 ESA 环境变量中配置可选上游 Key：`A2Z_API_KEY`（`X-API-Key`）、`CERTSPOTTER_API_KEY`（`Authorization: Bearer`）。`DOMAINEE_API_KEY`、`TRUSTICO_API_KEY`、`SSLTEST_API_KEY` 对应的免费端点不需要 Key，留空即可。申请方式见根目录 README 与 `.env.example`。
