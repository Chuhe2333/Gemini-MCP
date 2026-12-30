# Gemini MCP

通过 **Cloudflare Tunnel + Cloudflare Worker（OAuth 2.1 代理）**，安全地将本地 Windows MCP（`windows-mcp`）暴露到公网 HTTPS，并接入 Google Gemini 自定义连接器。

## 特性

- **OAuth 2.1 安全代理**：`worker.js` 内置无状态 HMAC-SHA256 Token、PKCE `S256`、`refresh_token`、RFC 9728 与 RFC 8414 自动发现。
- **本地隔离**：本地服务仅监听 `127.0.0.1:8000`，外网流量必须先通过 Worker OAuth 校验，再携带 `UPSTREAM_AUTH_KEY` 转发至隧道。
- **一键随机密钥**：提供零依赖 `generate-secrets.ps1` 与 `generate-secrets.py`，使用 CSPRNG 自动生成全部密钥并写入 `.gitignore` 忽略文件；**仓库内密钥字段全部留空，且脚本默认保留已有非空密钥不覆盖**。
- **自带图标与设备名**：Worker 内置 `/icon.png`，`serve_named.py` 自动识别设备名并注入图标 URL。
- **AI 自动部署文档**：详见 [`AI_DEPLOY.md`](./AI_DEPLOY.md)，可直接交给 AI 助手按步骤完成部署。

## 文件说明

| 文件 | 用途 |
| --- | --- |
| `AI_DEPLOY.md` | 给 AI 助手执行的完整自动部署指南 |
| `worker.js` | Cloudflare Worker OAuth 2.1 代理与 `/icon.png` 图标服务 |
| `generate-secrets.ps1` | Windows PowerShell 零依赖随机密钥生成脚本（保留已有非空密钥） |
| `generate-secrets.py` | Python 3 零依赖随机密钥生成脚本（保留已有非空密钥） |
| `oauth-credentials.example.json` | OAuth 凭据空模板（真实文件 `oauth-credentials.json` 不入库） |
| `remote.example.toml` | 本地 MCP 服务配置空模板（真实文件 `remote.toml` 不入库） |
| `wrangler.toml.example` | Cloudflare Wrangler 部署配置模板 |
| `serve_named.py` | 包装 `windows-mcp`，注入主机名与图标 URL |
| `start-remote.cmd` | 启动本地 MCP HTTP 服务 |
| `fix-port-8000.cmd` / `fix-port-8000.ps1` | 清理占用 8000 端口的旧进程并重启 `Gemini-MCP` |

## 快速开始（推荐交给 AI 自动部署）

1. 先在你的 AI 客户端中连接 **Cloudflare MCP（Cloudflare Api）**。
2. 把本仓库或 [`AI_DEPLOY.md`](./AI_DEPLOY.md) 发给 AI，告诉它“帮我按 `AI_DEPLOY.md` 部署 Gemini MCP”。
3. 根据 AI 提示选择域名/子域名，剩下的密钥生成、Tunnel、DNS、Worker 部署与验证即可按流程完成。

## 手动生成密钥

```powershell
# PowerShell（Windows）
.\generate-secrets.ps1 -Domain "mcp.yourdomain.com" -Port 8000

# 或 Python 3
python3 generate-secrets.py --domain "mcp.yourdomain.com" --port 8000
```

> **安全提示**：切勿将 `oauth-credentials.json`、`remote.toml` 或任何真实密钥提交到公开仓库。
