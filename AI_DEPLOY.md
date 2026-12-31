# Gemini MCP — AI 自动部署执行文档（AI_DEPLOY.md）

> 本文档专为 AI 助手（Gemini / Claude / Codex 等）编写。**当用户直接把本项目链接 `https://github.com/Chuhe2333/Gemini-MCP` 发给你并要求部署时**，请直接按本文件执行完整自动化部署流程。

## AI 收到仓库链接后的默认启动动作

当用户只粘贴了 `https://github.com/Chuhe2333/Gemini-MCP`（或附带“帮我部署这个项目”）时，请依次执行：

1. **先拉取或读取仓库文件**：读取 `AI_DEPLOY.md`、`worker.js`、`generate-secrets.py` / `generate-secrets.ps1`、`oauth-credentials.example.json`、`remote.example.toml`、`serve_named.py` 等文件。
2. **检查 Cloudflare MCP 连接**：确认已连接 Cloudflare MCP（Cloudflare Api），否则提示用户先添加后再继续。
3. **确认域名与子域名**：列出账户 Zones，请用户确认主域名、子域名（默认推荐 `mcp.<domain>`）和端口（默认 `8000`）。
4. **自动生成 CSPRNG 密钥（已有绝不覆盖）**：使用内置脚本或 CSPRNG 自动生成缺失/空的密钥，严格保留已有非空密钥。
5. **配置 Tunnel / DNS / Worker**：按步骤创建或复用 Tunnel、配置 Ingress 与 Proxied CNAME、部署 `worker.js`、补全缺失 Secret、绑定 Route。
6. **启动并验证**：启动本地 MCP 服务与 `cloudflared`，验证公网 HTTPS 健康检查与 OAuth 元数据端点，并引导用户在 Gemini 中完成连接。

## 安全红线（执行前必读）

1. **严禁覆盖或删除用户无关的 Cloudflare 资源**（其他 Worker、DNS 记录、Tunnel、Route）。
2. **严禁将密钥提交到 Git 或公开展示**（`oauth-credentials.json`、`remote.toml` 已在 `.gitignore` 中排除）。
3. **涉及修改 DNS / Tunnel / Worker / 本地系统服务前**，先向用户确认所选域名与子域名（例如 `mcp.<domain>`）。
4. **密钥必须由本地 CSPRNG 脚本随机生成**，不要使用固定示例值或弱密码；仓库模板中所有密钥字段必须保持为空字符串 `""`。
5. **已有密钥绝不覆盖**：若本地 `oauth-credentials.json`、`remote.toml` 或 Cloudflare Worker 中已存在非空密钥，默认必须原样保留，仅补全缺失/空字段；仅在用户明确要求轮换时才可使用 `--force` / `-Force` 覆盖。

---

## 步骤 1：检查前置条件（Cloudflare MCP 与本地环境）

1. **检查 Cloudflare MCP 是否已连接**（例如 `Cloudflare Api` MCP）：
   - 若**未连接**，立即停止并提示用户：
     > 请先在你的 AI 客户端中添加并授权 **Cloudflare MCP**（Cloudflare Api），然后再让我继续自动配置域名、Tunnel 和 OAuth Worker。
2. **确认本地 Windows 执行环境**：
   - 若 AI 已连接本地 Windows 控制工具（如 `windows-mcp`），可直接执行本地步骤；否则输出对应命令让用户在本机运行。
   - 确认本地已安装 `windows-mcp`（通常位于 `%APPDATA%\uv\tools\windows-mcp\Scripts\python.exe`）与 `cloudflared`。

---

## 步骤 2：查询域名并让用户确认

1. 通过 Cloudflare MCP 调用账户/Zone 查询接口，列出用户 Cloudflare 账户下所有可用域名（Zones）。
2. 向用户展示域名列表，并询问：
   - 使用哪个**主域名**？
   - 使用哪个**子域名**？（推荐默认：`mcp.<domain>`，例如 `mcp.example.com`）
   - 本地 MCP 服务端口？（默认：`8000`）
   - 授权页面显示的设备名称？（可选，默认：`Gemini MCP`）

在用户确认之前，不要创建 DNS、Tunnel 或 Worker。

---

## 步骤 3：由执行部署的 AI 自动随机生成密钥

**仓库内所有密钥字段默认均为空字符串 `""`**（无任何硬编码或示例密钥）。**强制要求**：不要让用户自己编造或手动提供密码/密钥，也不要使用任何硬编码默认值。**执行本部署文档的 AI 助手必须在部署时自动使用 CSPRNG（密码学安全随机数生成器）生成全部 5 个随机密钥**：

- **优先方式（本地有仓库文件时，二选一运行零依赖脚本）**：
  - PowerShell（Windows 推荐）：
    ```powershell
    .\generate-secrets.ps1 -Domain "mcp.<domain>" -Port 8000
    ```
  - Python 3：
    ```bash
    python3 generate-secrets.py --domain "mcp.<domain>" --port 8000
    ```
  - 默认会**原样保留已有非空密钥**，仅补全缺失/空字段。若已存在文件需要主动轮换密钥，追加 `-Force`（PowerShell）或 `--force`（Python）；预览不写入可使用 `-DryRun` / `--dry-run`。

- **备选方式（远程执行或无法直接运行脚本时）**：AI 直接调用内置 CSPRNG 命令生成随机值（例如 Python `secrets.token_urlsafe()` / `secrets.token_hex()` 或 PowerShell `RandomNumberGenerator.Fill()`），确保强度不低于以下要求：
  - `oauth_client_id`：`gemini-mcp-` + 16 位随机十六进制字符（8 字节）
  - `oauth_client_secret`：32 字节随机 URL-safe Base64
  - `admin_password`：18 字节随机 URL-safe Base64
  - `signing_secret`：48 字节随机 URL-safe Base64
  - `upstream_auth_key`：32 字节随机 URL-safe Base64

生成后将结果写入本地两个**已被 `.gitignore` 忽略**的文件：
- `oauth-credentials.json`（含 `issuer`、`mcp_url`、`oauth_client_id`、`oauth_client_secret`、`admin_password`、`signing_secret`、`upstream_auth_key`）
- `remote.toml`（已写入匹配的 `auth_key` 和端口）

**安全约束**：
- **不要**在聊天回复中回显明文密钥（仅在用户需要首次 OAuth 授权登录或手动填入 Gemini 时，按需提供对应字段或提示用户打开本地 `oauth-credentials.json` 查看）。
- **严禁**将 `oauth-credentials.json`、`remote.toml` 或任何生成后的密钥提交到 Git。

---

## 步骤 4：配置 Cloudflare Tunnel 与 DNS

1. 通过 Cloudflare MCP 查询现有 Tunnel：
   - 若用户已有可用 Tunnel，确认是否复用；否则创建一个新 Tunnel（例如 `gemini-mcp`）。
2. 为该 Tunnel 添加 Ingress 规则：
   - Hostname：`mcp.<domain>`
   - Service：`http://127.0.0.1:<PORT>`（默认 `http://127.0.0.1:8000`）
   - 保留末尾兜底规则：`http_status:404`
3. 通过 Cloudflare MCP 在 `<domain>` Zone 中新增一条 **Proxied（已开启橙色云朵代理）** 的 DNS 记录：
   - Type：`CNAME`
   - Name：`mcp`（即完整域名 `mcp.<domain>`）
   - Content：`<TUNNEL_ID>.cfargotunnel.com`
   - Proxied：`true`

---

## 步骤 5：部署 OAuth 2.1 代理 Worker

1. 将仓库中的 `worker.js` 部署为新的 Cloudflare Worker（建议名称：`gemini-mcp-oauth`）。
2. 先检查该 Worker 是否已存在以下 Secret 绑定（**已有非空 Secret 绝不覆盖，仅补全缺失项**，除非用户明确确认轮换）；值取自本地 `oauth-credentials.json`：

| Worker Secret 名称 | 对应 `oauth-credentials.json` 字段 |
| --- | --- |
| `OAUTH_CLIENT_ID` | `oauth_client_id` |
| `OAUTH_CLIENT_SECRET` | `oauth_client_secret` |
| `ADMIN_PASSWORD` | `admin_password` |
| `SIGNING_SECRET` | `signing_secret` |
| `UPSTREAM_AUTH_KEY` | `upstream_auth_key` |

3. （可选）添加普通环境变量 `DEVICE_NAME`，用于在授权页面显示你的设备名。
4. 为该 Worker 绑定路由（Worker Route）：
   - Route：`mcp.<domain>/*`
   - Zone：`<domain>`

---

## 步骤 6：启动本地 MCP 服务并验证

1. 确认 `start-remote.cmd` 能找到 `windows-mcp` 的 Python，且 `serve_named.py` 可读取同目录 `oauth-credentials.json` 中的 `issuer` 作为图标地址（`https://mcp.<domain>/icon.png`）。
2. 启动本地 MCP 服务：
   - 直接运行 `start-remote.cmd`，或创建 Windows 计划任务 `Gemini-MCP` 实现开机自启。
   - 若端口 `8000` 被旧进程占用，可运行 `fix-port-8000.cmd`（需管理员权限）。
3. 启动 `cloudflared` Tunnel（确保与步骤 4 的 `<TUNNEL_ID>` 对应）。
4. 验证公网 HTTPS 端点：
   - `GET https://mcp.<domain>/health` → 应返回 `{"ok":true,"oauth":"enabled"}`
   - `GET https://mcp.<domain>/.well-known/oauth-protected-resource` → 应返回 JSON 元数据
   - `GET https://mcp.<domain>/.well-known/oauth-authorization-server` → 应返回 JSON 元数据
   - `GET https://mcp.<domain>/icon.png` → 应返回 `200 OK` PNG 图标

---

## 步骤 7：在 Gemini 中连接自定义 MCP

提示用户打开 Gemini 自定义连接器页面：
- 地址：`https://gemini.google.com/customize/connectors`
- 点击 **`+ Custom`**
- 填写：
  - Server URL：`https://mcp.<domain>/mcp`
  - OAuth Client ID：本地 `oauth-credentials.json` 中的 `oauth_client_id`
  - OAuth Client Secret：本地 `oauth-credentials.json` 中的 `oauth_client_secret`
- 点击连接并跳转至 `https://mcp.<domain>/oauth/authorize`，输入 `admin_password` 完成授权。

---

## 故障排查速查

- **502 / 无法连接上游**：检查本地 `127.0.0.1:<PORT>` 是否监听，查看 `remote.error.log` 和 `cloudflared` 状态。
- **401 Unauthorized（上游）**：确认 Worker Secret `UPSTREAM_AUTH_KEY` 与 `remote.toml` 中的 `auth_key` 完全一致。
- **OAuth 回调被拒**：检查 `worker.js` 中的 `ALLOWED_REDIRECT_HOSTS` 是否包含 Gemini 回调域名。

---

## 可选扩展：局域网 MCP 桥接与 mDNS 自动发现

若用户需要在同一局域网的多台设备之间直接互访（不经公网隧道），可按需启用 `lan-bridge/` 下的伴生桥接脚本（不影响现有 `127.0.0.1:8000` 服务）：

1. 安装依赖：`pip install -r lan-bridge/requirements.txt`（需 `zeroconf`）。
2. 启动桥接：运行 `lan-bridge/start-lan-mcp.cmd`（或静默启动 `lan-bridge/start-lan-mcp-hidden.vbs`）。默认监听 `8001` 端口，复用本地 `remote.toml` 的 `[server].auth_key` 做常量时间 Bearer 校验，并限制仅允许 RFC 1918 私有局域网与回环地址访问。
3. 若主机运行了 Mihomo / Clash TUN（Fake-IP `198.18.0.0/15`）或存在多块虚拟网卡，可通过 `LAN_MCP_IP` / `--lan-ip` 或 `LAN_MCP_SUBNET` / `--subnet-prefix` 指定物理局域网网卡 IP。
