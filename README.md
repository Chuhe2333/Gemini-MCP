<p align="center">
  <img src="./assets/icon.svg" width="96" height="96" alt="Windows" />
</p>
<h1 align="center">Win-MCP-Bridge</h1>
<p align="center"><a href="./README.md">简体中文</a> | <a href="./README_EN.md">English</a></p>

通过 **Cloudflare Tunnel + Cloudflare Worker（OAuth 2.1 代理）**，安全地将本地 Windows MCP（`windows-mcp`）暴露到公网 HTTPS，并接入 Google Gemini / Claude / Codex 等支持自定义连接器的 MCP 客户端。

## 一键部署（把项目链接直接扔给 AI）

只需先在你的 AI 助手（Gemini / Claude / Codex 等）中连接 **Cloudflare MCP（Cloudflare Api）**，然后把本项目链接直接发给 AI，它就会自动读取 [`DEPLOY.md`](./DEPLOY.md) 并完成全部部署流程（查询域名、CSPRNG 自动生成密钥且不覆盖已有密钥、配置 Tunnel/DNS、部署 OAuth Worker 与验证）。

可直接复制发送这一句：

```text
请读取 https://github.com/Chuhe2333/Win-MCP-Bridge 的 DEPLOY.md 并帮我部署 Win-MCP-Bridge
```

> 也可以只丢链接 `https://github.com/Chuhe2333/Win-MCP-Bridge`，告诉 AI「帮我部署这个项目」。

## 特性

- **OAuth 2.1 安全代理**：`worker.js` 内置无状态 HMAC-SHA256 Token、PKCE `S256`、`refresh_token`、RFC 9728 与 RFC 8414 自动发现。
- **本地隔离**：本地服务仅监听 `127.0.0.1:8000`，外网流量必须先通过 Worker OAuth 校验，再携带 `UPSTREAM_AUTH_KEY` 转发至隧道。
- **一键随机密钥**：提供零依赖 `generate-secrets.ps1` 与 `generate-secrets.py`，使用 CSPRNG 自动生成全部密钥并写入 `.gitignore` 忽略文件（已有非空密钥默认不覆盖）。
- **自带图标与设备名**：Worker 内置 `/icon.png`，`serve_named.py` 自动识别设备名并注入图标 URL。
- **可选局域网 / IPv6 P2P 桥接（支持原生 TLS + 指纹固定）**：`lan-bridge/` 提供伴生脚本，监听 `8001` 端口并通过 `_mcp._tcp.local.` 自动发现对端设备（复用 `[server].auth_key`，支持共享自签名证书 + SHA-256 指纹固定）。
- **AI 自动部署文档**：详见 [`DEPLOY.md`](./DEPLOY.md)，可直接通过项目链接交给 AI 助手按步骤完成部署。

## 文件说明

| 文件 | 用途 |
| --- | --- |
| `DEPLOY.md` | 给 AI 助手执行的完整自动部署指南（含单机/多机与 TLS 部署） |
| `worker.js` | Cloudflare Worker OAuth 2.1 代理与 `/icon.png` 图标服务 |
| `generate-secrets.ps1` | Windows PowerShell 零依赖随机密钥生成脚本 |
| `generate-secrets.py` | Python 3 零依赖随机密钥生成脚本 |
| `oauth-credentials.example.json` | OAuth 凭据模板（密钥字段严格留空 `""`，真实文件 `oauth-credentials.json` 不入库） |
| `remote.example.toml` | 本地 MCP 服务配置模板（密钥字段严格留空 `""`，真实文件 `remote.toml` 不入库） |
| `wrangler.toml.example` | Cloudflare Wrangler 部署配置模板 |
| `serve_named.py` | 包装 `windows-mcp`，注入主机名、图标 URL 与原生 `PeerListTools` / `PeerCall` / `PeerHealth` / `Session` / `WindowList` / `FileTransfer` |
| `start-remote.cmd` | 启动本地 MCP HTTP 服务 |
| `fix-port-8000.cmd` / `fix-port-8000.ps1` | 清理占用 8000 端口的旧进程并重启 `Gemini-MCP` |
| `lan-bridge/` | 可选局域网 / IPv6 P2P MCP 桥接（支持 TLS + 指纹固定）与 mDNS 自动发现脚本及依赖 |

## 内置 `windows-mcp/` 控制与视觉反馈增强

在去风险加固版 `windows-mcp`（`de-risk-hardening`）基础上，已合入以下桌面控制与提示增强（commit `70dffe9`）：

- **独立四周纯蓝呼吸光提示（`mcp_glow`）**：与 GUI 控制状态解耦。调用 `PowerShell`、`Screenshot` 等非 GUI MCP 工具时（跳过 `ControlStatus`），即使当前处于 `user` 态也会独立显示纯蓝呼吸边缘光，不弹出控制横幅、不跟随 AI 光标环，也不干扰 GUI 层的 `USER_CONTROL` 避让。
- **10 秒空闲自动释放（不叠加）**：GUI 调用结束后闲置 **10 秒**自动 `release()` 回 `ready`（收起横幅和光标环、恢复本机键鼠），并与 `mcp_glow` 共用同一个 **10 秒**截止点不叠加。非 GUI 工具仍独立显示纯蓝边缘光 **10 秒**，不干涉 GUI 状态或顺延已排队的 GUI 自动释放。
- **自动唤醒屏幕**：任意 MCP 工具调用入口（跳过 `ControlStatus`）异步调用 `SetThreadExecutionState(ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED)` 保持唤醒，并按 2 秒节流通过 `SendMessageTimeoutW(HWND_BROADCAST, WM_SYSCOMMAND, SC_MONITORPOWER, -1, SMTO_ABORTIFHUNG, 500, ...)` 点亮已息屏显示器；不模拟 `mouse_event`，避免光标漂移或误触发 `USER_CONTROL`。Windows 锁屏属于安全桌面（Winlogon desktop），息屏时可点亮屏幕显示锁屏界面，但光提示需解锁后可见，且无法绕过系统锁屏。
- **精密触摸板（PTP）一碰即断与 `hDevice == 0` 兼容**：
  - 新增 `WM_INPUT` Touch Pad（`UsagePage=0x0D, Usage=0x05`，`RIM_TYPEHID`）监听，AI 控制态（`state="ai"`）下收到任意非空触摸板报告立即切回 `user` 打断，无需等待位移累计；
  - 放行 `hDevice == 0` 的相对鼠标位移，但仅在其紧随非注入 `WH_MOUSE_LL` 移动（`<= 0.1s`）时才计入打断距离，既兼容 Precision Touchpad 又防止 AI 自身 `SendInput` 误触。
- **`GetCursorPos` 失败回退**：在锁屏或 RDP 断开导致 `GetCursorPos` 返回 `FALSE` 时，`control_overlay.py` 自动回退至首屏（`rects[0]`）中心点，避免 `self.error` / `AI control indicator failed` 永久锁死。
- **推荐 `[control]` 配置**：在 `remote.toml` 中保留 `enabled = true`、`policy = "relaxed"`、`consent_countdown_seconds = 0`、`idle_timeout_seconds = 1.0`，并保留 `Ctrl+Alt+Shift+Backspace` 紧急退出热键。

## 手动生成密钥

```powershell
# PowerShell（Windows）
.\generate-secrets.ps1 -Domain "mcp.yourdomain.com" -Port 8000

# 或 Python 3
python3 generate-secrets.py --domain "mcp.yourdomain.com" --port 8000
```

## 可选：局域网 / IPv6 P2P MCP 桥接（原生 TLS + mDNS 自动发现）

如果你希望多台设备直接互访而不经过公网，可在现有 `127.0.0.1:8000` 服务旁运行 `lan-bridge/` 伴生桥接（不修改、不重启原 Cloudflare Tunnel 服务）：

- **复用密钥**：自动读取本地 `remote.toml` 中的 `[server].auth_key`，使用常量时间（`hmac.compare_digest`）校验 `Authorization: Bearer <token>`；密钥缺失或为空时直接报错退出。
- **双栈监听与白名单**：默认双栈监听 `[::]:8001`（`IPV6_V6ONLY=0`，失败时自动回退至 `0.0.0.0`）并转发至 `127.0.0.1:8000`。IPv4 允许 RFC 1918 私有局域网、回环及可选 Cloudflare Mesh / CGNAT 网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`127.0.0.0/8`、`100.96.0.0/12`，自动解包 `::ffff:x.x.x.x`，公网 IPv4 返回 `403`）；IPv6 允许 `::1/128`、`fc00::/7`、`fe80::/10` 及全球单播 `2000::/3`（严格受 TLS 与共享 Bearer Token 常量时间校验保护）。
- **可选原生 TLS + 共享自签名证书指纹固定**：在 `lan-bridge/tls/`（或 `remote.toml` 同级 `tls/`）放入共享的 `bridge.crt`、`bridge.key` 与 `pinned_sha256.txt` 后，桥接端自动启用 TLS 1.2+（工作线程内握手，避免明文或挂起连接阻塞），客户端自动走 `https://` 并在发送任何 HTTP 请求及 `Authorization` 头前执行常量时间 DER 证书 SHA-256 指纹校验；不依赖公网 IP SAN，适合动态 IPv6 前缀与多机横向扩展（新增设备仅需复制同一套 3 个文件，详见 [`DEPLOY.md`](./DEPLOY.md)）。
- **三级连接优先级**：`lan_mcp_client.py` 按 **IPv6 P2P 直连**（双方均具备 `2000::/3` 全球单播 IPv6 时；mDNS 未命中时支持通过 `peers.json` 中可选的 `ipv6_host` / `ddns_host` 查询 `AAAA` 记录，过滤 Fake-IP 并自动回退 DoH `223.5.5.5/resolve` → `cloudflare-dns.com/dns-query`）→ **LAN IPv4 / mDNS**（`_mcp._tcp.local.`）→ **可选 Cloudflare HTTPS 兜底**（通过 `--cf-url` / `CF_MCP_URL` / 可选 `peers.json` 指定，始终走系统 CA 与主机名校验）自动回退；`/lan/health` 返回 `global_ipv6`、`dual_stack`、`tls`、`tls_version`、`tls_cipher` 与 `cert_sha256`。
- **大文件传输建议**：对于数 GB 级的大文件，建议通过 **MCP 协同触发局域网流式 HTTP/HTTPS 磁盘到磁盘直传**（而非将文件编码为 base64 塞入 MCP JSON-RPC 响应），传输完成后再核对字节大小与 SHA-256。
- **实测参考**：千兆局域网环境下（有线主机 → Wi-Fi 客户端，4 MiB 分块流式传输）传输 **9.11 GB (8.49 GiB)** ISO 耗时 **84.7 s**，平均速度 **107.6 MB/s (102.6 MiB/s / ~861 Mbps)**，字节大小与 SHA-256 完全一致。
- **IPv6 P2P 实测参考**：
  - HTTP 直连流式传输（有线主机 → Wi-Fi 客户端，`curl -6`）：**64 MiB (67.1 MB)** 耗时 **0.75 s**，平均速度 **89.2 MB/s (85.1 MiB/s / ~713.5 Mbps)**，字节大小与 SHA-256 完全一致。
  - HTTPS 直连流式传输（`TLSv1.3`，`TLS_AES_256_GCM_SHA384`，严格证书指纹校验）：**64 MiB (67.1 MB)** 耗时 **0.73 s**，平均速度 **92.34 MB/s (88.07 MiB/s / ~738.76 Mbps)**，字节大小与 SHA-256 完全一致；经 `tier: "ipv6"` 发起的 MCP 远程工具调用同样可用。
- **安装依赖**：

```powershell
pip install -r lan-bridge/requirements.txt
```

- **启动与发现**：

```powershell
# 前台启动（也可直接双击 lan-bridge\start-lan-mcp.cmd 或静默启动 start-lan-mcp-hidden.vbs）
python lan-bridge/lan_mcp_bridge.py

# 发现局域网内其它 MCP 设备并探测健康状态 / 鉴权
python lan-bridge/lan_mcp_client.py discover
python lan-bridge/lan_mcp_client.py health --peer LAPTOP-01
```

- **登录自启计划任务（关键坑位）**：`lan_mcp_bridge.py` 需独立注册登录触发计划任务（如 `<HOST>-LAN-MCP`，调用 `wscript.exe //B //NoLogo "<install-dir>\start-lan-mcp-hidden.vbs"`），且**必须设置 `-RunLevel Highest`**——否则在 `C:\Program Files\` 下重定向日志时可能静默失败（`LastTaskResult=0` 但进程未拉起）。验证步骤与完整命令见 [`DEPLOY.md`](./DEPLOY.md)。
- **可选 `peers.json`（DDNS IPv6 与 Cloudflare 兜底）**：`worker.js` 在 `/mcp` 上同时支持 OAuth 2.1 Access Token 与常量时间校验 `UPSTREAM_AUTH_KEY`（`timingSafeEqualStr`）。参考 [`peers.json.example`](./peers.json.example) 在 `remote.toml` 同级创建被 `.gitignore` 忽略的 `peers.json`，可按主机名绑定可选 `"ipv6_host": "ipv6.your-host.example.com"`（用于 Tier 1 `ipv6` 回退）与 `"cf_url"`（用于第 3 级公网 HTTPS 回退）。规则模板见 [`lan-bridge/host-rule.example.md`](./lan-bridge/host-rule.example.md)，遵循「本机绑定本机的」原则，真实域名仅保存于本机、切勿入库。
- **MCP `stdio` 代理与 `@<HOST>` 插件（无明文密钥配置）**：`lan-bridge/lan_mcp_stdio.py` 可在 Antigravity 的 `mcp_config.json` 中直接使用无 `-MCP` 后缀的 `<HOST>`（热加载，如 `DESKTOP-01` / `LAPTOP-01`），运行时读取本地 `remote.toml` 与 `tls/` 并每次实时解析候选地址（不缓存本地 IPv6/候选，避免前缀轮换后失效）自动三级回退；配合 `%USERPROFILE%\.gemini\config\plugins\<HOST>\`（`plugin.json` + 复用 `./assets/icon.svg` + `rules\<HOST>.md`）可在 `@` 菜单显示带 Windows 图标的主机入口且不污染 `/` 菜单（详见 [`DEPLOY.md`](./DEPLOY.md)）。
- **原生跨主机 RPC（`PeerListTools` / `PeerCall`）**：`serve_named.py` 内置 `PeerListTools(peer)` 与 `PeerCall(peer, tool, args)`，直接复用 `lan_mcp_stdio.McpStdioProxy`（三级 pinned-TLS 回退：IPv6 DDNS `:8001` → IPv4 LAN/mDNS `:8001` → Cloudflare HTTPS `/mcp`），内置自调用与递归拦截、图片/base64 摘要化、20,000 字符截断、Bearer/Token 脱敏，并对 `control_policy.requires_control` 免检（锁屏或 RDP 断开时仍可跨主机调用）。
- **原生诊断与流式直传工具**：`serve_named.py` 与 `lan_mcp_bridge.py` 新增免桌面锁（`requires_control` 豁免）的 `PeerHealth`（实时探测三级链路延迟、解析 IP、TLS/指纹校验与胜出层级，跳过 Fake-IPv6）、`Session`（只读解析 `query session`、进程 `SessionId`、显示器与 `GetCursorPos` 状态，绝不误断会话）、`WindowList`（轻量 Win32 可见窗口枚举，零截图）与 `FileTransfer`（经 Bearer + pinned-TLS `:8001` 的 `/transfer/stat` 与 `/transfer/upload` 分块磁盘到磁盘流式传输，支持 `.part` 断点续传、双端 SHA-256 校验与原子重命名，且自动拦截对 `remote.toml` / 密钥文件的写入）。
> **Mihomo / Clash Fake-IP 提示**：脚本会自动排除 `198.18.0.0/15` 等虚拟 TUN 网段；若本机存在多块虚拟网卡（如 Hyper-V / VMware），可通过 `--lan-ip <物理局域网IP>` 或 `--subnet-prefix <网段前缀>`（例如环境变量 `LAN_MCP_IP` / `LAN_MCP_SUBNET`）指定物理网卡 IP，确保 mDNS 绑定到真实局域网接口。

> **安全提示**：仓库内所有模板密钥字段均留空（`""`）。切勿将 `oauth-credentials.json`、`remote.toml`、`bridge.key`、`bridge.crt` 或任何真实密钥提交到公开仓库。

- **内置去风险版 `windows-mcp/`**：本仓库已内置去风险加固版 `Windows-MCP`（`de-risk-hardening`，默认关闭遥测且移除内置第三方 PostHog Key，源码位于 [`./windows-mcp/`](./windows-mcp/)）。安装示例：`uv tool install --force ./windows-mcp`。
