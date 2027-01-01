# Win-MCP-Bridge — AI 自动部署执行文档（DEPLOY.md）

> 本文档专为 AI 助手（Gemini / Claude / Codex 等）编写。**当用户直接把本项目链接 `https://github.com/Chuhe2333/Win-MCP-Bridge` 发给你并要求部署时**，请先判断用户属于 **场景 A（单台机器部署）** 还是 **场景 B（多台机器部署与互联）**，然后按对应流程执行。

## AI 收到仓库链接后的默认启动动作

当用户只粘贴了 `https://github.com/Chuhe2333/Win-MCP-Bridge`（或附带“帮我部署这个项目”）时，请依次执行：

1. **先拉取或读取仓库文件**：读取 `DEPLOY.md`、`worker.js`、`generate-secrets.py` / `generate-secrets.ps1`、`oauth-credentials.example.json`、`remote.example.toml`、`serve_named.py` 及（多机场景下的）`lan-bridge/`。
2. **确认部署规模**：
   - 仅将**一台 Windows 电脑**接入 Gemini → 执行 **场景 A（单台机器部署）**，`lan-bridge/` **完全可选、可跳过**。
   - 需部署**多台 Windows 电脑并让它们直接互联**（IPv6 P2P / LAN IPv4 / mDNS） → 先对每台机器完成 **场景 A**，再执行 **场景 B（多台机器部署与互联）**。
3. **检查 Cloudflare MCP 连接**：确认已连接 Cloudflare MCP（Cloudflare Api），否则提示用户先添加后再继续。
4. **确认域名、子域名与设备名**：列出账户 Zones，请用户确认每台机器的主域名、独立子域名（例如 `mcp.<domain>` / `mcp-a.<domain>`、`mcp-b.<domain>`）和端口（默认 `8000`）。
5. **自动生成 CSPRNG 密钥（已有绝不覆盖）**：使用内置脚本或 CSPRNG 自动生成缺失/空的密钥，严格保留已有非空密钥。
6. **配置、启动并验证**：按对应场景完成部署与健康/鉴权校验，并引导用户在 Gemini 中完成连接。

## 安全红线（执行前必读）

1. **严禁覆盖或删除用户无关的 Cloudflare 资源**（其他 Worker、DNS 记录、Tunnel、Route）。
2. **严禁将密钥或私钥提交到 Git 或公开展示**（`oauth-credentials.json`、`remote.toml`、`peers.json`、`tls/bridge.key`、`tls/bridge.crt`、`tls/pinned_sha256.txt` 等真实文件均不应入库）。
3. **涉及修改 DNS / Tunnel / Worker / 本地系统服务前**，先向用户确认所选域名与子域名。
4. **密钥必须由本地 CSPRNG 脚本随机生成**，不要使用固定示例值或弱密码；仓库模板中所有密钥字段必须保持为空字符串 `""`。
5. **已有密钥绝不覆盖**：若本地 `oauth-credentials.json`、`remote.toml` 或 Cloudflare Worker 中已存在非空密钥，默认必须原样保留，仅补全缺失/空字段；仅在用户明确要求轮换时才可使用 `--force` / `-Force` 覆盖。
6. **严禁在聊天回复或日志中打印任何明文密钥、私钥或 Token**（公开的证书 SHA-256 指纹可展示用于核对）。
7. **未经用户明确许可，严禁修改 Windows 防火墙规则**。

---

## 步骤 0：环境前置检查与按需补齐（Prerequisites & Environment Bootstrap）

> **执行原则**：先探测本机已有工具，**只补齐缺失项，严禁覆盖或重装已正常工作的环境**。

| 组件 | 必需性 | 检测命令 | 缺失时安装命令（Windows PowerShell） |
| --- | --- | --- | --- |
| **`uv`** | 必需 / 推荐（管理 `windows-mcp` 与依赖） | `Get-Command uv -ErrorAction SilentlyContinue` | `winget install --id astral-sh.uv -e`（或 `irm https://astral.sh/uv/install.ps1 \| iex`） |
| **Python 3.11+** | 必需 | `Get-Command python -ErrorAction SilentlyContinue` / `uv python list` | `uv python install 3.12`（或 `winget install --id Python.Python.3.12 -e`） |
| **`cloudflared`** | 必需（公网 Tunnel） | `Get-Command cloudflared -ErrorAction SilentlyContinue` | `winget install --id Cloudflare.cloudflared -e` |
| **Node.js LTS** | 可选（用 Cloudflare MCP 部署可跳过；使用 `wrangler` CLI 时需要） | `Get-Command node -ErrorAction SilentlyContinue` | `winget install --id OpenJS.NodeJS.LTS -e` |
| **Git** | 可选（克隆仓库时需要） | `Get-Command git -ErrorAction SilentlyContinue` | `winget install --id Git.Git -e` |
| **`zeroconf>=0.132.0`** | 仅多机互联（场景 B）必需 | `& "$env:APPDATA\uv\tools\windows-mcp\Scripts\python.exe" -c "import zeroconf"` | `uv pip install -r lan-bridge/requirements.txt`（或在 `windows-mcp` 环境内运行 `python -m pip install -r lan-bridge/requirements.txt`） |
| **`cryptography`** | 可选（仅在场景 B 首次生成共享自签名 TLS 证书时需要） | `& "$env:APPDATA\uv\tools\windows-mcp\Scripts\python.exe" -c "import cryptography"` | `uv pip install cryptography`（或使用已安装的 `openssl` CLI） |

**安装后立即刷新当前终端 `PATH`（无需重启系统）：**

```powershell
$env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User")
uv --version; cloudflared --version; python --version
```

> 若通过 `uv` 首次安装 `windows-mcp`，确保其位于默认工具路径 `%APPDATA%\uv\tools\windows-mcp\Scripts\python.exe`（`start-remote.cmd` 会优先探测该路径）。

---
## 场景 A：单台机器部署（Single-Machine Deployment）

> 若用户只连接一台 PC 到 Gemini，完成本节即可；**`lan-bridge/` 为可选项，单机场景可直接跳过**。

### A.1 检查前置条件（Cloudflare MCP 与本地环境）

1. **检查 Cloudflare MCP 是否已连接**（例如 `Cloudflare Api` MCP）：
   - 若**未连接**，立即停止并提示用户：
     > 请先在你的 AI 客户端中添加并授权 **Cloudflare MCP**（Cloudflare Api），然后再让我继续自动配置域名、Tunnel 和 OAuth Worker。
2. **确认本地 Windows 执行环境**：
   - 若 AI 已连接本地 Windows 控制工具（如 `windows-mcp`），可直接执行本地步骤；否则输出对应命令让用户在本机运行。
   - 确认本地已安装 `windows-mcp`（通常位于 `%APPDATA%\uv\tools\windows-mcp\Scripts\python.exe`）与 `cloudflared`。

### A.2 查询域名并让用户确认

1. 通过 Cloudflare MCP 列出用户 Cloudflare 账户下所有可用域名（Zones）。
2. 向用户展示域名列表，并询问：
   - 使用哪个**主域名**？
   - 使用哪个**子域名**？（推荐默认：`mcp.<domain>`）
   - 本地 MCP 服务端口？（默认：`8000`）
   - 授权页面显示的设备名称？（可选，默认：`Win-MCP-Bridge`）

在用户确认之前，不要创建 DNS、Tunnel 或 Worker。

### A.3 自动随机生成密钥

**仓库内所有密钥字段默认均为空字符串 `""`**。不要让用户手动编造密码，也不要使用任何硬编码默认值。使用内置零依赖脚本自动生成全部 5 个随机密钥：

- PowerShell（Windows 推荐）：
  ```powershell
  .\generate-secrets.ps1 -Domain "mcp.<domain>" -Port 8000
  ```
- Python 3：
  ```bash
  python3 generate-secrets.py --domain "mcp.<domain>" --port 8000
  ```

> 默认会**原样保留已有非空密钥**，仅补全缺失/空字段。主动轮换才追加 `-Force` / `--force`；预览不写入使用 `-DryRun` / `--dry-run`。

备选方式（远程无法直接运行脚本时）：AI 直接调用 CSPRNG（Python `secrets` / PowerShell `RandomNumberGenerator.Fill()`），强度要求：
- `oauth_client_id`：`gemini-mcp-` + 16 位随机十六进制字符（8 字节）
- `oauth_client_secret`：32 字节随机 URL-safe Base64
- `admin_password`：18 字节随机 URL-safe Base64
- `signing_secret`：48 字节随机 URL-safe Base64
- `upstream_auth_key`：32 字节随机 URL-safe Base64

生成结果写入本地两个被 `.gitignore` 忽略的文件：`oauth-credentials.json` 与 `remote.toml`（匹配写入 `auth_key` 与端口）。**不要在聊天中回显明文密钥。**

### A.4 配置 Cloudflare Tunnel 与 DNS

1. 通过 Cloudflare MCP 查询现有 Tunnel；确认复用或新建 Tunnel（例如 `gemini-mcp`）。
2. 为该 Tunnel 添加 Ingress 规则：
   - Hostname：`mcp.<domain>`
   - Service：`http://127.0.0.1:<PORT>`（默认 `http://127.0.0.1:8000`）
   - 保留末尾兜底规则：`http_status:404`
3. 在 `<domain>` Zone 中新增一条 **Proxied（橙色云朵代理）** 的 `CNAME` 记录：
   - Name：`mcp`（完整域名 `mcp.<domain>`）
   - Content：`<TUNNEL_ID>.cfargotunnel.com`
   - Proxied：`true`

### A.5 部署 OAuth 2.1 代理 Worker

1. 将仓库中的 `worker.js` 部署为新的 Cloudflare Worker（建议名称：`gemini-mcp-oauth`）。
2. 仅补全缺失的 Secret 绑定（**已有非空 Secret 绝不覆盖**），值取自本地 `oauth-credentials.json`：

| Worker Secret 名称 | 对应 `oauth-credentials.json` 字段 |
| --- | --- |
| `OAUTH_CLIENT_ID` | `oauth_client_id` |
| `OAUTH_CLIENT_SECRET` | `oauth_client_secret` |
| `ADMIN_PASSWORD` | `admin_password` |
| `SIGNING_SECRET` | `signing_secret` |
| `UPSTREAM_AUTH_KEY` | `upstream_auth_key` |

3. （可选）添加普通环境变量 `DEVICE_NAME`，用于在授权页面显示设备名。
4. 绑定 Worker Route：`mcp.<domain>/*`（所属 Zone：`<domain>`）。

### A.6 启动本地 MCP 服务并验证

1. 确认 `start-remote.cmd` 能找到 `windows-mcp` 的 Python，且 `serve_named.py` 可读取同目录 `oauth-credentials.json` 中的 `issuer` 作为图标地址（`https://mcp.<domain>/icon.png`）。
2. 启动本地 MCP 服务（`start-remote.cmd`，或创建 Windows 计划任务 `Gemini-MCP` 开机自启；端口 `8000` 被占用时可用管理员权限运行 `fix-port-8000.cmd`）。
3. 启动对应 `<TUNNEL_ID>` 的 `cloudflared` Tunnel。
4. 验证公网 HTTPS 端点：
   - `GET https://mcp.<domain>/health` → `{"ok":true,"oauth":"enabled"}`
   - `GET https://mcp.<domain>/.well-known/oauth-protected-resource` → JSON 元数据
   - `GET https://mcp.<domain>/.well-known/oauth-authorization-server` → JSON 元数据
   - `GET https://mcp.<domain>/icon.png` → `200 OK` PNG 图标

### A.7 在 Gemini 中连接自定义 MCP

提示用户打开 `https://gemini.google.com/customize/connectors` → **`+ Custom`**：
- Server URL：`https://mcp.<domain>/mcp`
- OAuth Client ID：本地 `oauth-credentials.json` 中的 `oauth_client_id`
- OAuth Client Secret：本地 `oauth-credentials.json` 中的 `oauth_client_secret`
- 点击连接并跳转至 `https://mcp.<domain>/oauth/authorize`，输入 `admin_password` 完成授权。

---

## 场景 B：多台机器部署与互联（Multi-Machine Deployment & Interconnection）

> 当用户有多台 Windows 机器（如台式机 `HOST-A`、笔记本 `HOST-B`），既希望各自接入 Gemini，又希望机器之间**直接高速互访 / 传文件 / 远程执行命令**（优先 IPv6 P2P，其次局域网 IPv4 / mDNS，可选 Cloudflare 兜底）时，按本节执行。

### B.1 为每台机器完成场景 A

在每一台目标机器上独立完成 **场景 A**，但注意区分标识：
- 使用**不同的设备名**（`DEVICE_NAME`）、**不同的 Worker 名称**、**不同的子域名**（例如 `mcp-desktop.<domain>`、`mcp-laptop.<domain>`），确保 Gemini 可独立识别和调用每台设备。
- 每台机器的本地服务仍保持仅监听 `127.0.0.1:8000`（不修改、不重启原 `cloudflared` 隧道）。

### B.2 在每台机器安装 `lan-bridge` 依赖

在每台机器的 `windows-mcp` Python 环境中安装 `zeroconf>=0.132.0`：

```powershell
& "$env:APPDATA\uv\tools\windows-mcp\Scripts\python.exe" -m pip install -r lan-bridge\requirements.txt
```

### B.3 配置跨机共享 `[server].auth_key`

- **所有需要直连互联的机器必须在各自本地 `remote.toml` 中使用完全相同的 `[server].auth_key`**。
- 执行方式：
  1. 若已有主控机且其 `remote.toml` 中存在非空 `[server].auth_key`，在本地静默读取并写入对端机器的 `remote.toml`（同时确保对端对应 Worker 的 `UPSTREAM_AUTH_KEY` 与之一致）。
  2. 若均为全新部署，仅用 CSPRNG 生成**一次**随机 `auth_key`，写入所有机器的 `remote.toml` 和对应 Worker Secret。
  3. **严禁**在聊天回复、命令行回显或日志中打印明文 `auth_key`。

### B.4（推荐）启用共享自签名 TLS + SHA-256 指纹固定

`lan-bridge` 支持**单一共享自签名 ECDSA P-256 证书模型**：只需在第一台机器生成一次 `bridge.crt`、`bridge.key` 和 `pinned_sha256.txt`，再把这 3 个文件复制到其余每台机器的 `tls\` 目录即可（`lan-bridge/tls\` 或 `remote.toml` 同级 `tls\`），**新增第 3/4 台设备无需重新签发 CA**，也不依赖公网 IP SAN（适合家庭宽带动态 IPv6 前缀）。

在第一台机器生成共享证书与指纹（需要 `cryptography`）：

```powershell
$tlsDir = ".\tls"   # 放到 lan_mcp_bridge.py 同级 tls\ 目录（或 remote.toml 同级 tls\ 目录）
New-Item -ItemType Directory -Path $tlsDir -Force | Out-Null

@'
import datetime, hashlib, ipaddress
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

tls_dir = Path("tls")
tls_dir.mkdir(parents=True, exist_ok=True)
key = ec.generate_private_key(ec.SECP256R1())
now = datetime.datetime.now(datetime.timezone.utc)
subject = issuer = x509.Name([
    x509.NameAttribute(NameOID.COMMON_NAME, "Gemini-MCP-Bridge"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Gemini-MCP Local"),
])
san = x509.SubjectAlternativeName([
    x509.DNSName("localhost"),
    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
    x509.IPAddress(ipaddress.IPv6Address("::1")),
])
cert = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(issuer)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - datetime.timedelta(days=1))
    .not_valid_after(now + datetime.timedelta(days=3650))
    .add_extension(san, critical=False)
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .add_extension(
        x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=True, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False,
        ),
        critical=True,
    )
    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    .sign(key, hashes.SHA256())
)
(tls_dir / "bridge.key").write_bytes(
    key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
)
(tls_dir / "bridge.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
(tls_dir / "pinned_sha256.txt").write_text(fp + "\n", encoding="ascii")
print("CERT_SHA256=" + fp)
'@ | & "$env:APPDATA\uv\tools\windows-mcp\Scripts\python.exe" -

# 严格收紧私钥访问权限（仅 SYSTEM / Administrators / 当前用户）
$user = "$env:USERDOMAIN\$env:USERNAME"
icacls "$tlsDir\bridge.key" /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" "${user}:(F)"
```

> 将生成的 `bridge.crt`、`bridge.key` 与 `pinned_sha256.txt` 通过安全通道复制到其他每台机器的 `tls\` 目录，并在每台机器上同样收紧 `bridge.key` ACL。**切勿将 `bridge.key` 打印到聊天中或提交到 Git。**

### B.5 启动双栈伴生桥接（`[::]:8001`）

在每台机器上启动 `lan-bridge`（默认双栈监听 `[::]:8001`，`IPV6_V6ONLY=0`，检测到 `tls\bridge.crt` + `tls\bridge.key` 时自动启用 **TLS 1.2+**；若系统不支持双栈则自动回退 `0.0.0.0`）：

```powershell
# 前台调试启动（可通过 --tls-cert / --tls-key 覆盖路径，或 --no-tls 关闭 TLS）
python lan-bridge\lan_mcp_bridge.py

# 或双击 / 计划任务静默自启
lan-bridge\start-lan-mcp.cmd
wscript lan-bridge\start-lan-mcp-hidden.vbs
```

#### 配置登录自启计划任务（推荐，独立于 Cloudflare 隧道任务）

```powershell
$dir = 'C:\path\to\<HOST>-MCP'
$vbs = Join-Path $dir 'start-lan-mcp-hidden.vbs'
$action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument "//B //NoLogo `"$vbs`"" -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable
Register-ScheduledTask -TaskName '<HOST>-LAN-MCP' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force
```

> **关键踩坑（`-RunLevel Highest`）**：不要使用默认 `Limited` 权限注册。在 `C:\Program Files\` 下，`start-lan-mcp.cmd` 的日志重定向在非提权上下文中可能静默失败，表现为 `LastTaskResult=0` 但 `:8001` 没有任何监听进程。注册后务必执行下方「实测触发验证」。

实测触发验证（每台机器均须执行一次）：

```powershell
# 1) 停掉旧的 lan_mcp_bridge.py，确认 :8001 已释放
Get-CimInstance Win32_Process -Filter "Name LIKE 'python%'" | Where-Object { $_.CommandLine -match 'lan_mcp_bridge' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Start-Sleep -Seconds 1
netstat -ano | findstr :8001

# 2) 通过计划任务拉起并检查双栈监听、单实例及错误日志
Start-ScheduledTask -TaskName '<HOST>-LAN-MCP'
Start-Sleep -Seconds 4
netstat -ano | findstr :8001
Get-CimInstance Win32_Process -Filter "Name LIKE 'python%'" | Where-Object { $_.CommandLine -match 'lan_mcp_bridge' } | Select-Object ProcessId, ParentProcessId, CreationDate
Get-Content (Join-Path $dir 'lan_mcp_bridge.error.log') -Tail 10
```

确认 `0.0.0.0:8001` 与 `[::]:8001` 均处于 `LISTENING`、`lan_mcp_bridge.log` 输出 `dual_stack=True tls=on`、无多开实例（`uv` 环境下父子 `python.exe` 属正常单实例，应仅有一个监听 PID）且 `lan_mcp_bridge.error.log` 无新增报错。

访问控制：
- **IPv4**：允许 RFC 1918 私有局域网、回环及可选 Cloudflare Mesh / CGNAT 网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`127.0.0.0/8`、`100.96.0.0/12`，自动解包 `::ffff:x.x.x.x`，公网 IPv4 返回 `403`）。
- **IPv6**：允许 `::1/128`、`fc00::/7`、`fe80::/10` 及全球单播 `2000::/3`（严格受 TLS + 共享 Bearer Token 常量时间校验保护，无 Token / 错误 Token 返回 `401`）。

### B.6 三级连接优先级与客户端用法

`lan-bridge/lan_mcp_client.py` 自动按以下优先级选择通道（检测到 `tls\pinned_sha256.txt` 或 `tls\bridge.crt` 时默认走 `https://` 并强制校验 DER 证书 SHA-256 指纹）：

1. **Direct IPv6 P2P**：当**本机与对端**同时拥有全球单播 IPv6（`2000::/3`）时，优先直连 `https://[<peer-ipv6>]:8001/mcp`（mDNS TXT 记录 `ipv6` 自动携带；未命中时可通过 `--peer-ipv6` 或 `peers.json` 中可选的 `ipv6_host` / `ddns_host` 查询 `AAAA` 记录，自动过滤 Fake-IP 并回退 DoH `223.5.5.5/resolve` → `cloudflare-dns.com/dns-query`）。
2. **LAN IPv4 / mDNS**：通过 `_mcp._tcp.local.` 在物理局域网内发现对端并连接 `https://<lan-ipv4>:8001/mcp`。
3. **可选 Cloudflare HTTPS 兜底**：通过 `--cf-url`、环境变量 `CF_MCP_URL` 或可选本地 `peers.json` 指定对端公网 HTTPS URL（始终走系统 CA + 主机名校验，不走自签名指纹固定）。

常用命令：

```powershell
# 发现对端（同时显示本地 LAN IPv4 与全球单播 IPv6）
python lan-bridge\lan_mcp_client.py discover

# 查看三级候选顺序与当前固定的证书指纹（不发请求）
python lan-bridge\lan_mcp_client.py resolve --peer LAPTOP-01

# 校验鉴权（应返回 no_token=401, wrong_token=401, valid_token=200，并输出 TLS 版本与密码套件）
python lan-bridge\lan_mcp_client.py probe-auth --peer LAPTOP-01

# 读取健康状态与 IPv6/双栈/TLS 信息
python lan-bridge\lan_mcp_client.py health --peer LAPTOP-01

# 反向测试：传入错误指纹必须被客户端立即拒绝（不得发出 HTTP/Authorization 头）
python lan-bridge\lan_mcp_client.py health --peer LAPTOP-01 --tls-pin 0000000000000000000000000000000000000000000000000000000000000000
```


#### 可选：配置 `peers.json`（DDNS IPv6 `AAAA` 回退与第 3 级 Cloudflare HTTPS 兜底）

`worker.js` 在 `/mcp` 上已支持常量时间校验 `env.UPSTREAM_AUTH_KEY`（未命中时回落至既有 OAuth 2.1 Access Token 校验）。参考根目录 [`peers.json.example`](./peers.json.example) 在 `remote.toml` 同级创建被 `.gitignore` 忽略的 `peers.json`：

```json
{
  "DESKTOP-01": {
    "ipv6_host": "ipv6.your-host.example.com",
    "cf_url": "https://mcp-desktop.example.com/mcp"
  },
  "LAPTOP-01": {
    "ipv6_host": "ipv6.your-peer.example.com",
    "cf_url": "https://mcp-laptop.example.com/mcp"
  }
}
```

> **本机绑定本机原则**：若同时使用本机 Antigravity 规则文件（模板见 [`lan-bridge/host-rule.example.md`](./lan-bridge/host-rule.example.md)），每台机器的 `<HOST>.md` **只绑定该主机自己的 `ipv6_host` 域名**；真实域名仅保存于本机 `peers.json` 与本机规则中，禁止入库。

#### 可选：接入 Antigravity 等 MCP 客户端（`lan_mcp_stdio.py`，无明文密钥）

使用 `lan-bridge/lan_mcp_stdio.py` 作为 `stdio` 代理，避免在客户端配置里写入明文 Token，并推荐使用无 `-MCP` 后缀的简洁主机名：

```json
{
  "mcpServers": {
    "DESKTOP-01": {
      "command": "python",
      "args": ["C:\\path\\to\\lan_mcp_stdio.py", "--config", "C:\\path\\to\\remote.toml", "--local"]
    },
    "LAPTOP-01": {
      "command": "python",
      "args": ["C:\\path\\to\\lan_mcp_stdio.py", "--config", "C:\\path\\to\\remote.toml", "--peer", "LAPTOP-01"]
    }
  }
}
```

`mcp_config.json` 中的服务器名建议直接使用 `<HOST>`（不要加 `-MCP` 后缀），以便与插件名和 `@<HOST>` 保持一致。Antigravity 会热加载 `mcp_config.json`；插件变更后建议重载或重启 Antigravity 生效。

##### 可选：为 Antigravity 配置带图标的 `@<HOST>` 插件（仅显示在 `@`，不污染 `/`）

在 `%USERPROFILE%\.gemini\config\plugins\<HOST>\` 下创建以下结构（`assets\logo.svg` 直接复用本仓库的 `./assets/icon.svg`）：

```text
%USERPROFILE%\.gemini\config\plugins\<HOST>\
├── plugin.json
├── assets\
│   └── logo.svg
└── rules\
    └── <HOST>.md
```

`plugin.json`：

```json
{
  "name": "<HOST>",
  "displayName": "<HOST>",
  "version": "1.0.0",
  "description": "目标主机 <HOST> — 将桌面、文件、PowerShell、进程等操作路由到 MCP 服务器 <HOST>",
  "logo": "assets/logo.svg",
  "suggestedPrompts": [
    "@<HOST>"
  ]
}
```

`rules\<HOST>.md`：

```markdown
---
trigger: model_decision
description: 目标主机 <HOST> — 将桌面、文件、PowerShell、进程等操作路由到 MCP 服务器 <HOST>
---

# @<HOST>

当用户提及 `@<HOST>`、`<HOST>` 或引用此插件时，将对应的 Windows 主机操作严格路由到 MCP 服务器 **`<HOST>`**。
```

同时可在 `%USERPROFILE%\.gemini\GEMINI.md` 中保留简短全局路由说明（`@DESKTOP-01` → `DESKTOP-01`，`@LAPTOP-01` → `LAPTOP-01`）。

> **为什么使用插件 + `rules\` 而不是 `skills\`？**
> - 独立 `~/.gemini/config/skills/<HOST>/SKILL.md` 不支持图标字段，且不会出现在 Antigravity 的 `@` 菜单中；
> - 仅含 `plugin.json` 与 `assets\logo.svg` 的空插件没有注册任何能力组件，会被 `@` 菜单过滤掉；
> - 在插件内使用 `skills\` 会同时把 `<HOST>` 塞进 `/` 斜杠菜单，而改用 `rules\<HOST>.md`（`trigger: model_decision`）既能让插件带图标出现在 `@` 菜单，又能保持 `/` 菜单干净。


> **内置去风险版 `windows-mcp/`**：本仓库 `./windows-mcp/` 目录已包含加固版 `Windows-MCP`（默认 `ANONYMIZED_TELEMETRY=false`、`POSTHOG_API_KEY=""`，无内置第三方 Key）。部署时可直接执行 `uv tool install --force ./windows-mcp`，并在 `start-remote.cmd` 中追加 `set ANONYMIZED_TELEMETRY=false`；若重装后 `lan_mcp_bridge.py` 缺少 `zeroconf`，再执行 `uv pip install --python <工具环境python.exe> "zeroconf>=0.132.0"`。

> **`[control]` 与 `70dffe9` 增强特性**：内置版已包含解耦纯蓝呼吸光提示 `mcp_glow`（跳过 `ControlStatus`，不弹横幅/不跟光标环，GUI 调用结束后闲置 **10 秒**自动 `release()` 回 `ready` 收起横幅/光标环并恢复本机键鼠，且与 `mcp_glow` 共用同一个 **10 秒**截止点不叠加；非 GUI 工具独立显示纯蓝边缘光 **10 秒**不干涉 GUI 状态）、异步唤醒屏幕（`SetThreadExecutionState` + 2 秒节流 `SendMessageTimeoutW(..., SC_MONITORPOWER, -1)`，不模拟 `mouse_event`；Windows 锁屏属于安全桌面 Winlogon desktop，息屏时可点亮屏幕显示锁屏界面，但光提示需解锁后可见且无法绕过系统锁屏）、以及 Precision Touchpad `0x0D/0x05` `RIM_TYPEHID` 一碰即断和 `hDevice == 0` 相对位移非注入校验。`remote.toml` 推荐保留：
> ```toml
> [control]
> enabled = true
> policy = "relaxed"
> consent_countdown_seconds = 0
> idle_timeout_seconds = 1.0
> ```
> 并保留 `Ctrl+Alt+Shift+Backspace` 紧急退出热键。

### B.7 AI 必读注意事项（Gotchas）

- **Mihomo / Clash TUN 共存**：保持用户代理正常运行。脚本默认排除 `198.18.0.0/15` 等 Fake-IP/虚拟网卡网段；解析 `peers.json` 中的可选 `ipv6_host` / `ddns_host` 时，仅接受 `2000::/3` 全球单播 IPv6，遇到 Fake-IP（如 `fdfe:dcba:9876::*`）会自动过滤并回退 DoH（`223.5.5.5/resolve` → `cloudflare-dns.com/dns-query`）。若使用 Cloudflare Mesh / `100.96.0.0/12` 等网段，需在 TUN 配置中将其加入 `route-exclude-address`。主机有多块虚拟网卡时，可通过 `--lan-ip <物理局域网IP>`、`--subnet-prefix <前缀>` 或环境变量 `LAN_MCP_IP` / `LAN_MCP_SUBNET` 强制绑定到物理网卡。
- **计划任务提权坑位**：`lan_mcp_bridge.py` 的登录自启任务（`<HOST>-LAN-MCP`）必须设置 `-RunLevel Highest`，否则 `start-lan-mcp.cmd` 在 `C:\Program Files\` 下重定向日志可能静默失败（`LastTaskResult=0` 但进程未拉起）。
- **Windows 防火墙**：**未经用户明确同意，严禁修改 Windows 防火墙规则**。注意在 `Public`（公用）Wi-Fi 网络配置下 ICMP ping 可能被拦截，但这不影响 TCP `8001` 与 mDNS 正常工作，请优先用 TCP / HTTPS 探测判断连通性。
- **大文件传输原则**：对于数百 MB 至数 GB 级文件，**严禁**将 Base64 塞进 MCP JSON-RPC / SSE 响应中。应通过 MCP 协同触发**临时流式 HTTP/HTTPS 磁盘到磁盘直传**（发送端临时监听、白名单限定对端 IP，可选复用同一 TLS 证书），完成后校验字节大小与 SHA-256 并立即清理临时发送端与测试文件。

### B.8 双向验证清单（多机部署完成必检）

1. **监听检查**：每台机器上 `8001` 处于监听状态（优先 `[::]:8001`），且原有 `127.0.0.1:8000` 与 `cloudflared` 未被重启或破坏。
2. **TLS 安全检查**（启用 TLS 时）：
   - 明文 HTTP 访问 `http://127.0.0.1:8001/lan/health` 必须失败断开。
   - 传入错误 `--tls-pin` 时必须报 `SSLCertVerificationError` 拒绝连接。
3. **双向鉴权检查**：从 A→B 及 B→A 分别执行 `lan_mcp_client.py probe-auth --peer <对端>`，确认：
   - 无 Token → `401`
   - 错误 Token → `401`
   - 合法共享 Token → `200`（且 `valid_body_host` 与对端主机名一致，记录 `tls.version` / `tls.cipher`）
4. **双向三层连通性验证（IPv6 DDNS + DoH / IPv4 mDNS / Cloudflare HTTPS）**：
   - **IPv6（DDNS + DoH）**：`python lan-bridge\lan_mcp_client.py health --peer <PEER>`，确认 `ipv6_host`（如 `ipv6.your-host.example.com`）已过滤 Fake-IP 并解析为 `2000::/3` 全球单播 IPv6，直连 `:8001` 返回 `200`（`TLSv1.3` + 指纹校验通过）。
   - **IPv4（mDNS）**：`python lan-bridge\lan_mcp_client.py discover`，确认命中 `<PEER>._mcp._tcp.local.` 且携带 TXT `ipv6` 与 `tls=1`，经 LAN IPv4 访问 `:8001/lan/health` 返回 `200`。
   - **Cloudflare HTTPS**：确认 Cloudflare Tunnel 状态为 `healthy`，并对 `https://mcp-peer.example.com/mcp` 发送 `initialize` 返回 `200`（含 `serverInfo`）；若 `lan_mcp_client.py` 走三级回退，记录最终命中的 `tier`（`ipv6` / `lan_ipv4` / `cloudflare`）。
5. **隐私复核**：确认未在对话中输出任何明文 `auth_key` / Token / 私钥，未将 `remote.toml` / `oauth-credentials.json` / `peers.json` / `tls/` 提交至 Git。

---

## 故障排查速查

- **502 / 无法连接上游**：检查本地 `127.0.0.1:<PORT>` 是否监听，查看 `remote.error.log` 和 `cloudflared` 状态。
- **401 Unauthorized（上游或桥接）**：确认 Worker Secret `UPSTREAM_AUTH_KEY` 与本机（及互联场景下所有机器）`remote.toml` 中的 `[server].auth_key` 完全一致。
- **`Certificate SHA-256 fingerprint mismatch`**：确认所有互联机器使用完全相同的 `tls\bridge.crt`、`tls\bridge.key` 和 `tls\pinned_sha256.txt`。
- **mDNS 发现不到对端**：确认未绑到虚拟网卡（用 `--lan-ip` / `LAN_MCP_IP` 指定物理网卡 IPv4），或改用 `--peer-ipv6` / `--peer-ip` 直接探测。
- **OAuth 回调被拒**：检查 `worker.js` 中的 `ALLOWED_REDIRECT_HOSTS` 是否包含 Gemini 回调域名。
