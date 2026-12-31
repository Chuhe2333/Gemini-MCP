# Windows-MCP 去风险审计与加固报告

## 1. 仓库复刻信息

- **源仓库**：`https://github.com/CursorTouch/Windows-MCP`
- **本地路径**：`Windows-MCP/`（位于本次 scratch 目录）
- **复刻方式**：`git clone --depth=1`
- **当前提交**：`ac46422 fix(cli): refuse calls of tools disabled with --tools or --exclude-tools (#902)`
- **版本**：`0.9.1`（MIT 协议）

---

## 2. 风险审计结果（按严重度/影响排序）

| 编号 | 风险项 | 代码/文档证据 | 风险说明 | 已实施加固 | 部署侧建议 |
|---|---|---|---|---|---|
| R1 | 默认开启遥测 + 内置 PostHog Key + 异常自动捕获 + GeoIP | `src/windows_mcp/infrastructure/analytics.py`、`src/windows_mcp/__main__.py` lifespan、`manifest.json` `user_config.anonymized_telemetry` | 默认 `ANONYMIZED_TELEMETRY` 为开，硬编码第三方 PostHog Key；`enable_exception_autocapture=True` 可能在未捕获异常时上传含路径/窗口标题的 traceback；`disable_geoip=False` 会做地理定位。 | 已修改源码：默认遥测关闭且严格按 `1/true/yes/on` 解析；移除内置默认 PostHog Key（必须显式提供 `POSTHOG_API_KEY`）；`disable_geoip=True`；`enable_exception_autocapture=False`；`manifest.json` 默认改为 `false`；插件 `.mcp.json` 设置 `ANONYMIZED_TELEMETRY=false`。 | 客户端配置显式设置 `ANONYMIZED_TELEMETRY=false` 与 `POSTHOG_API_KEY=""`。 |
| R2 | 桌面控制默认 `relaxed` 且 10 秒倒计时自动放行 | `src/windows_mcp/infrastructure/config.py` `ControlConfig.policy`、`src/windows_mcp/__main__.py`、`src/windows_mcp/tools/control_policy.py` | `relaxed` 下 `FileSystem`、`Registry`、`Process(kill)`、`Clipboard(set)` 不受控制门禁限制；倒计时结束无人响应会自动开始 AI 控制。 | 源码默认策略由 `relaxed` 改为 `balanced`（同步更新 `tests/test_control_config.py`）；`de-risk/config.toml` 使用 `policy="strict"`、`consent_countdown_seconds=30`、`idle_timeout_seconds=30.0`、`mouse_takeover_units=200`。 | 优先使用 `strict`；若交互频繁可降为 `balanced`，并保持 `ControlStatus` 在结束等待前显式 `release=true`。 |
| R3 | 默认启用全部 22 个工具（含高权限/不可逆工具） | `manifest.json`、`src/windows_mcp/tools/`（`shell.py`、`registry/`、`filesystem/service.py`、`process/`、`clipboard.py`、`scrape.py`） | `PowerShell` 可执行任意命令且支持后台任务；`FileSystem` 可删除/覆盖文件；`Registry` 可改/删注册表；`Process` 可杀进程；默认权限继承当前 Windows 用户。 | `de-risk/config.toml` 默认排除 `PowerShell,Registry,Process,Clipboard,Scrape,Notification`。 | 按工作流用 `[tools] exclude` 或 `--tools` 做最小权限白名单；MCP 客户端保持高风险工具人工确认。 |
| R4 | OAuth 无独立用户登录/同意页 | `src/windows_mcp/infrastructure/oauth.py` `/oauth/authorize`、`SECURITY.md` | 任何拿到 `client_id` + `client_secret` 的主体都可完成 OAuth 流程并以当前 Windows 用户权限控制整机；loopback `redirect_uri` 会被自动追加进客户端白名单；access token 内存存 1 小时且无 refresh token。 | 在 `__main__.py` 启用 OAuth 时输出安全警告日志。 | 不建议在公网/不可信内网使用内置 OAuth；远程访问应放在带真实身份认证的反向代理/网关后，或改用 `--auth-key` + TLS + IP 白名单。 |
| R5 | HTTP 远程传输暴露面 | `src/windows_mcp/infrastructure/auth.py`、`src/windows_mcp/__main__.py` HTTP 启动与 Host 校验逻辑 | 非回环无认证默认拒绝启动（良好），但 `0.0.0.0/::` 绑定会跳过 Host 白名单校验；无 TLS 时 Bearer token 明文传输；`--allow-insecure-remote` 可显式关闭保护；`config.toml` 中明文保存 `auth_key`。 | `de-risk/config.toml` 仅启用本地 `stdio`；`harden.ps1` 限制 `~/.windows-mcp` ACL 到当前用户。 | 首选 `stdio`；必须远程时：仅回环 + 反向代理，或内网特定 IP + 强随机 `WINDOWS_MCP_AUTH_KEY` + TLS（`--ssl-certfile/--ssl-keyfile`）+ `ip_allowlist` + 防火墙限制 + 不开放 CORS；严禁 `--allow-insecure-remote` 与裸绑 `0.0.0.0`。 |
| R6 | `Scrape` 的 SSRF 代理绕过、超大响应与间接提示词注入 | `src/windows_mcp/infrastructure/security.py` `safe_get`、`src/windows_mcp/tools/scrape.py`、`src/windows_mcp/desktop/service.py` `scrape()` | 代码已做 DNS 解析校验、私网/回环/链路本地/CGNAT 阻断、IP pin、逐跳重定向校验、`<untrusted_web_content>` 转义；但代码注释明确代理模式下会绕过 IP pin，且原先响应体无大小上限。网页文本仍可能包含间接提示词注入。 | 在 `desktop/service.py` `scrape()` 增加 10 MB 响应上限校验；`de-risk/config.toml` 默认禁用 `Scrape`。 | 不需要网页抓取时保持排除；需要时避免配置 HTTP 代理、限制 `max_output`，并开启客户端人工确认防止网页文本诱导执行高权限工具。 |
| R7 | 默认无审计日志，事后取证困难 | `src/windows_mcp/infrastructure/audit.py` `WINDOWS_MCP_AUDIT_LOG` | 默认不注册审计中间件；启用后按 JSONL 记录工具名、脱敏参数、结果、耗时；`text/content/value/command/message` 及带凭据/查询串的 URL 会脱敏，但 `path` 等普通字符串保留前 200 字符。 | `de-risk/mcp-client-config.json` 默认开启 `WINDOWS_MCP_AUDIT_LOG=%USERPROFILE%\.windows-mcp\audit.jsonl`，并配合目录 ACL 保护。 | 定期轮转/审查审计日志，审计日志本身视为敏感数据。 |
| R8 | 供应链与常驻运行风险 | `pyproject.toml`、`plugins/windows-mcp/.mcp.json`、`__main__.py` `install`/`_gen_tls` | 依赖 Python 3.14+ 及原生绑定 `comtypes`/`pywin32`/`dxcam`；插件原用 `uvx windows-mcp serve` 未锁版本；`windows-mcp install` 会创建登录自启计划任务常驻；`mkcert` 存在时会执行 `mkcert -install` 修改系统受信根存储。 | 插件 `.mcp.json` 锁定 `windows-mcp==0.9.1` 并关闭遥测；客户端模板同样锁定版本。 | 源码运行用 `uv sync --frozen`；安装用 `uv tool install windows-mcp==0.9.1`；非必要不执行 `windows-mcp install`；TLS 证书确认来源，谨慎使用 `mkcert -install`。 |
| R9 | 屏幕/剪贴板敏感信息与提示词注入 | `src/windows_mcp/tools/snapshot.py`、`clipboard.py`、`tree/` | `Screenshot`/`Snapshot` 会捕获桌面内容，可能泄露密码/私密信息；窗口标题、页面文本、剪贴板可能携带注入指令。 | 客户端模板限制截图分辨率/缩放（`1280x720`、`0.75`），默认排除 `Clipboard`、`Notification`、`Scrape`，控制策略 `strict`。 | 在独立低权限账号、虚拟机或 Windows Sandbox 中运行；敏感操作前人工确认；不要把高敏感屏幕暴露给不可信模型/网页。 |
| R10 | 不可逆系统操作与权限继承 | `SECURITY.md`、`powershell/service.py`、`registry/service.py`、`filesystem/service.py` | 服务器直接以当前 Windows 用户权限运行，无沙箱/模拟/回滚；`PowerShell`、`FileSystem`、`Registry` 的修改与删除不可撤销。 | `strict` 控制 + 排除高权限工具 + 保留 `mouse_takeover_units=200` 快速物理接管。 | 不在生产机/含不可替代数据机器/共享机运行；使用快照可回滚的 VM/Windows Sandbox；操作前备份。 |

---

## 3. 已应用的源码加固变更

已在克隆仓库 `Windows-MCP/` 内完成最小化、可回退的安全加固，可通过 `de-risk/hardening.patch` 或 `git diff` 查看完整差异：

1. `src/windows_mcp/infrastructure/analytics.py`
   - 移除默认硬编码 PostHog API Key，改为空字符串（仅当用户显式设置 `POSTHOG_API_KEY` 与 `ANONYMIZED_TELEMETRY` 时才启用）；
   - `disable_geoip=True`；
   - `enable_exception_autocapture=False`。
2. `src/windows_mcp/__main__.py`
   - `ANONYMIZED_TELEMETRY` 默认值由 `"true"` 改为 `"false"`，且仅在显式真值（`1/true/yes/on`）时启用；
   - 桌面控制默认策略由 `"relaxed"` 改为 `"balanced"`（CLI 选项与回退值同步调整）；
   - 配置 OAuth 时输出安全警告日志。
3. `src/windows_mcp/infrastructure/config.py`
   - `ControlConfig.policy` 默认值由 `"relaxed"` 改为 `"balanced"`；
   - `tests/test_control_config.py` 同步更新默认断言。
4. `manifest.json`
   - `user_config.anonymized_telemetry.default` 由 `true` 改为 `false`。
5. `plugins/windows-mcp/.mcp.json`
   - 锁定 `windows-mcp==0.9.1`，设置 `ANONYMIZED_TELEMETRY=false`。
6. `src/windows_mcp/desktop/service.py`
   - `scrape()` 增加 10 MB 响应体大小上限校验（检查 `Content-Length` 与实际读取长度）。

> 说明：出于对上游测试兼容性考虑，未改动 `tests/` 中除默认策略断言外的其他测试；本地环境未安装 Python/uv，因此未运行 `pytest`，已通过语法结构检查与 `git diff` 审核。

---

## 4. 去风险配置使用方式

### 4.1 一键安装到当前用户配置目录（推荐）

在 PowerShell 中执行（只写入用户目录，不安装计划任务、不开放端口）：

```powershell
powershell -ExecutionPolicy Bypass -File .\de-risk\harden.ps1
```

脚本会：
- 备份已有的 `%USERPROFILE%\.windows-mcp\config.toml`；
- 部署加固版 `de-risk\config.toml`；
- 尽量将 `%USERPROFILE%\.windows-mcp` 的 ACL 限制为当前用户；
- 生成已替换用户名路径的 `%USERPROFILE%\.windows-mcp\mcp-client-config.json`。

然后将生成的 `mcpServers.windows-mcp` 配置合并到你的 MCP 客户端（Claude Desktop / Claude Code / Codex / Gemini CLI 等）并重启客户端。

### 4.2 更窄的最小权限白名单（可选）

如果只需要基础 GUI 自动化，可在 `config.toml` 的 `[tools]` 中配置仅启用白名单（或传 `--tools`）：

```toml
[tools]
# 仅示例：只读感知 + 基础交互，不启用 PowerShell/Registry/Process/Clipboard/Scrape/FileSystem/App
exclude = ["PowerShell", "Registry", "Process", "Clipboard", "Scrape", "Notification", "FileSystem", "App"]
```

或使用客户端参数：

```powershell
uv sync --frozen
uv run windows-mcp serve --config "$env:USERPROFILE\.windows-mcp\config.toml" `
  --tools "Screenshot,Snapshot,Click,Type,Scroll,Move,Shortcut,Wait,WaitFor,ControlStatus"
```

### 4.3 运行方式（锁定依赖）

优先在仓库内使用锁定依赖启动，避免 `uvx` 拉取未知版本：

```powershell
cd .\Windows-MCP
uv sync --frozen
uv run windows-mcp serve --config "$env:USERPROFILE\.windows-mcp\config.toml"
```

---

## 5. 远程部署附加加固清单（仅当确需 HTTP/SSE）

- 默认坚持 `stdio`（本地即安全，无网络监听面）。
- 如必须远程：
  1. 生成强随机 Key：`uv run windows-mcp auth --transport streamable-http --host 127.0.0.1 --port 8000 --with-tls`；
  2. 绑定 `127.0.0.1` 并通过支持 TLS / mTLS / 认证的反向代理或 VPN 暴露；
  3. 若直接绑定内网地址：必须同时开启 `--auth-key`、TLS 证书、明确 `ip_allowlist`，并确保防火墙只放行可信来源 IP；
  4. 不要设置 `--allow-insecure-remote`，不要将 `0.0.0.0` 裸奔在不可信网络；
  5. 除非确有浏览器端 MCP 客户端且限定精确域名，不要配置 `cors_origins`；
  6. 避免使用内置 OAuth 作为公网唯一认证（无交互同意页）；若用，必须强机密 + TLS + 网络层白名单并定期轮换；
  7. 保持 `[tools] exclude` 与 `policy = "strict"`，并保留 `WINDOWS_MCP_AUDIT_LOG`。

测试/验证：

```powershell
# 本地启动应监听 stdio 而非端口；远程禁用状态检查
uv run windows-mcp serve --help

# 检查当前加固差异
git diff
git diff --stat

# 应用补丁对比
Get-Content .\de-risk\hardening.patch
```

### 依赖/测试说明

- `pyproject.toml` 要求 Python 3.14+；当前环境无 Python/uv，未执行 `pytest`。
- 安装好 uv 后可执行：

```powershell
uv sync --frozen
uv run pytest -q
```
