---
trigger: model_decision
description: 目标主机 <HOST> — 将桌面、文件、PowerShell、进程等操作路由到 MCP 服务器 <HOST>
---

# @<HOST>

当用户提及 `@<HOST>`、`<HOST>` 或引用此插件时，将对应的 Windows 主机操作（`PowerShell`、`FileSystem`、`App`、`Screenshot`、`Process` 等）严格路由到 MCP 服务器 **`<HOST>`**。

## 本机 DDNS IPv6 直连绑定（仅本机）

> 遵循「本机绑定本机的」原则：每台主机的规则文件**只绑定该主机自己的 DDNS 域名**；真实域名仅保存在本机规则与本机 `peers.json` 中，切勿提交到公开仓库。

- **本机 DDNS 域名**：`ipv6.your-host.example.com`（对应本机 `peers.json` 中的 `ipv6_host`）
- **本机映射配置**：`C:\path\to\peers.json`（已被 `.gitignore` 忽略，模板见仓库根目录 `peers.json.example`）
- **解析优先级**：mDNS → DDNS IPv6 `AAAA`（仅接受 `2000::/3` 全球单播地址，过滤 Fake-IP，支持 DoH `223.5.5.5/resolve` → `cloudflare-dns.com/dns-query` 回退）→ LAN IPv4 → Cloudflare HTTPS
