<p align="center">
  <img src="./assets/icon.svg" width="96" height="96" alt="Windows" />
</p>
<h1 align="center">Win-MCP-Bridge</h1>
<p align="center"><a href="./README.md">简体中文</a> | <a href="./README_EN.md">English</a></p>

Securely expose your local Windows MCP (`windows-mcp`) over public HTTPS via **Cloudflare Tunnel + Cloudflare Worker (OAuth 2.1 proxy)** and connect it to MCP clients such as Google Gemini, Claude, or Codex as a custom connector.

## One-Click Deployment (Just Paste the Repo URL to Your AI)

Simply connect **Cloudflare MCP (Cloudflare Api)** in your AI assistant (Gemini / Claude / Codex, etc.) and send it this repository URL. It will automatically read [`DEPLOY.md`](./DEPLOY.md) and walk through the full deployment process (listing domains, generating secrets via CSPRNG without overwriting existing ones, configuring Tunnel/DNS, deploying the OAuth Worker, and verifying the setup).

You can copy and send this prompt directly:

```text
Please read DEPLOY.md from https://github.com/Chuhe2333/Win-MCP-Bridge and help me deploy Win-MCP-Bridge
```

> Or simply paste `https://github.com/Chuhe2333/Win-MCP-Bridge` and ask your AI to "deploy this project for me."

## Features

- **OAuth 2.1 Security Proxy**: `worker.js` provides stateless HMAC-SHA256 tokens, PKCE `S256`, `refresh_token`, and RFC 9728 / RFC 8414 automatic discovery.
- **Local Isolation**: The local server listens only on `127.0.0.1:8000`. External traffic must pass the Worker's OAuth check first and is then forwarded through the tunnel with `UPSTREAM_AUTH_KEY`.
- **One-Click Random Secrets**: Includes zero-dependency `generate-secrets.ps1` and `generate-secrets.py` scripts that generate all secrets using a CSPRNG and write them to `.gitignore`-excluded files (existing non-empty secrets are preserved by default).
- **Built-in Icon & Device Name**: The Worker serves `/icon.png`, and `serve_named.py` automatically detects the hostname and injects the icon URL.
- **Optional LAN / IPv6 P2P Bridge (Native TLS + Fingerprint Pinning)**: `lan-bridge/` provides companion scripts on port `8001` with `_mcp._tcp.local.` auto-discovery, reusing `[server].auth_key` and optionally securing direct traffic with a shared self-signed certificate + SHA-256 fingerprint pinning.
- **AI Auto-Deploy Guide**: See [`DEPLOY.md`](./DEPLOY.md) for the step-by-step instructions your AI assistant can follow directly from the repo link.

## File Overview

| File | Purpose |
| --- | --- |
| `DEPLOY.md` | Full automated deployment guide for AI assistants (single-machine, multi-machine, and TLS) |
| `worker.js` | Cloudflare Worker OAuth 2.1 proxy and `/icon.png` icon endpoint |
| `generate-secrets.ps1` | Zero-dependency Windows PowerShell random secret generator |
| `generate-secrets.py` | Zero-dependency Python 3 random secret generator |
| `oauth-credentials.example.json` | OAuth credentials template (secret fields are kept strictly empty `""`; the real `oauth-credentials.json` is gitignored) |
| `remote.example.toml` | Local MCP service config template (secret fields are kept strictly empty `""`; the real `remote.toml` is gitignored) |
| `wrangler.toml.example` | Cloudflare Wrangler deployment config template |
| `serve_named.py` | Wrapper for `windows-mcp` that injects hostname, icon URL, and native `PeerListTools` / `PeerCall` / `PeerHealth` / `Session` / `WindowList` / `FileTransfer` |
| `start-remote.cmd` | Launches the local MCP HTTP server |
| `fix-port-8000.cmd` / `fix-port-8000.ps1` | Cleans up stale processes occupying port 8000 and restarts `Gemini-MCP` |
| `lan-bridge/` | Optional LAN / IPv6 P2P MCP bridge (with TLS + cert pinning), mDNS client, launchers, and `requirements.txt` |

## Bundled `windows-mcp/` Control & Visual Feedback Enhancements

Building on the de-risked `windows-mcp` (`de-risk-hardening`), the following desktop control and visual indicator improvements are included (commit `70dffe9`):

- **Decoupled Edge Glow Indicator (`mcp_glow`)**: Independent from GUI ownership state. Non-GUI MCP tool calls such as `PowerShell` or `Screenshot` (skipping `ControlStatus`) display a pure blue breathing edge glow even when the desktop is in `user` state, with no control banner, no AI cursor ring, and no interference with GUI `USER_CONTROL` yielding.
- **10-Second Idle Auto-Release (No Stacking)**: After a GUI call completes, 10 seconds of inactivity automatically calls `release()` to return `state` to `ready` (hiding the banner/cursor ring and restoring local input), sharing the **same 10-second** deadline with `mcp_glow` instead of stacking. Non-GUI tools still show the independent pure blue edge glow for **10 seconds** without touching GUI state or extending a pending GUI release.
- **Automatic Display Wake**: Every MCP tool entry (skipping `ControlStatus`) asynchronously calls `SetThreadExecutionState(ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED)` and sends a 2-second-throttled `SendMessageTimeoutW(HWND_BROADCAST, WM_SYSCOMMAND, SC_MONITORPOWER, -1, SMTO_ABORTIFHUNG, 500, ...)` to wake a sleeping monitor. It never simulates `mouse_event`, avoiding cursor drift or false `USER_CONTROL` triggers (the Windows lock screen runs on the secure Winlogon desktop—waking turns on the monitor to show the lock screen, while the edge glow is visible only after unlocking and cannot bypass the lock screen).
- **Precision Touchpad (PTP) Instant Takeover & `hDevice == 0` Support**:
  - Registers `WM_INPUT` Touch Pad (`UsagePage=0x0D, Usage=0x05`, `RIM_TYPEHID`); any non-empty touchpad report while in `state="ai"` immediately switches back to `user` without waiting for distance accumulation.
  - Allows relative mouse motion with `hDevice == 0`, counting it only when backed by a recent non-injected `WH_MOUSE_LL` move (`<= 0.1s`) so PTP input works without AI `SendInput` triggering itself.
- **`GetCursorPos` Fallback**: When `GetCursorPos` returns `FALSE` during idle, locked, or disconnected RDP sessions, `control_overlay.py` falls back to the center of `rects[0]` instead of permanently latching `self.error` / `AI control indicator failed`.
- **Recommended `[control]` Config**: Keep `enabled = true`, `policy = "relaxed"`, `consent_countdown_seconds = 0`, and `idle_timeout_seconds = 1.0` in `remote.toml`, with `Ctrl+Alt+Shift+Backspace` retained as the emergency exit chord.

## Generate Secrets Manually

```powershell
# PowerShell (Windows)
.\generate-secrets.ps1 -Domain "mcp.yourdomain.com" -Port 8000

# Or Python 3
python3 generate-secrets.py --domain "mcp.yourdomain.com" --port 8000
```

## Optional: LAN / IPv6 P2P MCP Bridge (Native TLS + mDNS Auto-Discovery)

For direct peer-to-peer MCP access across devices without going through the public internet, run the optional companion bridge under `lan-bridge/` alongside your existing `127.0.0.1:8000` service (without modifying or restarting your Cloudflare Tunnel):

- **Shared Auth Token**: Reads `[server].auth_key` from your local `remote.toml` and validates `Authorization: Bearer <token>` in constant time (`hmac.compare_digest`). Fails fast if the key is missing or empty.
- **Dual-Stack & Allowlist**: Listens dual-stack on `[::]:8001` (`IPV6_V6ONLY=0`, falling back to `0.0.0.0` only if dual-stack bind fails) and forwards to `127.0.0.1:8000`. IPv4 allows RFC 1918 private LAN, loopback, and optional Cloudflare Mesh / CGNAT ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `100.96.0.0/12`, unwrapping `::ffff:x.x.x.x` and rejecting public IPv4 with `403`); IPv6 allows `::1/128`, `fc00::/7`, `fe80::/10`, and global unicast `2000::/3` (strictly guarded by TLS and the shared Bearer token check).
- **Optional Native TLS + Shared Cert Fingerprint Pinning**: Place a shared `bridge.crt`, `bridge.key`, and `pinned_sha256.txt` inside `lan-bridge/tls/` (or `tls/` next to `remote.toml`). The bridge automatically enables TLS 1.2+ (performing the handshake on worker threads so plain-HTTP or stalled clients cannot block the accept loop), while the client defaults to `https://` and verifies the peer DER certificate SHA-256 fingerprint in constant time *before* sending any HTTP request or `Authorization` header. Because pinning does not depend on public IP SANs, it works smoothly with dynamic IPv6 prefixes and scales to new devices simply by copying the same 3 files (see [`DEPLOY.md`](./DEPLOY.md)).
- **3-Tier Connection Priority**: `lan_mcp_client.py` falls back across **IPv6 P2P** (when both peers have `2000::/3` global unicast IPv6; when mDNS misses, optional `ipv6_host` / `ddns_host` in `peers.json` resolves `AAAA` records strictly to `2000::/3`, filtering Fake-IP with DoH fallback `223.5.5.5/resolve` → `cloudflare-dns.com/dns-query`) → **LAN IPv4 / mDNS** (`_mcp._tcp.local.`) → **optional Cloudflare HTTPS** (via `--cf-url`, `CF_MCP_URL`, or an optional local `peers.json`, always using standard system CA + hostname verification); `/lan/health` reports `global_ipv6`, `dual_stack`, `tls`, `tls_version`, `tls_cipher`, and `cert_sha256`.
- **Large File Transfer**: For multi-GB files, prefer **MCP-coordinated streaming HTTP/HTTPS disk-to-disk transfer** rather than passing base64/JSON-RPC payloads through MCP tool responses, then verify exact byte size and SHA-256.
- **Real-World LAN Benchmark**: Transferring a **9.11 GB (8.49 GiB)** ISO over a gigabit LAN (wired host → Wi-Fi client, 4 MiB chunks) completed in **84.7 s** at **107.6 MB/s (102.6 MiB/s / ~861 Mbps)** with exact byte-size and SHA-256 match.
- **IPv6 P2P Streaming Benchmarks**:
  - Plain HTTP (`curl -6`, wired host → Wi-Fi client): **64 MiB (67.1 MB)** in **0.75 s** at **89.2 MB/s (85.1 MiB/s / ~713.5 Mbps)** with exact byte-size and SHA-256 match.
  - Native HTTPS (`TLSv1.3`, `TLS_AES_256_GCM_SHA384`, strict cert SHA-256 pinning): **64 MiB (67.1 MB)** in **0.73 s** at **92.34 MB/s (88.07 MiB/s / ~738.76 Mbps)** with exact byte-size and SHA-256 match; remote MCP tool calls work identically over `tier: "ipv6"`.
- **Install Dependency**:

```powershell
pip install -r lan-bridge/requirements.txt
```

- **Run & Discover**:

```powershell
# Start the bridge (or use lan-bridge\start-lan-mcp.cmd / silent start-lan-mcp-hidden.vbs)
python lan-bridge/lan_mcp_bridge.py

# Discover peers over mDNS and check health / auth
python lan-bridge/lan_mcp_client.py discover
python lan-bridge/lan_mcp_client.py health --peer LAPTOP-01
```

- **Logon Autostart Task (Key Gotcha)**: Register a dedicated logon-triggered scheduled task for `lan_mcp_bridge.py` (e.g., `<HOST>-LAN-MCP` invoking `wscript.exe //B //NoLogo "<install-dir>\start-lan-mcp-hidden.vbs"`) with **`-RunLevel Highest`**. Without elevation, log redirection inside `C:\Program Files\` can fail silently (`LastTaskResult=0` while no process starts). See [`DEPLOY.md`](./DEPLOY.md) for the exact command and verification steps.
- **Optional `peers.json` (DDNS IPv6 & Cloudflare Fallback)**: `worker.js` accepts either a valid OAuth 2.1 access token or a constant-time match of `UPSTREAM_AUTH_KEY` (`timingSafeEqualStr`) on `/mcp`. Copy [`peers.json.example`](./peers.json.example) to a gitignored `peers.json` next to `remote.toml` to bind optional `"ipv6_host": "ipv6.your-host.example.com"` (for Tier 1 `ipv6` fallback) and `"cf_url"` (for 3rd-tier HTTPS fallback). See [`lan-bridge/host-rule.example.md`](./lan-bridge/host-rule.example.md) for a per-host rule template (keep each machine bound to its own domain locally; never commit real domains).
- **MCP `stdio` Proxy & `@<HOST>` Plugin (Zero Secrets)**: `lan-bridge/lan_mcp_stdio.py` lets Antigravity use clean `<HOST>` names without `-MCP` suffixes in `mcp_config.json` (hot-reloaded, e.g., `DESKTOP-01` / `LAPTOP-01`), reading `auth_key` and the pinned SHA-256 fingerprint at runtime with fresh per-request IPv6/candidate resolution (no local IP caching across prefix rotations) across all 3 tiers. Pairing it with `%USERPROFILE%\.gemini\config\plugins\<HOST>\` (`plugin.json`, `./assets/icon.svg`, and `rules\<HOST>.md`) shows the host with a Windows icon in `@` without polluting `/` (see [`DEPLOY.md`](./DEPLOY.md)).
- **Native Cross-Host RPC (`PeerListTools` / `PeerCall`)**: `serve_named.py` exposes `PeerListTools(peer)` and `PeerCall(peer, tool, args)` reusing `lan_mcp_stdio.McpStdioProxy` (3-tier pinned-TLS fallback: IPv6 DDNS `:8001` → IPv4 LAN/mDNS `:8001` → Cloudflare HTTPS `/mcp`), with self-call and recursion guards, image/base64 payload summaries, 20,000-character text truncation, bearer/token redaction, and a `control_policy.requires_control` exemption so cross-host calls keep working when locked or RDP-disconnected.
- **Native Diagnostics & Streaming File Transfer**: `serve_named.py` and `lan_mcp_bridge.py` add `requires_control`-exempt `PeerHealth` (live 3-tier probe reporting latency, resolved IP, TLS/pin status, and winning tier while skipping Fake-IPv6), `Session` (read-only `query session` parser, process `SessionId`, monitor bounds, and `GetCursorPos` check—never disconnects active sessions), `WindowList` (lightweight Win32 top-level window enumeration with zero screenshots), and `FileTransfer` (chunked disk-to-disk streaming over the Bearer-authenticated, pinned-TLS `:8001` `/transfer/stat` and `/transfer/upload` routes with `.part` resume, dual-end SHA-256 verification, atomic rename, and protected config filename blocking).
> **Mihomo / Clash Fake-IP Tip**: Auto-detection excludes `198.18.0.0/15` virtual TUN addresses. If your host has multiple virtual adapters (e.g., Hyper-V or VMware), pass `--lan-ip <physical-lan-ip>` or `--subnet-prefix <prefix>` (or set `LAN_MCP_IP` / `LAN_MCP_SUBNET`) so mDNS binds to your physical LAN interface.

> **Security Notice**: All secret fields in repository templates are left empty (`""`). Never commit `oauth-credentials.json`, `remote.toml`, `bridge.key`, `bridge.crt`, or any real secrets to a public repository.

- **Bundled Hardened `windows-mcp/`**: This repository bundles the de-risked `Windows-MCP` codebase (`de-risk-hardening`: telemetry opt-in / default off, embedded third-party PostHog key removed) under [`./windows-mcp/`](./windows-mcp/). Install via `uv tool install --force ./windows-mcp`.
