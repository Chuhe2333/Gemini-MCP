<h1 align="center"><img src="./assets/icon.svg" alt="Windows" width="28" height="28" align="absmiddle">&nbsp;Gemini MCP</h1>
<p align="center"><a href="./README.md">简体中文</a> | <a href="./README_EN.md">English</a></p>

Securely expose your local Windows MCP (`windows-mcp`) over public HTTPS via **Cloudflare Tunnel + Cloudflare Worker (OAuth 2.1 proxy)** and connect it to Google Gemini as a custom connector.

## One-Click Deployment (Just Paste the Repo URL to Your AI)

Simply connect **Cloudflare MCP (Cloudflare Api)** in your AI assistant (Gemini / Claude / Codex, etc.) and send it this repository URL. It will automatically read [`AI_DEPLOY.md`](./AI_DEPLOY.md) and walk through the full deployment process (listing domains, generating secrets via CSPRNG without overwriting existing ones, configuring Tunnel/DNS, deploying the OAuth Worker, and verifying the setup).

You can copy and send this prompt directly:

```text
Please read AI_DEPLOY.md from https://github.com/Chuhe2333/Gemini-MCP and help me deploy Gemini MCP
```

> Or simply paste `https://github.com/Chuhe2333/Gemini-MCP` and ask your AI to "deploy this project for me."

## Features

- **OAuth 2.1 Security Proxy**: `worker.js` provides stateless HMAC-SHA256 tokens, PKCE `S256`, `refresh_token`, and RFC 9728 / RFC 8414 automatic discovery.
- **Local Isolation**: The local server listens only on `127.0.0.1:8000`. External traffic must pass the Worker's OAuth check first and is then forwarded through the tunnel with `UPSTREAM_AUTH_KEY`.
- **One-Click Random Secrets**: Includes zero-dependency `generate-secrets.ps1` and `generate-secrets.py` scripts that generate all secrets using a CSPRNG and write them to `.gitignore`-excluded files (existing non-empty secrets are preserved by default).
- **Built-in Icon & Device Name**: The Worker serves `/icon.png`, and `serve_named.py` automatically detects the hostname and injects the icon URL.
- **Optional LAN Bridge & mDNS Discovery**: `lan-bridge/` provides companion scripts on port `8001` with `_mcp._tcp.local.` auto-discovery, reusing the same shared `[server].auth_key` token.
- **AI Auto-Deploy Guide**: See [`AI_DEPLOY.md`](./AI_DEPLOY.md) for the step-by-step instructions your AI assistant can follow directly from the repo link.

## File Overview

| File | Purpose |
| --- | --- |
| `AI_DEPLOY.md` | Full automated deployment guide for AI assistants |
| `worker.js` | Cloudflare Worker OAuth 2.1 proxy and `/icon.png` icon endpoint |
| `generate-secrets.ps1` | Zero-dependency Windows PowerShell random secret generator |
| `generate-secrets.py` | Zero-dependency Python 3 random secret generator |
| `oauth-credentials.example.json` | OAuth credentials template (secret fields are kept strictly empty `""`; the real `oauth-credentials.json` is gitignored) |
| `remote.example.toml` | Local MCP service config template (secret fields are kept strictly empty `""`; the real `remote.toml` is gitignored) |
| `wrangler.toml.example` | Cloudflare Wrangler deployment config template |
| `serve_named.py` | Wrapper for `windows-mcp` that injects the hostname and icon URL |
| `start-remote.cmd` | Launches the local MCP HTTP server |
| `fix-port-8000.cmd` / `fix-port-8000.ps1` | Cleans up stale processes occupying port 8000 and restarts `Gemini-MCP` |
| `lan-bridge/` | Optional LAN MCP bridge, mDNS (`_mcp._tcp.local.`) client, launchers, and `requirements.txt` |

## Generate Secrets Manually

```powershell
# PowerShell (Windows)
.\generate-secrets.ps1 -Domain "mcp.yourdomain.com" -Port 8000

# Or Python 3
python3 generate-secrets.py --domain "mcp.yourdomain.com" --port 8000
```

## Optional: LAN MCP Bridge + mDNS Auto-Discovery

For direct peer-to-peer MCP access across devices on the same LAN, run the optional companion bridge under `lan-bridge/` alongside your existing `127.0.0.1:8000` service (without modifying or restarting your Cloudflare Tunnel):

- **Shared Auth Token**: Reads `[server].auth_key` from your local `remote.toml` and validates `Authorization: Bearer <token>` in constant time (`hmac.compare_digest`). Fails fast if the key is missing or empty.
- **Dual-Stack & Allowlist**: Listens dual-stack on `[::]:8001` (`IPV6_V6ONLY=0`, falling back to `0.0.0.0` only if dual-stack bind fails) and forwards to `127.0.0.1:8000`. IPv4 allows only RFC 1918 private LAN and loopback ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, unwrapping `::ffff:x.x.x.x` and rejecting public IPv4 with `403`); IPv6 allows `::1/128`, `fc00::/7`, `fe80::/10`, and global unicast `2000::/3` (strictly guarded by the shared Bearer token check).
- **3-Tier Connection Priority**: `lan_mcp_client.py` falls back across **IPv6 P2P** (when both peers have `2000::/3` global unicast IPv6) → **LAN IPv4 / mDNS** (`_mcp._tcp.local.`) → **optional Cloudflare HTTPS** (via `--cf-url`, `CF_MCP_URL`, or an optional local `peers.json`); `/lan/health` reports `global_ipv6` and `dual_stack`.
- **Large File Transfer**: For multi-GB files, prefer **MCP-coordinated streaming HTTP disk-to-disk transfer** rather than passing base64/JSON-RPC payloads through MCP tool responses, then verify exact byte size and SHA-256.
- **Real-World LAN Benchmark**: Transferring a **9.11 GB (8.49 GiB)** ISO over a gigabit LAN (wired host → Wi-Fi client, 4 MiB chunks) completed in **84.7 s** at **107.6 MB/s (102.6 MiB/s / ~861 Mbps)** with exact byte-size and SHA-256 match.
- **IPv6 P2P Streaming Benchmark**: Pulling a **64 MiB (67.1 MB)** test file directly over IPv6 P2P (wired host → Wi-Fi client, `curl -6`) completed in **0.75 s** at **89.2 MB/s (85.1 MiB/s / ~713.5 Mbps)** with exact byte-size and SHA-256 match; remote MCP tool calls (such as launching a desktop app) work identically over `tier: "ipv6"`.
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

> **Mihomo / Clash Fake-IP Tip**: Auto-detection excludes `198.18.0.0/15` virtual TUN addresses. If your host has multiple virtual adapters (e.g., Hyper-V or VMware), pass `--lan-ip <physical-lan-ip>` or `--subnet-prefix <prefix>` (or set `LAN_MCP_IP` / `LAN_MCP_SUBNET`) so mDNS binds to your physical LAN interface.

> **Security Notice**: All secret fields in repository templates are left empty (`""`). Never commit `oauth-credentials.json`, `remote.toml`, or any real secrets to a public repository.
