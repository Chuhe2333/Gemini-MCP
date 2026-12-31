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

## Generate Secrets Manually

```powershell
# PowerShell (Windows)
.\generate-secrets.ps1 -Domain "mcp.yourdomain.com" -Port 8000

# Or Python 3
python3 generate-secrets.py --domain "mcp.yourdomain.com" --port 8000
```

> **Security Notice**: All secret fields in repository templates are left empty (`""`). Never commit `oauth-credentials.json`, `remote.toml`, or any real secrets to a public repository.
