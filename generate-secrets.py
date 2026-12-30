#!/usr/bin/env python3
"""Zero-dependency CSPRNG secret generator for Gemini MCP.

Behavior:
  - By default, if oauth-credentials.json already exists, ALL existing non-empty
    secret values are PRESERVED and never overwritten. Only missing or empty ("")
    fields are populated with freshly generated CSPRNG random values.
  - Same for remote.toml: an existing non-empty auth_key is preserved unless
    --force is explicitly passed.
  - Pass --force only when you intentionally want to rotate ALL secrets.

Generates/fills:
  - oauth_client_id       -> Worker secret: OAUTH_CLIENT_ID
  - oauth_client_secret   -> Worker secret: OAUTH_CLIENT_SECRET
  - admin_password        -> Worker secret: ADMIN_PASSWORD
  - signing_secret        -> Worker secret: SIGNING_SECRET
  - upstream_auth_key     -> Worker secret: UPSTREAM_AUTH_KEY (also synced to remote.toml)
"""

import argparse
import json
import os
import pathlib
import re
import secrets
import sys

SECRET_GENERATORS = {
    "oauth_client_id": lambda: f"gemini-mcp-{secrets.token_hex(8)}",
    "oauth_client_secret": lambda: secrets.token_urlsafe(32),
    "admin_password": lambda: secrets.token_urlsafe(18),
    "signing_secret": lambda: secrets.token_urlsafe(48),
    "upstream_auth_key": lambda: secrets.token_urlsafe(32),
}


def render_remote_toml(upstream_auth_key: str, port: int) -> str:
    return (
        "[server]\n"
        'transport = "streamable-http"\n'
        'host = "127.0.0.1"\n'
        f"port = {port}\n"
        "stateless_http = true\n"
        f'auth_key = "{upstream_auth_key}"\n'
    )


def read_existing_toml_auth_key(toml_path: pathlib.Path) -> str:
    if not toml_path.exists():
        return ""
    text = toml_path.read_text(encoding="utf-8")
    m = re.search(r'^\s*auth_key\s*=\s*"([^"]*)"', text, flags=re.MULTILINE)
    return m.group(1).strip() if m else ""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate missing/empty random OAuth & MCP secrets without overwriting existing ones."
    )
    parser.add_argument(
        "--domain",
        default="",
        help="Your public MCP hostname without https:// (e.g. mcp.yourdomain.com)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Local MCP server port (default: 8000)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Rotate and overwrite ALL existing non-empty secrets",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview which fields would be generated vs preserved without writing files",
    )
    parser.add_argument(
        "--show-secrets",
        action="store_true",
        help="Print generated plaintext secrets to stdout (use carefully)",
    )
    args = parser.parse_args()

    base_dir = pathlib.Path(__file__).resolve().parent
    cred_path = base_dir / "oauth-credentials.json"
    toml_path = base_dir / "remote.toml"

    existing: dict = {}
    if cred_path.exists() and not args.force:
        try:
            loaded = json.loads(cred_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except Exception as e:
            print(f"[ERROR] Failed to parse existing {cred_path.name}: {e}", file=sys.stderr)
            return 1

    clean_domain = args.domain.strip().removeprefix("https://").removeprefix("http://").strip("/")
    issuer = f"https://{clean_domain}" if clean_domain else str(existing.get("issuer", "")).strip()
    if not issuer:
        issuer = "https://mcp.example.com"
    mcp_url = f"{issuer.rstrip('/')}/mcp"

    existing_toml_key = "" if args.force else read_existing_toml_auth_key(toml_path)

    data = {
        "issuer": issuer if clean_domain or not str(existing.get("issuer", "")).strip() else existing["issuer"],
        "mcp_url": mcp_url if clean_domain or not str(existing.get("mcp_url", "")).strip() else existing["mcp_url"],
    }

    preserved = []
    generated = []

    for field, gen_fn in SECRET_GENERATORS.items():
        cur = str(existing.get(field, "") or "").strip()
        if not args.force and not cur and field == "upstream_auth_key" and existing_toml_key:
            cur = existing_toml_key
        if not args.force and cur:
            data[field] = cur
            preserved.append(field)
        else:
            data[field] = gen_fn()
            generated.append(field)

    toml_auth_key = existing_toml_key if (not args.force and existing_toml_key) else data["upstream_auth_key"]
    toml_will_write = args.force or not toml_path.exists() or not existing_toml_key

    if args.dry_run:
        print("[DRY RUN] No files were written.")
        print(f"  issuer    : {data['issuer']}")
        print(f"  mcp_url   : {data['mcp_url']}")
        print(f"  port      : {args.port}")
        print(f"  preserved : {', '.join(preserved) if preserved else '(none)'}")
        print(f"  generated : {', '.join(generated) if generated else '(none)'}")
        print(f"  remote.toml: {'would write' if toml_will_write else 'preserved (existing non-empty auth_key)'}")
        return 0

    cred_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    try:
        os.chmod(cred_path, 0o600)
    except OSError:
        pass

    if toml_will_write:
        toml_path.write_text(render_remote_toml(toml_auth_key, args.port), encoding="utf-8")
        try:
            os.chmod(toml_path, 0o600)
        except OSError:
            pass

    print("[OK] Completed without overwriting existing non-empty secrets (git-ignored):")
    print(f"  preserved : {', '.join(preserved) if preserved else '(none)'}")
    print(f"  generated : {', '.join(generated) if generated else '(none)'}")
    print(f"  remote.toml: {'written' if toml_will_write else 'preserved (existing non-empty auth_key)'}")
    print(f"  issuer    : {data['issuer']}")
    print(f"  mcp_url   : {data['mcp_url']}")
    print(f"  port      : {args.port}")
    print("  Worker secret bindings (only set missing ones unless rotating):")
    print("    OAUTH_CLIENT_ID, OAUTH_CLIENT_SECRET, ADMIN_PASSWORD, SIGNING_SECRET, UPSTREAM_AUTH_KEY")

    if args.show_secrets and generated:
        print("\n--- Newly Generated Values ONLY (DO NOT COMMIT) ---")
        for k in generated:
            print(f"{k}: {data[k]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
