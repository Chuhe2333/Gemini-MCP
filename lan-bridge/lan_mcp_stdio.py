"""Lightweight MCP stdio proxy for local and peer Win-MCP-Bridge instances.

- Never embeds secrets in mcp_config.json: reads [server].auth_key from local remote.toml
  and DER certificate SHA-256 pin from local tls/pinned_sha256.txt (or tls/bridge.crt).
- Local mode (--local): relays JSON-RPC over Streamable HTTP to http://127.0.0.1:8000/mcp.
- Peer mode (--peer <NAME>): uses lan_mcp_client.py discovery and 3-tier fallback
  (IPv6 HTTPS + strict SHA-256 pin -> LAN IPv4/mDNS HTTPS + strict SHA-256 pin -> optional CF HTTPS).
- Caches the active peer candidate and Mcp-Session-Id; automatically re-resolves on connection failure.
- Strictly writes only JSON-RPC messages to stdout (all diagnostics go to stderr).
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import ssl
import sys
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import lan_mcp_client as client  # noqa: E402


def _log(msg: str) -> None:
    sys.stderr.write(f"[lan-mcp-stdio] {msg}\n")
    sys.stderr.flush()


def _parse_sse_messages(raw: str) -> list[str]:
    messages: list[str] = []
    data_lines: list[str] = []
    for line in raw.splitlines():
        if line == "":
            if data_lines:
                payload = "\n".join(data_lines).strip()
                if payload:
                    messages.append(payload)
                data_lines = []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    if data_lines:
        payload = "\n".join(data_lines).strip()
        if payload:
            messages.append(payload)
    return messages


def _write_stdout_json(obj_or_str) -> None:
    if isinstance(obj_or_str, str):
        line = obj_or_str.strip()
    else:
        line = json.dumps(obj_or_str, ensure_ascii=False, separators=(",", ":"))
    if line:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


class McpStdioProxy:
    def __init__(
        self,
        *,
        config_path: Path,
        local_mode: bool,
        local_url: str,
        peer_name: Optional[str],
        lan_ip: Optional[str],
        cf_url: Optional[str],
        discovery_timeout: float,
        request_timeout: float,
    ) -> None:
        self.config_path = config_path
        self.local_mode = local_mode
        self.local_url = local_url.rstrip("/")
        self.peer_name = peer_name
        self.lan_ip = lan_ip
        self.cf_url = cf_url
        self.discovery_timeout = discovery_timeout
        self.request_timeout = request_timeout

        self.token = client.load_auth_key(config_path)
        self.pinned_sha256 = None if local_mode else client.load_pinned_fingerprint(config_path)
        self.active_candidate: Optional[dict] = None
        self.session_id: Optional[str] = None
        self.last_init_msg: Optional[dict] = None

    def _resolve_candidates(self) -> list[dict]:
        if self.local_mode:
            u = self.local_url
            if u.endswith("/mcp"):
                base_url, mcp_url = u[:-4], u
            else:
                base_url, mcp_url = u, f"{u}/mcp"
            return [{
                "tier": "local",
                "base_url": base_url,
                "mcp_url": mcp_url,
                "pinned_sha256": None,
            }]

        local_ipv6s = client.detect_global_ipv6s()
        try:
            lan_ip = client.detect_lan_ip(self.lan_ip)
        except RuntimeError:
            lan_ip = ""

        peers_file = self.config_path.parent / "peers.json"
        peer_map = client.load_peer_map(peers_file)
        mapped = client._lookup_peer_info(self.peer_name, peer_map)

        discovered: list[dict] = []
        if lan_ip:
            try:
                discovered = client.discover_peers(
                    lan_ip, timeout=self.discovery_timeout, target_peer=self.peer_name
                )
            except Exception as exc:
                _log(f"mDNS discovery error: {type(exc).__name__}")

        matched = None
        if self.peer_name:
            for p in discovered:
                if p["host"].lower() == self.peer_name.lower():
                    matched = p
                    break
        elif discovered:
            matched = discovered[0]

        peer_ipv6 = (matched.get("ipv6") if matched else None) or mapped.get("ipv6")
        peer_lan_ip = (matched.get("ip") if matched else None) or mapped.get("lan_ip")
        port = (matched.get("port") if matched else None) or mapped.get("port") or client.DEFAULT_PORT
        cf_url = self.cf_url or mapped.get("cf_url")

        return client.build_candidate_tiers(
            local_ipv6s=local_ipv6s,
            peer_ipv6=peer_ipv6,
            peer_lan_ip=peer_lan_ip,
            port=int(port),
            cf_url=cf_url,
            pinned_sha256=self.pinned_sha256,
        )

    def _post_mcp(self, cand: dict, body_bytes: bytes) -> tuple[int, str, str, Optional[str]]:
        parsed = urlparse(cand["mcp_url"])
        host = parsed.hostname
        if not host:
            raise ValueError(f"Invalid MCP URL: {cand['mcp_url']}")
        path = parsed.path or "/mcp"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        if parsed.scheme == "https":
            port = parsed.port or 443
            pin = cand.get("pinned_sha256")
            if pin:
                conn: http.client.HTTPConnection = client.PinnedHTTPSConnection(
                    host, port, expected_sha256=pin, timeout=self.request_timeout
                )
            else:
                ctx = ssl.create_default_context()
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                conn = http.client.HTTPSConnection(host, port, timeout=self.request_timeout, context=ctx)
        else:
            port = parsed.port or 80
            conn = http.client.HTTPConnection(host, port, timeout=self.request_timeout)

        try:
            headers = {
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
                "Content-Length": str(len(body_bytes)),
                "Authorization": f"Bearer {self.token}",
            }
            if self.session_id:
                headers["Mcp-Session-Id"] = self.session_id
            conn.request("POST", path, body=body_bytes, headers=headers)
            resp = conn.getresponse()
            ctype = resp.getheader("Content-Type", "")
            new_sid = resp.getheader("Mcp-Session-Id")
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, ctype, raw, new_sid
        finally:
            conn.close()

    def forward(self, msg: dict) -> list[str]:
        if msg.get("method") == "initialize":
            self.last_init_msg = msg
            self.session_id = None

        body_bytes = json.dumps(msg, ensure_ascii=False).encode("utf-8")
        candidates: list[dict] = []
        if self.active_candidate is not None:
            candidates.append(self.active_candidate)
        if not candidates:
            candidates = self._resolve_candidates()

        errors: list[str] = []
        tried_refresh = self.active_candidate is None
        while True:
            for cand in candidates:
                try:
                    status, ctype, raw, new_sid = self._post_mcp(cand, body_bytes)
                    if status == 404 and self.session_id and self.last_init_msg and msg.get("method") != "initialize":
                        # Session expired; reset and let caller retry if needed
                        self.session_id = None
                    if new_sid:
                        self.session_id = new_sid
                    self.active_candidate = cand
                    if status == 202 or not raw.strip():
                        return []
                    if status >= 400:
                        errors.append(f"{cand['tier']} HTTP {status}")
                        if "id" in msg:
                            return [json.dumps({
                                "jsonrpc": "2.0",
                                "id": msg["id"],
                                "error": {
                                    "code": -32000,
                                    "message": f"Upstream MCP returned HTTP {status} via {cand['tier']}",
                                },
                            })]
                        return []
                    if "text/event-stream" in ctype.lower():
                        return _parse_sse_messages(raw)
                    return [raw.strip()]
                except Exception as exc:
                    errors.append(f"{cand['tier']}:{type(exc).__name__}")
                    if cand is self.active_candidate:
                        self.active_candidate = None
            if not tried_refresh:
                tried_refresh = True
                candidates = self._resolve_candidates()
                continue
            break

        if "id" in msg:
            return [json.dumps({
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {
                    "code": -32001,
                    "message": f"MCP bridge unreachable ({', '.join(errors) or 'no candidates'})",
                },
            })]
        return []


def main() -> None:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="MCP stdio proxy for Win-MCP-Bridge")
    parser.add_argument("--config", required=True, help="Path to local remote.toml")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--local", action="store_true", help="Connect to local 127.0.0.1:8000 MCP")
    group.add_argument("--peer", default=None, help="Target peer name (IPv6 HTTPS -> LAN IPv4/mDNS HTTPS)")
    parser.add_argument("--local-url", default="http://127.0.0.1:8000/mcp")
    parser.add_argument("--lan-ip", default=None, help="Physical LAN IPv4 for mDNS binding")
    parser.add_argument("--cf-url", default=os.environ.get("CF_MCP_URL"))
    parser.add_argument("--discovery-timeout", type=float, default=3.5)
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args()

    proxy = McpStdioProxy(
        config_path=Path(args.config),
        local_mode=args.local,
        local_url=args.local_url,
        peer_name=args.peer,
        lan_ip=args.lan_ip,
        cf_url=args.cf_url,
        discovery_timeout=args.discovery_timeout,
        request_timeout=args.timeout,
    )

    for line in sys.stdin:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError as exc:
            _log(f"Invalid JSON input: {exc}")
            continue
        if not isinstance(msg, dict):
            continue
        for reply in proxy.forward(msg):
            _write_stdout_json(reply)


if __name__ == "__main__":
    main()
