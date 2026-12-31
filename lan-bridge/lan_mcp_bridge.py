"""Lightweight LAN MCP companion bridge with mDNS (_mcp._tcp.local.) auto-discovery.

- Runs alongside the existing 127.0.0.1:8000 windows-mcp / Cloudflare Tunnel service
  without modifying or restarting it.
- Enforces:
    1) Source IP allowlist: RFC 1918 private LAN and loopback (403 otherwise),
       with IPv4-mapped IPv6 unwrapping.
    2) Shared Bearer token read directly from remote.toml [server].auth_key
       using constant-time comparison (401 otherwise).
- Announces <HOST>._mcp._tcp.local. bound strictly to the physical LAN IP
  (avoiding TUN / Fake-IP virtual interfaces such as 198.18.0.0/15).
- Proxies authenticated requests (including streamable-http / SSE) to the local
  upstream MCP server (default http://127.0.0.1:8000).
"""

from __future__ import annotations

import argparse
import datetime
import hmac
import http.client
import ipaddress
import json
import os
import signal
import socket
import sys
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional

from zeroconf import IPVersion, ServiceInfo, Zeroconf

SERVICE_TYPE = "_mcp._tcp.local."
DEFAULT_LAN_PORT = 8001
DEFAULT_UPSTREAM_HOST = "127.0.0.1"
DEFAULT_UPSTREAM_PORT = 8000
PRIVATE_LAN_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
ALLOWED_NETWORKS = PRIVATE_LAN_NETWORKS + (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)
# Exclude Fake-IP / benchmarking range often used by TUN proxies (e.g. Mihomo/Clash).
EXCLUDED_NETWORKS = (
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("169.254.0.0/16"),
)
HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
})


def _is_usable_lan_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if addr.version != 4 or addr.is_loopback:
        return False
    if any(addr in net for net in EXCLUDED_NETWORKS):
        return False
    return any(addr in net for net in PRIVATE_LAN_NETWORKS)


def detect_lan_ip(preferred: Optional[str] = None, subnet_prefix: Optional[str] = None) -> str:
    if preferred:
        return preferred

    candidates: list[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if _is_usable_lan_ipv4(ip) and ip not in candidates:
                candidates.append(ip)
    except OSError:
        pass

    if subnet_prefix:
        matching = [ip for ip in candidates if ip.startswith(subnet_prefix)]
        if matching:
            return matching[0]

    # Try routing table probe; ignore TUN/Fake-IP or non-RFC1918 results.
    for probe_target in ("10.255.255.255", "192.168.0.1", "172.16.0.1"):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((probe_target, 1))
            route_ip = sock.getsockname()[0]
            if _is_usable_lan_ipv4(route_ip):
                if not subnet_prefix or route_ip.startswith(subnet_prefix):
                    return route_ip
        except OSError:
            pass
        finally:
            sock.close()

    if candidates and not subnet_prefix:
        return candidates[0]

    detail = f" matching prefix {subnet_prefix}" if subnet_prefix else ""
    raise RuntimeError(
        f"Could not auto-detect a physical RFC 1918 LAN IP{detail}. "
        "Please pass --lan-ip <YOUR_LAN_IP> or set LAN_MCP_IP."
    )


def default_config_path() -> Path:
    script_dir = Path(__file__).resolve().parent
    local_cfg = script_dir / "remote.toml"
    if local_cfg.exists():
        return local_cfg
    parent_cfg = script_dir.parent / "remote.toml"
    if parent_cfg.exists():
        return parent_cfg
    return local_cfg


def load_auth_key(config_path: Path) -> str:
    if not config_path.exists():
        raise RuntimeError(f"Config file not found: {config_path}")
    data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    key = data.get("server", {}).get("auth_key", "")
    if not isinstance(key, str) or not key.strip():
        raise RuntimeError(f"Missing or empty [server].auth_key in {config_path}")
    if len(key) < 16:
        raise RuntimeError(f"[server].auth_key in {config_path} is too short (minimum 16 characters)")
    return key


def is_allowed_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return any(addr in net for net in ALLOWED_NETWORKS)


def make_handler(
    *,
    host_name: str,
    lan_ip: str,
    lan_port: int,
    upstream_host: str,
    upstream_port: int,
    auth_key_bytes: bytes,
):
    class LanMcpHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:
            ts = datetime.datetime.now().isoformat(timespec="seconds")
            msg = format % args
            sys.stdout.write(f"[{ts}] {self.client_address[0]} {msg}\n")
            sys.stdout.flush()

        def _send_json(self, code: int, payload: dict, extra_headers: Optional[dict] = None) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _check_access(self) -> bool:
            client_ip = self.client_address[0]
            if not is_allowed_ip(client_ip):
                self._send_json(403, {"error": "Forbidden: RFC1918 private LAN / loopback only"})
                return False
            auth_header = self.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                self._send_json(
                    401,
                    {"error": "Missing or invalid Authorization header. Expected: Bearer <token>"},
                    extra_headers={"WWW-Authenticate": "Bearer"},
                )
                return False
            supplied = auth_header[7:].encode("utf-8")
            if not hmac.compare_digest(supplied, auth_key_bytes):
                self._send_json(
                    401,
                    {"error": "Invalid authentication token"},
                    extra_headers={"WWW-Authenticate": "Bearer"},
                )
                return False
            return True

        def _proxy(self) -> None:
            if not self._check_access():
                return

            if self.path == "/lan/health" and self.command == "GET":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "host": host_name,
                        "service": f"{host_name}.{SERVICE_TYPE}",
                        "lan_ip": lan_ip,
                        "lan_port": lan_port,
                        "upstream": f"{upstream_host}:{upstream_port}",
                        "mcp_path": "/mcp",
                        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    },
                )
                return

            content_length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(content_length) if content_length > 0 else None

            fwd_headers: dict[str, str] = {}
            for k, v in self.headers.items():
                kl = k.lower()
                if kl in HOP_BY_HOP_HEADERS or kl == "host":
                    continue
                fwd_headers[k] = v
            fwd_headers["Host"] = f"{upstream_host}:{upstream_port}"
            if body is not None:
                fwd_headers["Content-Length"] = str(len(body))

            conn = http.client.HTTPConnection(upstream_host, upstream_port, timeout=120)
            try:
                conn.request(self.command, self.path, body=body, headers=fwd_headers)
                resp = conn.getresponse()

                self.send_response(resp.status, resp.reason)
                raw_ctype = resp.getheader("Content-Type", "")
                is_sse = "text/event-stream" in raw_ctype.lower()

                for hk, hv in resp.getheaders():
                    if hk.lower() in HOP_BY_HOP_HEADERS:
                        continue
                    self.send_header(hk, hv)

                if is_sse:
                    self.send_header("Connection", "close")
                    self.end_headers()
                    while True:
                        chunk = resp.read(4096)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        self.wfile.flush()
                else:
                    data = resp.read()
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if data:
                        self.wfile.write(data)
            except Exception as exc:
                self._send_json(502, {"error": f"Upstream MCP error: {type(exc).__name__}"})
            finally:
                conn.close()

        def do_GET(self) -> None:
            self._proxy()

        def do_POST(self) -> None:
            self._proxy()

        def do_DELETE(self) -> None:
            self._proxy()

        def do_OPTIONS(self) -> None:
            self._proxy()

    return LanMcpHandler


def main() -> None:
    parser = argparse.ArgumentParser(description="LAN MCP bridge with mDNS (_mcp._tcp.local.)")
    parser.add_argument(
        "--name",
        default=os.environ.get("LAN_MCP_NAME") or os.environ.get("COMPUTERNAME") or socket.gethostname(),
        help="Service host name advertised via mDNS",
    )
    parser.add_argument(
        "--config",
        default=os.environ.get("LAN_MCP_CONFIG") or str(default_config_path()),
        help="Path to local remote.toml (defaults to script dir or parent dir)",
    )
    parser.add_argument(
        "--lan-ip",
        default=os.environ.get("LAN_MCP_IP") or None,
        help="Physical LAN IP to advertise via mDNS (auto-detected if omitted)",
    )
    parser.add_argument(
        "--subnet-prefix",
        default=os.environ.get("LAN_MCP_SUBNET") or None,
        help="Optional IPv4 prefix filter for auto-detection (e.g. 192.168.1.)",
    )
    parser.add_argument(
        "--bind",
        default=os.environ.get("LAN_MCP_BIND") or "0.0.0.0",
        help="HTTP bind address (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("LAN_MCP_PORT", str(DEFAULT_LAN_PORT))),
        help=f"LAN bridge listening port (default: {DEFAULT_LAN_PORT})",
    )
    parser.add_argument(
        "--upstream-host",
        default=os.environ.get("LAN_MCP_UPSTREAM_HOST") or DEFAULT_UPSTREAM_HOST,
        help=f"Local upstream MCP host (default: {DEFAULT_UPSTREAM_HOST})",
    )
    parser.add_argument(
        "--upstream-port",
        type=int,
        default=int(os.environ.get("LAN_MCP_UPSTREAM_PORT", str(DEFAULT_UPSTREAM_PORT))),
        help=f"Local upstream MCP port (default: {DEFAULT_UPSTREAM_PORT})",
    )
    args = parser.parse_args()

    host_name = args.name
    config_path = Path(args.config)
    auth_key = load_auth_key(config_path)
    lan_ip = detect_lan_ip(args.lan_ip, args.subnet_prefix)

    handler_cls = make_handler(
        host_name=host_name,
        lan_ip=lan_ip,
        lan_port=args.port,
        upstream_host=args.upstream_host,
        upstream_port=args.upstream_port,
        auth_key_bytes=auth_key.encode("utf-8"),
    )
    server = ThreadingHTTPServer((args.bind, args.port), handler_cls)
    server.daemon_threads = True

    zc = Zeroconf(interfaces=[lan_ip], ip_version=IPVersion.V4Only)
    info = ServiceInfo(
        type_=SERVICE_TYPE,
        name=f"{host_name}.{SERVICE_TYPE}",
        addresses=[socket.inet_aton(lan_ip)],
        port=args.port,
        server=f"{host_name}.local.",
        properties={
            b"host": host_name.encode("utf-8"),
            b"path": b"/mcp",
            b"health": b"/lan/health",
            b"auth": b"bearer",
            b"transport": b"streamable-http",
            b"proto": b"1",
        },
    )
    zc.register_service(info, allow_name_change=True)

    ts = datetime.datetime.now().isoformat(timespec="seconds")
    sys.stdout.write(
        f"[{ts}] LAN MCP bridge started: name={host_name} ip={lan_ip} bind={args.bind}:{args.port} "
        f"upstream={args.upstream_host}:{args.upstream_port} mdns={info.name} auth_len={len(auth_key)}\n"
    )
    sys.stdout.flush()

    def _shutdown(signum, frame):
        sys.stdout.write("Shutting down LAN MCP bridge...\n")
        sys.stdout.flush()
        try:
            zc.unregister_service(info)
            zc.close()
        except Exception:
            pass
        server.shutdown()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        server.serve_forever()
    finally:
        try:
            zc.unregister_service(info)
            zc.close()
        except Exception:
            pass


if __name__ == "__main__":
    main()
