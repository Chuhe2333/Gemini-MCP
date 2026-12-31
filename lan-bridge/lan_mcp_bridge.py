"""Dual-stack LAN & IPv6 P2P MCP companion bridge with mDNS (_mcp._tcp.local.) auto-discovery.

- Runs alongside the existing 127.0.0.1:8000 windows-mcp / Cloudflare Tunnel service
  without modifying or restarting it.
- Binds dual-stack on [::]:8001 (IPV6_V6ONLY=0) so IPv4 and IPv6 are served simultaneously
  (falls back to 0.0.0.0 only if dual-stack bind fails).
- Enforces:
    1) Source IP allowlist:
       - IPv4: RFC 1918 private LAN (10/8, 172.16/12, 192.168/16) and loopback (127/8).
               Public IPv4 is rejected with 403 (::ffff:x.x.x.x unwrapped first).
       - IPv6: ::1/128, fc00::/7, fe80::/10, and global unicast 2000::/3 (strictly guarded
               by the constant-time shared Bearer token).
    2) Shared Bearer token read directly from remote.toml [server].auth_key
       using constant-time comparison (401 otherwise).
- Announces <HOST>._mcp._tcp.local. bound strictly to the physical LAN IPv4
  (avoiding TUN / Fake-IP virtual interfaces such as 198.18.0.0/15) with optional
  global IPv6 TXT record hint.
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
ALLOWED_IPV4_NETWORKS = PRIVATE_LAN_NETWORKS + (
    ipaddress.ip_network("127.0.0.0/8"),
)
ALLOWED_IPV6_NETWORKS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("2000::/3"),
)
GLOBAL_IPV6_NET = ipaddress.ip_network("2000::/3")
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
    raise RuntimeError(
        "Could not detect a usable physical RFC 1918 LAN IPv4 address. "
        "Pass --lan-ip <ip> or set LAN_MCP_IP."
    )


def is_global_unicast_ipv6(ip_str: str) -> bool:
    clean = ip_str.split("%", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    return addr.version == 6 and addr in GLOBAL_IPV6_NET and not addr.is_private


def detect_global_ipv6s() -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def _add(raw_ip: str) -> None:
        clean = raw_ip.split("%", 1)[0].strip()
        if clean and clean not in seen and is_global_unicast_ipv6(clean):
            seen.add(clean)
            found.append(clean)

    # Prefer the OS-selected outbound global IPv6 first (UDP connect sends no packets)
    for probe in ("2400:3200::1", "2001:4860:4860::8888"):
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            sock.connect((probe, 80))
            _add(sock.getsockname()[0])
        except OSError:
            pass
        finally:
            sock.close()

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET6):
            _add(info[4][0])
    except OSError:
        pass

    return found


def load_auth_key(config_path: Path) -> str:
    data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    key = data.get("server", {}).get("auth_key", "")
    if not isinstance(key, str) or len(key) < 16:
        raise RuntimeError(f"Missing or too-short [server].auth_key in {config_path}")
    return key


def is_allowed_ip(ip_str: str) -> bool:
    clean = ip_str.split("%", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.version == 4:
        return any(addr in net for net in ALLOWED_IPV4_NETWORKS)
    return any(addr in net for net in ALLOWED_IPV6_NETWORKS)


class DualStackThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6

    def server_bind(self) -> None:
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


def create_server(bind: str, port: int, handler_cls) -> tuple[ThreadingHTTPServer, str, bool]:
    if bind == "::":
        try:
            srv = DualStackThreadingHTTPServer(("::", port), handler_cls)
            srv.daemon_threads = True
            return srv, "::", True
        except OSError as exc:
            sys.stderr.write(f"Dual-stack bind on [::]:{port} failed ({exc}); falling back to 0.0.0.0\n")
            sys.stderr.flush()
            srv = ThreadingHTTPServer(("0.0.0.0", port), handler_cls)
            srv.daemon_threads = True
            return srv, "0.0.0.0", False
    if ":" in bind:
        srv = DualStackThreadingHTTPServer((bind, port), handler_cls)
        srv.daemon_threads = True
        return srv, bind, True
    srv = ThreadingHTTPServer((bind, port), handler_cls)
    srv.daemon_threads = True
    return srv, bind, False


def make_handler(
    *,
    host_name: str,
    lan_ip: str,
    lan_port: int,
    upstream_host: str,
    upstream_port: int,
    auth_key_bytes: bytes,
    dual_stack: bool,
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
                self._send_json(403, {"error": "Forbidden: disallowed client IP"})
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
                g6 = detect_global_ipv6s()
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "host": host_name,
                        "service": f"{host_name}.{SERVICE_TYPE}",
                        "lan_ip": lan_ip,
                        "lan_port": lan_port,
                        "global_ipv6": g6,
                        "primary_ipv6": g6[0] if g6 else None,
                        "dual_stack": dual_stack,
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
    default_config = Path(__file__).resolve().parent.parent / "remote.toml"
    parser = argparse.ArgumentParser(description="Dual-stack LAN/IPv6 MCP bridge with mDNS (_mcp._tcp.local.)")
    parser.add_argument("--name", default=os.environ.get("COMPUTERNAME") or socket.gethostname())
    parser.add_argument("--config", default=str(default_config), help="Path to remote.toml")
    parser.add_argument("--lan-ip", default=os.environ.get("LAN_MCP_IP"), help="Physical LAN IPv4 to advertise via mDNS")
    parser.add_argument("--subnet-prefix", default=os.environ.get("LAN_MCP_SUBNET"), help="Optional subnet prefix filter")
    parser.add_argument("--bind", default="::", help="HTTP bind address (default :: for dual-stack)")
    parser.add_argument("--port", type=int, default=DEFAULT_LAN_PORT)
    parser.add_argument("--upstream-host", default=DEFAULT_UPSTREAM_HOST)
    parser.add_argument("--upstream-port", type=int, default=DEFAULT_UPSTREAM_PORT)
    args = parser.parse_args()

    host_name = args.name
    config_path = Path(args.config)
    auth_key = load_auth_key(config_path)
    lan_ip = detect_lan_ip(args.lan_ip, args.subnet_prefix)
    g6 = detect_global_ipv6s()

    handler_cls = make_handler(
        host_name=host_name,
        lan_ip=lan_ip,
        lan_port=args.port,
        upstream_host=args.upstream_host,
        upstream_port=args.upstream_port,
        auth_key_bytes=auth_key.encode("utf-8"),
        dual_stack=args.bind == "::" or ":" in args.bind,
    )
    server, actual_bind, dual_stack = create_server(args.bind, args.port, handler_cls)
    if not dual_stack and (args.bind == "::" or ":" in args.bind):
        server.RequestHandlerClass = make_handler(
            host_name=host_name,
            lan_ip=lan_ip,
            lan_port=args.port,
            upstream_host=args.upstream_host,
            upstream_port=args.upstream_port,
            auth_key_bytes=auth_key.encode("utf-8"),
            dual_stack=False,
        )

    props = {
        b"host": host_name.encode("utf-8"),
        b"path": b"/mcp",
        b"health": b"/lan/health",
        b"auth": b"bearer",
        b"transport": b"streamable-http",
        b"proto": b"2",
    }
    if g6:
        props[b"ipv6"] = g6[0].encode("utf-8")

    zc = Zeroconf(interfaces=[lan_ip], ip_version=IPVersion.V4Only)
    info = ServiceInfo(
        type_=SERVICE_TYPE,
        name=f"{host_name}.{SERVICE_TYPE}",
        addresses=[socket.inet_aton(lan_ip)],
        port=args.port,
        server=f"{host_name}.local.",
        properties=props,
    )
    zc.register_service(info, allow_name_change=True)

    ts = datetime.datetime.now().isoformat(timespec="seconds")
    sys.stdout.write(
        f"[{ts}] LAN MCP bridge started: name={host_name} ip={lan_ip} "
        f"global_ipv6={g6[0] if g6 else 'none'} bind={actual_bind}:{args.port} dual_stack={dual_stack} "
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
