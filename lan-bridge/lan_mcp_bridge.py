"""Dual-stack LAN & IPv6 P2P MCP companion bridge with native TLS and mDNS (_mcp._tcp.local.).

- Does NOT modify or restart the existing 127.0.0.1:8000 windows-mcp / Cloudflare Tunnel service.
- Binds dual-stack on [::]:8001 (IPV6_V6ONLY=0) so IPv4 and IPv6 are served simultaneously
  (falls back to 0.0.0.0 only if dual-stack bind fails).
- Auto-enables TLS 1.2+ (ssl.PROTOCOL_TLS_SERVER) when tls/bridge.crt and tls/bridge.key exist
  (override via --tls-cert/--tls-key, env LAN_MCP_TLS_CERT/LAN_MCP_TLS_KEY, or --no-tls).
- Enforces:
    1) Source IP allowlist:
       - IPv4: RFC 1918 private LAN (10/8, 172.16/12, 192.168/16), loopback (127/8),
               and Cloudflare Mesh / CGNAT subnet (100.96.0.0/12).
               Public IPv4 is rejected with 403 (::ffff:x.x.x.x unwrapped first).
       - IPv6: ::1/128, fc00::/7, fe80::/10, and global unicast 2000::/3 (strictly guarded
               by TLS + constant-time shared Bearer token).
    2) Shared Bearer token read directly from remote.toml [server].auth_key (401 otherwise).
- Announces <HOST>._mcp._tcp.local. bound strictly to the physical LAN IPv4 (bypassing Mihomo TUN).
- Proxies authenticated requests (including streamable-http / SSE) to http://127.0.0.1:8000.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import signal
import socket
import ssl
import sys
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, unquote, urlparse

from zeroconf import IPVersion, ServiceInfo, Zeroconf

SERVICE_TYPE = "_mcp._tcp.local."
DEFAULT_LAN_PORT = 8001
DEFAULT_UPSTREAM_HOST = "127.0.0.1"
DEFAULT_UPSTREAM_PORT = 8000

ALLOWED_IPV4_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("100.96.0.0/12"),
)
ALLOWED_IPV6_NETWORKS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("2000::/3"),
)
GLOBAL_IPV6_NET = ipaddress.ip_network("2000::/3")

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


TRANSFER_CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming reads to disk
BLOCKED_TRANSFER_FILENAMES = frozenset({
    "remote.toml",
    "oauth-credentials.json",
    "bridge.key",
    "bridge.crt",
    "peers.json",
    ".env",
})


def validate_transfer_path(raw_path: str, transfer_root: Optional[Path] = None) -> Path:
    if not isinstance(raw_path, str):
        raise ValueError("Transfer path must be a string")
    cleaned = raw_path.strip()
    if not cleaned or "\x00" in cleaned:
        raise ValueError("Invalid transfer path")
    p = Path(cleaned)
    if not p.is_absolute():
        raise ValueError("Transfer path must be absolute")
    resolved = Path(os.path.realpath(str(p)))
    if resolved.name.lower() in BLOCKED_TRANSFER_FILENAMES:
        raise ValueError(f"Refusing transfer targeting protected file '{resolved.name}'")
    if transfer_root is not None:
        root_resolved = Path(os.path.realpath(str(transfer_root)))
        try:
            resolved.relative_to(root_resolved)
        except ValueError as exc:
            raise ValueError("Transfer path is outside allowed transfer root") from exc
    return resolved


def compute_file_sha256(path: Path, chunk_size: int = TRANSFER_CHUNK_SIZE) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while True:
            chunk = fp.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def detect_lan_ip(preferred: Optional[str] = None, subnet_prefix: str = "192.168.1.") -> str:
    if preferred:
        return preferred
    candidates: list[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip.startswith(subnet_prefix):
                candidates.append(ip)
    except OSError:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((f"{subnet_prefix}1", 80))
        route_ip = s.getsockname()[0]
        s.close()
        if route_ip.startswith(subnet_prefix):
            return route_ip
    except OSError:
        pass
    if candidates:
        return candidates[0]
    raise RuntimeError(f"Could not detect LAN IP matching {subnet_prefix}*")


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

    for probe in ("2400:3200::1", "2001:4860:4860::8888"):
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            s.connect((probe, 80))
            _add(s.getsockname()[0])
            s.close()
        except OSError:
            pass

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


def resolve_tls_paths(
    config_path: Path,
    explicit_cert: Optional[str],
    explicit_key: Optional[str],
    no_tls: bool,
) -> tuple[Optional[Path], Optional[Path]]:
    if no_tls:
        return None, None
    cert_env = explicit_cert or os.environ.get("LAN_MCP_TLS_CERT")
    key_env = explicit_key or os.environ.get("LAN_MCP_TLS_KEY")
    if cert_env or key_env:
        if not cert_env or not key_env:
            raise RuntimeError("Both TLS cert and key must be provided when overriding TLS paths")
        c, k = Path(cert_env), Path(key_env)
        if not c.is_file() or not k.is_file():
            raise RuntimeError(f"TLS cert/key not found: cert={c} key={k}")
        return c, k
    for base in (Path(__file__).resolve().parent, config_path.resolve().parent):
        c = base / "tls" / "bridge.crt"
        k = base / "tls" / "bridge.key"
        if c.is_file() and k.is_file():
            return c, k
    return None, None


def compute_cert_sha256(cert_path: Path) -> str:
    pem = cert_path.read_text(encoding="ascii")
    der = ssl.PEM_cert_to_DER_cert(pem)
    return hashlib.sha256(der).hexdigest().upper()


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


class TLSHandshakeMixin:
    tls_enabled: bool = False

    def finish_request(self, request, client_address) -> None:
        if self.tls_enabled and isinstance(request, ssl.SSLSocket):
            try:
                request.settimeout(10.0)
                request.do_handshake()
                request.settimeout(None)
            except (ssl.SSLError, OSError):
                return
        super().finish_request(request, client_address)


class DualStackThreadingHTTPServer(TLSHandshakeMixin, ThreadingHTTPServer):
    address_family = socket.AF_INET6

    def server_bind(self) -> None:
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


class IPv4ThreadingHTTPServer(TLSHandshakeMixin, ThreadingHTTPServer):
    pass


def create_server(
    bind: str,
    port: int,
    handler_cls,
    tls_cert: Optional[Path] = None,
    tls_key: Optional[Path] = None,
) -> tuple[ThreadingHTTPServer, str, bool, Optional[str]]:
    if bind == "::":
        try:
            srv: ThreadingHTTPServer = DualStackThreadingHTTPServer(("::", port), handler_cls)
            actual_bind, dual_stack = "::", True
        except OSError as exc:
            sys.stderr.write(f"Dual-stack bind on [::]:{port} failed ({exc}); falling back to 0.0.0.0\n")
            sys.stderr.flush()
            srv = IPv4ThreadingHTTPServer(("0.0.0.0", port), handler_cls)
            actual_bind, dual_stack = "0.0.0.0", False
    elif ":" in bind:
        srv = DualStackThreadingHTTPServer((bind, port), handler_cls)
        actual_bind, dual_stack = bind, True
    else:
        srv = IPv4ThreadingHTTPServer((bind, port), handler_cls)
        actual_bind, dual_stack = bind, False

    srv.daemon_threads = True
    cert_fp: Optional[str] = None
    if tls_cert and tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(tls_cert), keyfile=str(tls_key))
        cert_fp = compute_cert_sha256(tls_cert)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
        srv.tls_enabled = True  # type: ignore[attr-defined]

    return srv, actual_bind, dual_stack, cert_fp


def make_handler(
    *,
    host_name: str,
    lan_ip: str,
    lan_port: int,
    upstream_host: str,
    upstream_port: int,
    auth_key_bytes: bytes,
    dual_stack: bool,
    tls_enabled: bool,
    cert_sha256: Optional[str],
    transfer_root: Optional[Path] = None,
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
                tls_ver = self.connection.version() if isinstance(self.connection, ssl.SSLSocket) else None
                tls_cipher = self.connection.cipher() if isinstance(self.connection, ssl.SSLSocket) else None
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
                        "tls": tls_enabled,
                        "tls_version": tls_ver,
                        "tls_cipher": tls_cipher[0] if tls_cipher else None,
                        "cert_sha256": cert_sha256,
                        "upstream": f"{upstream_host}:{upstream_port}",
                        "mcp_path": "/mcp",
                        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    },
                )
                return

            parsed_url = urlparse(self.path)
            if parsed_url.path == "/transfer/stat" and self.command in ("GET", "POST"):
                try:
                    if self.command == "GET":
                        qs = parse_qs(parsed_url.query)
                        raw_path = (qs.get("path") or [""])[0]
                        want_hash = (qs.get("hash") or ["0"])[0] in ("1", "true", "yes")
                    else:
                        cl = int(self.headers.get("Content-Length", "0") or "0")
                        payload = json.loads(self.rfile.read(cl).decode("utf-8")) if cl > 0 else {}
                        raw_path = str(payload.get("path", ""))
                        want_hash = bool(payload.get("hash", False))
                    target = validate_transfer_path(raw_path, transfer_root)
                    part_path = Path(f"{target}.part")
                    exists = target.is_file()
                    size = target.stat().st_size if exists else 0
                    sha256 = compute_file_sha256(target) if (exists and want_hash) else None
                    part_exists = part_path.is_file()
                    part_size = part_path.stat().st_size if part_exists else 0
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "path": str(target),
                            "exists": exists,
                            "size": size,
                            "sha256": sha256,
                            "part_exists": part_exists,
                            "part_size": part_size,
                        },
                    )
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": f"Transfer stat error: {type(exc).__name__}"})
                return

            if parsed_url.path == "/transfer/upload" and self.command == "POST":
                try:
                    raw_path = unquote(self.headers.get("X-Transfer-Path", ""))
                    target = validate_transfer_path(raw_path, transfer_root)
                    if target.is_dir():
                        self._send_json(400, {"ok": False, "error": "Destination path is a directory"})
                        return
                    try:
                        offset = int(self.headers.get("X-Transfer-Offset", "0") or "0")
                    except ValueError:
                        self._send_json(400, {"ok": False, "error": "Invalid X-Transfer-Offset"})
                        return
                    if offset < 0:
                        self._send_json(400, {"ok": False, "error": "Offset must be non-negative"})
                        return
                    overwrite = self.headers.get("X-Transfer-Overwrite", "0").lower() in ("1", "true", "yes")
                    is_final = self.headers.get("X-Transfer-Final", "0").lower() in ("1", "true", "yes")
                    expected_sha = (self.headers.get("X-Transfer-Sha256") or "").strip().lower()
                    content_length = int(self.headers.get("Content-Length", "0") or "0")
                    if content_length < 0:
                        self._send_json(400, {"ok": False, "error": "Invalid Content-Length"})
                        return

                    if target.exists() and not overwrite and offset == 0:
                        part_path = Path(f"{target}.part")
                        if not part_path.exists():
                            self._send_json(409, {"ok": False, "error": "Destination exists and overwrite is false"})
                            return

                    part_path = Path(f"{target}.part")
                    part_path.parent.mkdir(parents=True, exist_ok=True)
                    if offset == 0:
                        mode = "wb"
                    else:
                        if not part_path.is_file():
                            self._send_json(409, {"ok": False, "error": "Part file missing for resume", "part_size": 0})
                            return
                        cur_size = part_path.stat().st_size
                        if cur_size < offset:
                            self._send_json(409, {"ok": False, "error": "Offset exceeds part file size", "part_size": cur_size})
                            return
                        mode = "r+b"

                    chunk_hash = hashlib.sha256()
                    written = 0
                    remaining = content_length
                    with part_path.open(mode) as fp:
                        if offset > 0:
                            fp.seek(offset)
                            fp.truncate(offset)
                        while remaining > 0:
                            data = self.rfile.read(min(TRANSFER_CHUNK_SIZE, remaining))
                            if not data:
                                break
                            fp.write(data)
                            chunk_hash.update(data)
                            written += len(data)
                            remaining -= len(data)

                    if remaining != 0:
                        self._send_json(400, {"ok": False, "error": "Incomplete request body", "written": written})
                        return

                    part_size = part_path.stat().st_size
                    full_sha: Optional[str] = None
                    sha_match: Optional[bool] = None
                    finalized = False

                    if is_final:
                        full_sha = compute_file_sha256(part_path)
                        if expected_sha:
                            sha_match = hmac.compare_digest(full_sha, expected_sha)
                            if not sha_match:
                                self._send_json(
                                    422,
                                    {
                                        "ok": False,
                                        "error": "SHA-256 mismatch; keeping .part file",
                                        "path": str(target),
                                        "part_path": str(part_path),
                                        "part_size": part_size,
                                        "expected_sha256": expected_sha,
                                        "actual_sha256": full_sha,
                                        "sha256_match": False,
                                    },
                                )
                                return
                        os.replace(part_path, target)
                        finalized = True

                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "path": str(target),
                            "part_path": None if finalized else str(part_path),
                            "offset": offset,
                            "written": written,
                            "part_size": part_size,
                            "chunk_sha256": chunk_hash.hexdigest().lower(),
                            "finalized": finalized,
                            "sha256": full_sha,
                            "sha256_match": sha_match,
                        },
                    )
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": f"Transfer upload error: {type(exc).__name__}"})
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
    parser = argparse.ArgumentParser(description="Dual-stack LAN/IPv6 MCP bridge with TLS and mDNS (_mcp._tcp.local.)")
    parser.add_argument("--name", default=os.environ.get("COMPUTERNAME") or socket.gethostname())
    parser.add_argument("--config", required=True, help="Path to remote.toml")
    parser.add_argument("--lan-ip", default=None, help="Physical LAN IPv4 to advertise via mDNS")
    parser.add_argument("--bind", default="::", help="HTTP/HTTPS bind address (default :: for dual-stack)")
    parser.add_argument("--port", type=int, default=DEFAULT_LAN_PORT)
    parser.add_argument("--upstream-host", default=DEFAULT_UPSTREAM_HOST)
    parser.add_argument("--upstream-port", type=int, default=DEFAULT_UPSTREAM_PORT)
    parser.add_argument("--tls-cert", default=None, help="Path to PEM TLS certificate")
    parser.add_argument("--tls-key", default=None, help="Path to PEM TLS private key")
    parser.add_argument("--no-tls", action="store_true", help="Disable TLS even if cert/key exist")
    parser.add_argument("--transfer-root", default=os.environ.get("LAN_MCP_TRANSFER_ROOT"), help="Optional root directory restricting /transfer/* paths")
    args = parser.parse_args()

    host_name = args.name
    config_path = Path(args.config)
    auth_key = load_auth_key(config_path)
    lan_ip = detect_lan_ip(args.lan_ip)
    g6 = detect_global_ipv6s()
    tls_cert, tls_key = resolve_tls_paths(config_path, args.tls_cert, args.tls_key, args.no_tls)
    transfer_root = Path(args.transfer_root) if args.transfer_root else None

    placeholder_handler = make_handler(
        host_name=host_name,
        lan_ip=lan_ip,
        lan_port=args.port,
        upstream_host=args.upstream_host,
        upstream_port=args.upstream_port,
        auth_key_bytes=auth_key.encode("utf-8"),
        dual_stack=args.bind == "::" or ":" in args.bind,
        tls_enabled=bool(tls_cert and tls_key),
        cert_sha256=None,
        transfer_root=transfer_root,
    )
    server, actual_bind, dual_stack, cert_fp = create_server(
        args.bind,
        args.port,
        placeholder_handler,
        tls_cert=tls_cert,
        tls_key=tls_key,
    )
    server.RequestHandlerClass = make_handler(
        host_name=host_name,
        lan_ip=lan_ip,
        lan_port=args.port,
        upstream_host=args.upstream_host,
        upstream_port=args.upstream_port,
        auth_key_bytes=auth_key.encode("utf-8"),
        dual_stack=dual_stack,
        tls_enabled=bool(cert_fp),
        cert_sha256=cert_fp,
        transfer_root=transfer_root,
    )

    props = {
        b"host": host_name.encode("utf-8"),
        b"path": b"/mcp",
        b"health": b"/lan/health",
        b"auth": b"bearer",
        b"transport": b"streamable-http",
        b"proto": b"2",
    }
    # Do not advertise a frozen startup IPv6 address in mDNS TXT records;
    # ISP prefix rotation would leave clients with a stale address. Peers resolve
    # fresh global IPv6 addresses via DDNS/DoH or /lan/health instead.
    if cert_fp:
        props[b"tls"] = b"1"
        props[b"cert_sha256"] = cert_fp.encode("ascii")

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
        f"tls={'on' if cert_fp else 'off'} cert_sha256={cert_fp or 'none'} "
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
