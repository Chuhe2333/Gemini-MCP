"""Helper client to discover peer MCP servers via mDNS (_mcp._tcp.local.)
and call them over the LAN using the shared Bearer token from remote.toml.

Never prints or logs secret tokens.
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import socket
import sys
import threading
import time
import tomllib
from pathlib import Path
from typing import Optional

from zeroconf import IPVersion, ServiceBrowser, ServiceListener, Zeroconf

SERVICE_TYPE = "_mcp._tcp.local."
PRIVATE_LAN_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
EXCLUDED_NETWORKS = (
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("169.254.0.0/16"),
)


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

    detail = f" matching prefix {subnet_prefix}" if subnet_prefix else ""
    raise RuntimeError(
        f"No usable RFC 1918 LAN IP found{detail}. "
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


class _McpListener(ServiceListener):
    def __init__(self, target_peer: Optional[str] = None) -> None:
        self.lock = threading.Lock()
        self.services: dict[str, dict] = {}
        self.target_peer = target_peer.lower() if target_peer else None
        self.found_target = threading.Event()

    def add_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        self._resolve(zc, type_, name)

    def update_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        self._resolve(zc, type_, name)

    def remove_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        with self.lock:
            self.services.pop(name, None)

    def _resolve(self, zc: Zeroconf, type_: str, name: str) -> None:
        info = zc.get_service_info(type_, name, timeout=2000)
        if not info:
            return
        addrs = [socket.inet_ntoa(a) for a in info.addresses if len(a) == 4]
        if not addrs:
            return
        ip = addrs[0]
        props = {
            k.decode("utf-8", errors="ignore"): v.decode("utf-8", errors="ignore")
            for k, v in (info.properties or {}).items()
            if isinstance(v, (bytes, bytearray))
        }
        host = props.get("host") or name.split(".")[0]
        mcp_path = props.get("path", "/mcp")
        health_path = props.get("health", "/lan/health")
        entry = {
            "service": name,
            "host": host,
            "ip": ip,
            "port": info.port,
            "server": info.server,
            "mcp_url": f"http://{ip}:{info.port}{mcp_path}",
            "health_url": f"http://{ip}:{info.port}{health_path}",
            "properties": props,
        }
        with self.lock:
            self.services[name] = entry
        if self.target_peer and host.lower() == self.target_peer:
            self.found_target.set()


def discover_peers(lan_ip: str, timeout: float = 3.0, target_peer: Optional[str] = None) -> list[dict]:
    zc = Zeroconf(interfaces=[lan_ip], ip_version=IPVersion.V4Only)
    listener = _McpListener(target_peer=target_peer)
    ServiceBrowser(zc, SERVICE_TYPE, listener)
    try:
        if target_peer:
            listener.found_target.wait(timeout=timeout)
        else:
            time.sleep(timeout)
        with listener.lock:
            return list(listener.services.values())
    finally:
        zc.close()


def http_request(
    ip: str,
    port: int,
    method: str,
    path: str,
    token: Optional[str] = None,
    body: Optional[dict] = None,
    timeout: float = 10.0,
) -> tuple[int, str]:
    conn = http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        headers = {"Accept": "application/json, text/event-stream"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(payload))
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        return resp.status, raw
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="mDNS LAN MCP client")
    parser.add_argument("action", choices=["discover", "health", "init", "probe-auth"])
    parser.add_argument(
        "--config",
        default=os.environ.get("LAN_MCP_CONFIG") or str(default_config_path()),
        help="Path to local remote.toml (defaults to script dir or parent dir)",
    )
    parser.add_argument(
        "--lan-ip",
        default=os.environ.get("LAN_MCP_IP") or None,
        help="Physical LAN IP for mDNS binding (auto-detected if omitted)",
    )
    parser.add_argument(
        "--subnet-prefix",
        default=os.environ.get("LAN_MCP_SUBNET") or None,
        help="Optional IPv4 prefix filter for auto-detection (e.g. 192.168.1.)",
    )
    parser.add_argument(
        "--peer",
        default=None,
        help="Target peer host name (e.g. DESKTOP-MAIN or LAPTOP-01)",
    )
    parser.add_argument("--timeout", type=float, default=3.5)
    args = parser.parse_args()

    lan_ip = detect_lan_ip(args.lan_ip, args.subnet_prefix)
    peers = discover_peers(lan_ip, timeout=args.timeout, target_peer=args.peer)

    if args.action == "discover":
        print(json.dumps({"local_ip": lan_ip, "peers": peers}, indent=2))
        return

    token = load_auth_key(Path(args.config))
    if args.peer:
        targets = [p for p in peers if p["host"].lower() == args.peer.lower()]
    else:
        targets = peers

    if not targets:
        print(json.dumps({
            "error": "No matching peer discovered via mDNS",
            "local_ip": lan_ip,
            "seen": [p["host"] for p in peers],
        }))
        sys.exit(2)

    results = []
    for p in targets:
        if args.action == "health":
            code, raw = http_request(p["ip"], p["port"], "GET", "/lan/health", token=token)
            try:
                body = json.loads(raw)
            except Exception:
                body = raw[:300]
            results.append({"peer": p["host"], "ip": p["ip"], "port": p["port"], "status": code, "body": body})
        elif args.action == "init":
            rpc = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "lan-mcp-client", "version": "1.0"},
                },
            }
            code, raw = http_request(p["ip"], p["port"], "POST", "/mcp", token=token, body=rpc)
            results.append({"peer": p["host"], "ip": p["ip"], "port": p["port"], "status": code, "body_preview": raw[:400]})
        elif args.action == "probe-auth":
            c_no, _ = http_request(p["ip"], p["port"], "GET", "/lan/health", token=None)
            c_bad, _ = http_request(p["ip"], p["port"], "GET", "/lan/health", token="invalid-wrong-token-00000000")
            c_ok, raw_ok = http_request(p["ip"], p["port"], "GET", "/lan/health", token=token)
            results.append({
                "peer": p["host"],
                "ip": p["ip"],
                "port": p["port"],
                "no_token_status": c_no,
                "wrong_token_status": c_bad,
                "valid_token_status": c_ok,
                "valid_body_host": json.loads(raw_ok).get("host") if c_ok == 200 else None,
            })

    print(json.dumps({"local_ip": lan_ip, "results": results}, indent=2))


if __name__ == "__main__":
    main()
