"""3-tier MCP client: IPv6 P2P -> LAN IPv4 / mDNS -> optional Cloudflare HTTPS fallback.

Priority order:
  1. Direct IPv6 P2P: http://[<peer-global-ipv6>]:8001/mcp
     Used when BOTH local host and target peer have a global unicast IPv6 (2000::/3).
  2. LAN IPv4 / mDNS: _mcp._tcp.local. -> http://<lan-ipv4>:8001/mcp
     Used over RFC 1918 private LAN when IPv6 P2P is unavailable or unreachable.
  3. Optional Cloudflare fallback: peer's HTTPS MCP URL from --cf-url / env CF_MCP_URL
     / optional local peers.json.

Never prints or logs secret tokens.
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import socket
import ssl
import sys
import threading
import time
import tomllib
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

try:
    from zeroconf import IPVersion, ServiceBrowser, ServiceListener, Zeroconf
except ImportError:
    IPVersion = ServiceBrowser = ServiceListener = Zeroconf = None  # type: ignore

SERVICE_TYPE = "_mcp._tcp.local."
DEFAULT_PORT = 8001
GLOBAL_IPV6_NET = ipaddress.ip_network("2000::/3")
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


def is_global_unicast_ipv6(ip_str: Optional[str]) -> bool:
    if not ip_str:
        return False
    clean = ip_str.split("%", 1)[0].strip().strip("[]")
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    return addr.version == 6 and addr in GLOBAL_IPV6_NET and not addr.is_private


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
        "No usable physical RFC 1918 LAN IPv4 address found. "
        "Pass --lan-ip <ip> or set LAN_MCP_IP."
    )


def detect_global_ipv6s() -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def _add(raw_ip: str) -> None:
        clean = raw_ip.split("%", 1)[0].strip()
        if clean and clean not in seen and is_global_unicast_ipv6(clean):
            seen.add(clean)
            found.append(clean)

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


def load_peer_map(peers_file: Optional[Path]) -> dict:
    if not peers_file or not peers_file.exists():
        return {}
    try:
        data = json.loads(peers_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


class _McpListener:
    def __init__(self, target_peer: Optional[str] = None) -> None:
        self.lock = threading.Lock()
        self.services: dict[str, dict] = {}
        self.target_peer = target_peer.lower() if target_peer else None
        self.found_target = threading.Event()

    def add_service(self, zc, type_: str, name: str) -> None:
        self._resolve(zc, type_, name)

    def update_service(self, zc, type_: str, name: str) -> None:
        self._resolve(zc, type_, name)

    def remove_service(self, zc, type_: str, name: str) -> None:
        with self.lock:
            self.services.pop(name, None)

    def _resolve(self, zc, type_: str, name: str) -> None:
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
        ipv6 = props.get("ipv6") or None
        if ipv6 and not is_global_unicast_ipv6(ipv6):
            ipv6 = None
        entry = {
            "service": name,
            "host": host,
            "ip": ip,
            "ipv6": ipv6,
            "port": info.port,
            "server": info.server,
            "mcp_url": f"http://{ip}:{info.port}{mcp_path}",
            "ipv6_mcp_url": f"http://[{ipv6}]:{info.port}{mcp_path}" if ipv6 else None,
            "health_url": f"http://{ip}:{info.port}{health_path}",
            "properties": props,
        }
        with self.lock:
            self.services[name] = entry
        if self.target_peer and host.lower() == self.target_peer:
            self.found_target.set()


def discover_peers(lan_ip: str, timeout: float = 3.0, target_peer: Optional[str] = None) -> list[dict]:
    if Zeroconf is None:
        return []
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


def build_candidate_tiers(
    *,
    local_ipv6s: list[str],
    peer_ipv6: Optional[str] = None,
    peer_lan_ip: Optional[str] = None,
    port: int = DEFAULT_PORT,
    cf_url: Optional[str] = None,
) -> list[dict]:
    """Return ordered connection candidates: ipv6 -> lan_ipv4 -> cloudflare."""
    candidates: list[dict] = []

    has_local_g6 = any(is_global_unicast_ipv6(x) for x in local_ipv6s)
    clean_peer_g6 = peer_ipv6.strip().strip("[]") if peer_ipv6 else None
    if has_local_g6 and clean_peer_g6 and is_global_unicast_ipv6(clean_peer_g6):
        candidates.append({
            "tier": "ipv6",
            "base_url": f"http://[{clean_peer_g6}]:{port}",
            "mcp_url": f"http://[{clean_peer_g6}]:{port}/mcp",
        })

    if peer_lan_ip:
        candidates.append({
            "tier": "lan_ipv4",
            "base_url": f"http://{peer_lan_ip}:{port}",
            "mcp_url": f"http://{peer_lan_ip}:{port}/mcp",
        })

    if cf_url:
        u = cf_url.rstrip("/")
        if u.endswith("/mcp"):
            base_url, mcp_url = u[:-4], u
        else:
            base_url, mcp_url = u, f"{u}/mcp"
        candidates.append({
            "tier": "cloudflare",
            "base_url": base_url,
            "mcp_url": mcp_url,
        })

    return candidates


def http_request_url(
    base_url: str,
    method: str,
    path: str,
    token: Optional[str] = None,
    body: Optional[dict] = None,
    timeout: float = 10.0,
) -> tuple[int, str]:
    parsed = urlparse(base_url)
    host = parsed.hostname
    if not host:
        raise ValueError(f"Invalid URL: {base_url}")
    if parsed.scheme == "https":
        port = parsed.port or 443
        ctx = ssl.create_default_context()
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        port = parsed.port or 80
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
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


def execute_with_fallback(
    candidates: list[dict],
    method: str,
    path: str,
    token: Optional[str] = None,
    body: Optional[dict] = None,
    timeout: float = 8.0,
) -> tuple[dict, int, str, list[dict]]:
    errors: list[dict] = []
    for cand in candidates:
        try:
            code, raw = http_request_url(cand["base_url"], method, path, token=token, body=body, timeout=timeout)
            return cand, code, raw, errors
        except Exception as exc:
            errors.append({"tier": cand["tier"], "url": cand["base_url"], "error": type(exc).__name__})
    raise RuntimeError(f"All connection tiers failed: {json.dumps(errors)}")


def _lookup_peer_info(peer_name: Optional[str], peer_map: dict) -> dict:
    if not peer_name:
        return {}
    for k, v in peer_map.items():
        if k.lower() == peer_name.lower() and isinstance(v, dict):
            return v
    return {}


def main() -> None:
    default_config = Path(__file__).resolve().parent.parent / "remote.toml"
    parser = argparse.ArgumentParser(description="3-tier MCP client (IPv6 P2P -> LAN IPv4/mDNS -> optional Cloudflare)")
    parser.add_argument("action", choices=["discover", "resolve", "health", "init", "probe-auth"])
    parser.add_argument("--config", default=str(default_config), help="Path to local remote.toml")
    parser.add_argument("--lan-ip", default=os.environ.get("LAN_MCP_IP"), help="Physical LAN IPv4 for mDNS binding")
    parser.add_argument("--subnet-prefix", default=os.environ.get("LAN_MCP_SUBNET"), help="Optional subnet prefix filter")
    parser.add_argument("--peer", default=None, help="Target peer host name (e.g. LAPTOP-01)")
    parser.add_argument("--peer-ipv6", default=None, help="Explicit peer global unicast IPv6")
    parser.add_argument("--peer-ip", default=None, help="Explicit peer LAN IPv4")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--cf-url", default=os.environ.get("CF_MCP_URL"), help="Optional Cloudflare HTTPS MCP fallback URL")
    parser.add_argument("--peers-file", default=None, help="Optional local JSON peer map file")
    parser.add_argument("--timeout", type=float, default=3.5)
    args = parser.parse_args()

    config_path = Path(args.config)
    local_ipv6s = detect_global_ipv6s()
    try:
        lan_ip = detect_lan_ip(args.lan_ip, args.subnet_prefix)
    except RuntimeError:
        lan_ip = ""

    peers_file = Path(args.peers_file) if args.peers_file else config_path.parent / "peers.json"
    peer_map = load_peer_map(peers_file)
    mapped = _lookup_peer_info(args.peer, peer_map)

    discovered: list[dict] = []
    if lan_ip:
        try:
            discovered = discover_peers(lan_ip, timeout=args.timeout, target_peer=args.peer)
        except Exception:
            discovered = []

    if args.action == "discover":
        print(json.dumps({"local_ip": lan_ip, "local_global_ipv6": local_ipv6s, "peers": discovered}, indent=2))
        return

    matched = None
    if args.peer:
        for p in discovered:
            if p["host"].lower() == args.peer.lower():
                matched = p
                break
    elif discovered:
        matched = discovered[0]

    peer_ipv6 = args.peer_ipv6 or (matched.get("ipv6") if matched else None) or mapped.get("ipv6")
    peer_lan_ip = args.peer_ip or (matched.get("ip") if matched else None) or mapped.get("lan_ip")
    port = (matched.get("port") if matched else None) or mapped.get("port") or args.port
    cf_url = args.cf_url or mapped.get("cf_url")

    candidates = build_candidate_tiers(
        local_ipv6s=local_ipv6s,
        peer_ipv6=peer_ipv6,
        peer_lan_ip=peer_lan_ip,
        port=int(port),
        cf_url=cf_url,
    )

    if args.action == "resolve":
        print(json.dumps({
            "local_ip": lan_ip,
            "local_global_ipv6": local_ipv6s,
            "peer": args.peer or (matched["host"] if matched else None),
            "candidates": candidates,
        }, indent=2))
        return

    if not candidates:
        print(json.dumps({
            "error": "No reachable candidate tiers found",
            "local_ip": lan_ip,
            "local_global_ipv6": local_ipv6s,
            "seen": [p["host"] for p in discovered],
        }))
        sys.exit(2)

    token = load_auth_key(config_path)

    if args.action == "health":
        cand, code, raw, errs = execute_with_fallback(candidates, "GET", "/lan/health", token=token, timeout=args.timeout)
        try:
            body = json.loads(raw)
        except Exception:
            body = raw[:300]
        print(json.dumps({"tier": cand["tier"], "url": cand["base_url"], "status": code, "body": body, "fallback_errors": errs}, indent=2))
        return

    if args.action == "init":
        rpc = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "lan-mcp-client", "version": "2.0"},
            },
        }
        cand, code, raw, errs = execute_with_fallback(candidates, "POST", "/mcp", token=token, body=rpc, timeout=max(args.timeout, 8.0))
        print(json.dumps({"tier": cand["tier"], "url": cand["mcp_url"], "status": code, "body_preview": raw[:400], "fallback_errors": errs}, indent=2))
        return

    if args.action == "probe-auth":
        cand, c_no, _, errs = execute_with_fallback(candidates, "GET", "/lan/health", token=None, timeout=args.timeout)
        c_bad, _ = http_request_url(cand["base_url"], "GET", "/lan/health", token="invalid-wrong-token-00000000", timeout=args.timeout)
        c_ok, raw_ok = http_request_url(cand["base_url"], "GET", "/lan/health", token=token, timeout=args.timeout)
        body_host = None
        if c_ok == 200:
            try:
                body_host = json.loads(raw_ok).get("host")
            except Exception:
                pass
        print(json.dumps({
            "tier": cand["tier"],
            "url": cand["base_url"],
            "no_token_status": c_no,
            "wrong_token_status": c_bad,
            "valid_token_status": c_ok,
            "valid_body_host": body_host,
            "fallback_errors": errs,
        }, indent=2))


if __name__ == "__main__":
    main()
