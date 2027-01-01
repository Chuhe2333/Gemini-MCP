"""3-tier MCP client: IPv6 P2P (HTTPS+Pin) -> LAN IPv4 / mDNS (HTTPS+Pin) -> Cloudflare HTTPS fallback.

Priority order:
  1. Direct IPv6 P2P: https://[<peer-global-ipv6>]:8001/mcp
     Used when BOTH local host and target peer have a global unicast IPv6 (2000::/3).
  2. LAN IPv4 / mDNS: _mcp._tcp.local. -> https://<lan-ipv4>:8001/mcp
     Used over RFC 1918 private LAN when IPv6 P2P is unavailable or unreachable.
  3. Cloudflare fallback: peer's HTTPS MCP URL from --cf-url / env CF_MCP_URL / local peer map.

TLS pinning:
  - For ipv6 and lan_ipv4 tiers, defaults to HTTPS with TLS 1.2+ and strict constant-time
    SHA-256 fingerprint verification of the peer's DER certificate immediately after handshake
    (before sending any HTTP request or Authorization header).
  - check_hostname is disabled ONLY for pinned self-signed bridge connections where explicit
    SHA-256 fingerprint verification is enforced.
  - Cloudflare fallback always uses standard system CA + hostname verification.

Never prints or logs secret tokens.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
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


def normalize_fingerprint(raw: str) -> str:
    clean = raw.strip().replace(":", "").replace(" ", "").upper()
    if len(clean) != 64 or any(ch not in "0123456789ABCDEF" for ch in clean):
        raise ValueError(f"Invalid SHA-256 certificate fingerprint (expected 64 hex chars): {raw!r}")
    return clean


def load_pinned_fingerprint(
    config_path: Path,
    *,
    explicit_pin: Optional[str] = None,
    pin_file: Optional[Path] = None,
    cert_file: Optional[Path] = None,
    no_tls: bool = False,
) -> Optional[str]:
    if no_tls:
        return None
    if explicit_pin:
        return normalize_fingerprint(explicit_pin)
    env_pin = os.environ.get("LAN_MCP_TLS_PIN")
    if env_pin:
        return normalize_fingerprint(env_pin)
    if pin_file:
        return normalize_fingerprint(pin_file.read_text(encoding="ascii"))
    if cert_file:
        der = ssl.PEM_cert_to_DER_cert(cert_file.read_text(encoding="ascii"))
        return hashlib.sha256(der).hexdigest().upper()
    for base in (Path(__file__).resolve().parent, config_path.resolve().parent):
        pf = base / "tls" / "pinned_sha256.txt"
        if pf.is_file():
            return normalize_fingerprint(pf.read_text(encoding="ascii"))
        cf = base / "tls" / "bridge.crt"
        if cf.is_file():
            der = ssl.PEM_cert_to_DER_cert(cf.read_text(encoding="ascii"))
            return hashlib.sha256(der).hexdigest().upper()
    return None


def build_pinned_ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # Disabled ONLY because PinnedHTTPSConnection enforces constant-time DER SHA-256
    # certificate pinning immediately after the TLS handshake, before any HTTP traffic.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int,
        *,
        expected_sha256: str,
        timeout: float = 10.0,
    ) -> None:
        super().__init__(host, port, timeout=timeout, context=build_pinned_ssl_context())
        self.expected_sha256 = normalize_fingerprint(expected_sha256)
        self.tls_info: dict[str, Optional[str]] = {}

    def connect(self) -> None:
        super().connect()
        assert isinstance(self.sock, ssl.SSLSocket)
        der = self.sock.getpeercert(binary_form=True)
        if not der:
            self.close()
            raise ssl.SSLCertVerificationError("Peer did not present a TLS certificate")
        actual_fp = hashlib.sha256(der).hexdigest().upper()
        if not hmac.compare_digest(actual_fp.encode("ascii"), self.expected_sha256.encode("ascii")):
            self.close()
            raise ssl.SSLCertVerificationError(
                f"Certificate SHA-256 fingerprint mismatch: got {actual_fp}, expected {self.expected_sha256}"
            )
        cipher = self.sock.cipher()
        self.tls_info = {
            "version": self.sock.version(),
            "cipher": cipher[0] if cipher else None,
            "cert_sha256": actual_fp,
        }


def is_global_unicast_ipv6(ip_str: Optional[str]) -> bool:
    if not ip_str:
        return False
    clean = ip_str.split("%", 1)[0].strip().strip("[]")
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    return addr.version == 6 and addr in GLOBAL_IPV6_NET and not addr.is_private


def detect_lan_ip(preferred: Optional[str] = None, subnet_prefix: str = "192.168.") -> str:
    if preferred:
        return preferred
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip.startswith(subnet_prefix):
            return ip
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip.startswith(subnet_prefix):
                return ip
    except OSError:
        pass
    raise RuntimeError(f"No LAN IP found matching {subnet_prefix}*")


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


def _dns_query_aaaa_udp(hostname: str, dns_server: str, timeout: float = 2.0) -> list[str]:
    """Minimal zero-dependency DNS AAAA query (bypasses Fake-IP TUN DNS)."""
    import random, struct
    txid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in hostname.strip(".").split(".") if p) + b"\x00"
    packet = header + qname + struct.pack("!HH", 28, 1)  # QTYPE=AAAA (28), QCLASS=IN (1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (dns_server, 53))
        data, _ = sock.recvfrom(4096)
    finally:
        sock.close()
    if len(data) < 12 or struct.unpack("!H", data[:2])[0] != txid:
        return []
    qdcount, ancount = struct.unpack("!HH", data[4:8])
    off = 12

    def skip_name(pos: int) -> int:
        while pos < len(data):
            ln = data[pos]
            if ln == 0:
                return pos + 1
            if (ln & 0xC0) == 0xC0:
                return pos + 2
            pos += 1 + ln
        return pos

    for _ in range(qdcount):
        off = skip_name(off) + 4
    results: list[str] = []
    for _ in range(ancount):
        off = skip_name(off)
        if off + 10 > len(data):
            break
        rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype == 28 and rclass == 1 and rdlen == 16:
            ip_str = socket.inet_ntop(socket.AF_INET6, rdata)
            if is_global_unicast_ipv6(ip_str):
                results.append(ip_str)
    return results


def _dns_query_aaaa_doh(hostname: str, url: str, timeout: float = 3.0) -> list[str]:
    """Minimal zero-dependency DoH AAAA query (bypasses Fake-IP TUN UDP-53 hijacking)."""
    import urllib.parse, urllib.request
    full = f"{url}?name={urllib.parse.quote(hostname)}&type=AAAA"
    req = urllib.request.Request(full, headers={"Accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    results: list[str] = []
    for ans in payload.get("Answer") or []:
        if ans.get("type") == 28:
            ip_str = str(ans.get("data", "")).strip()
            if is_global_unicast_ipv6(ip_str):
                results.append(ip_str)
    return results


def resolve_global_ipv6_host(hostname: Optional[str], timeout: float = 2.5) -> Optional[str]:
    """Resolve a DDNS hostname to a real global unicast IPv6 (skipping Fake-IP)."""
    if not hostname:
        return None
    clean = hostname.strip().strip("[]")
    if not clean:
        return None
    try:
        infos = socket.getaddrinfo(clean, None, socket.AF_INET6, socket.SOCK_STREAM)
        for info in infos:
            ip = info[4][0].split("%")[0]
            if is_global_unicast_ipv6(ip):
                return ip
    except Exception:
        pass
    for doh_url in ("https://223.5.5.5/resolve", "https://cloudflare-dns.com/dns-query"):
        try:
            ips = _dns_query_aaaa_doh(clean, doh_url, timeout=max(timeout, 3.0))
            if ips:
                return ips[0]
        except Exception:
            continue
    for ns in ("223.5.5.5", "119.29.29.29"):
        try:
            ips = _dns_query_aaaa_udp(clean, ns, timeout=timeout)
            if ips:
                return ips[0]
        except Exception:
            continue
    return None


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
        scheme = "https" if props.get("tls") == "1" else "http"
        entry = {
            "service": name,
            "host": host,
            "ip": ip,
            "ipv6": ipv6,
            "port": info.port,
            "server": info.server,
            "tls": props.get("tls") == "1",
            "cert_sha256": props.get("cert_sha256"),
            "mcp_url": f"{scheme}://{ip}:{info.port}{mcp_path}",
            "ipv6_mcp_url": f"{scheme}://[{ipv6}]:{info.port}{mcp_path}" if ipv6 else None,
            "health_url": f"{scheme}://{ip}:{info.port}{health_path}",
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
    pinned_sha256: Optional[str] = None,
) -> list[dict]:
    """Return ordered connection candidates: ipv6 -> lan_ipv4 -> cloudflare."""
    candidates: list[dict] = []
    direct_scheme = "https" if pinned_sha256 else "http"

    has_local_g6 = any(is_global_unicast_ipv6(x) for x in local_ipv6s)
    clean_peer_g6 = peer_ipv6.strip().strip("[]") if peer_ipv6 else None
    if has_local_g6 and clean_peer_g6 and is_global_unicast_ipv6(clean_peer_g6):
        candidates.append({
            "tier": "ipv6",
            "base_url": f"{direct_scheme}://[{clean_peer_g6}]:{port}",
            "mcp_url": f"{direct_scheme}://[{clean_peer_g6}]:{port}/mcp",
            "pinned_sha256": pinned_sha256,
        })

    if peer_lan_ip:
        candidates.append({
            "tier": "lan_ipv4",
            "base_url": f"{direct_scheme}://{peer_lan_ip}:{port}",
            "mcp_url": f"{direct_scheme}://{peer_lan_ip}:{port}/mcp",
            "pinned_sha256": pinned_sha256,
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
            "pinned_sha256": None,
        })

    return candidates


def http_request_url(
    base_url: str,
    method: str,
    path: str,
    token: Optional[str] = None,
    body: Optional[dict] = None,
    timeout: float = 10.0,
    pinned_sha256: Optional[str] = None,
) -> tuple[int, str, dict]:
    parsed = urlparse(base_url)
    host = parsed.hostname
    if not host:
        raise ValueError(f"Invalid URL: {base_url}")
    if parsed.scheme == "https":
        port = parsed.port or 443
        if pinned_sha256:
            conn: http.client.HTTPConnection = PinnedHTTPSConnection(
                host, port, expected_sha256=pinned_sha256, timeout=timeout
            )
        else:
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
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
        tls_info = getattr(conn, "tls_info", {})
        return resp.status, raw, tls_info
    finally:
        conn.close()


def execute_with_fallback(
    candidates: list[dict],
    method: str,
    path: str,
    token: Optional[str] = None,
    body: Optional[dict] = None,
    timeout: float = 8.0,
) -> tuple[dict, int, str, dict, list[dict]]:
    errors: list[dict] = []
    for cand in candidates:
        try:
            code, raw, tls_info = http_request_url(
                cand["base_url"],
                method,
                path,
                token=token,
                body=body,
                timeout=timeout,
                pinned_sha256=cand.get("pinned_sha256"),
            )
            return cand, code, raw, tls_info, errors
        except Exception as exc:
            errors.append({
                "tier": cand["tier"],
                "url": cand["base_url"],
                "error": f"{type(exc).__name__}: {exc}",
            })
    raise RuntimeError(f"All connection tiers failed: {json.dumps(errors)}")


def _lookup_peer_info(peer_name: Optional[str], peer_map: dict) -> dict:
    if not peer_name:
        return {}
    for k, v in peer_map.items():
        if k.lower() == peer_name.lower() and isinstance(v, dict):
            return v
    return {}


def main() -> None:
    parser = argparse.ArgumentParser(description="3-tier MCP client (IPv6 P2P -> LAN IPv4/mDNS -> Cloudflare)")
    parser.add_argument("action", choices=["discover", "resolve", "health", "init", "probe-auth"])
    parser.add_argument("--config", required=True, help="Path to local remote.toml")
    parser.add_argument("--lan-ip", default=None, help="Physical LAN IPv4 for mDNS binding")
    parser.add_argument("--peer", default=None, help="Target peer host name (e.g. HOST-B or HOST-A)")
    parser.add_argument("--peer-ipv6", default=None, help="Explicit peer global unicast IPv6")
    parser.add_argument("--peer-ip", default=None, help="Explicit peer LAN IPv4")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--cf-url", default=os.environ.get("CF_MCP_URL"), help="Cloudflare HTTPS MCP fallback URL")
    parser.add_argument("--peers-file", default=None, help="Optional JSON peer map file")
    parser.add_argument("--tls-pin", default=None, help="Expected peer certificate SHA-256 hex fingerprint")
    parser.add_argument("--tls-pin-file", default=None, help="Path to pinned_sha256.txt")
    parser.add_argument("--tls-cert", default=None, help="Path to peer PEM cert for SHA-256 pinning")
    parser.add_argument("--no-tls", action="store_true", help="Disable HTTPS for direct bridge tiers")
    parser.add_argument("--timeout", type=float, default=3.5)
    args = parser.parse_args()

    config_path = Path(args.config)
    local_ipv6s = detect_global_ipv6s()
    try:
        lan_ip = detect_lan_ip(args.lan_ip)
    except RuntimeError:
        lan_ip = ""

    pinned_sha256 = load_pinned_fingerprint(
        config_path,
        explicit_pin=args.tls_pin,
        pin_file=Path(args.tls_pin_file) if args.tls_pin_file else None,
        cert_file=Path(args.tls_cert) if args.tls_cert else None,
        no_tls=args.no_tls,
    )

    peers_file = Path(args.peers_file) if args.peers_file else config_path.parent / "peers.json"
    peer_map = load_peer_map(peers_file)
    mapped = _lookup_peer_info(args.peer, peer_map)

    discovered: list[dict] = []
    if lan_ip and args.action in ("discover", "resolve", "health", "init", "probe-auth"):
        try:
            discovered = discover_peers(lan_ip, timeout=args.timeout, target_peer=args.peer)
        except Exception:
            discovered = []

    if args.action == "discover":
        print(json.dumps({"local_ip": lan_ip, "local_global_ipv6": local_ipv6s,
            "peer_ipv6_host": peer_ipv6_host, "peers": discovered}, indent=2))
        return

    matched = None
    if args.peer:
        for p in discovered:
            if p["host"].lower() == args.peer.lower():
                matched = p
                break
    elif discovered:
        matched = discovered[0]

    peer_ipv6_host = mapped.get("ipv6_host") or mapped.get("ddns_host")
    peer_ipv6 = args.peer_ipv6 or (matched.get("ipv6") if matched else None) or mapped.get("ipv6")
    if not peer_ipv6 and peer_ipv6_host:
        peer_ipv6 = resolve_global_ipv6_host(peer_ipv6_host, timeout=min(args.timeout, 2.5))
    peer_lan_ip = args.peer_ip or (matched.get("ip") if matched else None) or mapped.get("lan_ip")
    port = (matched.get("port") if matched else None) or mapped.get("port") or args.port
    cf_url = args.cf_url or mapped.get("cf_url")

    candidates = build_candidate_tiers(
        local_ipv6s=local_ipv6s,
        peer_ipv6=peer_ipv6,
        peer_lan_ip=peer_lan_ip,
        port=int(port),
        cf_url=cf_url,
        pinned_sha256=pinned_sha256,
    )

    if args.action == "resolve":
        print(json.dumps({
            "local_ip": lan_ip,
            "local_global_ipv6": local_ipv6s,
            "peer": args.peer or (matched["host"] if matched else None),
            "pinned_sha256": pinned_sha256,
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
        cand, code, raw, tls_info, errs = execute_with_fallback(
            candidates, "GET", "/lan/health", token=token, timeout=args.timeout
        )
        try:
            body = json.loads(raw)
        except Exception:
            body = raw[:300]
        print(json.dumps({
            "tier": cand["tier"],
            "url": cand["base_url"],
            "status": code,
            "tls": tls_info,
            "body": body,
            "fallback_errors": errs,
        }, indent=2))
        return

    if args.action == "init":
        rpc = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "lan-mcp-client", "version": "2.1"},
            },
        }
        cand, code, raw, tls_info, errs = execute_with_fallback(
            candidates, "POST", "/mcp", token=token, body=rpc, timeout=max(args.timeout, 8.0)
        )
        print(json.dumps({
            "tier": cand["tier"],
            "url": cand["mcp_url"],
            "status": code,
            "tls": tls_info,
            "body_preview": raw[:400],
            "fallback_errors": errs,
        }, indent=2))
        return

    if args.action == "probe-auth":
        cand, c_no, _, tls_info, errs = execute_with_fallback(
            candidates, "GET", "/lan/health", token=None, timeout=args.timeout
        )
        c_bad, _, _ = http_request_url(
            cand["base_url"],
            "GET",
            "/lan/health",
            token="invalid-wrong-token-00000000",
            timeout=args.timeout,
            pinned_sha256=cand.get("pinned_sha256"),
        )
        c_ok, raw_ok, _ = http_request_url(
            cand["base_url"],
            "GET",
            "/lan/health",
            token=token,
            timeout=args.timeout,
            pinned_sha256=cand.get("pinned_sha256"),
        )
        body_host = None
        if c_ok == 200:
            try:
                body_host = json.loads(raw_ok).get("host")
            except Exception:
                pass
        print(json.dumps({
            "tier": cand["tier"],
            "url": cand["base_url"],
            "tls": tls_info,
            "no_token_status": c_no,
            "wrong_token_status": c_bad,
            "valid_token_status": c_ok,
            "valid_body_host": body_host,
            "fallback_errors": errs,
        }, indent=2))


if __name__ == "__main__":
    main()
