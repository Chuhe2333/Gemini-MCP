import ctypes
import hashlib
import http.client
import json
import os
import pathlib
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
from urllib.parse import quote, urlparse
import windows_mcp.__main__ as wm

host = os.environ.get("WINDOWS_MCP_NAME") or os.environ.get("COMPUTERNAME") or socket.gethostname()
server_name = host

_RECURSIVE_BLOCKED_TOOLS = frozenset({"PeerListTools", "PeerCall"})
_CONTROL_EXEMPT_TOOLS = frozenset({
    "PeerListTools",
    "PeerCall",
    "PeerHealth",
    "Session",
    "WindowList",
    "FileTransfer",
})
_PEER_TEXT_LIMIT = 20_000
_TRANSFER_CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB streaming chunks
_BEARER_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+")
_SECRET_KV_RE = re.compile(
    r'(?i)(["\']?(?:auth_key|upstream_auth_key|access_token|refresh_token|api_key|token|secret|password)["\']?\s*[:=]\s*["\']?)([A-Za-z0-9._~+/=-]{8,})(["\']?)'
)
_PEER_PROXIES: dict[str, object] = {}
_PEER_LOCK = threading.Lock()
_PEER_INIT_DONE: set[str] = set()
_REQ_ID = 0


def _next_req_id() -> int:
    global _REQ_ID
    _REQ_ID += 1
    return _REQ_ID


def _resolve_icon_url():
    env_url = os.environ.get("MCP_ICON_URL", "").strip()
    if env_url:
        return env_url
    cred_path = pathlib.Path(__file__).resolve().parent / "oauth-credentials.json"
    if cred_path.exists():
        try:
            data = json.loads(cred_path.read_text(encoding="utf-8"))
            issuer = str(data.get("issuer", "")).rstrip("/")
            if issuer and "example.com" not in issuer:
                return f"{issuer}/icon.png"
        except Exception:
            pass
    return "https://mcp.example.com/icon.png"


def _patch_control_policy() -> None:
    """Exempt cross-host and diagnostic/transfer tools from desktop ownership lock."""
    try:
        from windows_mcp.tools import control_policy
    except Exception:
        return
    orig_requires_control = getattr(control_policy, "requires_control", None)
    if orig_requires_control is None or getattr(orig_requires_control, "_peer_patched", False):
        return

    def _patched_requires_control(policy: str, name: str, arguments: dict | None = None) -> bool:
        if name in _CONTROL_EXEMPT_TOOLS:
            return False
        return orig_requires_control(policy, name, arguments)

    _patched_requires_control._peer_patched = True  # type: ignore[attr-defined]
    control_policy.requires_control = _patched_requires_control
    if hasattr(control_policy, "CLASSIFIED_TOOLS"):
        control_policy.CLASSIFIED_TOOLS = control_policy.CLASSIFIED_TOOLS | _CONTROL_EXEMPT_TOOLS


def _get_config_path() -> pathlib.Path:
    env_cfg = os.environ.get("WINDOWS_MCP_CONFIG", "").strip()
    if env_cfg:
        return pathlib.Path(env_cfg)
    return pathlib.Path(__file__).resolve().parent / "remote.toml"


def _load_lan_module(module_name: str):
    base_dir = pathlib.Path(__file__).resolve().parent
    for candidate in (base_dir / "lan-bridge", base_dir):
        if (candidate / f"{module_name}.py").exists():
            if str(candidate) not in sys.path:
                sys.path.insert(0, str(candidate))
            break
    return __import__(module_name)


def _load_lan_mcp_stdio():
    return _load_lan_module("lan_mcp_stdio")


def _load_lan_mcp_client():
    return _load_lan_module("lan_mcp_client")


def _redact(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    if not text:
        return text
    out = _BEARER_RE.sub(r"\1[REDACTED]", text)
    out = _SECRET_KV_RE.sub(r"\1[REDACTED]\3", out)
    for secret in extra_secrets:
        if secret and len(secret) >= 8:
            out = out.replace(secret, "[REDACTED]")
    return out


def _truncate(text: str, limit: int = _PEER_TEXT_LIMIT) -> str:
    if len(text) <= limit:
        return text
    dropped = len(text) - limit
    return f"{text[:limit]}\n... [truncated {dropped} chars]"


def _summarize_image_block(block: dict) -> dict:
    mime = block.get("mimeType") or "application/octet-stream"
    raw_data = block.get("data")
    approx_bytes = int(len(raw_data) * 3 / 4) if isinstance(raw_data, str) else 0
    return {
        "type": "image",
        "mimeType": mime,
        "summary": f"[image omitted: mime={mime}, ~{approx_bytes} bytes]",
    }


def _summarize_result(result: dict, extra_secrets: tuple[str, ...] = ()) -> dict:
    out: dict = {"isError": bool(result.get("isError", False))}
    content = result.get("content")
    if isinstance(content, list):
        summarized = []
        for item in content:
            if not isinstance(item, dict):
                summarized.append(item)
                continue
            item_type = item.get("type")
            if item_type == "image" or ("data" in item and isinstance(item.get("data"), str) and len(item["data"]) > 512):
                summarized.append(_summarize_image_block(item))
            elif item_type == "text" and isinstance(item.get("text"), str):
                summarized.append({
                    "type": "text",
                    "text": _truncate(_redact(item["text"], extra_secrets)),
                })
            else:
                text_dump = json.dumps(item, ensure_ascii=False)
                summarized.append({"type": item_type or "unknown", "text": _truncate(_redact(text_dump, extra_secrets))})
        out["content"] = summarized
    elif content is not None:
        out["content"] = _truncate(_redact(json.dumps(content, ensure_ascii=False), extra_secrets))
    if "structuredContent" in result:
        out["structuredContent"] = _truncate(
            _redact(json.dumps(result["structuredContent"], ensure_ascii=False), extra_secrets)
        )
    return out


def _get_peer_proxy(peer: str):
    key = peer.strip().lower()
    if not key:
        raise ValueError("peer name is required")
    if key == host.lower():
        raise ValueError(f"Refusing self-call to local host '{host}'")

    lan_mcp_stdio = _load_lan_mcp_stdio()
    proxy = _PEER_PROXIES.get(key)
    if proxy is None:
        proxy = lan_mcp_stdio.McpStdioProxy(
            config_path=_get_config_path(),
            local_mode=False,
            local_url="http://127.0.0.1:8000/mcp",
            peer_name=peer.strip(),
            lan_ip=os.environ.get("LAN_MCP_IP") or None,
            cf_url=os.environ.get("CF_MCP_URL") or None,
            discovery_timeout=float(os.environ.get("PEER_DISCOVERY_TIMEOUT", "3.5")),
            request_timeout=float(os.environ.get("PEER_REQUEST_TIMEOUT", "120.0")),
        )
        _PEER_PROXIES[key] = proxy
    return key, proxy


def _peer_rpc(peer: str, method: str, params: dict | None = None) -> tuple[dict, str, str]:
    with _PEER_LOCK:
        key, proxy = _get_peer_proxy(peer)
        token = getattr(proxy, "token", "") or ""
        if key not in _PEER_INIT_DONE or not getattr(proxy, "session_id", None):
            init_msg = {
                "jsonrpc": "2.0",
                "id": _next_req_id(),
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": f"win-mcp-bridge-peer:{host}", "version": "1.0"},
                },
            }
            replies = proxy.forward(init_msg)
            if not replies:
                raise RuntimeError(f"No initialize response from peer '{peer}'")
            init_resp = json.loads(replies[-1])
            if "error" in init_resp:
                raise RuntimeError(_redact(str(init_resp["error"]), (token,)))
            proxy.forward({"jsonrpc": "2.0", "method": "notifications/initialized"})
            _PEER_INIT_DONE.add(key)

        req: dict = {"jsonrpc": "2.0", "id": _next_req_id(), "method": method}
        if params is not None:
            req["params"] = params
        replies = proxy.forward(req)
        if not replies:
            raise RuntimeError(f"No response for {method} from peer '{peer}'")
        resp = json.loads(replies[-1])
        tier = (getattr(proxy, "active_candidate", None) or {}).get("tier", "unknown")
        if "error" in resp:
            raise RuntimeError(_redact(str(resp["error"]), (token,)))
        return resp.get("result") or {}, tier, token


def PeerListTools(peer: str) -> str:
    """List MCP tools available on a configured peer host via 3-tier fallback."""
    try:
        result, tier, token = _peer_rpc(peer, "tools/list")
        tools = [
            {
                "name": t.get("name"),
                "description": _truncate(_redact(str(t.get("description") or ""), (token,)), 240),
            }
            for t in (result.get("tools") or [])
            if isinstance(t, dict)
        ]
        return json.dumps({"peer": peer, "tier": tier, "tools": tools}, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"peer": peer, "error": _truncate(_redact(str(exc)))}, ensure_ascii=False)


def PeerCall(peer: str, tool: str, args: dict | None = None) -> str:
    """Call an MCP tool on a configured peer host (blocks self-calls and recursion)."""
    tool_name = (tool or "").strip()
    if not tool_name:
        return json.dumps({"peer": peer, "error": "tool name is required"}, ensure_ascii=False)
    if tool_name in _RECURSIVE_BLOCKED_TOOLS:
        return json.dumps(
            {"peer": peer, "tool": tool_name, "error": f"Recursive call to '{tool_name}' is blocked"},
            ensure_ascii=False,
        )
    try:
        result, tier, token = _peer_rpc(
            peer,
            "tools/call",
            {"name": tool_name, "arguments": args or {}},
        )
        payload = {"peer": peer, "tool": tool_name, "tier": tier, **_summarize_result(result, (token,))}
        return _truncate(_redact(json.dumps(payload, ensure_ascii=False), (token,)))
    except Exception as exc:
        return json.dumps(
            {"peer": peer, "tool": tool_name, "error": _truncate(_redact(str(exc)))},
            ensure_ascii=False,
        )


def _open_http_connection(
    base_url: str,
    timeout: float,
    pinned_sha256: str | None,
    client_mod,
) -> tuple[http.client.HTTPConnection, str]:
    parsed = urlparse(base_url)
    target_host = parsed.hostname
    if not target_host:
        raise ValueError(f"Invalid URL: {base_url}")
    if parsed.scheme == "https":
        port = parsed.port or 443
        if pinned_sha256:
            conn: http.client.HTTPConnection = client_mod.PinnedHTTPSConnection(
                target_host, port, expected_sha256=pinned_sha256, timeout=timeout
            )
        else:
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            conn = http.client.HTTPSConnection(target_host, port, timeout=timeout, context=ctx)
    else:
        port = parsed.port or 80
        conn = http.client.HTTPConnection(target_host, port, timeout=timeout)
    return conn, (parsed.path or "").rstrip("/")


def _probe_tier(
    *,
    tier: str,
    base_url: str | None,
    health_path: str,
    resolved_ip: str | None,
    token: str,
    pinned_sha256: str | None,
    timeout: float,
    client_mod,
    require_auth: bool = True,
) -> dict:
    entry: dict = {
        "tier": tier,
        "status": "error",
        "latency_ms": None,
        "resolved_ip": resolved_ip,
        "tls_check": "none",
        "http_status": None,
    }
    if not base_url:
        entry["error"] = "not configured or unresolved"
        return entry

    parsed = urlparse(base_url)
    is_https = parsed.scheme == "https"
    t0 = time.perf_counter()
    conn = None
    try:
        conn, prefix = _open_http_connection(base_url, timeout, pinned_sha256 if is_https else None, client_mod)
        headers = {"Accept": "application/json"}
        if require_auth and token:
            headers["Authorization"] = f"Bearer {token}"
        path = f"{prefix}{health_path}" if prefix else health_path
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        resp.read(4096)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        entry["latency_ms"] = latency_ms
        entry["http_status"] = resp.status
        if is_https:
            tls_info = getattr(conn, "tls_info", {}) or {}
            entry["tls_check"] = "pinned_ok" if pinned_sha256 else "ca_ok"
            if tls_info.get("version"):
                entry["tls_version"] = tls_info["version"]
        if 200 <= resp.status < 300:
            entry["status"] = "ok"
        else:
            entry["error"] = f"HTTP {resp.status}"
    except ssl.SSLCertVerificationError as exc:
        entry["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        entry["tls_check"] = "mismatch" if pinned_sha256 else "error"
        entry["error"] = _redact(f"TLS verification failed: {exc}", (token,))
    except Exception as exc:
        entry["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        if is_https:
            entry["tls_check"] = "error"
        entry["error"] = _redact(f"{type(exc).__name__}: {exc}", (token,))
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return entry


def _probe_single_peer(peer_name: str, config_path: pathlib.Path, client_mod, timeout: float = 3.5) -> dict:
    token = client_mod.load_auth_key(config_path)
    pinned_sha256 = client_mod.load_pinned_fingerprint(config_path)
    peers_file = config_path.parent / "peers.json"
    peer_map = client_mod.load_peer_map(peers_file)
    mapped = client_mod._lookup_peer_info(peer_name, peer_map)
    port = int(mapped.get("port") or client_mod.DEFAULT_PORT)
    scheme = "https" if pinned_sha256 else "http"

    # Best-effort live mDNS discovery (short timeout)
    discovered_match = None
    try:
        local_lan_ip = client_mod.detect_lan_ip(os.environ.get("LAN_MCP_IP") or None)
        found = client_mod.discover_peers(local_lan_ip, timeout=min(timeout, 2.0), target_peer=peer_name)
        for item in found:
            if item.get("host", "").lower() == peer_name.lower():
                discovered_match = item
                break
    except Exception:
        discovered_match = None

    # Tier 1: live IPv6 DDNS resolution (no stale cache, skips Fake-IPv6)
    ipv6_host = mapped.get("ipv6_host") or mapped.get("ddns_host")
    resolved_ipv6 = None
    if ipv6_host:
        resolved_ipv6 = client_mod.resolve_global_ipv6_host(ipv6_host, timeout=min(timeout, 3.0))
    if not resolved_ipv6:
        candidate_v6 = mapped.get("ipv6")
        if candidate_v6 and client_mod.is_global_unicast_ipv6(candidate_v6):
            resolved_ipv6 = candidate_v6

    # Tier 2: IPv4 LAN / mDNS
    resolved_ipv4 = (discovered_match.get("ip") if discovered_match else None) or mapped.get("lan_ip")
    lan_port = int((discovered_match.get("port") if discovered_match else None) or port)

    # Tier 3: Cloudflare HTTPS /health
    raw_cf = os.environ.get("CF_MCP_URL") or mapped.get("cf_url")
    cf_base = None
    if raw_cf:
        u = str(raw_cf).rstrip("/")
        cf_base = u[:-4] if u.endswith("/mcp") else u

    tiers = [
        _probe_tier(
            tier="ipv6",
            base_url=f"{scheme}://[{resolved_ipv6}]:{port}" if resolved_ipv6 else None,
            health_path="/lan/health",
            resolved_ip=resolved_ipv6,
            token=token,
            pinned_sha256=pinned_sha256,
            timeout=timeout,
            client_mod=client_mod,
            require_auth=True,
        ),
        _probe_tier(
            tier="lan_ipv4",
            base_url=f"{scheme}://{resolved_ipv4}:{lan_port}" if resolved_ipv4 else None,
            health_path="/lan/health",
            resolved_ip=resolved_ipv4,
            token=token,
            pinned_sha256=pinned_sha256,
            timeout=timeout,
            client_mod=client_mod,
            require_auth=True,
        ),
        _probe_tier(
            tier="cloudflare",
            base_url=cf_base,
            health_path="/health",
            resolved_ip=urlparse(cf_base).hostname if cf_base else None,
            token=token,
            pinned_sha256=None,
            timeout=timeout,
            client_mod=client_mod,
            require_auth=False,
        ),
    ]
    winning_tier = next((t["tier"] for t in tiers if t["status"] == "ok"), None)
    return {
        "peer": peer_name,
        "winning_tier": winning_tier,
        "healthy": winning_tier is not None,
        "tiers": tiers,
    }


def PeerHealth(peer: str | None = None) -> str:
    """Probe all 3 tiers (IPv6 DDNS :8001, IPv4 LAN/mDNS :8001, Cloudflare HTTPS /health) live."""
    try:
        client_mod = _load_lan_mcp_client()
        config_path = _get_config_path()
        timeout = float(os.environ.get("PEER_DISCOVERY_TIMEOUT", "3.5"))
        if peer and peer.strip():
            result = _probe_single_peer(peer.strip(), config_path, client_mod, timeout=timeout)
            return _redact(json.dumps(result, ensure_ascii=False))
        peer_map = client_mod.load_peer_map(config_path.parent / "peers.json")
        names = [k for k in peer_map.keys() if k.lower() != host.lower()]
        if not names:
            return json.dumps({"host": host, "peers": [], "note": "No peers configured in peers.json"}, ensure_ascii=False)
        results = [_probe_single_peer(n, config_path, client_mod, timeout=timeout) for n in names]
        return _redact(json.dumps({"host": host, "peers": results}, ensure_ascii=False))
    except Exception as exc:
        return json.dumps({"error": _truncate(_redact(str(exc)))}, ensure_ascii=False)


def _parse_query_session(output: str) -> list[dict]:
    sessions: list[dict] = []
    lines = [ln.rstrip() for ln in output.splitlines() if ln.strip()]
    for line in lines[1:]:
        is_current = line.lstrip().startswith(">")
        clean = line.lstrip("> ").strip()
        if not clean or set(clean) <= {"-"}:
            continue
        parts = clean.split()
        if len(parts) < 3:
            continue
        # Handle optional blank username when a session is in Listen state
        idx_id = None
        for i, tok in enumerate(parts):
            if tok.isdigit():
                idx_id = i
                break
        if idx_id is None:
            continue
        session_name = parts[0] if idx_id >= 1 else ""
        username = parts[1] if idx_id >= 2 else ""
        sid = int(parts[idx_id])
        state = parts[idx_id + 1] if idx_id + 1 < len(parts) else ""
        rest = " ".join(parts[idx_id + 2:]) if idx_id + 2 < len(parts) else ""
        sessions.append({
            "current": is_current,
            "session_name": session_name,
            "username": username,
            "id": sid,
            "state": state,
            "type_device": rest,
        })
    return sessions


def Session(action: str = "status", session_id: int | None = None) -> str:
    """Inspect Windows session status (read-only; never disconnects an active session)."""
    act = (action or "status").strip().lower()
    if act != "status":
        return json.dumps(
            {
                "ok": False,
                "action": act,
                "session_id": session_id,
                "error": "Only read-only action 'status' is supported to prevent disconnecting active sessions.",
            },
            ensure_ascii=False,
        )
    if sys.platform != "win32":
        return json.dumps(
            {"ok": True, "platform": sys.platform, "supported": False, "host": host},
            ensure_ascii=False,
        )
    try:
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        user32 = ctypes.windll.user32

        current_sid = wintypes.DWORD(0)
        sid_ok = bool(kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(current_sid)))

        raw_out = ""
        query_error = None
        try:
            proc = subprocess.run(
                ["query", "session"],
                capture_output=True,
                timeout=5,
                check=False,
            )
            data = proc.stdout or b""
            for enc in ("utf-8", "mbcs", "gbk", "cp936", "latin-1"):
                try:
                    raw_out = data.decode(enc)
                    break
                except Exception:
                    continue
        except Exception as exc:
            query_error = f"{type(exc).__name__}: {exc}"

        sessions = _parse_query_session(raw_out)
        if session_id is not None:
            sessions = [s for s in sessions if s["id"] == session_id]

        class RECT(ctypes.Structure):
            _fields_ = [
                ("left", ctypes.c_long),
                ("top", ctypes.c_long),
                ("right", ctypes.c_long),
                ("bottom", ctypes.c_long),
            ]

        class POINT(ctypes.Structure):
            _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

        monitors: list[dict] = []
        MONITORENUMPROC = ctypes.WINFUNCTYPE(
            ctypes.c_int, wintypes.HMONITOR, wintypes.HDC, ctypes.POINTER(RECT), wintypes.LPARAM
        )

        def _mon_cb(hmon, hdc, lprect, lparam):
            r = lprect.contents
            monitors.append({
                "left": int(r.left),
                "top": int(r.top),
                "right": int(r.right),
                "bottom": int(r.bottom),
                "width": int(r.right - r.left),
                "height": int(r.bottom - r.top),
            })
            return 1

        user32.EnumDisplayMonitors(0, 0, MONITORENUMPROC(_mon_cb), 0)

        pt = POINT()
        fresh_user32 = ctypes.WinDLL("user32", use_last_error=True)
        fresh_user32.GetCursorPos.argtypes = [ctypes.POINTER(POINT)]
        fresh_user32.GetCursorPos.restype = wintypes.BOOL
        cursor_ok = bool(fresh_user32.GetCursorPos(ctypes.byref(pt)))

        return json.dumps(
            {
                "ok": True,
                "host": host,
                "process_session_id": int(current_sid.value) if sid_ok else None,
                "sessions": sessions,
                "monitor_count": len(monitors),
                "monitors": monitors,
                "get_cursor_pos_ok": cursor_ok,
                "cursor_pos": [int(pt.x), int(pt.y)] if cursor_ok else None,
                "query_error": query_error,
            },
            ensure_ascii=False,
        )
    except Exception as exc:
        return json.dumps({"ok": False, "error": _truncate(_redact(str(exc)))}, ensure_ascii=False)


def WindowList(include_minimized: bool = True, filter_text: str = "") -> str:
    """Lightweight Win32 enumeration of top-level visible windows (zero screenshots)."""
    if sys.platform != "win32":
        return json.dumps(
            {"ok": True, "platform": sys.platform, "supported": False, "count": 0, "windows": []},
            ensure_ascii=False,
        )
    try:
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        needle = (filter_text or "").strip().lower()

        class RECT(ctypes.Structure):
            _fields_ = [
                ("left", ctypes.c_long),
                ("top", ctypes.c_long),
                ("right", ctypes.c_long),
                ("bottom", ctypes.c_long),
            ]

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        pid_name_cache: dict[int, str] = {}

        def _get_proc_name(pid: int) -> str:
            if pid in pid_name_cache:
                return pid_name_cache[pid]
            name = ""
            hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if hproc:
                try:
                    buf_len = wintypes.DWORD(512)
                    buf = ctypes.create_unicode_buffer(512)
                    if kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(buf_len)):
                        name = os.path.basename(buf.value)
                finally:
                    kernel32.CloseHandle(hproc)
            pid_name_cache[pid] = name
            return name

        windows: list[dict] = []
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)

        def _enum_cb(hwnd, lparam):
            if not user32.IsWindowVisible(hwnd):
                return True
            minimized = bool(user32.IsIconic(hwnd))
            if minimized and not include_minimized:
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            if length <= 0:
                return True
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            title = buf.value.strip()
            if not title:
                return True
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            proc_name = _get_proc_name(int(pid.value))
            if needle and (needle not in title.lower() and needle not in proc_name.lower()):
                return True
            rect = RECT()
            user32.GetWindowRect(hwnd, ctypes.byref(rect))
            windows.append({
                "hwnd": int(hwnd),
                "title": title,
                "pid": int(pid.value),
                "process_name": proc_name,
                "minimized": minimized,
                "bounds": {
                    "left": int(rect.left),
                    "top": int(rect.top),
                    "right": int(rect.right),
                    "bottom": int(rect.bottom),
                    "width": int(rect.right - rect.left),
                    "height": int(rect.bottom - rect.top),
                },
            })
            return True

        user32.EnumWindows(WNDENUMPROC(_enum_cb), 0)
        return json.dumps({"ok": True, "count": len(windows), "windows": windows}, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"ok": False, "error": _truncate(_redact(str(exc)))}, ensure_ascii=False)


def _compute_file_sha256(path: pathlib.Path, chunk_size: int = _TRANSFER_CHUNK_SIZE) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while True:
            chunk = fp.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def FileTransfer(peer: str, source_path: str, dest_path: str, overwrite: bool = False) -> str:
    """Disk-to-disk chunked streaming file transfer over pinned-TLS :8001 LAN bridge with .part resume and SHA-256."""
    peer_name = (peer or "").strip()
    if not peer_name:
        return json.dumps({"ok": False, "error": "peer name is required"}, ensure_ascii=False)
    if peer_name.lower() == host.lower():
        return json.dumps({"ok": False, "error": f"Refusing self-transfer to local host '{host}'"}, ensure_ascii=False)

    src = pathlib.Path(source_path)
    if not src.is_file():
        return json.dumps({"ok": False, "error": f"Source file not found: {source_path}"}, ensure_ascii=False)

    token = ""
    try:
        lan_mcp_stdio = _load_lan_mcp_stdio()
        client_mod = _load_lan_mcp_client()
        config_path = _get_config_path()
        proxy = lan_mcp_stdio.McpStdioProxy(
            config_path=config_path,
            local_mode=False,
            local_url="http://127.0.0.1:8000/mcp",
            peer_name=peer_name,
            lan_ip=os.environ.get("LAN_MCP_IP") or None,
            cf_url=None,
            discovery_timeout=float(os.environ.get("PEER_DISCOVERY_TIMEOUT", "3.5")),
            request_timeout=float(os.environ.get("PEER_REQUEST_TIMEOUT", "120.0")),
        )
        token = getattr(proxy, "token", "") or ""
        direct_candidates = [c for c in proxy._resolve_candidates() if c.get("tier") in ("ipv6", "lan_ipv4")]
        if not direct_candidates:
            return json.dumps(
                {"ok": False, "peer": peer_name, "error": "No direct :8001 LAN/IPv6 candidates available"},
                ensure_ascii=False,
            )

        file_size = src.stat().st_size
        source_sha256 = _compute_file_sha256(src)

        # Pick first reachable direct bridge candidate via /transfer/stat
        chosen = None
        stat_data = None
        stat_errors: list[str] = []
        for cand in direct_candidates:
            conn = None
            try:
                conn, prefix = _open_http_connection(
                    cand["base_url"], 10.0, cand.get("pinned_sha256"), client_mod
                )
                body = json.dumps({"path": dest_path}).encode("utf-8")
                headers = {
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "Content-Length": str(len(body)),
                }
                conn.request("POST", f"{prefix}/transfer/stat", body=body, headers=headers)
                resp = conn.getresponse()
                raw = resp.read().decode("utf-8", errors="replace")
                if resp.status == 200:
                    chosen = cand
                    stat_data = json.loads(raw)
                    break
                stat_errors.append(f"{cand['tier']}:HTTP {resp.status}")
            except Exception as exc:
                stat_errors.append(f"{cand['tier']}:{type(exc).__name__}")
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

        if chosen is None or stat_data is None:
            return json.dumps(
                {"ok": False, "peer": peer_name, "error": f"Bridge unreachable ({', '.join(stat_errors)})"},
                ensure_ascii=False,
            )

        if stat_data.get("exists") and not overwrite:
            return json.dumps(
                {
                    "ok": False,
                    "peer": peer_name,
                    "tier": chosen["tier"],
                    "error": "Destination file already exists and overwrite=False",
                },
                ensure_ascii=False,
            )

        resume_offset = 0
        if not overwrite and stat_data.get("part_exists"):
            ps = int(stat_data.get("part_size") or 0)
            if 0 < ps <= file_size:
                resume_offset = ps

        encoded_dest = quote(dest_path, safe="")
        t0 = time.perf_counter()
        sent_bytes = 0
        offset = resume_offset
        last_resp: dict = {}

        with src.open("rb") as fp:
            if offset > 0:
                fp.seek(offset)
            if offset >= file_size:
                # Zero-byte file or already-complete .part: finalize only
                chunks = [(b"", True)]
            else:
                chunks = None

            def _send_chunk(chunk_bytes: bytes, cur_offset: int, is_final: bool) -> dict:
                conn = None
                try:
                    conn, prefix = _open_http_connection(
                        chosen["base_url"], 120.0, chosen.get("pinned_sha256"), client_mod
                    )
                    headers = {
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/octet-stream",
                        "Content-Length": str(len(chunk_bytes)),
                        "X-Transfer-Path": encoded_dest,
                        "X-Transfer-Offset": str(cur_offset),
                        "X-Transfer-Overwrite": "1" if overwrite else "0",
                        "X-Transfer-Final": "1" if is_final else "0",
                    }
                    if is_final:
                        headers["X-Transfer-Sha256"] = source_sha256
                    conn.request("POST", f"{prefix}/transfer/upload", body=chunk_bytes, headers=headers)
                    resp = conn.getresponse()
                    raw = resp.read().decode("utf-8", errors="replace")
                    data = json.loads(raw) if raw.strip() else {}
                    if resp.status != 200 or not data.get("ok"):
                        raise RuntimeError(data.get("error") or f"HTTP {resp.status}")
                    return data
                finally:
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass

            if chunks is not None:
                last_resp = _send_chunk(b"", offset, True)
            else:
                while offset < file_size:
                    data = fp.read(_TRANSFER_CHUNK_SIZE)
                    if not data:
                        break
                    is_final = (offset + len(data)) >= file_size
                    last_resp = _send_chunk(data, offset, is_final)
                    offset += len(data)
                    sent_bytes += len(data)

        elapsed = max(time.perf_counter() - t0, 0.001)
        speed_mb_s = round((sent_bytes / (1024 * 1024)) / elapsed, 2)
        dest_sha256 = last_resp.get("sha256")
        sha_match = bool(last_resp.get("sha256_match")) and (dest_sha256 == source_sha256)
        return json.dumps(
            {
                "ok": sha_match,
                "peer": peer_name,
                "tier": chosen["tier"],
                "source_path": str(src),
                "dest_path": dest_path,
                "total_bytes": file_size,
                "bytes_transferred": sent_bytes,
                "resumed_offset": resume_offset,
                "elapsed_s": round(elapsed, 3),
                "speed_mb_s": speed_mb_s,
                "source_sha256": source_sha256,
                "dest_sha256": dest_sha256,
                "sha256_match": sha_match,
            },
            ensure_ascii=False,
        )
    except Exception as exc:
        return json.dumps(
            {"ok": False, "peer": peer_name, "error": _truncate(_redact(str(exc), (token,)))},
            ensure_ascii=False,
        )


_patch_control_policy()

_icon_url = _resolve_icon_url()
try:
    from mcp.types import Icon
    _icons = [Icon(src=_icon_url, mimeType="image/png")]
except Exception:
    _icons = [{"src": _icon_url, "mimeType": "image/png"}]

_orig_init = wm.FastMCP.__init__


def _patched_init(self, name=None, instructions=None, *args, **kwargs):
    if name == "windows-mcp":
        name = server_name
    if isinstance(instructions, str) and not instructions.startswith("[Computer:"):
        instructions = f"[Computer: {host}]\n" + instructions
    kwargs.setdefault("icons", _icons)
    ret = _orig_init(self, name=name, instructions=instructions, *args, **kwargs)
    if hasattr(self, "tool") and not getattr(self, "_peer_tools_registered", False):
        self.tool()(PeerListTools)
        self.tool()(PeerCall)
        self.tool()(PeerHealth)
        self.tool()(Session)
        self.tool()(WindowList)
        self.tool()(FileTransfer)
        self._peer_tools_registered = True
    return ret


wm.FastMCP.__init__ = _patched_init

if __name__ == "__main__":
    wm.main()
