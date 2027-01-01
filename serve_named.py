import json
import os
import pathlib
import re
import socket
import sys
import threading
import windows_mcp.__main__ as wm

host = os.environ.get("WINDOWS_MCP_NAME") or os.environ.get("COMPUTERNAME") or socket.gethostname()
server_name = host

_PEER_TOOLS = frozenset({"PeerListTools", "PeerCall"})
_PEER_TEXT_LIMIT = 20_000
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
    """Exempt cross-host Peer RPC tools from desktop ownership lock."""
    try:
        from windows_mcp.tools import control_policy
    except Exception:
        return
    orig_requires_control = getattr(control_policy, "requires_control", None)
    if orig_requires_control is None or getattr(orig_requires_control, "_peer_patched", False):
        return

    def _patched_requires_control(policy: str, name: str, arguments: dict | None = None) -> bool:
        if name in _PEER_TOOLS:
            return False
        return orig_requires_control(policy, name, arguments)

    _patched_requires_control._peer_patched = True  # type: ignore[attr-defined]
    control_policy.requires_control = _patched_requires_control
    if hasattr(control_policy, "CLASSIFIED_TOOLS"):
        control_policy.CLASSIFIED_TOOLS = control_policy.CLASSIFIED_TOOLS | _PEER_TOOLS


def _get_config_path() -> pathlib.Path:
    env_cfg = os.environ.get("WINDOWS_MCP_CONFIG", "").strip()
    if env_cfg:
        return pathlib.Path(env_cfg)
    return pathlib.Path(__file__).resolve().parent / "remote.toml"


def _load_lan_mcp_stdio():
    base_dir = pathlib.Path(__file__).resolve().parent
    for candidate in (base_dir / "lan-bridge", base_dir):
        if (candidate / "lan_mcp_stdio.py").exists():
            if str(candidate) not in sys.path:
                sys.path.insert(0, str(candidate))
            break
    import lan_mcp_stdio  # type: ignore

    return lan_mcp_stdio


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
    if tool_name in _PEER_TOOLS:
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
        self._peer_tools_registered = True
    return ret


wm.FastMCP.__init__ = _patched_init

if __name__ == "__main__":
    wm.main()
