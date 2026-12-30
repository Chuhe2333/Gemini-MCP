import json
import os
import pathlib
import socket
import windows_mcp.__main__ as wm

host = os.environ.get("WINDOWS_MCP_NAME") or os.environ.get("COMPUTERNAME") or socket.gethostname()
server_name = host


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
    return _orig_init(self, name=name, instructions=instructions, *args, **kwargs)


wm.FastMCP.__init__ = _patched_init

if __name__ == "__main__":
    wm.main()
