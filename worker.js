// Cloudflare Worker OAuth 2.1 proxy for local windows-mcp via Cloudflare Tunnel.
// Stateless HMAC-SHA256 tokens/codes, RFC 9728 + RFC 8414 discovery, PKCE S256,
// client_secret_post + client_secret_basic, and refresh_token support.

const ACCESS_TOKEN_TTL = 3600;       // 1 hour
const REFRESH_TOKEN_TTL = 7776000;   // 90 days
const AUTH_CODE_TTL = 300;           // 5 minutes
const FORM_TOKEN_TTL = 600;          // 10 minutes

const ALLOWED_REDIRECT_HOSTS = new Set([
  "oauth-redirect.googleusercontent.com",
  "oauth-redirect-sandbox.googleusercontent.com",
  "vertexaisearch.cloud.google.com",
  "gemini.google.com",
]);

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version, Accept",
};

const ICON_PNG_B64 = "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";

const enc = new TextEncoder();
const dec = new TextDecoder();

function b64urlEncode(bytes) {
  let binary = "";
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) binary += String.fromCharCode(arr[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(str) {
  let s = str.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const binary = atob(s);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function sha256(str) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(str)));
}

async function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ha = await sha256(a);
  const hb = await sha256(b);
  let diff = 0;
  for (let i = 0; i < ha.length; i++) diff |= ha[i] ^ hb[i];
  return diff === 0;
}

async function importHmacKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function signPayload(secret, obj) {
  const key = await importHmacKey(secret);
  const body = b64urlEncode(enc.encode(JSON.stringify(obj)));
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(body)));
  return `${body}.${b64urlEncode(sig)}`;
}

async function verifyPayload(secret, token) {
  if (typeof token !== "string") return null;
  const dot = token.indexOf(".");
  if (dot <= 0) return null;
  const body = token.slice(0, dot);
  const sigStr = token.slice(dot + 1);
  if (!sigStr || sigStr.includes(".")) return null;
  try {
    const key = await importHmacKey(secret);
    const ok = await crypto.subtle.verify(
      "HMAC",
      key,
      b64urlDecode(sigStr),
      enc.encode(body)
    );
    if (!ok) return null;
    const obj = JSON.parse(dec.decode(b64urlDecode(body)));
    if (!obj || typeof obj.exp !== "number" || Math.floor(Date.now() / 1000) > obj.exp) {
      return null;
    }
    return obj;
  } catch {
    return null;
  }
}

function isAllowedRedirectUri(uri) {
  try {
    const u = new URL(uri);
    if (u.protocol !== "https:" || u.hash) return false;
    return ALLOWED_REDIRECT_HOSTS.has(u.hostname.toLowerCase());
  } catch {
    return false;
  }
}

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function unauthorizedMcp(issuer, message = "Unauthorized") {
  return jsonResponse(
    { error: "unauthorized", error_description: message },
    401,
    {
      "WWW-Authenticate": `Bearer realm="Gemini MCP", resource_metadata="${issuer}/.well-known/oauth-protected-resource"`,
      "Cache-Control": "no-store",
    }
  );
}

function renderAuthorizePage({ payload, redirectUri, scope, errorMsg, deviceName = "Gemini MCP" }) {
  const host = (() => {
    try { return new URL(redirectUri).hostname; } catch { return redirectUri; }
  })();
  const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>授权 Gemini 连接 ${escapeHtml(deviceName)}</title>
<link rel="icon" type="image/png" href="/icon.png">
<style>
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background: #0f1117; color: #e6e8ee; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    padding: 20px;
  }
  .card {
    width: 100%; max-width: 420px; background: #171a23; border: 1px solid #2a2f3d;
    border-radius: 14px; padding: 28px; box-shadow: 0 18px 48px rgba(0,0,0,.45);
  }
  h1 { margin: 0 0 8px; font-size: 20px; font-weight: 600; }
  p { margin: 0 0 16px; font-size: 14px; line-height: 1.55; color: #a7b0c0; }
  .warn {
    background: rgba(245, 158, 11, .12); border: 1px solid rgba(245, 158, 11, .35);
    color: #fcd34d; border-radius: 10px; padding: 12px 14px; font-size: 13px; margin-bottom: 18px;
  }
  .err {
    background: rgba(239, 68, 68, .12); border: 1px solid rgba(239, 68, 68, .4);
    color: #fca5a5; border-radius: 10px; padding: 10px 12px; font-size: 13px; margin-bottom: 14px;
  }
  .meta {
    background: #10131a; border: 1px solid #232836; border-radius: 8px;
    padding: 10px 12px; font-size: 12px; color: #9aa4b5; margin-bottom: 18px; word-break: break-all;
  }
  label { display: block; font-size: 13px; margin-bottom: 6px; color: #cfd5e1; }
  input[type="password"] {
    width: 100%; padding: 11px 12px; border-radius: 8px; border: 1px solid #32384a;
    background: #0d1016; color: #fff; font-size: 14px; margin-bottom: 16px;
  }
  input[type="password"]:focus { outline: none; border-color: #60a5fa; }
  .btns { display: flex; gap: 10px; }
  button {
    flex: 1; padding: 11px 14px; border: 0; border-radius: 8px;
    font-size: 14px; font-weight: 600; cursor: pointer;
  }
  .allow { background: #3b82f6; color: #fff; }
  .allow:hover { background: #2563eb; }
  .deny { background: #252a38; color: #cfd5e1; }
  .deny:hover { background: #32384a; }
</style>
</head>
<body>
  <div class="card">
    <h1>授权连接 ${escapeHtml(deviceName)}</h1>
    <p>Google Gemini 请求访问 <strong>${escapeHtml(deviceName)}</strong> 上的远程控制服务。</p>
    <div class="warn">⚠️ 授权后，该应用可调用全部 21 个工具（含 PowerShell、文件读写、注册表、键鼠与截图）。请仅在本人操作时输入管理密码授权。</div>
    <div class="meta">
      <div><strong>回调域名：</strong>${escapeHtml(host)}</div>
      <div><strong>权限范围：</strong>${escapeHtml(scope || "mcp")}</div>
    </div>
    ${errorMsg ? `<div class="err">${escapeHtml(errorMsg)}</div>` : ""}
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="payload" value="${escapeHtml(payload)}">
      <label for="pw">管理密码（ADMIN_PASSWORD）</label>
      <input id="pw" name="password" type="password" autocomplete="current-password" placeholder="请输入管理密码" autofocus>
      <div class="btns">
        <button class="deny" type="submit" name="decision" value="deny">拒绝</button>
        <button class="allow" type="submit" name="decision" value="approve">授权连接</button>
      </div>
    </form>
  </div>
</body>
</html>`;
  return new Response(html, {
    status: errorMsg ? 403 : 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
      "Content-Security-Policy": "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; form-action 'self' https://oauth-redirect.googleusercontent.com https://oauth-redirect-sandbox.googleusercontent.com https://vertexaisearch.cloud.google.com https://gemini.google.com; frame-ancestors 'none'",
    },
  });
}

async function parseTokenBody(request) {
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  if (ct.includes("application/json")) {
    const obj = await request.json();
    return obj && typeof obj === "object" ? obj : {};
  }
  const text = await request.text();
  const params = new URLSearchParams(text);
  const out = {};
  for (const [k, v] of params.entries()) out[k] = v;
  return out;
}

function extractClientAuth(request, body) {
  const auth = request.headers.get("authorization") || "";
  if (auth.toLowerCase().startsWith("basic ")) {
    try {
      const decoded = atob(auth.slice(6).trim());
      const idx = decoded.indexOf(":");
      if (idx >= 0) {
        return {
          clientId: decodeURIComponent(decoded.slice(0, idx)),
          clientSecret: decodeURIComponent(decoded.slice(idx + 1)),
        };
      }
    } catch {
      return { clientId: "", clientSecret: "" };
    }
  }
  return {
    clientId: typeof body.client_id === "string" ? body.client_id : "",
    clientSecret: typeof body.client_secret === "string" ? body.client_secret : "",
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const issuer = url.origin;
    const path = url.pathname;
    const method = request.method.toUpperCase();

    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (path === "/health" && method === "GET") {
      return jsonResponse({ ok: true, oauth: "enabled" });
    }

    if ((path === "/icon.png" || path === "/favicon.ico") && method === "GET") {
      const bin = atob(ICON_PNG_B64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new Response(bytes, {
        status: 200,
        headers: {
          "Content-Type": "image/png",
          "Cache-Control": "public, max-age=86400",
          ...CORS_HEADERS,
        },
      });
    }

    // RFC 9728 OAuth Protected Resource Metadata
    if (
      method === "GET" &&
      (path === "/.well-known/oauth-protected-resource" ||
        path === "/.well-known/oauth-protected-resource/mcp")
    ) {
      return jsonResponse({
        resource: `${issuer}/mcp`,
        authorization_servers: [issuer],
        scopes_supported: ["mcp"],
        bearer_methods_supported: ["header"],
      });
    }

    // RFC 8414 Authorization Server Metadata (and OpenID alias)
    if (
      method === "GET" &&
      (path === "/.well-known/oauth-authorization-server" ||
        path === "/.well-known/oauth-authorization-server/mcp" ||
        path === "/.well-known/openid-configuration")
    ) {
      return jsonResponse({
        issuer,
        authorization_endpoint: `${issuer}/oauth/authorize`,
        token_endpoint: `${issuer}/oauth/token`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic"],
        scopes_supported: ["mcp"],
        logo_uri: `${issuer}/icon.png`,
      });
    }

    if (path === "/oauth/register" && method === "POST") {
      return jsonResponse(
        {
          error: "registration_disabled",
          error_description: "Use the pre-provisioned Client ID and Client Secret.",
        },
        403
      );
    }

    // Authorization endpoint: GET renders consent form
    if (path === "/oauth/authorize" && method === "GET") {
      const p = url.searchParams;
      const responseType = p.get("response_type") || "";
      const clientId = p.get("client_id") || "";
      const redirectUri = p.get("redirect_uri") || "";
      const state = p.get("state") || "";
      const codeChallenge = p.get("code_challenge") || "";
      const codeChallengeMethod = p.get("code_challenge_method") || (codeChallenge ? "S256" : "");
      const scope = p.get("scope") || "mcp";
      const resource = p.get("resource") || `${issuer}/mcp`;

      if (responseType !== "code") {
        return jsonResponse({ error: "unsupported_response_type" }, 400);
      }
      if (!(await timingSafeEqualStr(clientId, env.OAUTH_CLIENT_ID))) {
        return jsonResponse({ error: "invalid_client", error_description: "Unknown client_id" }, 400);
      }
      if (!isAllowedRedirectUri(redirectUri)) {
        return jsonResponse(
          { error: "invalid_request", error_description: `Disallowed redirect_uri: ${redirectUri}` },
          400
        );
      }
      if (codeChallenge && codeChallengeMethod !== "S256") {
        return jsonResponse(
          { error: "invalid_request", error_description: "Only S256 code_challenge_method is supported" },
          400
        );
      }

      const payload = await signPayload(env.SIGNING_SECRET, {
        typ: "form",
        cid: clientId,
        ru: redirectUri,
        st: state,
        cc: codeChallenge,
        ccm: codeChallengeMethod,
        sc: scope,
        res: resource,
        exp: Math.floor(Date.now() / 1000) + FORM_TOKEN_TTL,
      });
      return renderAuthorizePage({ payload, redirectUri, scope, deviceName: env.DEVICE_NAME || "Gemini MCP" });
    }

    // Authorization endpoint: POST validates owner password and issues auth code
    if (path === "/oauth/authorize" && method === "POST") {
      const text = await request.text();
      const form = new URLSearchParams(text);
      const payloadStr = form.get("payload") || "";
      const decision = form.get("decision") || "";
      const password = form.get("password") || "";

      const grant = await verifyPayload(env.SIGNING_SECRET, payloadStr);
      if (!grant || grant.typ !== "form") {
        return new Response("授权请求已过期，请返回 Gemini 重新发起连接。", { status: 400 });
      }

      const redir = new URL(grant.ru);
      if (decision === "deny") {
        redir.searchParams.set("error", "access_denied");
        if (grant.st) redir.searchParams.set("state", grant.st);
        return Response.redirect(redir.toString(), 302);
      }

      if (!(await timingSafeEqualStr(password, env.ADMIN_PASSWORD))) {
        return renderAuthorizePage({
          payload: payloadStr,
          redirectUri: grant.ru,
          scope: grant.sc,
          errorMsg: "管理密码错误，请重试。",
          deviceName: env.DEVICE_NAME || "Gemini MCP",
        });
      }

      const code = await signPayload(env.SIGNING_SECRET, {
        typ: "code",
        cid: grant.cid,
        ru: grant.ru,
        cc: grant.cc,
        ccm: grant.ccm,
        sc: grant.sc,
        res: grant.res,
        jti: crypto.randomUUID(),
        exp: Math.floor(Date.now() / 1000) + AUTH_CODE_TTL,
      });
      redir.searchParams.set("code", code);
      if (grant.st) redir.searchParams.set("state", grant.st);
      return Response.redirect(redir.toString(), 302);
    }

    // Token endpoint
    if (path === "/oauth/token" && method === "POST") {
      let body;
      try {
        body = await parseTokenBody(request);
      } catch {
        return jsonResponse({ error: "invalid_request" }, 400);
      }

      const { clientId, clientSecret } = extractClientAuth(request, body);
      const idOk = await timingSafeEqualStr(clientId, env.OAUTH_CLIENT_ID);
      const secOk = await timingSafeEqualStr(clientSecret, env.OAUTH_CLIENT_SECRET);
      if (!idOk || !secOk) {
        return jsonResponse(
          { error: "invalid_client" },
          401,
          { "WWW-Authenticate": 'Basic realm="Gemini MCP"' }
        );
      }

      const grantType = typeof body.grant_type === "string" ? body.grant_type : "";
      const now = Math.floor(Date.now() / 1000);

      if (grantType === "authorization_code") {
        const codeStr = typeof body.code === "string" ? body.code : "";
        const redirectUri = typeof body.redirect_uri === "string" ? body.redirect_uri : "";
        const verifier = typeof body.code_verifier === "string" ? body.code_verifier : "";

        const codeData = await verifyPayload(env.SIGNING_SECRET, codeStr);
        if (!codeData || codeData.typ !== "code") {
          return jsonResponse({ error: "invalid_grant", error_description: "Invalid or expired code" }, 400);
        }
        if (codeData.cid !== clientId) {
          return jsonResponse({ error: "invalid_grant", error_description: "client_id mismatch" }, 400);
        }
        if (redirectUri && codeData.ru !== redirectUri) {
          return jsonResponse({ error: "invalid_grant", error_description: "redirect_uri mismatch" }, 400);
        }
        if (codeData.cc) {
          if (!verifier) {
            return jsonResponse({ error: "invalid_grant", error_description: "Missing code_verifier" }, 400);
          }
          const expected = b64urlEncode(await sha256(verifier));
          if (!(await timingSafeEqualStr(expected, codeData.cc))) {
            return jsonResponse({ error: "invalid_grant", error_description: "PKCE verification failed" }, 400);
          }
        }

        const accessToken = await signPayload(env.SIGNING_SECRET, {
          typ: "at",
          cid: clientId,
          sc: codeData.sc || "mcp",
          exp: now + ACCESS_TOKEN_TTL,
        });
        const refreshToken = await signPayload(env.SIGNING_SECRET, {
          typ: "rt",
          cid: clientId,
          sc: codeData.sc || "mcp",
          exp: now + REFRESH_TOKEN_TTL,
        });
        return jsonResponse(
          {
            access_token: accessToken,
            token_type: "Bearer",
            expires_in: ACCESS_TOKEN_TTL,
            refresh_token: refreshToken,
            scope: codeData.sc || "mcp",
          },
          200,
          { "Cache-Control": "no-store", Pragma: "no-cache" }
        );
      }

      if (grantType === "refresh_token") {
        const rtStr = typeof body.refresh_token === "string" ? body.refresh_token : "";
        const rtData = await verifyPayload(env.SIGNING_SECRET, rtStr);
        if (!rtData || rtData.typ !== "rt" || rtData.cid !== clientId) {
          return jsonResponse({ error: "invalid_grant", error_description: "Invalid or expired refresh_token" }, 400);
        }
        const accessToken = await signPayload(env.SIGNING_SECRET, {
          typ: "at",
          cid: clientId,
          sc: rtData.sc || "mcp",
          exp: now + ACCESS_TOKEN_TTL,
        });
        const newRefresh = await signPayload(env.SIGNING_SECRET, {
          typ: "rt",
          cid: clientId,
          sc: rtData.sc || "mcp",
          exp: now + REFRESH_TOKEN_TTL,
        });
        return jsonResponse(
          {
            access_token: accessToken,
            token_type: "Bearer",
            expires_in: ACCESS_TOKEN_TTL,
            refresh_token: newRefresh,
            scope: rtData.sc || "mcp",
          },
          200,
          { "Cache-Control": "no-store", Pragma: "no-cache" }
        );
      }

      return jsonResponse({ error: "unsupported_grant_type" }, 400);
    }

    // Protected MCP routes: accept UPSTREAM_AUTH_KEY (constant-time) or OAuth access token
    if (path === "/mcp" || path.startsWith("/mcp/")) {
      const auth = request.headers.get("authorization") || "";
      if (!auth.startsWith("Bearer ")) {
        return unauthorizedMcp(issuer, "Missing Bearer token");
      }
      const token = auth.slice(7);
      const isUpstreamKey =
        Boolean(env.UPSTREAM_AUTH_KEY) &&
        (await timingSafeEqualStr(token, env.UPSTREAM_AUTH_KEY));
      if (!isUpstreamKey) {
        const tokenData = await verifyPayload(env.SIGNING_SECRET, token);
        if (!tokenData || tokenData.typ !== "at" || tokenData.cid !== env.OAUTH_CLIENT_ID) {
          return unauthorizedMcp(issuer, "Invalid or expired access token");
        }
      }

      const headers = new Headers(request.headers);
      headers.set("Authorization", `Bearer ${env.UPSTREAM_AUTH_KEY}`);
      // Avoid forwarding cookies or browser origins unnecessarily to local MCP server
      headers.delete("Cookie");

      const upstreamReq = new Request(request.url, {
        method: request.method,
        headers,
        body: method === "GET" || method === "HEAD" ? undefined : request.body,
        redirect: "manual",
      });
      return fetch(upstreamReq);
    }

    return jsonResponse({ error: "not_found" }, 404);
  },
};
