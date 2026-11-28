const TOKEN_ISSUER = "guest-api-test";
const TOKEN_AUDIENCE = "guest-test-client";
const TOKEN_LIFETIME_SECONDS = 12 * 60 * 60;
const encoder = new TextEncoder();

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Cache-Control": "no-store",
  "Vary": "Origin",
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json; charset=utf-8",
    },
  });
}

function base64urlBytes(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function decodeBase64url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

async function hmacKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

async function signToken(claims, secret) {
  const header = { alg: "HS256", typ: "JWT" };
  const head = base64urlBytes(encoder.encode(JSON.stringify(header)));
  const body = base64urlBytes(encoder.encode(JSON.stringify(claims)));
  const unsigned = `${head}.${body}`;
  const signature = await crypto.subtle.sign("HMAC", await hmacKey(secret), encoder.encode(unsigned));
  return `${unsigned}.${base64urlBytes(new Uint8Array(signature))}`;
}

async function verifyToken(token, secret) {
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  try {
    const header = JSON.parse(new TextDecoder().decode(decodeBase64url(parts[0])));
    const claims = JSON.parse(new TextDecoder().decode(decodeBase64url(parts[1])));
    if (header.alg !== "HS256" || header.typ !== "JWT") return null;

    const valid = await crypto.subtle.verify(
      "HMAC",
      await hmacKey(secret),
      decodeBase64url(parts[2]),
      encoder.encode(`${parts[0]}.${parts[1]}`),
    );
    const now = Math.floor(Date.now() / 1000);
    if (!valid || claims.iss !== TOKEN_ISSUER || claims.aud !== TOKEN_AUDIENCE) return null;
    if (claims.kind !== "guest" || typeof claims.sub !== "string") return null;
    if (!Number.isInteger(claims.exp) || claims.exp <= now) return null;
    return claims;
  } catch {
    return null;
  }
}

async function readOptionalJson(request) {
  const text = await request.text();
  if (!text) return {};
  if (text.length > 2048) throw new Error("BODY_TOO_LARGE");
  try {
    const value = JSON.parse(text);
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error();
    return value;
  } catch {
    throw new Error("INVALID_JSON");
  }
}

function makeNickname(value, guestId) {
  if (typeof value !== "string") return `Guest-${guestId.slice(-6)}`;
  const nickname = value.normalize("NFKC").trim().replace(/[^\p{L}\p{N}_-]/gu, "").slice(0, 20);
  return nickname || `Guest-${guestId.slice(-6)}`;
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/api/health") {
      return json({ ok: true, service: "guest-api-test" });
    }

    if (request.method === "POST" && url.pathname === "/api/guest") {
      if (!env.GUEST_TOKEN_SECRET || env.GUEST_TOKEN_SECRET.length < 32) {
        return json({ error: "server_not_configured" }, 503);
      }

      let input;
      try {
        input = await readOptionalJson(request);
      } catch (error) {
        if (error.message === "BODY_TOO_LARGE") return json({ error: "request_too_large" }, 413);
        return json({ error: "invalid_json" }, 400);
      }

      const id = `guest-${crypto.randomUUID()}`;
      const nickname = makeNickname(input.nickname, id);
      const now = Math.floor(Date.now() / 1000);
      const expiresAt = now + TOKEN_LIFETIME_SECONDS;
      const token = await signToken({
        iss: TOKEN_ISSUER,
        aud: TOKEN_AUDIENCE,
        sub: id,
        nickname,
        kind: "guest",
        iat: now,
        exp: expiresAt,
      }, env.GUEST_TOKEN_SECRET);

      return json({
        access_token: token,
        token_type: "Bearer",
        expires_in: TOKEN_LIFETIME_SECONDS,
        user: { id, nickname, kind: "guest" },
      }, 201);
    }

    if (request.method === "GET" && url.pathname === "/api/me") {
      if (!env.GUEST_TOKEN_SECRET || env.GUEST_TOKEN_SECRET.length < 32) {
        return json({ error: "server_not_configured" }, 503);
      }

      const authorization = request.headers.get("Authorization") || "";
      const match = authorization.match(/^Bearer\s+(.+)$/i);
      if (!match) return json({ error: "missing_bearer_token" }, 401);

      const claims = await verifyToken(match[1], env.GUEST_TOKEN_SECRET);
      if (!claims) return json({ error: "invalid_or_expired_token" }, 401);

      return json({
        user: { id: claims.sub, nickname: claims.nickname, kind: claims.kind },
        expires_at: claims.exp,
      });
    }

    return json({ error: "not_found" }, 404);
  },
};
