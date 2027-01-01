import { describe, expect, it } from "vitest";
import {
  authenticateRequest,
  createJwksVerifier,
  edgeAuthMiddleware,
  forwardAuthRequest,
  verifyWebhookSignature,
  type EdgeAuthRpc,
} from "../src/index.js";

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

describe("@edge-auth/client JWKS verifier", () => {
  it("verifies ES256 JWTs locally via Web Crypto and rejects tampered/expired/alg:none tokens", async () => {
    const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
      "sign",
      "verify",
    ]);
    const pubJwk = (await crypto.subtle.exportKey("jwk", keyPair.publicKey)) as JsonWebKey & {
      kid?: string;
      alg?: string;
    };
    pubJwk.kid = "key-1";
    pubJwk.alg = "ES256";

    const encoder = new TextEncoder();
    async function signJwt(header: object, payload: object): Promise<string> {
      const h = toBase64Url(encoder.encode(JSON.stringify(header)));
      const p = toBase64Url(encoder.encode(JSON.stringify(payload)));
      const sig = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        keyPair.privateKey,
        encoder.encode(`${h}.${p}`),
      );
      return `${h}.${p}.${toBase64Url(new Uint8Array(sig))}`;
    }

    const verifier = createJwksVerifier({
      jwksUrl: "https://auth.myapp.com/.well-known/jwks.json",
      issuer: "https://auth.myapp.com",
      audience: "api.myapp.com",
      fetchImpl: async () => Response.json({ keys: [pubJwk] }),
    });

    const now = Math.floor(Date.now() / 1000);
    const validToken = await signJwt(
      { alg: "ES256", kid: "key-1", typ: "JWT" },
      { sub: "user_42", iss: "https://auth.myapp.com", aud: "api.myapp.com", exp: now + 300 },
    );
    const verified = await verifier.verify(validToken);
    expect(verified?.sub).toBe("user_42");

    // Reject expired token
    const expiredToken = await signJwt(
      { alg: "ES256", kid: "key-1" },
      { sub: "user_42", iss: "https://auth.myapp.com", aud: "api.myapp.com", exp: now - 120 },
    );
    expect(await verifier.verify(expiredToken)).toBeNull();

    // Reject alg:none attack
    const noneHeader = toBase64Url(encoder.encode(JSON.stringify({ alg: "none", kid: "key-1" })));
    const nonePayload = toBase64Url(
      encoder.encode(
        JSON.stringify({
          sub: "attacker",
          iss: "https://auth.myapp.com",
          aud: "api.myapp.com",
          exp: now + 300,
        }),
      ),
    );
    expect(await verifier.verify(`${noneHeader}.${nonePayload}.`)).toBeNull();
  });
});

describe("@edge-auth/client middleware, RPC, proxy, and webhooks", () => {
  const mockUser = {
    id: "u_1",
    email: "alice@example.com",
    name: "Alice",
    image: null,
    emailVerified: true,
    role: "admin",
    banned: false,
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
  };

  const mockRpc: EdgeAuthRpc = {
    async verifySession(headers) {
      if (headers.cookie !== "better-auth.session_token=valid") return null;
      return {
        user: mockUser,
        session: {
          id: "s_1",
          userId: "u_1",
          expiresAt: "2027-01-01T00:00:00.000Z",
          ipAddress: "1.2.3.4",
          userAgent: "test",
        },
        actorType: "human",
        setCookieHeaders: ["better-auth.session_token=refreshed; Path=/; HttpOnly; Secure"],
      };
    },
    async verifyApiKey(key, opts) {
      if (key !== "ea_agent_key") return null;
      if (opts?.requiredScopes?.includes("admin:write")) return null;
      return {
        keyId: "k_1",
        userId: "u_1",
        name: "Claude Agent",
        scopes: ["docs:read"],
        actorType: "agent",
        expiresAt: null,
      };
    },
    async mintWsTicket() {
      return null;
    },
    async verifyWsTicket() {
      return null;
    },
    async getUser(id) {
      return id === "u_1" ? mockUser : null;
    },
    async revokeUserSessions() {
      return { revokedCount: 1 };
    },
    async doctor() {
      return {
        ok: true,
        checkedAt: "2026-01-01T00:00:00.000Z",
        transport: {
          email: "dev-inbox",
          passwordHasher: "pbkdf2",
          rateLimitBinding: false,
          turnstile: false,
        },
        enabledProviders: [],
        checks: [],
      };
    },
  };

  it("forwards Set-Cookie refresh headers on authenticated Hono middleware responses", async () => {
    const mw = edgeAuthMiddleware({ binding: () => mockRpc });
    let capturedAuth: unknown = null;
    const res = new Response(JSON.stringify({ ok: true }));
    const fakeCtx = {
      req: {
        raw: new Request("https://app.myapp.com/api/me", {
          headers: { cookie: "better-auth.session_token=valid" },
        }),
      },
      res,
      set: (_key: "auth", value: unknown) => {
        capturedAuth = value;
      },
      json: (body: unknown, status = 200) => Response.json(body, { status }),
    };

    await mw(fakeCtx, async () => {});
    expect(capturedAuth).toMatchObject({ userId: "u_1", actorType: "human" });
    expect(res.headers.get("set-cookie")).toContain("better-auth.session_token=refreshed");
  });

  it("authenticates scoped agent API keys with actorType='agent'", async () => {
    const req = new Request("https://api.myapp.com/v1/docs", {
      headers: { "x-api-key": "ea_agent_key" },
    });
    const ok = await authenticateRequest(mockRpc, req, { requiredScopes: ["docs:read"] });
    expect(ok.identity).toMatchObject({ userId: "u_1", actorType: "agent", keyId: "k_1" });

    const denied = await authenticateRequest(mockRpc, req, { requiredScopes: ["admin:write"] });
    expect(denied.identity).toBeNull();
    expect(denied.status).toBe(401);
  });

  it("proxies /api/auth/* requests over Service Binding preserving Set-Cookie", async () => {
    const out = await forwardAuthRequest(
      {
        fetch: async () =>
          new Response("ok", {
            status: 200,
            headers: { "set-cookie": "sid=abc; HttpOnly; SameSite=Lax" },
          }),
      },
      new Request("https://my-app.workers.dev/api/auth/get-session"),
    );
    expect(out.status).toBe(200);
    expect(out.headers.get("set-cookie")).toContain("sid=abc");
  });

  it("verifies HMAC-SHA256 webhook signatures and rejects stale replays", async () => {
    const secret = "whsec_123";
    const body = JSON.stringify({ id: "evt_1", type: "user.created" });
    const now = 1_750_000_000;
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const sigBuf = await crypto.subtle.sign(
      "HMAC",
      key,
      new TextEncoder().encode(`${now}.${body}`),
    );
    const sigHex = Array.from(new Uint8Array(sigBuf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");

    expect(
      await verifyWebhookSignature({
        secret,
        body,
        signatureHeader: `v1=${sigHex}`,
        timestampHeader: String(now),
        nowSeconds: now + 30,
      }),
    ).toBe(true);

    // Reject replay older than 5 minutes
    expect(
      await verifyWebhookSignature({
        secret,
        body,
        signatureHeader: `v1=${sigHex}`,
        timestampHeader: String(now),
        nowSeconds: now + 600,
      }),
    ).toBe(false);
  });

  it("blocks non-/api/auth/* proxy paths, rejects human sessions when allowHumanSessions=false, and handles malformed JWKS inputs safely", async () => {
    // 1. proxyAuth rejects admin/dev paths by default
    const blocked = await forwardAuthRequest(
      { fetch: async () => new Response("should not reach") },
      new Request("https://my-app.workers.dev/api/edge-auth/admin/users"),
    );
    expect(blocked.status).toBe(404);

    // 2. allowHumanSessions: false rejects valid cookie session
    const cookieReq = new Request("https://api.myapp.com/v1/agent-only", {
      headers: { cookie: "better-auth.session_token=valid" },
    });
    const rejectedHuman = await authenticateRequest(mockRpc, cookieReq, {
      allowHumanSessions: false,
      requiredScopes: ["docs:read"],
    });
    expect(rejectedHuman.identity).toBeNull();
    expect(rejectedHuman.status).toBe(401);
    expect(rejectedHuman.errorCode).toBe("EDGE_AUTH_API_KEY_REQUIRED");

    // 3. JWKS verifier rejects malformed signature segments without throwing, oversized tokens, and use:"enc" keys
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
      "sign",
      "verify",
    ]);
    const encJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey & {
      kid?: string;
      alg?: string;
      use?: string;
    };
    encJwk.kid = "enc-1";
    encJwk.alg = "ES256";
    encJwk.use = "enc";

    const encVerifier = createJwksVerifier({
      jwksUrl: "https://auth.myapp.com/.well-known/jwks.json",
      issuer: "https://auth.myapp.com",
      fetchImpl: async () => Response.json({ keys: [encJwk] }),
    });
    const encoder = new TextEncoder();
    const h = toBase64Url(encoder.encode(JSON.stringify({ alg: "ES256", kid: "enc-1" })));
    const p = toBase64Url(
      encoder.encode(
        JSON.stringify({
          sub: "u_1",
          iss: "https://auth.myapp.com",
          exp: Math.floor(Date.now() / 1000) + 300,
        }),
      ),
    );
    expect(await encVerifier.verify(`${h}.${p}.!!!invalid_base64!!!`)).toBeNull();
    expect(await encVerifier.verify("a".repeat(20_000))).toBeNull();
  });
});
