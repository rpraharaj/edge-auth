import { Hono } from "hono";
import type { VerifiedOAuthTokenResult } from "@edge-auth/client";
import {
  checkEdgeRateLimit,
  getClientIp,
  readBoundedText,
  timingSafeEqualStrings,
} from "@edge-auth/cloudflare";
import { createAuth, recordAuditLog } from "../auth.js";
import { isLoopbackHostname, resolveConfig, type ResolvedEdgeAuthConfig } from "../config.js";
import type { EdgeAuthEnv } from "../env.js";
import { isCsrfRequestAllowed } from "../middleware/csrf.js";

const MAX_OAUTH_BODY_BYTES = 32 * 1024;
const MAX_OAUTH_CLIENTS = 100;
const AUTH_CODE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const ACCESS_TOKEN_TTL_SEC = 3600; // 1 hour
const REFRESH_TOKEN_TTL_SEC = 30 * 86_400; // 30 days
const DEFAULT_SCOPES = ["openid", "profile", "email"];

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomOpaqueToken(prefix: string, byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return `${prefix}${toBase64Url(bytes)}`;
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Base64Url(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return toBase64Url(new Uint8Array(digest));
}

function isValidOAuthRedirectUri(raw: string, isProduction: boolean): boolean {
  if (!raw || raw.length > 512) return false;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return false;
  }
  if (parsed.hash || parsed.username || parsed.password) return false;
  if (parsed.protocol === "https:") return true;
  if (parsed.protocol === "http:") {
    return !isProduction || isLoopbackHostname(parsed.hostname);
  }
  return false;
}

function parseScopes(raw: string | undefined | null): string[] {
  if (!raw) return [];
  const seen = new Set<string>();
  for (const part of raw.trim().split(/\s+/)) {
    if (/^[a-z0-9:._-]{1,64}$/i.test(part)) {
      seen.add(part);
    }
  }
  return Array.from(seen).slice(0, 32);
}

function parseJsonStringArray(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((x): x is string => typeof x === "string");
  } catch {
    return [];
  }
}

export function renderOAuthAuthorizationServerMetadata(config: ResolvedEdgeAuthConfig) {
  return {
    issuer: config.baseUrl,
    authorization_endpoint: `${config.baseUrl}/api/oauth/authorize`,
    token_endpoint: `${config.baseUrl}/api/oauth/token`,
    revocation_endpoint: `${config.baseUrl}/api/oauth/revoke`,
    userinfo_endpoint: `${config.baseUrl}/api/oauth/userinfo`,
    jwks_uri: `${config.baseUrl}/.well-known/jwks.json`,
    ...(config.oauthDynamicClientRegistration
      ? { registration_endpoint: `${config.baseUrl}/api/oauth/register` }
      : {}),
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
    code_challenge_methods_supported: ["S256"],
    scopes_supported: ["openid", "profile", "email", "offline_access", "mcp:tools", "mcp:read"],
  };
}

export function renderOAuthProtectedResourceMetadata(config: ResolvedEdgeAuthConfig) {
  return {
    resource: config.baseUrl,
    authorization_servers: [config.baseUrl],
    bearer_methods_supported: ["header"],
    scopes_supported: ["openid", "profile", "email", "mcp:tools", "mcp:read"],
  };
}

/**
 * Verifies an OAuth 2.1 / MCP Bearer access token (`ea_at_...`) against D1.
 * Enforces non-revoked, non-expired, non-banned user, optional required scopes, and RFC 8707 resource.
 */
export async function verifyOAuthAccessToken(
  env: EdgeAuthEnv,
  token: string,
  options?: { requiredScopes?: string[]; expectedResource?: string },
): Promise<VerifiedOAuthTokenResult | null> {
  if (!token?.startsWith("ea_at_") || token.length > 512) return null;
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(
    `SELECT t."id", t."clientId", t."userId", t."scope", t."resource", t."expiresAt", t."revokedAt", u."banned"
     FROM "oauth_access_token" t
     INNER JOIN "user" u ON u."id" = t."userId"
     WHERE t."tokenHash" = ? LIMIT 1`,
  )
    .bind(tokenHash)
    .first<{
      id: string;
      clientId: string;
      userId: string;
      scope: string;
      resource: string | null;
      expiresAt: string;
      revokedAt: string | null;
      banned: number | null;
    }>();

  if (!row || row.revokedAt || row.banned) return null;
  if (new Date(row.expiresAt).getTime() <= Date.now()) return null;
  if (options?.expectedResource && row.resource && row.resource !== options.expectedResource) {
    return null;
  }

  const scopes = parseScopes(row.scope);
  if (options?.requiredScopes?.length) {
    const scopeSet = new Set(scopes);
    if (!options.requiredScopes.every((s) => scopeSet.has(s))) {
      return null;
    }
  }

  return {
    tokenId: row.id,
    clientId: row.clientId,
    userId: row.userId,
    scopes,
    resource: row.resource,
    actorType: "agent",
    expiresAt: row.expiresAt,
  };
}

/**
 * OAuth 2.1 + MCP Authorization Server routes mounted at `/api/oauth/*`.
 * Strictly gated behind `OAUTH_PROVIDER_ENABLED="true"`.
 */
export function createOAuthProviderRoutes(): Hono<{ Bindings: EdgeAuthEnv }> {
  const app = new Hono<{ Bindings: EdgeAuthEnv }>();

  app.use("*", async (c, next) => {
    const config = resolveConfig(c.env, c.req.raw);
    if (!config.oauthProviderEnabled) {
      return c.json({ error: "EDGE_AUTH_OAUTH_PROVIDER_DISABLED" }, 404);
    }
    await next();
  });

  // RFC 7591 Dynamic Client Registration (used by Claude Desktop, Cursor, and MCP clients)
  app.post("/register", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    if (!config.oauthDynamicClientRegistration) {
      return c.json(
        { error: "invalid_request", error_description: "Dynamic client registration is disabled." },
        403,
      );
    }

    const bounded = await readBoundedText(c.req.raw.clone(), 16 * 1024);
    if (!bounded.ok) {
      return c.json({ error: "EDGE_AUTH_PAYLOAD_TOO_LARGE" }, 413);
    }

    const ip = getClientIp(c.req.raw, {
      isDev: !config.isProduction,
      trustedProxyIpHeader: config.trustedProxyIpHeader,
      trustedProxyHops: config.trustedProxyHops,
    });
    const rl = await checkEdgeRateLimit(c.env.AUTH_RATE_LIMITER, `oauth-dcr:${ip}`);
    if (!rl.allowed) {
      return c.json({ error: "slow_down" }, 429, { "Retry-After": "60" });
    }

    const countRow = await c.env.DB.prepare(`SELECT COUNT(*) as cnt FROM "oauth_client"`).first<{
      cnt: number;
    }>();
    if ((countRow?.cnt ?? 0) >= MAX_OAUTH_CLIENTS) {
      return c.json(
        {
          error: "invalid_client_metadata",
          error_description: "Maximum registered OAuth clients reached.",
        },
        400,
      );
    }

    let body: {
      client_name?: unknown;
      redirect_uris?: unknown;
      grant_types?: unknown;
      scope?: unknown;
      token_endpoint_auth_method?: unknown;
    };
    try {
      body = JSON.parse(bounded.text) as typeof body;
    } catch {
      return c.json({ error: "invalid_client_metadata", error_description: "Invalid JSON." }, 400);
    }

    const clientName =
      typeof body.client_name === "string" && body.client_name.trim()
        ? body.client_name.trim().slice(0, 120)
        : "MCP Client";
    const rawRedirects = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
    const redirectUris = rawRedirects
      .filter((u): u is string => typeof u === "string")
      .map((u) => u.trim())
      .filter((u) => isValidOAuthRedirectUri(u, config.isProduction))
      .slice(0, 10);

    if (redirectUris.length === 0) {
      return c.json(
        {
          error: "invalid_redirect_uri",
          error_description:
            "At least one valid HTTPS (or loopback HTTP) redirect_uri without fragments is required.",
        },
        400,
      );
    }

    const authMethodRaw =
      typeof body.token_endpoint_auth_method === "string"
        ? body.token_endpoint_auth_method.trim()
        : "none";
    const tokenEndpointAuthMethod =
      authMethodRaw === "client_secret_post" || authMethodRaw === "client_secret_basic"
        ? authMethodRaw
        : "none";

    const scopes =
      typeof body.scope === "string" && parseScopes(body.scope).length > 0
        ? parseScopes(body.scope)
        : DEFAULT_SCOPES;

    const id = crypto.randomUUID();
    const clientId = randomOpaqueToken("ea_cid_", 18);
    const clientSecret =
      tokenEndpointAuthMethod !== "none" ? randomOpaqueToken("ea_cs_", 24) : null;
    const clientSecretHash = clientSecret ? await sha256Hex(clientSecret) : null;
    const now = new Date().toISOString();

    await c.env.DB.prepare(
      `INSERT INTO "oauth_client"
       ("id", "clientId", "clientSecretHash", "clientName", "redirectUris", "grantTypes", "scopes", "tokenEndpointAuthMethod", "createdAt", "updatedAt")
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        id,
        clientId,
        clientSecretHash,
        clientName,
        JSON.stringify(redirectUris),
        JSON.stringify(["authorization_code", "refresh_token"]),
        JSON.stringify(scopes),
        tokenEndpointAuthMethod,
        now,
        now,
      )
      .run();

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "oauth.client_registered",
        actorType: "agent",
        request: c.req.raw,
        metadata: { clientId, clientName, authMethod: tokenEndpointAuthMethod },
      }),
    );

    return c.json(
      {
        client_id: clientId,
        ...(clientSecret ? { client_secret: clientSecret } : {}),
        client_name: clientName,
        redirect_uris: redirectUris,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: tokenEndpointAuthMethod,
        scope: scopes.join(" "),
        client_id_issued_at: Math.floor(Date.now() / 1000),
      },
      201,
      { "Cache-Control": "no-store" },
    );
  });

  // Authorization Endpoint (OAuth 2.1 mandates PKCE S256)
  app.get("/authorize", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const url = new URL(c.req.url);
    const clientId = url.searchParams.get("client_id")?.trim() ?? "";
    const redirectUri = url.searchParams.get("redirect_uri")?.trim() ?? "";
    const responseType = url.searchParams.get("response_type")?.trim() ?? "";
    const scope = url.searchParams.get("scope")?.trim() ?? "openid profile email";
    const state = url.searchParams.get("state")?.trim() ?? "";
    const codeChallenge = url.searchParams.get("code_challenge")?.trim() ?? "";
    const codeChallengeMethod = url.searchParams.get("code_challenge_method")?.trim() ?? "";
    const resource = url.searchParams.get("resource")?.trim() ?? "";

    if (!clientId || !redirectUri) {
      return c.json(
        { error: "invalid_request", error_description: "Missing client_id or redirect_uri." },
        400,
      );
    }

    const client = await c.env.DB.prepare(
      `SELECT "clientId", "clientName", "redirectUris" FROM "oauth_client" WHERE "clientId" = ? LIMIT 1`,
    )
      .bind(clientId)
      .first<{ clientId: string; clientName: string; redirectUris: string }>();

    if (!client) {
      return c.json({ error: "invalid_client", error_description: "Unknown OAuth client." }, 400);
    }

    const allowedRedirects = parseJsonStringArray(client.redirectUris);
    if (!allowedRedirects.includes(redirectUri)) {
      return c.json(
        { error: "invalid_redirect_uri", error_description: "redirect_uri is not registered." },
        400,
      );
    }

    const errorRedirect = (error: string, description: string) => {
      const target = new URL(redirectUri);
      target.searchParams.set("error", error);
      target.searchParams.set("error_description", description);
      if (state) target.searchParams.set("state", state);
      return c.redirect(target.toString(), 302);
    };

    if (responseType !== "code") {
      return errorRedirect("unsupported_response_type", "Only response_type=code is supported.");
    }
    if (!codeChallenge || codeChallengeMethod !== "S256") {
      return errorRedirect(
        "invalid_request",
        "OAuth 2.1 requires PKCE with code_challenge_method=S256.",
      );
    }

    const consentParams = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      scope: parseScopes(scope).join(" ") || "openid",
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
    });
    if (state) consentParams.set("state", state);
    if (resource) consentParams.set("resource", resource);

    const consentPath = `/auth/consent?${consentParams.toString()}`;
    const auth = createAuth(c.env, c.executionCtx, c.req.raw, config);
    const session = await auth.api.getSession({ headers: c.req.raw.headers });
    const user = session?.user as { id: string; banned?: boolean | null } | undefined;

    if (!user || user.banned) {
      const signInUrl = new URL("/auth/sign-in", config.baseUrl);
      signInUrl.searchParams.set("redirect", consentPath);
      return c.redirect(signInUrl.toString(), 302);
    }

    return c.redirect(new URL(consentPath, config.baseUrl).toString(), 302);
  });

  // Consent metadata endpoint for the Hosted Consent UI (`/auth/consent`)
  app.get("/consent-info", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const auth = createAuth(c.env, c.executionCtx, c.req.raw, config);
    const session = await auth.api.getSession({ headers: c.req.raw.headers });
    const user = session?.user as { id: string; banned?: boolean | null } | undefined;
    if (!user) return c.json({ error: "EDGE_AUTH_UNAUTHENTICATED" }, 401);
    if (user.banned) return c.json({ error: "EDGE_AUTH_USER_BANNED" }, 403);

    const url = new URL(c.req.url);
    const clientId = url.searchParams.get("client_id")?.trim() ?? "";
    const redirectUri = url.searchParams.get("redirect_uri")?.trim() ?? "";
    const scope = url.searchParams.get("scope")?.trim() ?? "";
    const resource = url.searchParams.get("resource")?.trim() || null;

    const client = await c.env.DB.prepare(
      `SELECT "clientId", "clientName", "redirectUris" FROM "oauth_client" WHERE "clientId" = ? LIMIT 1`,
    )
      .bind(clientId)
      .first<{ clientId: string; clientName: string; redirectUris: string }>();

    if (!client || !parseJsonStringArray(client.redirectUris).includes(redirectUri)) {
      return c.json({ error: "Invalid OAuth authorization request." }, 400);
    }

    return c.json({
      clientId: client.clientId,
      clientName: client.clientName,
      redirectHost: new URL(redirectUri).origin,
      scopes: parseScopes(scope),
      resource,
    });
  });

  // Approve or Deny OAuth consent (CSRF-protected)
  app.post("/consent", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    if (!isCsrfRequestAllowed(c.req.raw, config)) {
      return c.json({ error: "EDGE_AUTH_CSRF_REJECTED" }, 403);
    }

    const bounded = await readBoundedText(c.req.raw.clone(), MAX_OAUTH_BODY_BYTES);
    if (!bounded.ok) return c.json({ error: "EDGE_AUTH_PAYLOAD_TOO_LARGE" }, 413);

    const auth = createAuth(c.env, c.executionCtx, c.req.raw, config);
    const session = await auth.api.getSession({ headers: c.req.raw.headers });
    const user = session?.user as { id: string; banned?: boolean | null } | undefined;
    if (!user) return c.json({ error: "EDGE_AUTH_UNAUTHENTICATED" }, 401);
    if (user.banned) return c.json({ error: "EDGE_AUTH_USER_BANNED" }, 403);

    let body: {
      approve?: unknown;
      clientId?: unknown;
      redirectUri?: unknown;
      scope?: unknown;
      state?: unknown;
      codeChallenge?: unknown;
      codeChallengeMethod?: unknown;
      resource?: unknown;
    };
    try {
      body = JSON.parse(bounded.text) as typeof body;
    } catch {
      return c.json({ error: "Invalid JSON body." }, 400);
    }

    const clientId = typeof body.clientId === "string" ? body.clientId.trim() : "";
    const redirectUri = typeof body.redirectUri === "string" ? body.redirectUri.trim() : "";
    const state = typeof body.state === "string" ? body.state.trim() : "";
    const codeChallenge = typeof body.codeChallenge === "string" ? body.codeChallenge.trim() : "";
    const codeChallengeMethod =
      typeof body.codeChallengeMethod === "string" ? body.codeChallengeMethod.trim() : "S256";
    const scopes = parseScopes(typeof body.scope === "string" ? body.scope : "");
    const resource =
      typeof body.resource === "string" && body.resource.trim()
        ? body.resource.trim().slice(0, 512)
        : null;

    const client = await c.env.DB.prepare(
      `SELECT "clientId", "redirectUris" FROM "oauth_client" WHERE "clientId" = ? LIMIT 1`,
    )
      .bind(clientId)
      .first<{ clientId: string; redirectUris: string }>();

    if (!client || !parseJsonStringArray(client.redirectUris).includes(redirectUri)) {
      return c.json({ error: "Invalid client or redirect_uri." }, 400);
    }
    if (!codeChallenge || codeChallengeMethod !== "S256") {
      return c.json({ error: "PKCE S256 code_challenge is required." }, 400);
    }

    const target = new URL(redirectUri);
    if (!body.approve) {
      target.searchParams.set("error", "access_denied");
      if (state) target.searchParams.set("state", state);
      c.executionCtx.waitUntil(
        recordAuditLog(c.env, {
          event: "oauth.consent_denied",
          userId: user.id,
          request: c.req.raw,
          metadata: { clientId },
        }),
      );
      return c.json({ redirectTo: target.toString() });
    }

    const code = randomOpaqueToken("ea_code_", 24);
    const codeHash = await sha256Hex(code);
    const nowMs = Date.now();

    await c.env.DB.prepare(
      `INSERT INTO "oauth_auth_code"
       ("codeHash", "clientId", "userId", "redirectUri", "scope", "codeChallenge", "codeChallengeMethod", "resource", "expiresAt", "createdAt")
       VALUES (?, ?, ?, ?, ?, ?, 'S256', ?, ?, ?)`,
    )
      .bind(
        codeHash,
        clientId,
        user.id,
        redirectUri,
        scopes.join(" "),
        codeChallenge,
        resource,
        new Date(nowMs + AUTH_CODE_TTL_MS).toISOString(),
        new Date(nowMs).toISOString(),
      )
      .run();

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "oauth.consent_granted",
        userId: user.id,
        request: c.req.raw,
        metadata: { clientId, scopes },
      }),
    );

    target.searchParams.set("code", code);
    if (state) target.searchParams.set("state", state);
    return c.json({ redirectTo: target.toString() });
  });

  // Token Endpoint (`authorization_code` with mandatory PKCE S256 + `refresh_token` rotation)
  app.post("/token", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const bounded = await readBoundedText(c.req.raw.clone(), MAX_OAUTH_BODY_BYTES);
    if (!bounded.ok) {
      return c.json({ error: "invalid_request", error_description: "Body too large." }, 413);
    }

    const ip = getClientIp(c.req.raw, {
      isDev: !config.isProduction,
      trustedProxyIpHeader: config.trustedProxyIpHeader,
      trustedProxyHops: config.trustedProxyHops,
    });
    const rl = await checkEdgeRateLimit(c.env.AUTH_RATE_LIMITER, `oauth-token:${ip}`);
    if (!rl.allowed) {
      return c.json({ error: "slow_down" }, 429, { "Retry-After": "60" });
    }

    const params = new URLSearchParams();
    const contentType = c.req.header("content-type")?.toLowerCase() ?? "";
    if (contentType.includes("application/json")) {
      try {
        const parsed = JSON.parse(bounded.text) as Record<string, unknown>;
        for (const [k, v] of Object.entries(parsed)) {
          if (typeof v === "string") params.set(k, v);
        }
      } catch {
        return c.json({ error: "invalid_request" }, 400);
      }
    } else {
      for (const [k, v] of new URLSearchParams(bounded.text).entries()) {
        params.set(k, v);
      }
    }

    // Extract optional client_id / client_secret from HTTP Basic auth or form body
    let clientId = params.get("client_id")?.trim() ?? "";
    let clientSecret = params.get("client_secret")?.trim() ?? "";
    const authHeader = c.req.header("authorization");
    if (authHeader?.toLowerCase().startsWith("basic ")) {
      try {
        const decoded = atob(authHeader.slice(6).trim());
        const colon = decoded.indexOf(":");
        if (colon > 0) {
          clientId = decodeURIComponent(decoded.slice(0, colon));
          clientSecret = decodeURIComponent(decoded.slice(colon + 1));
        }
      } catch {
        return c.json({ error: "invalid_client" }, 401);
      }
    }

    const grantType = params.get("grant_type")?.trim() ?? "";
    const noStoreHeaders = { "Cache-Control": "no-store", Pragma: "no-cache" };

    const verifyClient = async (cid: string) => {
      const client = await c.env.DB.prepare(
        `SELECT "clientId", "clientSecretHash", "tokenEndpointAuthMethod" FROM "oauth_client" WHERE "clientId" = ? LIMIT 1`,
      )
        .bind(cid)
        .first<{
          clientId: string;
          clientSecretHash: string | null;
          tokenEndpointAuthMethod: string;
        }>();
      if (!client) return null;
      if (client.clientSecretHash) {
        if (!clientSecret) return null;
        const providedHash = await sha256Hex(clientSecret);
        if (!(await timingSafeEqualStrings(providedHash, client.clientSecretHash))) {
          return null;
        }
      }
      return client;
    };

    if (grantType === "authorization_code") {
      const code = params.get("code")?.trim() ?? "";
      const redirectUri = params.get("redirect_uri")?.trim() ?? "";
      const codeVerifier = params.get("code_verifier")?.trim() ?? "";
      if (!code || !redirectUri || !codeVerifier || !clientId) {
        return c.json({ error: "invalid_request" }, 400, noStoreHeaders);
      }

      const client = await verifyClient(clientId);
      if (!client) {
        return c.json({ error: "invalid_client" }, 401, noStoreHeaders);
      }

      const codeHash = await sha256Hex(code);
      const authCode = await c.env.DB.prepare(
        `SELECT "codeHash", "clientId", "userId", "redirectUri", "scope", "codeChallenge", "resource", "expiresAt"
         FROM "oauth_auth_code" WHERE "codeHash" = ? LIMIT 1`,
      )
        .bind(codeHash)
        .first<{
          codeHash: string;
          clientId: string;
          userId: string;
          redirectUri: string;
          scope: string;
          codeChallenge: string;
          resource: string | null;
          expiresAt: string;
        }>();

      if (!authCode) {
        return c.json({ error: "invalid_grant" }, 400, noStoreHeaders);
      }

      // Single-use: atomically consume code before issuing tokens
      const consumed = await c.env.DB.prepare(`DELETE FROM "oauth_auth_code" WHERE "codeHash" = ?`)
        .bind(codeHash)
        .run();
      if (Number(consumed.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "invalid_grant" }, 400, noStoreHeaders);
      }

      if (
        authCode.clientId !== clientId ||
        authCode.redirectUri !== redirectUri ||
        new Date(authCode.expiresAt).getTime() <= Date.now()
      ) {
        return c.json({ error: "invalid_grant" }, 400, noStoreHeaders);
      }

      // Mandatory PKCE S256 check using constant-time equality
      const expectedChallenge = await sha256Base64Url(codeVerifier);
      if (!(await timingSafeEqualStrings(expectedChallenge, authCode.codeChallenge))) {
        return c.json(
          { error: "invalid_grant", error_description: "PKCE code_verifier mismatch." },
          400,
          noStoreHeaders,
        );
      }

      const owner = await c.env.DB.prepare(`SELECT "banned" FROM "user" WHERE "id" = ? LIMIT 1`)
        .bind(authCode.userId)
        .first<{ banned: number | null }>();
      if (!owner || owner.banned) {
        return c.json({ error: "access_denied" }, 403, noStoreHeaders);
      }

      const accessToken = randomOpaqueToken("ea_at_", 32);
      const refreshToken = randomOpaqueToken("ea_rt_", 32);
      const nowMs = Date.now();
      await c.env.DB.prepare(
        `INSERT INTO "oauth_access_token"
         ("id", "tokenHash", "refreshTokenHash", "clientId", "userId", "scope", "resource", "expiresAt", "refreshExpiresAt", "createdAt")
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(
          crypto.randomUUID(),
          await sha256Hex(accessToken),
          await sha256Hex(refreshToken),
          clientId,
          authCode.userId,
          authCode.scope,
          authCode.resource,
          new Date(nowMs + ACCESS_TOKEN_TTL_SEC * 1000).toISOString(),
          new Date(nowMs + REFRESH_TOKEN_TTL_SEC * 1000).toISOString(),
          new Date(nowMs).toISOString(),
        )
        .run();

      return c.json(
        {
          access_token: accessToken,
          refresh_token: refreshToken,
          token_type: "Bearer",
          expires_in: ACCESS_TOKEN_TTL_SEC,
          scope: authCode.scope,
        },
        200,
        noStoreHeaders,
      );
    }

    if (grantType === "refresh_token") {
      const refreshToken = params.get("refresh_token")?.trim() ?? "";
      if (!refreshToken || !clientId) {
        return c.json({ error: "invalid_request" }, 400, noStoreHeaders);
      }

      const client = await verifyClient(clientId);
      if (!client) {
        return c.json({ error: "invalid_client" }, 401, noStoreHeaders);
      }

      const refreshHash = await sha256Hex(refreshToken);
      const existing = await c.env.DB.prepare(
        `SELECT t."id", t."clientId", t."userId", t."scope", t."resource", t."refreshExpiresAt", t."revokedAt", u."banned"
         FROM "oauth_access_token" t
         INNER JOIN "user" u ON u."id" = t."userId"
         WHERE t."refreshTokenHash" = ? LIMIT 1`,
      )
        .bind(refreshHash)
        .first<{
          id: string;
          clientId: string;
          userId: string;
          scope: string;
          resource: string | null;
          refreshExpiresAt: string | null;
          revokedAt: string | null;
          banned: number | null;
        }>();

      if (
        !existing ||
        existing.revokedAt ||
        existing.banned ||
        existing.clientId !== clientId ||
        !existing.refreshExpiresAt ||
        new Date(existing.refreshExpiresAt).getTime() <= Date.now()
      ) {
        return c.json({ error: "invalid_grant" }, 400, noStoreHeaders);
      }

      // Rotate refresh token atomically
      const nowMs = Date.now();
      const nowIso = new Date(nowMs).toISOString();
      const revoked = await c.env.DB.prepare(
        `UPDATE "oauth_access_token" SET "revokedAt" = ? WHERE "id" = ? AND "revokedAt" IS NULL`,
      )
        .bind(nowIso, existing.id)
        .run();
      if (Number(revoked.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "invalid_grant" }, 400, noStoreHeaders);
      }

      const nextAccess = randomOpaqueToken("ea_at_", 32);
      const nextRefresh = randomOpaqueToken("ea_rt_", 32);
      await c.env.DB.prepare(
        `INSERT INTO "oauth_access_token"
         ("id", "tokenHash", "refreshTokenHash", "clientId", "userId", "scope", "resource", "expiresAt", "refreshExpiresAt", "createdAt")
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(
          crypto.randomUUID(),
          await sha256Hex(nextAccess),
          await sha256Hex(nextRefresh),
          clientId,
          existing.userId,
          existing.scope,
          existing.resource,
          new Date(nowMs + ACCESS_TOKEN_TTL_SEC * 1000).toISOString(),
          new Date(nowMs + REFRESH_TOKEN_TTL_SEC * 1000).toISOString(),
          nowIso,
        )
        .run();

      return c.json(
        {
          access_token: nextAccess,
          refresh_token: nextRefresh,
          token_type: "Bearer",
          expires_in: ACCESS_TOKEN_TTL_SEC,
          scope: existing.scope,
        },
        200,
        noStoreHeaders,
      );
    }

    return c.json({ error: "unsupported_grant_type" }, 400, noStoreHeaders);
  });

  // RFC 7009 Token Revocation
  app.post("/revoke", async (c) => {
    const bounded = await readBoundedText(c.req.raw.clone(), 8 * 1024);
    if (!bounded.ok) return c.json({ error: "invalid_request" }, 413);
    const contentType = c.req.header("content-type")?.toLowerCase() ?? "";
    let token = "";
    if (contentType.includes("application/json")) {
      try {
        const parsed = JSON.parse(bounded.text) as { token?: unknown };
        if (typeof parsed.token === "string") token = parsed.token.trim();
      } catch {
        // Ignore
      }
    } else {
      token = new URLSearchParams(bounded.text).get("token")?.trim() ?? "";
    }

    if (token) {
      const hash = await sha256Hex(token);
      await c.env.DB.prepare(
        `UPDATE "oauth_access_token" SET "revokedAt" = ?
         WHERE ("tokenHash" = ? OR "refreshTokenHash" = ?) AND "revokedAt" IS NULL`,
      )
        .bind(new Date().toISOString(), hash, hash)
        .run();
    }

    return c.json({ ok: true });
  });

  // OIDC / OAuth 2.1 UserInfo endpoint
  app.get("/userinfo", async (c) => {
    const authHeader = c.req.header("authorization")?.trim() ?? "";
    const token = authHeader.toLowerCase().startsWith("bearer ") ? authHeader.slice(7).trim() : "";
    const verified = await verifyOAuthAccessToken(c.env, token);
    if (!verified) {
      return c.json({ error: "invalid_token" }, 401, {
        "WWW-Authenticate": 'Bearer error="invalid_token"',
      });
    }

    const user = await c.env.DB.prepare(
      `SELECT "id", "email", "name", "image", "emailVerified" FROM "user" WHERE "id" = ? LIMIT 1`,
    )
      .bind(verified.userId)
      .first<{
        id: string;
        email: string;
        name: string;
        image: string | null;
        emailVerified: number;
      }>();
    if (!user) {
      return c.json({ error: "invalid_token" }, 401);
    }

    return c.json({
      sub: user.id,
      email: user.email,
      email_verified: Boolean(user.emailVerified),
      name: user.name,
      picture: user.image,
      scope: verified.scopes.join(" "),
    });
  });

  return app;
}
