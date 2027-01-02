import { Hono } from "hono";
import {
  checkEdgeRateLimit,
  getClientIp,
  isOriginAllowed,
  readBoundedText,
  verifyTurnstileToken,
} from "@edge-auth/cloudflare";
import { createAuth, recordAuditLog } from "./auth.js";
import { isAllowedRedirectUrl, isTripleGatedDevAllowed, resolveConfig } from "./config.js";
import { ensureAutoMigrated } from "./db/auto-migrate.js";
import type { EdgeAuthEnv } from "./env.js";
import { discoverSsoProviderByEmail } from "./providers.js";
import { createAccountRoutes } from "./routes/account.js";
import { createAdminRoutes } from "./routes/admin.js";
import { createApiKeyRoutes } from "./routes/api-keys.js";
import { createDevInboxRoutes } from "./routes/dev-inbox.js";
import { renderLlmsTxt } from "./routes/llms.js";
import {
  createOAuthProviderRoutes,
  renderOAuthAuthorizationServerMetadata,
  renderOAuthProtectedResourceMetadata,
} from "./routes/oauth-provider.js";
import { createWaitlistRoutes } from "./routes/waitlist.js";

export { EdgeAuthService } from "./rpc.js";

const MAX_API_BODY_BYTES = 128 * 1024; // 128 KiB hard cap against memory exhaustion

// Human browser auth mutations protected by Turnstile (never applied to agent API-key routes)
const TURNSTILE_ACTION_BY_PATH: Record<string, string> = {
  "/api/auth/sign-up/email": "signup",
  "/api/auth/sign-in/email": "login",
  "/api/auth/request-password-reset": "reset-password",
  "/api/auth/sign-in/magic-link": "magic-link",
  "/api/auth/email-otp/send-verification-otp": "email-otp",
  // Only mounted when ANONYMOUS_LOGIN="true"; every call writes a user + session row to D1
  "/api/auth/sign-in/anonymous": "anonymous",
};

const app = new Hono<{ Bindings: EdgeAuthEnv }>();

// Baseline hardening headers + opt-in self-hosted workerd D1 auto-migration
app.use("*", async (c, next) => {
  await ensureAutoMigrated(c.env);
  await next();
  c.header("X-Content-Type-Options", "nosniff");
  c.header("X-Frame-Options", "DENY");
  c.header("Referrer-Policy", "strict-origin-when-cross-origin");
  c.header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");

  const hasTurnstile = Boolean(c.env.TURNSTILE_SITE_KEY && c.env.TURNSTILE_SECRET);
  const scriptSrc = hasTurnstile
    ? "script-src 'self' https://challenges.cloudflare.com"
    : "script-src 'self'";
  const frameSrc = hasTurnstile
    ? "frame-src https://challenges.cloudflare.com"
    : "frame-src 'none'";
  c.header(
    "Content-Security-Policy",
    `default-src 'self'; ${scriptSrc}; style-src 'self' 'unsafe-inline'; img-src 'self' https: data:; connect-src 'self' https://challenges.cloudflare.com; ${frameSrc}; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'`,
  );

  if (new URL(c.req.url).protocol === "https:") {
    c.header("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
});

// Strict origin-checked CORS for `/api/*`
app.use("/api/*", async (c, next) => {
  const origin = c.req.header("origin");
  if (origin) {
    try {
      const config = resolveConfig(c.env, c.req.raw);
      const allowedPatterns = [config.baseUrl, ...config.trustedOriginPatterns];
      if (isOriginAllowed(origin, allowedPatterns)) {
        c.header("Access-Control-Allow-Origin", origin);
        c.header("Access-Control-Allow-Credentials", "true");
        c.header(
          "Access-Control-Allow-Headers",
          "Content-Type, Authorization, X-API-Key, X-Turnstile-Token, X-Edge-Auth-Invite-Code",
        );
        c.header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
        c.header("Vary", "Origin");
      }
    } catch {
      // Fail closed if config invalid
    }
  }
  if (c.req.method === "OPTIONS") {
    return c.body(null, 204);
  }
  await next();
});

// Public health check — intentionally minimal (zero info disclosure!)
app.get("/api/edge-auth/health", (c) => {
  return c.json({ status: "ok" });
});

// Public runtime config for Hosted UI (zero secrets!)
app.get("/api/edge-auth/config", (c) => {
  const config = resolveConfig(c.env, c.req.raw);
  return c.json(
    {
      brandName: config.brandName,
      brandLogoUrl: config.brandLogoUrl ?? null,
      brandAccentColor: config.brandAccentColor,
      hostedUiEnabled: config.hostedUiEnabled,
      passwordLogin: config.passwordLogin,
      allowSignup: config.allowSignup,
      waitlistEnabled: config.waitlistEnabled,
      anonymousLogin: config.anonymousLogin,
      organizationsEnabled: config.organizationsEnabled,
      deviceAuthEnabled: config.deviceAuthEnabled,
      oauthProviderEnabled: config.oauthProviderEnabled,
      adminImpersonation: config.adminImpersonation,
      checkBreachedPasswords: config.checkBreachedPasswords,
      socialProviders: config.oauthProviders.map((p) => p.id),
      oauthProviders: config.oauthProviders,
      ssoDiscoveryEnabled: config.customOAuthProviders.some((p) => (p.domains?.length ?? 0) > 0),
      passkeys: true,
      passkeyRpId: config.passkeyRpId ?? null,
      magicLink: config.hasRealEmailTransport || isTripleGatedDevAllowed(c.env, c.req.raw),
      emailOtp: config.hasRealEmailTransport || isTripleGatedDevAllowed(c.env, c.req.raw),
      turnstileSiteKey: config.turnstile.enabled ? config.turnstile.siteKey : null,
      devInboxEnabled: isTripleGatedDevAllowed(c.env, c.req.raw),
    },
    200,
    { "Cache-Control": "public, max-age=60" },
  );
});

// Validates hosted post-auth ?redirect= URLs against server TRUSTED_ORIGINS & PROXY_ORIGINS
app.post("/api/edge-auth/redirect/check", async (c) => {
  const config = resolveConfig(c.env, c.req.raw);
  const bounded = await readBoundedText(c.req.raw, 4096);
  if (!bounded.ok) {
    return c.json({ error: "EDGE_AUTH_PAYLOAD_TOO_LARGE" }, 413);
  }
  let candidate = "";
  try {
    const parsed = JSON.parse(bounded.text) as { url?: unknown };
    if (typeof parsed.url === "string") candidate = parsed.url;
  } catch {
    return c.json({ allowed: false, url: null });
  }
  const safeUrl = isAllowedRedirectUrl(candidate, config);
  return c.json({ allowed: Boolean(safeUrl), url: safeUrl });
});

// Rate-limited enterprise SSO email-domain auto-discovery
app.post("/api/edge-auth/sso/discover", async (c) => {
  const config = resolveConfig(c.env, c.req.raw);
  const ip = getClientIp(c.req.raw, {
    isDev: !config.isProduction,
    trustedProxyIpHeader: config.trustedProxyIpHeader,
    trustedProxyHops: config.trustedProxyHops,
  });
  const rl = await checkEdgeRateLimit(c.env.AUTH_RATE_LIMITER, `sso-discover:${ip}`);
  if (!rl.allowed) {
    return c.json({ error: "EDGE_AUTH_RATE_LIMITED" }, 429, { "Retry-After": "60" });
  }

  const bounded = await readBoundedText(c.req.raw, 4096);
  if (!bounded.ok) {
    return c.json({ error: "EDGE_AUTH_PAYLOAD_TOO_LARGE" }, 413);
  }

  let email = "";
  try {
    const parsed = JSON.parse(bounded.text) as { email?: unknown };
    if (typeof parsed.email === "string") email = parsed.email;
  } catch {
    return c.json({ provider: null });
  }

  return c.json({
    provider: discoverSsoProviderByEmail(email, config.customOAuthProviders),
  });
});

// Standard OIDC / JWKS discovery alias at root `/.well-known/jwks.json`
app.get("/.well-known/jwks.json", async (c) => {
  const auth = createAuth(c.env, c.executionCtx, c.req.raw);
  const jwksReq = new Request(new URL("/api/auth/jwks", c.req.url), {
    method: "GET",
    headers: c.req.raw.headers,
  });
  const res = await auth.handler(jwksReq);
  const out = new Response(res.body, res);
  out.headers.set("Cache-Control", "public, max-age=300");
  return out;
});

// RFC 8414 OAuth 2.1 / MCP Authorization Server metadata (opt-in via OAUTH_PROVIDER_ENABLED=true)
app.get("/.well-known/oauth-authorization-server", (c) => {
  const config = resolveConfig(c.env, c.req.raw);
  if (!config.oauthProviderEnabled) {
    return c.json({ error: "Not found" }, 404);
  }
  return c.json(renderOAuthAuthorizationServerMetadata(config), 200, {
    "Cache-Control": "public, max-age=300",
    "Access-Control-Allow-Origin": "*",
  });
});

// RFC 9728 OAuth 2.1 / MCP Protected Resource metadata
app.get("/.well-known/oauth-protected-resource", (c) => {
  const config = resolveConfig(c.env, c.req.raw);
  if (!config.oauthProviderEnabled) {
    return c.json({ error: "Not found" }, 404);
  }
  return c.json(renderOAuthProtectedResourceMetadata(config), 200, {
    "Cache-Control": "public, max-age=300",
    "Access-Control-Allow-Origin": "*",
  });
});

// Toggleable public `/llms.txt` for coding agents
app.get("/llms.txt", (c) => {
  const config = resolveConfig(c.env, c.req.raw);
  if (!config.publicLlmsTxt) {
    return c.text("Not found", 404);
  }
  return c.text(renderLlmsTxt(config), 200, {
    "Content-Type": "text/plain; charset=utf-8",
    "Cache-Control": "public, max-age=300",
  });
});

// OAuth 2.1 / MCP Authorization Server (`/api/oauth/*`, gated on OAUTH_PROVIDER_ENABLED)
app.route("/api/oauth", createOAuthProviderRoutes());

// Public Waitlist & Invite Codes (`/api/edge-auth/waitlist/*`, gated on WAITLIST_ENABLED)
app.route("/api/edge-auth/waitlist", createWaitlistRoutes());

// Self-service Account helpers (`/api/edge-auth/account/*`)
app.route("/api/edge-auth/account", createAccountRoutes());

// Self-service Agent API Keys (`/api/edge-auth/api-keys/*`)
app.route("/api/edge-auth/api-keys", createApiKeyRoutes());

// Admin-gated management & diagnostics routes (`/api/edge-auth/admin/*` + `/api/edge-auth/doctor`)
const adminRoutes = createAdminRoutes();
app.route("/api/edge-auth/admin", adminRoutes);
app.get("/api/edge-auth/doctor", (c) => {
  const forwarded = new Request(new URL("/doctor", c.req.url), c.req.raw);
  return adminRoutes.fetch(forwarded, c.env, c.executionCtx);
});

// Triple-gated Dev Email Inbox routes (`/__dev/emails/*`)
app.route("/__dev/emails", createDevInboxRoutes());

// Better Auth core handler with Layer-1 flood shield, body bounds, and Turnstile enforcement
app.all("/api/auth/*", async (c) => {
  const config = resolveConfig(c.env, c.req.raw);
  // Normalize slashes and casing so trailing-slash / case tricks cannot bypass Turnstile or rate limits
  const normalizedPath = new URL(c.req.url).pathname
    .replace(/\/+/g, "/")
    .replace(/\/$/, "")
    .toLowerCase();

  // Enforce opt-in ADMIN_IMPERSONATION invariant at the sink (blocks direct Better Auth endpoint)
  if (normalizedPath === "/api/auth/admin/impersonate-user" && !config.adminImpersonation) {
    return c.json({ error: "EDGE_AUTH_IMPERSONATION_DISABLED" }, 403);
  }

  // Enforce bounded request body on write methods
  let rawBodyText: string | undefined;
  if (c.req.method !== "GET" && c.req.method !== "HEAD") {
    const bounded = await readBoundedText(c.req.raw.clone(), MAX_API_BODY_BYTES);
    if (!bounded.ok) {
      return c.json({ error: "EDGE_AUTH_PAYLOAD_TOO_LARGE" }, 413);
    }
    rawBodyText = bounded.text;

    // Layer-1 zero-D1-write flood shield via Workers Rate Limiting binding
    const ip = getClientIp(c.req.raw, {
      isDev: !config.isProduction,
      trustedProxyIpHeader: config.trustedProxyIpHeader,
      trustedProxyHops: config.trustedProxyHops,
    });
    const rl = await checkEdgeRateLimit(c.env.AUTH_RATE_LIMITER, `auth:${ip}:${normalizedPath}`);
    if (!rl.allowed) {
      return c.json({ error: "EDGE_AUTH_RATE_LIMITED" }, 429, {
        "Retry-After": "60",
      });
    }

    // Canonical Turnstile Siteverify on human browser auth mutations only
    const expectedAction = TURNSTILE_ACTION_BY_PATH[normalizedPath];
    if (expectedAction && config.turnstile.enabled && config.turnstile.secret) {
      let token = c.req.header("x-turnstile-token") ?? null;
      if (!token && rawBodyText) {
        try {
          const parsed = JSON.parse(rawBodyText) as Record<string, unknown>;
          if (typeof parsed["cf-turnstile-response"] === "string") {
            token = parsed["cf-turnstile-response"];
          } else if (typeof parsed.turnstileToken === "string") {
            token = parsed.turnstileToken;
          }
        } catch {
          // Non-JSON body
        }
      }

      const verify = await verifyTurnstileToken({
        secret: config.turnstile.secret,
        token,
        expectedAction,
        expectedHostnames: config.turnstile.hostnames,
        remoteIp: ip !== "unknown" ? ip : undefined,
      });

      if (!verify.ok) {
        return c.json({ error: "EDGE_AUTH_TURNSTILE_FAILED" }, 403);
      }
    }
  }

  // Pass pre-resolved config so we never re-parse env vars per request
  const auth = createAuth(c.env, c.executionCtx, c.req.raw, config);
  const res = await auth.handler(c.req.raw);
  if (normalizedPath === "/api/auth/admin/stop-impersonating" && res.ok) {
    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "admin.impersonate_stopped",
        request: c.req.raw,
      }),
    );
  }
  return res;
});

// Static Assets fallback for Hosted Login UI & Admin Dashboard
app.all("*", async (c) => {
  try {
    const config = resolveConfig(c.env, c.req.raw);
    if (!config.hostedUiEnabled) {
      return c.json({ error: "Not found" }, 404);
    }
  } catch {
    return c.json({ error: "Service misconfigured" }, 500);
  }

  if (c.env.ASSETS) {
    // Re-wrap so the hardening middleware can set headers (fetched responses are immutable)
    const assetRes = await c.env.ASSETS.fetch(c.req.raw);
    return new Response(assetRes.body, assetRes);
  }
  return c.json({ error: "Not found" }, 404);
});

// Fail-closed global error handler (never leaks stack traces or internal SQL errors)
app.onError((err, c) => {
  console.error(
    JSON.stringify({
      level: "error",
      source: "edge-auth",
      event: "unhandled_error",
      path: new URL(c.req.url).pathname,
      message: err instanceof Error ? err.message : "Unknown error",
    }),
  );
  return c.json({ error: "EDGE_AUTH_INTERNAL_ERROR" }, 500);
});

export default {
  fetch: app.fetch,
  async scheduled(_controller: ScheduledController, env: EdgeAuthEnv, ctx: ExecutionContext) {
    await ensureAutoMigrated(env);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const rateLimitCutoffMs = nowMs - 24 * 60 * 60 * 1000;
    const retentionDays = Math.min(
      Math.max(Number.parseInt(env.AUDIT_LOG_RETENTION_DAYS ?? "90", 10) || 90, 1),
      3650,
    );
    const auditCutoffIso = new Date(nowMs - retentionDays * 86_400_000).toISOString();

    ctx.waitUntil(
      Promise.all([
        env.DB.prepare(`DELETE FROM "session" WHERE "expiresAt" <= ?`).bind(nowIso).run(),
        env.DB.prepare(`DELETE FROM "verification" WHERE "expiresAt" <= ?`).bind(nowIso).run(),
        env.DB.prepare(`DELETE FROM "rateLimit" WHERE "lastRequest" <= ?`)
          .bind(rateLimitCutoffMs)
          .run(),
        env.DB.prepare(`DELETE FROM "audit_log" WHERE "createdAt" <= ?`).bind(auditCutoffIso).run(),
        env.DB.prepare(`DELETE FROM "deviceCode" WHERE "expiresAt" <= ?`)
          .bind(nowIso)
          .run()
          .catch(() => {}),
        env.DB.prepare(`DELETE FROM "oauth_auth_code" WHERE "expiresAt" <= ?`)
          .bind(nowIso)
          .run()
          .catch(() => {}),
        env.DB.prepare(
          `DELETE FROM "oauth_access_token" WHERE ("expiresAt" <= ? AND ("refreshExpiresAt" IS NULL OR "refreshExpiresAt" <= ?)) OR ("revokedAt" IS NOT NULL AND "revokedAt" <= ?)`,
        )
          .bind(nowIso, nowIso, auditCutoffIso)
          .run()
          .catch(() => {}),
        env.DB.prepare(`DELETE FROM "webhook_delivery" WHERE "createdAt" <= ?`)
          .bind(auditCutoffIso)
          .run()
          .catch(() => {}),
      ]),
    );
  },
} satisfies ExportedHandler<EdgeAuthEnv>;
