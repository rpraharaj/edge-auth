import { Hono } from "hono";
import {
  checkEdgeRateLimit,
  createPbkdf2PasswordHasher,
  deliverWebhookPayload,
  EmailDeliveryError,
  getClientIp,
  readBoundedText,
  renderAuthEmail,
} from "@edge-auth/cloudflare";
import {
  createAuth,
  createWorkerEmailSender,
  emitLifecycleEvent,
  recordAuditLog,
  recordWebhookDelivery,
} from "../auth.js";
import { isTripleGatedDevAllowed, resolveConfig } from "../config.js";
import type { EdgeAuthEnv } from "../env.js";
import { isCsrfRequestAllowed } from "../middleware/csrf.js";
import { BUILTIN_OAUTH_PROVIDERS } from "../providers.js";
import { runDoctor } from "../rpc.js";

interface AdminVariables {
  adminUserId: string;
  adminEmail: string;
}

const SIMPLE_EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MAX_ADMIN_BODY_BYTES = 128 * 1024;

function randomTokenHex(byteLength = 24): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Admin-only management & diagnostics API.
 * Strictly requires:
 * 1. CSRF Origin / Sec-Fetch-Site validation on state-changing methods
 * 2. Verified, non-banned session with `role === "admin"`
 * 3. Bounded request bodies and Layer-1 edge rate limiting on write mutations
 */
export function createAdminRoutes(): Hono<{ Bindings: EdgeAuthEnv; Variables: AdminVariables }> {
  const app = new Hono<{ Bindings: EdgeAuthEnv; Variables: AdminVariables }>();

  app.use("*", async (c, next) => {
    const config = resolveConfig(c.env, c.req.raw);

    if (!isCsrfRequestAllowed(c.req.raw, config)) {
      return c.json({ error: "EDGE_AUTH_CSRF_REJECTED" }, 403);
    }

    if (c.req.method !== "GET" && c.req.method !== "HEAD") {
      const bounded = await readBoundedText(c.req.raw.clone(), MAX_ADMIN_BODY_BYTES);
      if (!bounded.ok) {
        return c.json({ error: "EDGE_AUTH_PAYLOAD_TOO_LARGE" }, 413);
      }
      const ip = getClientIp(c.req.raw, {
        isDev: !config.isProduction,
        trustedProxyIpHeader: config.trustedProxyIpHeader,
        trustedProxyHops: config.trustedProxyHops,
      });
      const rl = await checkEdgeRateLimit(c.env.AUTH_RATE_LIMITER, `admin:${ip}`);
      if (!rl.allowed) {
        return c.json({ error: "EDGE_AUTH_RATE_LIMITED" }, 429, { "Retry-After": "60" });
      }
    }

    const auth = createAuth(c.env, c.executionCtx, c.req.raw, config);
    const session = await auth.api.getSession({ headers: c.req.raw.headers });
    const user = session?.user as
      | { id: string; email?: string | null; role?: string | null; banned?: boolean | null }
      | undefined;

    if (!user) {
      return c.json({ error: "EDGE_AUTH_UNAUTHENTICATED" }, 401);
    }
    if (user.banned || user.role !== "admin") {
      return c.json({ error: "EDGE_AUTH_FORBIDDEN" }, 403);
    }
    c.set("adminUserId", user.id);
    c.set("adminEmail", user.email ?? "");
    await next();
  });

  app.get("/doctor", async (c) => {
    const report = await runDoctor(c.env, c.req.raw);
    return c.json(report);
  });

  /**
   * Returns the complete provider setup catalog with exact Callback URLs,
   * console links, required Wrangler secret names, and live active status.
   * Never exposes secret values.
   */
  app.get("/providers", (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const devInboxAllowed = isTripleGatedDevAllowed(c.env, c.req.raw);

    const methods = [
      {
        id: "password",
        name: "Email & Password",
        enabled: config.passwordLogin,
        note: `Hasher: ${config.passwordHasher.toUpperCase()} · Sign-ups ${config.allowSignup ? "open" : "invite-only"}`,
        envVars: ["PASSWORD_LOGIN", "ALLOW_SIGNUP", "PASSWORD_HASHER"],
      },
      {
        id: "passkeys",
        name: "Passkeys (WebAuthn)",
        enabled: true,
        note: `RP ID: ${config.passkeyRpId ?? "auto"} · Works out of the box`,
        envVars: ["PASSKEY_RP_ID", "PASSKEY_RP_NAME"],
      },
      {
        id: "email-otp",
        name: "6-Digit Email OTP & Magic Link",
        enabled: config.hasRealEmailTransport || devInboxAllowed,
        note: config.hasRealEmailTransport
          ? `Active via ${c.env.EMAIL ? "Cloudflare Email Service" : c.env.RESEND_API_KEY?.trim() ? "Resend" : "Signed Email Webhook"}`
          : devInboxAllowed
            ? "Active in local Dev Inbox"
            : "Configure Cloudflare Email Service, RESEND_API_KEY, or EMAIL_WEBHOOK_URL + EMAIL_FROM",
        envVars: ["EMAIL_FROM", "EMAIL_REPLY_TO", "RESEND_API_KEY", "EMAIL_WEBHOOK_URL"],
      },
      {
        id: "anonymous",
        name: "Anonymous Guests",
        enabled: config.anonymousLogin,
        note: config.anonymousLogin
          ? "Active · Turnstile action 'anonymous' · 5/min/IP · writes a D1 user row per guest"
          : "Optional guest sessions (set ANONYMOUS_LOGIN=true)",
        envVars: ["ANONYMOUS_LOGIN"],
      },
      {
        id: "organizations",
        name: "Organizations (Multi-Tenant RBAC)",
        enabled: config.organizationsEnabled,
        note: config.organizationsEnabled
          ? "Active · Teams, member roles, and org invite emails enabled"
          : "Optional B2B teams & invitations (set ORGANIZATIONS_ENABLED=true)",
        envVars: ["ORGANIZATIONS_ENABLED"],
      },
      {
        id: "turnstile",
        name: "Cloudflare Turnstile WAF",
        enabled: config.turnstile.enabled,
        note: config.turnstile.enabled
          ? `Hostnames: ${config.turnstile.hostnames.join(", ")}`
          : "Optional bot protection for human sign-in/sign-up forms",
        envVars: ["TURNSTILE_SITE_KEY", "TURNSTILE_SECRET", "TURNSTILE_HOSTNAMES"],
      },
      {
        id: "device-auth",
        name: "Device Authorization (CLI / Headless Agents)",
        enabled: config.deviceAuthEnabled,
        note: config.deviceAuthEnabled
          ? `Active · RFC 8628 device flow at ${config.baseUrl}/auth/device`
          : "Optional CLI/agent device codes (set DEVICE_AUTH_ENABLED=true)",
        envVars: ["DEVICE_AUTH_ENABLED"],
      },
      {
        id: "oauth-provider",
        name: "OAuth 2.1 / MCP Authorization Server",
        enabled: config.oauthProviderEnabled,
        note: config.oauthProviderEnabled
          ? `Active · PKCE S256 · DCR ${config.oauthDynamicClientRegistration ? "on" : "off"}`
          : "Optional remote MCP & OAuth 2.1 IdP (set OAUTH_PROVIDER_ENABLED=true)",
        envVars: ["OAUTH_PROVIDER_ENABLED", "OAUTH_DYNAMIC_CLIENT_REGISTRATION"],
      },
      {
        id: "hibp",
        name: "Breached Password Check (HIBP)",
        enabled: config.checkBreachedPasswords,
        note: config.checkBreachedPasswords
          ? "Active · k-anonymity SHA-1 prefix check on signup/reset/change"
          : "Optional breached password screening (set CHECK_BREACHED_PASSWORDS=true)",
        envVars: ["CHECK_BREACHED_PASSWORDS"],
      },
      {
        id: "waitlist",
        name: "Waitlist & Invite Codes",
        enabled: config.waitlistEnabled,
        note: config.waitlistEnabled
          ? "Active · Visitors can join waitlist; approved invites bypass ALLOW_SIGNUP=false"
          : "Optional launch waitlist queue (set WAITLIST_ENABLED=true)",
        envVars: ["WAITLIST_ENABLED", "ALLOW_SIGNUP"],
      },
      {
        id: "impersonation",
        name: "Admin User Impersonation",
        enabled: config.adminImpersonation,
        note: config.adminImpersonation
          ? "Active · 1-hour audited support sessions (non-admin targets only)"
          : "Disabled by default (set ADMIN_IMPERSONATION=true)",
        envVars: ["ADMIN_IMPERSONATION"],
      },
    ];

    const builtin = BUILTIN_OAUTH_PROVIDERS.map((def) => ({
      id: def.id,
      name: def.name,
      category: def.category,
      kind: "builtin" as const,
      enabled: Boolean(config.socialProviders[def.id]),
      callbackUrl: `${config.baseUrl}/api/auth/callback/${def.id}`,
      consoleUrl: def.consoleUrl,
      envVars: [
        `${def.envPrefix}_CLIENT_ID`,
        `${def.envPrefix}_CLIENT_SECRET`,
        ...(def.optionalEnvVars ?? []),
      ],
      setupNote: def.setupNote,
    }));

    const custom = config.customOAuthProviders.map((entry) => ({
      id: entry.providerId,
      name: entry.name,
      category: "custom" as const,
      kind: "custom" as const,
      enabled: true,
      callbackUrl: `${config.baseUrl}/api/auth/callback/${entry.providerId}`,
      consoleUrl: null,
      envVars: ["CUSTOM_OAUTH_PROVIDERS"],
      setupNote: [
        entry.discoveryUrl
          ? `OIDC Discovery: ${entry.discoveryUrl}`
          : `Custom OAuth 2.0 (PKCE ${entry.pkce ? "on" : "off"})`,
        entry.domains?.length ? `SSO domains: ${entry.domains.join(", ")}` : null,
        entry.hideFromLoginButtons ? "Hidden button (domain discovery only)" : null,
      ]
        .filter(Boolean)
        .join(" · "),
    }));

    return c.json({
      baseUrl: config.baseUrl,
      methods,
      providers: [...builtin, ...custom],
    });
  });

  /**
   * Sends a diagnostic test email via the active transport (Cloudflare Email Service,
   * Resend, Signed Email Webhook, or local Dev Inbox) and returns structured remediation hints.
   */
  app.post("/test-email", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const body = (await c.req.json().catch(() => ({}))) as { to?: string };
    const recipient = (body.to?.trim() || c.get("adminEmail")).toLowerCase();

    if (!recipient || !SIMPLE_EMAIL_RE.test(recipient)) {
      return c.json({ ok: false, error: "Provide a valid recipient email address." }, 400);
    }

    const sender = createWorkerEmailSender(c.env, config, c.req.raw);
    if (sender.transport === "noop") {
      return c.json(
        {
          ok: false,
          transport: "noop",
          code: "E_TRANSPORT_UNCONFIGURED",
          error: "No email transport is configured.",
          remediation:
            'Add "send_email": [{ "name": "EMAIL" }] + EMAIL_FROM, or set RESEND_API_KEY / EMAIL_WEBHOOK_URL + EMAIL_FROM.',
        },
        400,
      );
    }

    const rendered = renderAuthEmail({
      brandName: config.brandName,
      brandAccentColor: config.brandAccentColor,
      heading: "Email delivery test succeeded",
      body: `This diagnostic email was sent from ${config.brandName} using the "${sender.transport}" transport.`,
      footer: `Sent from ${config.baseUrl} by an administrator.`,
    });

    try {
      const outcome = await sender.send({
        to: recipient,
        subject: `[${config.brandName}] Email delivery test`,
        ...rendered,
        meta: { kind: "test" },
      });

      c.executionCtx.waitUntil(
        recordAuditLog(c.env, {
          event: "admin.test_email_sent",
          userId: c.get("adminUserId"),
          request: c.req.raw,
          metadata: { transport: outcome.transport },
        }),
      );

      return c.json({
        ok: true,
        transport: outcome.transport,
        to: recipient,
        messageId: outcome.messageId ?? null,
      });
    } catch (err) {
      if (err instanceof EmailDeliveryError) {
        return c.json(
          {
            ok: false,
            transport: err.transport,
            code: err.code,
            error: err.message,
            remediation: err.remediation ?? null,
          },
          502,
        );
      }
      return c.json(
        {
          ok: false,
          transport: sender.transport,
          code: "E_DELIVERY_FAILED",
          error: err instanceof Error ? err.message : "Test email delivery failed.",
        },
        502,
      );
    }
  });

  app.get("/users", async (c) => {
    const query = (c.req.query("q")?.trim() ?? "").slice(0, 120);
    const status = c.req.query("status")?.trim().toLowerCase() ?? "";
    const limit = Math.min(Math.max(Number(c.req.query("limit") ?? 50) || 50, 1), 100);
    const offset = Math.min(Math.max(Number(c.req.query("offset") ?? 0) || 0, 0), 100_000);

    // Escape LIKE wildcards so a search for "a_b" or "50%" matches literally
    const like = `%${query.replace(/[\\%_]/g, (ch) => `\\${ch}`)}%`;
    const where: string[] = [];
    const binds: unknown[] = [];
    if (query) {
      where.push(`("email" LIKE ? ESCAPE '\\' OR "name" LIKE ? ESCAPE '\\')`);
      binds.push(like, like);
    }
    if (status === "admin") where.push(`"role" = 'admin'`);
    else if (status === "banned") where.push(`"banned" = 1`);
    else if (status === "unverified") where.push(`"emailVerified" = 0`);
    else if (status === "verified") where.push(`"emailVerified" = 1`);
    const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";

    const [page, counts] = await c.env.DB.batch([
      c.env.DB.prepare(
        `SELECT "id", "name", "email", "emailVerified", "role", "banned", "banReason", "isAnonymous", "createdAt", "updatedAt"
         FROM "user" ${whereSql} ORDER BY "createdAt" DESC, "id" DESC LIMIT ? OFFSET ?`,
      ).bind(...binds, limit + 1, offset),
      c.env.DB.prepare(
        `SELECT COUNT(*) AS "total",
                SUM(CASE WHEN "emailVerified" = 1 THEN 1 ELSE 0 END) AS "verified",
                SUM(CASE WHEN "role" = 'admin' THEN 1 ELSE 0 END) AS "admins",
                SUM(CASE WHEN "banned" = 1 THEN 1 ELSE 0 END) AS "banned"
         FROM "user"`,
      ),
    ]);
    const rows = (page?.results ?? []) as unknown[];
    const stats = (counts?.results?.[0] ?? {}) as Record<string, number | null>;
    const hasMore = rows.length > limit;
    return c.json({
      users: rows.slice(0, limit),
      nextOffset: hasMore ? offset + limit : null,
      stats: {
        total: Number(stats.total ?? 0),
        verified: Number(stats.verified ?? 0),
        admins: Number(stats.admins ?? 0),
        banned: Number(stats.banned ?? 0),
      },
    });
  });

  /**
   * Admin user invitation: works even when public `ALLOW_SIGNUP="false"`.
   * Creates the user + unguessable credential placeholder, generates a 48-hour
   * Better Auth `reset-password` verification token, and emails a branded setup link.
   */
  app.post("/users/invite", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const body = (await c.req.json().catch(() => ({}))) as {
      email?: string;
      name?: string;
      role?: string;
    };

    const email = body.email?.trim().toLowerCase() ?? "";
    const rawName = (body.name ?? "")
      .replace(/[\r\n]+/g, " ")
      .trim()
      .slice(0, 120);
    const name = rawName || email.split("@")[0]?.slice(0, 120) || "User";
    const role = body.role === "admin" ? "admin" : "user";

    if (!email || email.length > 254 || !SIMPLE_EMAIL_RE.test(email)) {
      return c.json({ error: "Provide a valid email address." }, 400);
    }

    const sender = createWorkerEmailSender(c.env, config, c.req.raw);
    if (sender.transport === "noop") {
      return c.json(
        {
          error:
            "Configure an email transport (Cloudflare Email Service or Resend) before inviting users.",
        },
        400,
      );
    }

    const existing = await c.env.DB.prepare(
      `SELECT "id" FROM "user" WHERE lower("email") = ? LIMIT 1`,
    )
      .bind(email)
      .first<{ id: string }>();
    if (existing) {
      return c.json({ error: "A user with this email already exists." }, 409);
    }

    const userId = crypto.randomUUID();
    const accountId = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const hasher = createPbkdf2PasswordHasher();
    const unguessableHash = await hasher.hash(randomTokenHex(32));

    try {
      await c.env.DB.batch([
        c.env.DB.prepare(
          `INSERT INTO "user" ("id", "name", "email", "emailVerified", "role", "banned", "isAnonymous", "createdAt", "updatedAt")
           VALUES (?, ?, ?, 1, ?, 0, 0, ?, ?)`,
        ).bind(userId, name, email, role, nowIso, nowIso),
        c.env.DB.prepare(
          `INSERT INTO "account" ("id", "accountId", "providerId", "userId", "password", "createdAt", "updatedAt")
           VALUES (?, ?, 'credential', ?, ?, ?, ?)`,
        ).bind(accountId, userId, userId, unguessableHash, nowIso, nowIso),
      ]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (msg.toUpperCase().includes("UNIQUE")) {
        return c.json({ error: "A user with this email already exists." }, 409);
      }
      throw err;
    }

    const token = randomTokenHex(24);
    const expiresAt = new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString();
    await c.env.DB.prepare(
      `INSERT INTO "verification" ("id", "identifier", "value", "expiresAt", "createdAt", "updatedAt")
       VALUES (?, ?, ?, ?, ?, ?)`,
    )
      .bind(crypto.randomUUID(), `reset-password:${token}`, userId, expiresAt, nowIso, nowIso)
      .run();

    const inviteUrl = `${config.baseUrl}/auth/reset-password?token=${encodeURIComponent(token)}`;
    const rendered = renderAuthEmail({
      brandName: config.brandName,
      brandAccentColor: config.brandAccentColor,
      heading: `You're invited to ${config.brandName}`,
      body: `Hi ${name}, an administrator created your ${config.brandName} account${role === "admin" ? " with administrator access" : ""}. Click below to set your password and sign in (link expires in 48 hours).`,
      ctaLabel: "Accept Invite & Set Password",
      ctaUrl: inviteUrl,
    });

    let emailSent = true;
    let deliveryError: { code: string; message: string; remediation?: string } | null = null;
    try {
      await sender.send({
        to: email,
        subject: `You're invited to ${config.brandName}`,
        ...rendered,
        meta: { kind: "invite", url: inviteUrl },
      });
    } catch (err) {
      emailSent = false;
      deliveryError =
        err instanceof EmailDeliveryError
          ? { code: err.code, message: err.message, remediation: err.remediation }
          : {
              code: "E_DELIVERY_FAILED",
              message: err instanceof Error ? err.message : "Invite email delivery failed.",
            };
    }

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "admin.user_invited",
        userId,
        request: c.req.raw,
        metadata: { actorAdminId: c.get("adminUserId"), role, emailSent },
      }),
    );

    emitLifecycleEvent(c.env, config, c.executionCtx, "user.created", {
      userId,
      email,
      name,
      emailVerified: true,
      invited: true,
    });

    if (!emailSent) {
      return c.json(
        {
          ok: false,
          userId,
          emailSent: false,
          error: deliveryError?.message ?? "User created, but invite email failed to deliver.",
          code: deliveryError?.code,
          remediation: deliveryError?.remediation,
        },
        502,
      );
    }

    return c.json({ ok: true, userId, email, role, transport: sender.transport }, 201);
  });

  /**
   * Admin-initiated password reset email for a specific user.
   */
  app.post("/users/:id/send-reset", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const targetUserId = c.req.param("id");
    const target = await c.env.DB.prepare(`SELECT "id", "email" FROM "user" WHERE "id" = ? LIMIT 1`)
      .bind(targetUserId)
      .first<{ id: string; email: string }>();

    if (!target) {
      return c.json({ error: "User not found." }, 404);
    }

    const sender = createWorkerEmailSender(c.env, config, c.req.raw);
    if (sender.transport === "noop") {
      return c.json(
        { error: "Configure Cloudflare Email Service or Resend before sending reset emails." },
        400,
      );
    }

    const auth = createAuth(c.env, c.executionCtx, c.req.raw, config);
    await auth.api.requestPasswordReset({
      body: {
        email: target.email,
        redirectTo: `${config.baseUrl}/auth/reset-password`,
      },
    });

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "admin.password_reset_sent",
        userId: target.id,
        request: c.req.raw,
        metadata: { actorAdminId: c.get("adminUserId"), transport: sender.transport },
      }),
    );

    return c.json({ ok: true, transport: sender.transport });
  });

  /**
   * Admin-initiated verification email resend for an unverified user.
   */
  app.post("/users/:id/resend-verification", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const targetUserId = c.req.param("id");
    const target = await c.env.DB.prepare(
      `SELECT "id", "email", "emailVerified" FROM "user" WHERE "id" = ? LIMIT 1`,
    )
      .bind(targetUserId)
      .first<{ id: string; email: string; emailVerified: number }>();

    if (!target) {
      return c.json({ error: "User not found." }, 404);
    }
    if (target.emailVerified) {
      return c.json({ error: "User email is already verified." }, 400);
    }

    const sender = createWorkerEmailSender(c.env, config, c.req.raw);
    if (sender.transport === "noop") {
      return c.json(
        {
          error:
            "Configure Cloudflare Email Service or Resend before resending verification emails.",
        },
        400,
      );
    }

    const auth = createAuth(c.env, c.executionCtx, c.req.raw, config);
    await auth.api.sendVerificationEmail({
      body: {
        email: target.email,
        callbackURL: config.baseUrl,
      },
    });

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "admin.verification_resent",
        userId: target.id,
        request: c.req.raw,
        metadata: { actorAdminId: c.get("adminUserId"), transport: sender.transport },
      }),
    );

    return c.json({ ok: true, transport: sender.transport });
  });

  app.post("/users/:id/revoke", async (c) => {
    const targetUserId = c.req.param("id");
    const result = await c.env.DB.prepare(`DELETE FROM "session" WHERE "userId" = ?`)
      .bind(targetUserId)
      .run();
    const revokedCount = Number(result.meta?.changes ?? 0);

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "admin.sessions_revoked",
        userId: targetUserId,
        request: c.req.raw,
        metadata: { actorAdminId: c.get("adminUserId"), revokedCount },
      }),
    );

    const config = resolveConfig(c.env, c.req.raw);
    emitLifecycleEvent(c.env, config, c.executionCtx, "session.revoked", {
      userId: targetUserId,
      revokedCount,
    });

    return c.json({ ok: true, revokedCount });
  });

  app.post("/users/:id/ban", async (c) => {
    const targetUserId = c.req.param("id");
    if (targetUserId === c.get("adminUserId")) {
      return c.json({ error: "Cannot ban your own admin account." }, 400);
    }

    const body = (await c.req.json().catch(() => ({}))) as {
      banned?: boolean;
      reason?: string;
    };
    const banned = body.banned !== false;
    const reason = typeof body.reason === "string" ? body.reason.slice(0, 256) : null;

    const target = await c.env.DB.prepare(
      `SELECT "email", "name" FROM "user" WHERE "id" = ? LIMIT 1`,
    )
      .bind(targetUserId)
      .first<{ email: string; name: string }>();

    await c.env.DB.prepare(
      `UPDATE "user" SET "banned" = ?, "banReason" = ?, "updatedAt" = ? WHERE "id" = ?`,
    )
      .bind(banned ? 1 : 0, banned ? reason : null, new Date().toISOString(), targetUserId)
      .run();

    // Immediately revoke all sessions and disable all API keys in D1 when banning
    if (banned) {
      await c.env.DB.batch([
        c.env.DB.prepare(`DELETE FROM "session" WHERE "userId" = ?`).bind(targetUserId),
        c.env.DB.prepare(
          `UPDATE "apikey" SET "enabled" = 0, "updatedAt" = ? WHERE "referenceId" = ?`,
        ).bind(new Date().toISOString(), targetUserId),
      ]);
    }

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: banned ? "admin.user_banned" : "admin.user_unbanned",
        userId: targetUserId,
        request: c.req.raw,
        metadata: { actorAdminId: c.get("adminUserId") },
      }),
    );

    const config = resolveConfig(c.env, c.req.raw);
    if (
      target &&
      config.emailSecurityAlerts &&
      (config.hasRealEmailTransport || isTripleGatedDevAllowed(c.env, c.req.raw))
    ) {
      const sender = createWorkerEmailSender(c.env, config, c.req.raw);
      const rendered = renderAuthEmail({
        brandName: config.brandName,
        brandAccentColor: config.brandAccentColor,
        heading: banned ? "Account access suspended" : "Account access restored",
        body: banned
          ? `Hi ${target.name || "there"}, access to your ${config.brandName} account has been suspended by an administrator${reason ? ` (${reason})` : ""}.`
          : `Hi ${target.name || "there"}, access to your ${config.brandName} account has been restored by an administrator.`,
      });
      c.executionCtx.waitUntil(
        sender
          .send({
            to: target.email,
            subject: banned
              ? `${config.brandName}: Account access suspended`
              : `${config.brandName}: Account access restored`,
            ...rendered,
            meta: { kind: "security-alert" },
          })
          .catch(() => {}),
      );
    }

    return c.json({ ok: true, banned });
  });

  app.post("/users/:id/role", async (c) => {
    const targetUserId = c.req.param("id");
    const body = (await c.req.json().catch(() => ({}))) as { role?: string };
    const role = body.role === "admin" ? "admin" : body.role === "user" ? "user" : null;
    if (!role) {
      return c.json({ error: "Role must be 'user' or 'admin'." }, 400);
    }
    if (targetUserId === c.get("adminUserId") && role !== "admin") {
      return c.json({ error: "Cannot demote your own admin account." }, 400);
    }

    const target = await c.env.DB.prepare(
      `SELECT "email", "name" FROM "user" WHERE "id" = ? LIMIT 1`,
    )
      .bind(targetUserId)
      .first<{ email: string; name: string }>();

    await c.env.DB.prepare(`UPDATE "user" SET "role" = ?, "updatedAt" = ? WHERE "id" = ?`)
      .bind(role, new Date().toISOString(), targetUserId)
      .run();

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "admin.role_updated",
        userId: targetUserId,
        request: c.req.raw,
        metadata: { actorAdminId: c.get("adminUserId"), role },
      }),
    );

    const config = resolveConfig(c.env, c.req.raw);
    if (
      target &&
      config.emailSecurityAlerts &&
      (config.hasRealEmailTransport || isTripleGatedDevAllowed(c.env, c.req.raw))
    ) {
      const sender = createWorkerEmailSender(c.env, config, c.req.raw);
      const rendered = renderAuthEmail({
        brandName: config.brandName,
        brandAccentColor: config.brandAccentColor,
        heading: "Your account role was updated",
        body: `Hi ${target.name || "there"}, an administrator updated your ${config.brandName} role to "${role}".`,
      });
      c.executionCtx.waitUntil(
        sender
          .send({
            to: target.email,
            subject: `Security alert: ${config.brandName} role updated`,
            ...rendered,
            meta: { kind: "security-alert" },
          })
          .catch(() => {}),
      );
    }

    return c.json({ ok: true, role });
  });

  app.get("/audit-logs", async (c) => {
    const limit = Math.min(Math.max(Number(c.req.query("limit") ?? 50) || 50, 1), 100);
    const offset = Math.min(Math.max(Number(c.req.query("offset") ?? 0) || 0, 0), 100_000);
    const event = c.req.query("event")?.trim() ?? "";
    const userId = c.req.query("userId")?.trim() ?? "";
    const where: string[] = [];
    const binds: unknown[] = [];
    if (event && /^[a-z0-9._-]{1,64}$/i.test(event)) {
      // "user" matches every user.* event; "user.created" matches exactly
      where.push(event.includes(".") ? `"event" = ?` : `"event" LIKE ?`);
      binds.push(event.includes(".") ? event : `${event}.%`);
    }
    if (userId && userId.length <= 64) {
      where.push(`"userId" = ?`);
      binds.push(userId);
    }
    const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";
    const rows =
      (
        await c.env.DB.prepare(
          `SELECT "id", "event", "userId", "actorType", "country", "colo", "metadata", "createdAt"
           FROM "audit_log" ${whereSql} ORDER BY "createdAt" DESC, "id" DESC LIMIT ? OFFSET ?`,
        )
          .bind(...binds, limit + 1, offset)
          .all()
      ).results ?? [];
    const hasMore = rows.length > limit;
    return c.json({ logs: rows.slice(0, limit), nextOffset: hasMore ? offset + limit : null });
  });

  // -------------------------------------------------------------------------
  // Audit Log Export (CSV with formula-injection protection or JSON, up to 5000 rows)
  // -------------------------------------------------------------------------
  app.get("/audit-logs/export", async (c) => {
    const format = c.req.query("format")?.trim().toLowerCase() === "csv" ? "csv" : "json";
    const event = c.req.query("event")?.trim() ?? "";
    const userId = c.req.query("userId")?.trim() ?? "";
    const where: string[] = [];
    const binds: unknown[] = [];
    if (event && /^[a-z0-9._-]{1,64}$/i.test(event)) {
      where.push(event.includes(".") ? `"event" = ?` : `"event" LIKE ?`);
      binds.push(event.includes(".") ? event : `${event}.%`);
    }
    if (userId && userId.length <= 64) {
      where.push(`"userId" = ?`);
      binds.push(userId);
    }
    const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";
    const rows =
      (
        await c.env.DB.prepare(
          `SELECT "id", "event", "userId", "actorType", "country", "colo", "metadata", "createdAt"
           FROM "audit_log" ${whereSql} ORDER BY "createdAt" DESC, "id" DESC LIMIT 5000`,
        )
          .bind(...binds)
          .all<{
            id: string;
            event: string;
            userId: string | null;
            actorType: string;
            country: string | null;
            colo: string | null;
            metadata: string | null;
            createdAt: string;
          }>()
      ).results ?? [];

    const stamp = new Date().toISOString().slice(0, 10);
    if (format === "csv") {
      const escapeCsv = (val: string | null | undefined): string => {
        const s = val ?? "";
        const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
        return `"${safe.replaceAll('"', '""')}"`;
      };
      const header = "id,event,userId,actorType,country,colo,metadata,createdAt";
      const lines = rows.map((r) =>
        [
          escapeCsv(r.id),
          escapeCsv(r.event),
          escapeCsv(r.userId),
          escapeCsv(r.actorType),
          escapeCsv(r.country),
          escapeCsv(r.colo),
          escapeCsv(r.metadata),
          escapeCsv(r.createdAt),
        ].join(","),
      );
      return new Response([header, ...lines].join("\n"), {
        status: 200,
        headers: {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": `attachment; filename="edge-auth-audit-${stamp}.csv"`,
          "Cache-Control": "no-store",
        },
      });
    }

    return new Response(
      JSON.stringify(
        { exportedAt: new Date().toISOString(), count: rows.length, logs: rows },
        null,
        2,
      ),
      {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Content-Disposition": `attachment; filename="edge-auth-audit-${stamp}.json"`,
          "Cache-Control": "no-store",
        },
      },
    );
  });

  // -------------------------------------------------------------------------
  // User Detail Drawer & Admin Recovery Actions
  // -------------------------------------------------------------------------
  app.get("/users/:id", async (c) => {
    const targetUserId = c.req.param("id");
    const user = await c.env.DB.prepare(
      `SELECT "id", "name", "email", "emailVerified", "image", "role", "banned", "banReason", "banExpires", "twoFactorEnabled", "createdAt", "updatedAt"
       FROM "user" WHERE "id" = ? LIMIT 1`,
    )
      .bind(targetUserId)
      .first<{
        id: string;
        name: string;
        email: string;
        emailVerified: number;
        image: string | null;
        role: string | null;
        banned: number | null;
        banReason: string | null;
        banExpires: string | null;
        twoFactorEnabled: number | null;
        createdAt: string;
        updatedAt: string;
      }>();

    if (!user) {
      return c.json({ error: "User not found." }, 404);
    }

    const [sessionsRes, accountsRes, passkeysRes, apiKeysRes, orgsRes, auditRes] =
      await Promise.all([
        c.env.DB.prepare(
          `SELECT "id", "ipAddress", "userAgent", "expiresAt", "createdAt", "impersonatedBy"
           FROM "session" WHERE "userId" = ? ORDER BY "createdAt" DESC LIMIT 20`,
        )
          .bind(targetUserId)
          .all(),
        c.env.DB.prepare(
          `SELECT "id", "providerId", "accountId", "createdAt"
           FROM "account" WHERE "userId" = ? ORDER BY "createdAt" DESC LIMIT 20`,
        )
          .bind(targetUserId)
          .all(),
        c.env.DB.prepare(
          `SELECT "id", "name", "deviceType", "backedUp", "createdAt"
           FROM "passkey" WHERE "userId" = ? ORDER BY "createdAt" DESC LIMIT 20`,
        )
          .bind(targetUserId)
          .all(),
        c.env.DB.prepare(
          `SELECT "id", "name", "start", "enabled", "expiresAt", "lastRequest", "requestCount", "metadata", "createdAt"
           FROM "apikey" WHERE "referenceId" = ? ORDER BY "createdAt" DESC LIMIT 25`,
        )
          .bind(targetUserId)
          .all<{
            id: string;
            name: string | null;
            start: string | null;
            enabled: number | null;
            expiresAt: string | null;
            lastRequest: string | null;
            requestCount: number | null;
            metadata: string | null;
            createdAt: string;
          }>(),
        c.env.DB.prepare(
          `SELECT m."organizationId", m."role", o."name", o."slug"
           FROM "member" m
           INNER JOIN "organization" o ON o."id" = m."organizationId"
           WHERE m."userId" = ? ORDER BY o."name" ASC LIMIT 25`,
        )
          .bind(targetUserId)
          .all()
          .catch(() => ({ results: [] })),
        c.env.DB.prepare(
          `SELECT "id", "event", "actorType", "country", "colo", "createdAt"
           FROM "audit_log" WHERE "userId" = ? ORDER BY "createdAt" DESC LIMIT 20`,
        )
          .bind(targetUserId)
          .all(),
      ]);

    const apiKeys = (apiKeysRes.results ?? []).map((row) => {
      let scopes: string[] = [];
      let organizationId: string | null = null;
      if (row.metadata) {
        try {
          const parsed = JSON.parse(row.metadata) as { scopes?: unknown; organizationId?: unknown };
          if (Array.isArray(parsed.scopes)) {
            scopes = parsed.scopes.filter((s): s is string => typeof s === "string");
          }
          if (typeof parsed.organizationId === "string") organizationId = parsed.organizationId;
        } catch {
          // Ignore invalid JSON
        }
      }
      return {
        id: row.id,
        name: row.name,
        start: row.start,
        enabled: Boolean(row.enabled ?? 1),
        scopes,
        organizationId,
        expiresAt: row.expiresAt,
        lastRequest: row.lastRequest,
        requestCount: Number(row.requestCount ?? 0),
        createdAt: row.createdAt,
      };
    });

    return c.json({
      user,
      sessions: sessionsRes.results ?? [],
      accounts: accountsRes.results ?? [],
      passkeys: passkeysRes.results ?? [],
      apiKeys,
      organizations: orgsRes.results ?? [],
      auditLogs: auditRes.results ?? [],
    });
  });

  app.post("/users/:id/verify-email", async (c) => {
    const targetUserId = c.req.param("id");
    const target = await c.env.DB.prepare(`SELECT "id", "email" FROM "user" WHERE "id" = ? LIMIT 1`)
      .bind(targetUserId)
      .first<{ id: string; email: string }>();
    if (!target) return c.json({ error: "User not found." }, 404);

    await c.env.DB.prepare(`UPDATE "user" SET "emailVerified" = 1, "updatedAt" = ? WHERE "id" = ?`)
      .bind(new Date().toISOString(), targetUserId)
      .run();

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "admin.email_verified",
        userId: targetUserId,
        request: c.req.raw,
        metadata: { actorAdminId: c.get("adminUserId") },
      }),
    );

    return c.json({ ok: true });
  });

  app.post("/users/:id/reset-2fa", async (c) => {
    const targetUserId = c.req.param("id");
    const target = await c.env.DB.prepare(`SELECT "id" FROM "user" WHERE "id" = ? LIMIT 1`)
      .bind(targetUserId)
      .first<{ id: string }>();
    if (!target) return c.json({ error: "User not found." }, 404);

    await c.env.DB.batch([
      c.env.DB.prepare(`DELETE FROM "twoFactor" WHERE "userId" = ?`).bind(targetUserId),
      c.env.DB.prepare(
        `UPDATE "user" SET "twoFactorEnabled" = 0, "updatedAt" = ? WHERE "id" = ?`,
      ).bind(new Date().toISOString(), targetUserId),
      c.env.DB.prepare(`DELETE FROM "session" WHERE "userId" = ?`).bind(targetUserId),
    ]);

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "admin.two_factor_reset",
        userId: targetUserId,
        request: c.req.raw,
        metadata: { actorAdminId: c.get("adminUserId") },
      }),
    );

    return c.json({ ok: true });
  });

  app.delete("/users/:id", async (c) => {
    const targetUserId = c.req.param("id");
    if (targetUserId === c.get("adminUserId")) {
      return c.json({ error: "Cannot delete your own admin account." }, 400);
    }

    const result = await c.env.DB.prepare(`DELETE FROM "user" WHERE "id" = ?`)
      .bind(targetUserId)
      .run();
    if (Number(result.meta?.changes ?? 0) === 0) {
      return c.json({ error: "User not found." }, 404);
    }

    const config = resolveConfig(c.env, c.req.raw);
    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "admin.user_deleted",
        userId: targetUserId,
        request: c.req.raw,
        metadata: { actorAdminId: c.get("adminUserId") },
      }),
    );
    emitLifecycleEvent(c.env, config, c.executionCtx, "user.deleted", { userId: targetUserId });

    return c.json({ ok: true });
  });

  app.post("/users/:id/impersonate", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    if (!config.adminImpersonation) {
      return c.json(
        { error: "Admin impersonation is disabled. Set ADMIN_IMPERSONATION=true to enable." },
        403,
      );
    }

    const targetUserId = c.req.param("id");
    if (targetUserId === c.get("adminUserId")) {
      return c.json({ error: "Cannot impersonate your own account." }, 400);
    }

    const target = await c.env.DB.prepare(
      `SELECT "id", "role", "banned", "email" FROM "user" WHERE "id" = ? LIMIT 1`,
    )
      .bind(targetUserId)
      .first<{ id: string; role: string | null; banned: number | null; email: string }>();
    if (!target) return c.json({ error: "User not found." }, 404);
    if (target.role === "admin") {
      return c.json({ error: "Cannot impersonate another administrator." }, 403);
    }
    if (target.banned) {
      return c.json({ error: "Cannot impersonate a banned user." }, 400);
    }

    const auth = createAuth(c.env, c.executionCtx, c.req.raw, config);
    const reqHeaders = new Headers(c.req.raw.headers);
    reqHeaders.set("content-type", "application/json");
    const impersonateReq = new Request(new URL("/api/auth/admin/impersonate-user", c.req.url), {
      method: "POST",
      headers: reqHeaders,
      body: JSON.stringify({ userId: targetUserId }),
    });
    const res = await auth.handler(impersonateReq);
    if (!res.ok) {
      return new Response(res.body, {
        status: res.status,
        headers: { "Content-Type": "application/json" },
      });
    }

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "admin.impersonate_started",
        userId: targetUserId,
        request: c.req.raw,
        metadata: { actorAdminId: c.get("adminUserId") },
      }),
    );

    const out = new Response(
      JSON.stringify({ ok: true, userId: targetUserId, email: target.email }),
      {
        status: 200,
        headers: { "Content-Type": "application/json" },
      },
    );
    const cookies =
      typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
    for (const cookie of cookies) {
      out.headers.append("set-cookie", cookie);
    }
    return out;
  });

  // -------------------------------------------------------------------------
  // Organizations Overview
  // -------------------------------------------------------------------------
  app.get("/organizations", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    if (!config.organizationsEnabled) {
      return c.json({ enabled: false, organizations: [] });
    }
    const rows =
      (
        await c.env.DB.prepare(
          `SELECT o."id", o."name", o."slug", o."createdAt",
                  (SELECT COUNT(*) FROM "member" m WHERE m."organizationId" = o."id") as "memberCount",
                  (SELECT COUNT(*) FROM "invitation" i WHERE i."organizationId" = o."id" AND i."status" = 'pending') as "pendingInvites"
           FROM "organization" o
           ORDER BY o."createdAt" DESC LIMIT 100`,
        ).all<{
          id: string;
          name: string;
          slug: string;
          createdAt: string;
          memberCount: number;
          pendingInvites: number;
        }>()
      ).results ?? [];

    return c.json({ enabled: true, organizations: rows });
  });

  // -------------------------------------------------------------------------
  // Webhook Delivery Inspector, Test Ping & Replay
  // -------------------------------------------------------------------------
  app.get("/webhooks", async (c) => {
    const rawUrl = c.env.WEBHOOK_URL?.trim() || "";
    const configured = Boolean(rawUrl && c.env.WEBHOOK_SECRET?.trim());
    let webhookHost: string | null = null;
    if (rawUrl) {
      try {
        webhookHost = new URL(rawUrl).origin;
      } catch {
        webhookHost = null;
      }
    }
    const deliveries =
      (
        await c.env.DB.prepare(
          `SELECT "id", "deliveryId", "event", "attempt", "statusCode", "ok", "latencyMs", "error", "createdAt"
           FROM "webhook_delivery" ORDER BY "createdAt" DESC LIMIT 50`,
        )
          .all()
          .catch(() => ({ results: [] }))
      ).results ?? [];

    return c.json({ configured, webhookHost, deliveries });
  });

  app.post("/webhooks/test", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const webhookUrl = c.env.WEBHOOK_URL?.trim();
    const webhookSecret = c.env.WEBHOOK_SECRET?.trim();
    if (!webhookUrl || !webhookSecret) {
      return c.json(
        {
          ok: false,
          error: "Set both WEBHOOK_URL and WEBHOOK_SECRET to test lifecycle webhooks.",
        },
        400,
      );
    }

    const deliveryId = crypto.randomUUID();
    const payload = JSON.stringify({
      id: deliveryId,
      type: "webhook.test",
      timestamp: new Date().toISOString(),
      data: { triggeredBy: c.get("adminUserId"), brand: config.brandName },
    });

    const result = await deliverWebhookPayload({
      webhookUrl,
      webhookSecret,
      deliveryId,
      event: "webhook.test",
      payload,
      attempt: 1,
      isProduction: config.isProduction,
    });
    await recordWebhookDelivery(c.env, result);

    return c.json({
      ok: result.ok,
      deliveryId: result.deliveryId,
      statusCode: result.statusCode,
      latencyMs: result.latencyMs,
      error: result.error,
    });
  });

  app.post("/webhooks/:id/replay", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const webhookUrl = c.env.WEBHOOK_URL?.trim();
    const webhookSecret = c.env.WEBHOOK_SECRET?.trim();
    if (!webhookUrl || !webhookSecret) {
      return c.json(
        { ok: false, error: "WEBHOOK_URL and WEBHOOK_SECRET must be configured." },
        400,
      );
    }

    const id = c.req.param("id");
    const row = await c.env.DB.prepare(
      `SELECT "deliveryId", "event", "payload", "attempt" FROM "webhook_delivery" WHERE "id" = ? LIMIT 1`,
    )
      .bind(id)
      .first<{ deliveryId: string; event: string; payload: string; attempt: number }>();

    if (!row) {
      return c.json({ ok: false, error: "Webhook delivery record not found." }, 404);
    }

    const result = await deliverWebhookPayload({
      webhookUrl,
      webhookSecret,
      deliveryId: row.deliveryId,
      event: row.event,
      payload: row.payload,
      attempt: Number(row.attempt ?? 1) + 1,
      isProduction: config.isProduction,
    });
    await recordWebhookDelivery(c.env, result);

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "admin.webhook_replayed",
        userId: c.get("adminUserId"),
        request: c.req.raw,
        metadata: { deliveryId: row.deliveryId, ok: result.ok, statusCode: result.statusCode },
      }),
    );

    return c.json({
      ok: result.ok,
      deliveryId: result.deliveryId,
      statusCode: result.statusCode,
      latencyMs: result.latencyMs,
      error: result.error,
    });
  });

  // -------------------------------------------------------------------------
  // Waitlist & Invite Code Queue
  // -------------------------------------------------------------------------
  app.get("/waitlist", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const status = c.req.query("status")?.trim().toLowerCase() ?? "";
    const validStatuses = new Set(["pending", "approved", "rejected", "redeemed"]);
    const whereSql = validStatuses.has(status) ? `WHERE "status" = ?` : "";
    const stmt = c.env.DB.prepare(
      `SELECT "id", "email", "name", "note", "status", "inviteCode", "reviewedAt", "createdAt"
       FROM "waitlist_entry" ${whereSql} ORDER BY "createdAt" DESC LIMIT 100`,
    );
    const rows =
      (validStatuses.has(status) ? await stmt.bind(status).all() : await stmt.all()).results ?? [];
    return c.json({ enabled: config.waitlistEnabled, entries: rows });
  });

  app.post("/waitlist/:id/approve", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const id = c.req.param("id");
    const entry = await c.env.DB.prepare(
      `SELECT "id", "email", "name", "status" FROM "waitlist_entry" WHERE "id" = ? LIMIT 1`,
    )
      .bind(id)
      .first<{ id: string; email: string; name: string | null; status: string }>();
    if (!entry) return c.json({ error: "Waitlist entry not found." }, 404);

    // Unambiguous CSPRNG invite code: EA-XXXX-XXXX
    const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    const bytes = new Uint8Array(8);
    crypto.getRandomValues(bytes);
    const chars = Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
    const inviteCode = `EA-${chars.slice(0, 4)}-${chars.slice(4, 8)}`;
    const now = new Date().toISOString();

    await c.env.DB.prepare(
      `UPDATE "waitlist_entry"
       SET "status" = 'approved', "inviteCode" = ?, "reviewedBy" = ?, "reviewedAt" = ?
       WHERE "id" = ?`,
    )
      .bind(inviteCode, c.get("adminUserId"), now, id)
      .run();

    const signupUrl = `${config.baseUrl}/auth/sign-up?email=${encodeURIComponent(entry.email)}&invite=${encodeURIComponent(inviteCode)}`;
    let emailSent = false;
    const sender = createWorkerEmailSender(c.env, config, c.req.raw);
    if (sender.transport !== "noop") {
      const rendered = renderAuthEmail({
        brandName: config.brandName,
        brandAccentColor: config.brandAccentColor,
        heading: `Your ${config.brandName} invite is ready`,
        body: `Hi ${entry.name || "there"}, you're off the waitlist! Use invite code ${inviteCode} or click below to create your account.`,
        ctaLabel: "Create Account",
        ctaUrl: signupUrl,
      });
      try {
        await sender.send({
          to: entry.email,
          subject: `You're invited to ${config.brandName}`,
          ...rendered,
          meta: { kind: "invite", url: signupUrl },
        });
        emailSent = true;
      } catch {
        emailSent = false;
      }
    }

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "admin.waitlist_approved",
        userId: c.get("adminUserId"),
        request: c.req.raw,
        metadata: { entryId: id, emailSent },
      }),
    );

    return c.json({ ok: true, inviteCode, signupUrl, emailSent });
  });

  app.post("/waitlist/:id/reject", async (c) => {
    const id = c.req.param("id");
    const result = await c.env.DB.prepare(
      `UPDATE "waitlist_entry" SET "status" = 'rejected', "inviteCode" = NULL, "reviewedBy" = ?, "reviewedAt" = ? WHERE "id" = ?`,
    )
      .bind(c.get("adminUserId"), new Date().toISOString(), id)
      .run();
    if (Number(result.meta?.changes ?? 0) === 0) {
      return c.json({ error: "Waitlist entry not found." }, 404);
    }
    return c.json({ ok: true });
  });

  app.delete("/waitlist/:id", async (c) => {
    const id = c.req.param("id");
    const result = await c.env.DB.prepare(`DELETE FROM "waitlist_entry" WHERE "id" = ?`)
      .bind(id)
      .run();
    if (Number(result.meta?.changes ?? 0) === 0) {
      return c.json({ error: "Waitlist entry not found." }, 404);
    }
    return c.json({ ok: true });
  });

  // -------------------------------------------------------------------------
  // OAuth 2.1 / MCP Clients Management
  // -------------------------------------------------------------------------
  app.get("/oauth-clients", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const rows =
      (
        await c.env.DB.prepare(
          `SELECT "id", "clientId", "clientName", "redirectUris", "scopes", "tokenEndpointAuthMethod", "createdAt"
           FROM "oauth_client" ORDER BY "createdAt" DESC LIMIT 100`,
        )
          .all<{
            id: string;
            clientId: string;
            clientName: string;
            redirectUris: string;
            scopes: string;
            tokenEndpointAuthMethod: string;
            createdAt: string;
          }>()
          .catch(() => ({ results: [] }))
      ).results ?? [];

    const clients = rows.map((row) => ({
      id: row.id,
      clientId: row.clientId,
      clientName: row.clientName,
      redirectUris: (() => {
        try {
          return JSON.parse(row.redirectUris) as string[];
        } catch {
          return [];
        }
      })(),
      scopes: (() => {
        try {
          return JSON.parse(row.scopes) as string[];
        } catch {
          return [];
        }
      })(),
      tokenEndpointAuthMethod: row.tokenEndpointAuthMethod,
      createdAt: row.createdAt,
    }));

    return c.json({ enabled: config.oauthProviderEnabled, clients });
  });

  app.delete("/oauth-clients/:clientId", async (c) => {
    const clientId = c.req.param("clientId");
    const result = await c.env.DB.prepare(`DELETE FROM "oauth_client" WHERE "clientId" = ?`)
      .bind(clientId)
      .run();
    if (Number(result.meta?.changes ?? 0) === 0) {
      return c.json({ error: "OAuth client not found." }, 404);
    }

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "admin.oauth_client_revoked",
        userId: c.get("adminUserId"),
        request: c.req.raw,
        metadata: { clientId },
      }),
    );

    return c.json({ ok: true });
  });

  return app;
}
