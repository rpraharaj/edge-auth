import { Hono } from "hono";
import {
  checkEdgeRateLimit,
  createPbkdf2PasswordHasher,
  dispatchLifecycleEvent,
  EmailDeliveryError,
  getClientIp,
  readBoundedText,
  renderAuthEmail,
} from "@edge-auth/cloudflare";
import { createAuth, createWorkerEmailSender, recordAuditLog } from "../auth.js";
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

    dispatchLifecycleEvent({
      webhookUrl: c.env.WEBHOOK_URL,
      webhookSecret: c.env.WEBHOOK_SECRET,
      queue: c.env.AUTH_EVENTS_QUEUE,
      event: "user.created",
      data: { userId, email, name, emailVerified: true, invited: true },
      ctx: c.executionCtx,
      isProduction: config.isProduction,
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
    dispatchLifecycleEvent({
      webhookUrl: c.env.WEBHOOK_URL,
      webhookSecret: c.env.WEBHOOK_SECRET,
      queue: c.env.AUTH_EVENTS_QUEUE,
      event: "session.revoked",
      data: { userId: targetUserId, revokedCount },
      ctx: c.executionCtx,
      isProduction: config.isProduction,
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

  return app;
}
