import { Hono } from "hono";
import {
  checkEdgeRateLimit,
  getClientIp,
  readBoundedText,
  verifyTurnstileToken,
} from "@edge-auth/cloudflare";
import { recordAuditLog } from "../auth.js";
import { isGuestEmail, resolveConfig } from "../config.js";
import type { EdgeAuthEnv } from "../env.js";

const SIMPLE_EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * Public waitlist & invite-code routes (`/api/edge-auth/waitlist/*`).
 * Strictly gated behind `WAITLIST_ENABLED="true"`.
 */
export function createWaitlistRoutes(): Hono<{ Bindings: EdgeAuthEnv }> {
  const app = new Hono<{ Bindings: EdgeAuthEnv }>();

  app.use("*", async (c, next) => {
    const config = resolveConfig(c.env, c.req.raw);
    if (!config.waitlistEnabled) {
      return c.json({ error: "EDGE_AUTH_WAITLIST_DISABLED" }, 404);
    }
    await next();
  });

  app.post("/", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const bounded = await readBoundedText(c.req.raw.clone(), 8 * 1024);
    if (!bounded.ok) {
      return c.json({ error: "EDGE_AUTH_PAYLOAD_TOO_LARGE" }, 413);
    }

    const ip = getClientIp(c.req.raw, {
      isDev: !config.isProduction,
      trustedProxyIpHeader: config.trustedProxyIpHeader,
      trustedProxyHops: config.trustedProxyHops,
    });
    const rl = await checkEdgeRateLimit(c.env.AUTH_RATE_LIMITER, `waitlist:${ip}`);
    if (!rl.allowed) {
      return c.json({ error: "EDGE_AUTH_RATE_LIMITED" }, 429, { "Retry-After": "60" });
    }

    let body: { email?: unknown; name?: unknown; note?: unknown; turnstileToken?: unknown };
    try {
      body = JSON.parse(bounded.text) as typeof body;
    } catch {
      return c.json({ error: "Invalid JSON body." }, 400);
    }

    if (config.turnstile.enabled && config.turnstile.secret) {
      const token =
        c.req.header("x-turnstile-token") ??
        (typeof body.turnstileToken === "string" ? body.turnstileToken : null);
      const verify = await verifyTurnstileToken({
        secret: config.turnstile.secret,
        token,
        expectedAction: "waitlist",
        expectedHostnames: config.turnstile.hostnames,
        remoteIp: ip !== "unknown" ? ip : undefined,
      });
      if (!verify.ok) {
        return c.json({ error: "EDGE_AUTH_TURNSTILE_FAILED" }, 403);
      }
    }

    const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const name =
      typeof body.name === "string" && body.name.trim() ? body.name.trim().slice(0, 100) : null;
    const note =
      typeof body.note === "string" && body.note.trim() ? body.note.trim().slice(0, 400) : null;

    if (!email || email.length > 254 || !SIMPLE_EMAIL_RE.test(email) || isGuestEmail(email)) {
      return c.json({ error: "Please provide a valid email address." }, 400);
    }

    if (config.allowedEmailDomains.size > 0) {
      const domain = email.split("@")[1] ?? "";
      if (!config.allowedEmailDomains.has(domain)) {
        return c.json({ error: "This email domain is not eligible for the waitlist." }, 403);
      }
    }

    await c.env.DB.prepare(
      `INSERT OR IGNORE INTO "waitlist_entry" ("id", "email", "name", "note", "status", "createdAt")
       VALUES (?, ?, ?, ?, 'pending', ?)`,
    )
      .bind(crypto.randomUUID(), email, name, note, new Date().toISOString())
      .run();

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "waitlist.joined",
        actorType: "human",
        request: c.req.raw,
        metadata: { domain: email.split("@")[1] ?? null },
      }),
    );

    // Intentionally non-enumerating response
    return c.json(
      {
        ok: true,
        message: "You're on the waitlist! We'll email you once your invite is approved.",
      },
      201,
    );
  });

  app.get("/check", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const ip = getClientIp(c.req.raw, {
      isDev: !config.isProduction,
      trustedProxyIpHeader: config.trustedProxyIpHeader,
      trustedProxyHops: config.trustedProxyHops,
    });
    const rl = await checkEdgeRateLimit(c.env.AUTH_RATE_LIMITER, `waitlist-check:${ip}`);
    if (!rl.allowed) {
      return c.json({ error: "EDGE_AUTH_RATE_LIMITED" }, 429, { "Retry-After": "60" });
    }

    const email = c.req.query("email")?.trim().toLowerCase() ?? "";
    const invite = c.req.query("invite")?.trim() ?? "";
    if (!email || !invite) {
      return c.json({ valid: false });
    }

    const match = await c.env.DB.prepare(
      `SELECT "id" FROM "waitlist_entry" WHERE "email" = ? AND "status" = 'approved' AND "inviteCode" = ? LIMIT 1`,
    )
      .bind(email, invite)
      .first<{ id: string }>();

    return c.json({ valid: Boolean(match) });
  });

  return app;
}
