import { Hono } from "hono";
import { checkEdgeRateLimit, dispatchLifecycleEvent, getClientIp } from "@edge-auth/cloudflare";
import { createAuth, recordAuditLog } from "../auth.js";
import { resolveConfig } from "../config.js";
import type { EdgeAuthEnv } from "../env.js";
import { isCsrfRequestAllowed } from "../middleware/csrf.js";
import { runDoctor } from "../rpc.js";

interface AdminVariables {
  adminUserId: string;
}

/**
 * Admin-only management & diagnostics API.
 * Strictly requires:
 * 1. CSRF Origin / Sec-Fetch-Site validation on state-changing methods
 * 2. Verified, non-banned session with `role === "admin"`
 * 3. Layer-1 edge rate limiting on write mutations
 */
export function createAdminRoutes(): Hono<{ Bindings: EdgeAuthEnv; Variables: AdminVariables }> {
  const app = new Hono<{ Bindings: EdgeAuthEnv; Variables: AdminVariables }>();

  app.use("*", async (c, next) => {
    const config = resolveConfig(c.env, c.req.raw);

    if (!isCsrfRequestAllowed(c.req.raw, config)) {
      return c.json({ error: "EDGE_AUTH_CSRF_REJECTED" }, 403);
    }

    if (c.req.method !== "GET" && c.req.method !== "HEAD") {
      const ip = getClientIp(c.req.raw, { isDev: !config.isProduction });
      const rl = await checkEdgeRateLimit(c.env.AUTH_RATE_LIMITER, `admin:${ip}`);
      if (!rl.allowed) {
        return c.json({ error: "EDGE_AUTH_RATE_LIMITED" }, 429, { "Retry-After": "60" });
      }
    }

    const auth = createAuth(c.env, c.executionCtx, c.req.raw, config);
    const session = await auth.api.getSession({ headers: c.req.raw.headers });
    const user = session?.user as
      | { id: string; role?: string | null; banned?: boolean | null }
      | undefined;

    if (!user) {
      return c.json({ error: "EDGE_AUTH_UNAUTHENTICATED" }, 401);
    }
    if (user.banned || user.role !== "admin") {
      return c.json({ error: "EDGE_AUTH_FORBIDDEN" }, 403);
    }
    c.set("adminUserId", user.id);
    await next();
  });

  app.get("/doctor", async (c) => {
    const report = await runDoctor(c.env, c.req.raw);
    return c.json(report);
  });

  app.get("/users", async (c) => {
    const query = c.req.query("q")?.trim() ?? "";
    const limit = Math.min(Math.max(Number(c.req.query("limit") ?? 50) || 50, 1), 100);

    const stmt = query
      ? c.env.DB.prepare(
          `SELECT "id", "name", "email", "emailVerified", "role", "banned", "banReason", "isAnonymous", "createdAt", "updatedAt"
           FROM "user" WHERE "email" LIKE ? OR "name" LIKE ? ORDER BY "createdAt" DESC LIMIT ?`,
        ).bind(`%${query}%`, `%${query}%`, limit)
      : c.env.DB.prepare(
          `SELECT "id", "name", "email", "emailVerified", "role", "banned", "banReason", "isAnonymous", "createdAt", "updatedAt"
           FROM "user" ORDER BY "createdAt" DESC LIMIT ?`,
        ).bind(limit);

    const rows = (await stmt.all()).results ?? [];
    return c.json({ users: rows });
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

    await c.env.DB.prepare(
      `UPDATE "user" SET "banned" = ?, "banReason" = ?, "updatedAt" = ? WHERE "id" = ?`,
    )
      .bind(banned ? 1 : 0, banned ? reason : null, new Date().toISOString(), targetUserId)
      .run();

    // Immediately revoke all sessions in D1 when banning
    if (banned) {
      await c.env.DB.prepare(`DELETE FROM "session" WHERE "userId" = ?`)
        .bind(targetUserId)
        .run();
    }

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: banned ? "admin.user_banned" : "admin.user_unbanned",
        userId: targetUserId,
        request: c.req.raw,
        metadata: { actorAdminId: c.get("adminUserId") },
      }),
    );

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

    return c.json({ ok: true, role });
  });

  app.get("/audit-logs", async (c) => {
    const limit = Math.min(Math.max(Number(c.req.query("limit") ?? 50) || 50, 1), 100);
    const rows =
      (
        await c.env.DB.prepare(
          `SELECT "id", "event", "userId", "actorType", "country", "colo", "metadata", "createdAt"
           FROM "audit_log" ORDER BY "createdAt" DESC LIMIT ?`,
        )
          .bind(limit)
          .all()
      ).results ?? [];
    return c.json({ logs: rows });
  });

  return app;
}
