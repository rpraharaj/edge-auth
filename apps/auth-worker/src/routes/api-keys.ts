import { Hono } from "hono";
import { createAuth, recordAuditLog } from "../auth.js";
import { resolveConfig } from "../config.js";
import type { EdgeAuthEnv } from "../env.js";
import { isCsrfRequestAllowed } from "../middleware/csrf.js";

interface ApiKeyVariables {
  userId: string;
}

/**
 * Self-service scoped Agent / M2M API Key management for authenticated users.
 * Enforces CSRF origin checks on mutations and scopes keys cleanly to the authenticated user.
 */
export function createApiKeyRoutes(): Hono<{ Bindings: EdgeAuthEnv; Variables: ApiKeyVariables }> {
  const app = new Hono<{ Bindings: EdgeAuthEnv; Variables: ApiKeyVariables }>();

  app.use("*", async (c, next) => {
    const config = resolveConfig(c.env, c.req.raw);
    if (!isCsrfRequestAllowed(c.req.raw, config)) {
      return c.json({ error: "EDGE_AUTH_CSRF_REJECTED" }, 403);
    }

    const auth = createAuth(c.env, c.executionCtx, c.req.raw, config);
    const session = await auth.api.getSession({ headers: c.req.raw.headers });
    const user = session?.user as { id: string; banned?: boolean | null } | undefined;
    if (!user) {
      return c.json({ error: "EDGE_AUTH_UNAUTHENTICATED" }, 401);
    }
    if (user.banned) {
      return c.json({ error: "EDGE_AUTH_USER_BANNED" }, 403);
    }
    c.set("userId", user.id);
    await next();
  });

  app.get("/", async (c) => {
    const rows =
      (
        await c.env.DB.prepare(
          `SELECT "id", "name", "start", "prefix", "enabled", "expiresAt", "metadata", "createdAt", "lastRequest"
           FROM "apikey" WHERE "referenceId" = ? ORDER BY "createdAt" DESC LIMIT 50`,
        )
          .bind(c.get("userId"))
          .all<{
            id: string;
            name: string | null;
            start: string | null;
            prefix: string | null;
            enabled: number | null;
            expiresAt: string | null;
            metadata: string | null;
            createdAt: string;
            lastRequest: string | null;
          }>()
      ).results ?? [];

    const keys = rows.map((row) => {
      let scopes: string[] = [];
      if (row.metadata) {
        try {
          const parsed = JSON.parse(row.metadata) as { scopes?: unknown };
          if (Array.isArray(parsed.scopes)) {
            scopes = parsed.scopes.filter((s): s is string => typeof s === "string");
          }
        } catch {
          // Ignore invalid metadata JSON
        }
      }
      return {
        id: row.id,
        name: row.name,
        start: row.start,
        prefix: row.prefix,
        enabled: Boolean(row.enabled ?? 1),
        scopes,
        expiresAt: row.expiresAt,
        createdAt: row.createdAt,
        lastRequest: row.lastRequest,
      };
    });

    return c.json({ keys });
  });

  app.post("/", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as {
      name?: string;
      scopes?: string[];
      expiresInDays?: number;
    };

    const name = typeof body.name === "string" ? body.name.trim().slice(0, 80) : "Agent Key";
    const scopes = Array.isArray(body.scopes)
      ? body.scopes
          .map((s) => (typeof s === "string" ? s.trim() : ""))
          .filter((s) => /^[a-z0-9:_-]{1,64}$/i.test(s))
          .slice(0, 20)
      : [];
    const expiresInSeconds =
      typeof body.expiresInDays === "number" &&
      Number.isFinite(body.expiresInDays) &&
      body.expiresInDays > 0
        ? Math.min(Math.floor(body.expiresInDays), 365) * 86_400
        : undefined;

    const config = resolveConfig(c.env, c.req.raw);
    const auth = createAuth(c.env, c.executionCtx, c.req.raw, config);
    const created = await auth.api.createApiKey({
      body: {
        name: name || "Agent Key",
        userId: c.get("userId"),
        ...(expiresInSeconds ? { expiresIn: expiresInSeconds } : {}),
        metadata: { scopes, actorType: "agent" },
      },
    });

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "apikey.created",
        userId: c.get("userId"),
        actorType: "human",
        request: c.req.raw,
        metadata: { keyId: created.id, scopes },
      }),
    );

    return c.json(
      {
        id: created.id,
        name: created.name,
        key: created.key,
        start: created.start,
        scopes,
        expiresAt: created.expiresAt,
      },
      201,
    );
  });

  app.delete("/:id", async (c) => {
    const keyId = c.req.param("id");
    const result = await c.env.DB.prepare(
      `DELETE FROM "apikey" WHERE "id" = ? AND "referenceId" = ?`,
    )
      .bind(keyId, c.get("userId"))
      .run();

    const deleted = Number(result.meta?.changes ?? 0) > 0;
    if (!deleted) {
      return c.json({ error: "API key not found." }, 404);
    }

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "apikey.revoked",
        userId: c.get("userId"),
        actorType: "human",
        request: c.req.raw,
        metadata: { keyId },
      }),
    );

    return c.json({ ok: true });
  });

  return app;
}
