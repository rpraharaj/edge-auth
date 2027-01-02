import { Hono } from "hono";
import { checkEdgeRateLimit, getClientIp, readBoundedText } from "@edge-auth/cloudflare";
import { createAuth, recordAuditLog } from "../auth.js";
import { resolveConfig } from "../config.js";
import type { EdgeAuthEnv } from "../env.js";
import { isCsrfRequestAllowed } from "../middleware/csrf.js";

interface ApiKeyVariables {
  userId: string;
}

const MAX_API_KEY_BODY_BYTES = 32 * 1024;
const MAX_API_KEYS_PER_USER = 25;

/**
 * Self-service scoped Agent / M2M API Key management for authenticated users.
 * Enforces CSRF origin checks, edge rate limiting, body bounds, and per-user key quotas.
 */
export function createApiKeyRoutes(): Hono<{ Bindings: EdgeAuthEnv; Variables: ApiKeyVariables }> {
  const app = new Hono<{ Bindings: EdgeAuthEnv; Variables: ApiKeyVariables }>();

  app.use("*", async (c, next) => {
    const config = resolveConfig(c.env, c.req.raw);
    if (!isCsrfRequestAllowed(c.req.raw, config)) {
      return c.json({ error: "EDGE_AUTH_CSRF_REJECTED" }, 403);
    }

    if (c.req.method !== "GET" && c.req.method !== "HEAD") {
      const bounded = await readBoundedText(c.req.raw.clone(), MAX_API_KEY_BODY_BYTES);
      if (!bounded.ok) {
        return c.json({ error: "EDGE_AUTH_PAYLOAD_TOO_LARGE" }, 413);
      }
      const ip = getClientIp(c.req.raw, {
        isDev: !config.isProduction,
        trustedProxyIpHeader: config.trustedProxyIpHeader,
        trustedProxyHops: config.trustedProxyHops,
      });
      const rl = await checkEdgeRateLimit(c.env.AUTH_RATE_LIMITER, `apikeys:${ip}`);
      if (!rl.allowed) {
        return c.json({ error: "EDGE_AUTH_RATE_LIMITED" }, 429, { "Retry-After": "60" });
      }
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
          `SELECT "id", "name", "start", "prefix", "enabled", "expiresAt", "metadata", "createdAt", "lastRequest", "requestCount"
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
            requestCount: number | null;
          }>()
      ).results ?? [];

    const keys = rows.map((row) => {
      let scopes: string[] = [];
      let organizationId: string | null = null;
      let allowedIps: string[] = [];
      if (row.metadata) {
        try {
          const parsed = JSON.parse(row.metadata) as {
            scopes?: unknown;
            organizationId?: unknown;
            allowedIps?: unknown;
          };
          if (Array.isArray(parsed.scopes)) {
            scopes = parsed.scopes.filter((s): s is string => typeof s === "string");
          }
          if (typeof parsed.organizationId === "string" && parsed.organizationId.trim()) {
            organizationId = parsed.organizationId.trim();
          }
          if (Array.isArray(parsed.allowedIps)) {
            allowedIps = parsed.allowedIps.filter((s): s is string => typeof s === "string");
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
        organizationId,
        allowedIps,
        expiresAt: row.expiresAt,
        createdAt: row.createdAt,
        lastRequest: row.lastRequest,
        requestCount: Number(row.requestCount ?? 0),
      };
    });

    return c.json({ keys });
  });

  app.post("/", async (c) => {
    const countRow = await c.env.DB.prepare(
      `SELECT COUNT(*) as cnt FROM "apikey" WHERE "referenceId" = ?`,
    )
      .bind(c.get("userId"))
      .first<{ cnt: number }>();
    if ((countRow?.cnt ?? 0) >= MAX_API_KEYS_PER_USER) {
      return c.json(
        {
          error: `Maximum of ${MAX_API_KEYS_PER_USER} API keys per account reached. Revoke an unused key first.`,
        },
        400,
      );
    }

    const body = (await c.req.json().catch(() => ({}))) as {
      name?: string;
      scopes?: string[];
      expiresInDays?: number;
      organizationId?: string;
      allowedIps?: string[];
      rateLimitMax?: number;
      rateLimitWindowSeconds?: number;
    };

    const name = typeof body.name === "string" ? body.name.trim().slice(0, 80) : "Agent Key";
    const scopes = Array.isArray(body.scopes)
      ? body.scopes
          .map((s) => (typeof s === "string" ? s.trim() : ""))
          .filter((s) => /^[a-z0-9:_-]{1,64}$/i.test(s))
          .slice(0, 20)
      : [];
    const allowedIps = Array.isArray(body.allowedIps)
      ? body.allowedIps
          .map((ip) => (typeof ip === "string" ? ip.trim() : ""))
          .filter((ip) => /^[0-9a-fA-F:.]{3,45}$/.test(ip))
          .slice(0, 10)
      : [];

    let organizationId: string | undefined;
    if (typeof body.organizationId === "string" && body.organizationId.trim()) {
      const candidateOrgId = body.organizationId.trim();
      const member = await c.env.DB.prepare(
        `SELECT "id" FROM "member" WHERE "organizationId" = ? AND "userId" = ? LIMIT 1`,
      )
        .bind(candidateOrgId, c.get("userId"))
        .first<{ id: string }>();
      if (!member) {
        return c.json(
          { error: "You must be a member of the selected organization to scope a key to it." },
          403,
        );
      }
      organizationId = candidateOrgId;
    }

    const expiresInSeconds =
      typeof body.expiresInDays === "number" &&
      Number.isFinite(body.expiresInDays) &&
      body.expiresInDays > 0
        ? Math.min(Math.floor(body.expiresInDays), 365) * 86_400
        : undefined;

    const rateLimitMax =
      typeof body.rateLimitMax === "number" &&
      Number.isFinite(body.rateLimitMax) &&
      body.rateLimitMax > 0
        ? Math.min(Math.floor(body.rateLimitMax), 100_000)
        : undefined;
    const rateLimitTimeWindow =
      typeof body.rateLimitWindowSeconds === "number" &&
      Number.isFinite(body.rateLimitWindowSeconds) &&
      body.rateLimitWindowSeconds >= 10
        ? Math.min(Math.floor(body.rateLimitWindowSeconds), 86_400) * 1000
        : undefined;

    const config = resolveConfig(c.env, c.req.raw);
    const auth = createAuth(c.env, c.executionCtx, c.req.raw, config);
    const created = await auth.api.createApiKey({
      body: {
        name: name || "Agent Key",
        userId: c.get("userId"),
        ...(expiresInSeconds ? { expiresIn: expiresInSeconds } : {}),
        ...(rateLimitMax ? { rateLimitMax, rateLimitEnabled: true } : {}),
        ...(rateLimitTimeWindow ? { rateLimitTimeWindow } : {}),
        metadata: {
          scopes,
          actorType: "agent",
          ...(organizationId ? { organizationId } : {}),
          ...(allowedIps.length > 0 ? { allowedIps } : {}),
        },
      },
    });

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "apikey.created",
        userId: c.get("userId"),
        actorType: "human",
        request: c.req.raw,
        metadata: {
          keyId: created.id,
          scopes,
          ...(organizationId ? { organizationId } : {}),
          ...(allowedIps.length > 0 ? { allowedIpCount: allowedIps.length } : {}),
        },
      }),
    );

    return c.json(
      {
        id: created.id,
        name: created.name,
        key: created.key,
        start: created.start,
        scopes,
        organizationId: organizationId ?? null,
        allowedIps,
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
