import { Hono } from "hono";
import { hashPassword as hashScryptPassword } from "better-auth/crypto";
import { isPasswordCompromised } from "better-auth/plugins";
import {
  checkEdgeRateLimit,
  createPbkdf2PasswordHasher,
  getClientIp,
  readBoundedText,
} from "@edge-auth/cloudflare";
import { createAuth, recordAuditLog } from "../auth.js";
import { resolveConfig } from "../config.js";
import type { EdgeAuthEnv } from "../env.js";
import { isCsrfRequestAllowed } from "../middleware/csrf.js";

function toBase64Url(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Self-service account management helpers (`/api/edge-auth/account/*`):
 * - `GET /passkeys`: returns server-configured `rpId`, valid Base64URL `userId`, and passkeys
 *   (enables WebAuthn Signal API synchronization without guessing `rpId` from `window.location`).
 * - `POST /set-password`: lets OAuth/passkey-only accounts add an initial password safely.
 */
export function createAccountRoutes(): Hono<{ Bindings: EdgeAuthEnv }> {
  const app = new Hono<{ Bindings: EdgeAuthEnv }>();

  app.use("*", async (c, next) => {
    const config = resolveConfig(c.env, c.req.raw);
    if (!isCsrfRequestAllowed(c.req.raw, config)) {
      return c.json({ error: "EDGE_AUTH_CSRF_REJECTED" }, 403);
    }
    if (c.req.method !== "GET" && c.req.method !== "HEAD") {
      const bounded = await readBoundedText(c.req.raw.clone(), 16 * 1024);
      if (!bounded.ok) {
        return c.json({ error: "EDGE_AUTH_PAYLOAD_TOO_LARGE" }, 413);
      }
      const ip = getClientIp(c.req.raw, {
        isDev: !config.isProduction,
        trustedProxyIpHeader: config.trustedProxyIpHeader,
        trustedProxyHops: config.trustedProxyHops,
      });
      const rl = await checkEdgeRateLimit(c.env.AUTH_RATE_LIMITER, `account:${ip}`);
      if (!rl.allowed) {
        return c.json({ error: "EDGE_AUTH_RATE_LIMITED" }, 429, { "Retry-After": "60" });
      }
    }
    await next();
  });

  app.get("/passkeys", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const auth = createAuth(c.env, c.executionCtx, c.req.raw, config);
    const session = await auth.api.getSession({ headers: c.req.raw.headers });
    const user = session?.user as { id: string; banned?: boolean | null } | undefined;
    if (!user) return c.json({ error: "EDGE_AUTH_UNAUTHENTICATED" }, 401);
    if (user.banned) return c.json({ error: "EDGE_AUTH_USER_BANNED" }, 403);

    const rows =
      (
        await c.env.DB.prepare(
          `SELECT "id", "name", "credentialID", "deviceType", "backedUp", "aaguid", "createdAt"
           FROM "passkey" WHERE "userId" = ? ORDER BY "createdAt" DESC LIMIT 50`,
        )
          .bind(user.id)
          .all<{
            id: string;
            name: string | null;
            credentialID: string;
            deviceType: string;
            backedUp: number;
            aaguid: string | null;
            createdAt: string | null;
          }>()
      ).results ?? [];

    return c.json({
      rpId: config.passkeyRpId ?? new URL(config.baseUrl).hostname,
      userId: toBase64Url(user.id),
      passkeys: rows.map((row) => ({
        id: row.id,
        name: row.name,
        credentialID: row.credentialID,
        deviceType: row.deviceType,
        backedUp: Boolean(row.backedUp),
        aaguid: row.aaguid,
        createdAt: row.createdAt,
      })),
    });
  });

  app.post("/set-password", async (c) => {
    const config = resolveConfig(c.env, c.req.raw);
    const auth = createAuth(c.env, c.executionCtx, c.req.raw, config);
    const session = await auth.api.getSession({ headers: c.req.raw.headers });
    const user = session?.user as { id: string; banned?: boolean | null } | undefined;
    if (!user) return c.json({ error: "EDGE_AUTH_UNAUTHENTICATED" }, 401);
    if (user.banned) return c.json({ error: "EDGE_AUTH_USER_BANNED" }, 403);

    const body = (await c.req.json().catch(() => ({}))) as { newPassword?: unknown };
    const newPassword = typeof body.newPassword === "string" ? body.newPassword : "";
    if (newPassword.length < 8 || newPassword.length > 128) {
      return c.json({ error: "Password must be between 8 and 128 characters." }, 400);
    }

    const existing = await c.env.DB.prepare(
      `SELECT "id" FROM "account" WHERE "userId" = ? AND "providerId" = 'credential' LIMIT 1`,
    )
      .bind(user.id)
      .first<{ id: string }>();
    if (existing) {
      return c.json(
        { error: "A password is already set on this account. Use Change password instead." },
        400,
      );
    }

    if (config.checkBreachedPasswords) {
      try {
        if (await isPasswordCompromised(newPassword)) {
          return c.json(
            {
              error:
                "This password appears in a known data breach. Please choose a different password.",
            },
            400,
          );
        }
      } catch {
        // Fail open only if HIBP API is unreachable; primary password validation still enforced
      }
    }

    const hash =
      config.passwordHasher === "scrypt"
        ? await hashScryptPassword(newPassword)
        : await createPbkdf2PasswordHasher().hash(newPassword);
    const now = new Date().toISOString();

    await c.env.DB.prepare(
      `INSERT INTO "account" ("id", "accountId", "providerId", "userId", "password", "createdAt", "updatedAt")
       VALUES (?, ?, 'credential', ?, ?, ?, ?)`,
    )
      .bind(crypto.randomUUID(), user.id, user.id, hash, now, now)
      .run();

    c.executionCtx.waitUntil(
      recordAuditLog(c.env, {
        event: "user.password_set",
        userId: user.id,
        request: c.req.raw,
      }),
    );

    return c.json({ ok: true });
  });

  return app;
}
