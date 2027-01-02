import { WorkerEntrypoint } from "cloudflare:workers";
import type {
  DoctorCheck,
  DoctorReport,
  EdgeAuthRpc,
  EdgeAuthUser,
  OrgMembershipResult,
  VerifiedApiKeyResult,
  VerifiedIdentity,
  VerifiedOAuthTokenResult,
  VerifiedSessionResult,
} from "@edge-auth/client";
import { signHmacSha256, verifyHmacSha256 } from "@edge-auth/cloudflare";
import { createAuth, emitLifecycleEvent, recordAuditLog } from "./auth.js";
import { isTripleGatedDevAllowed, parseRotatedSecrets, resolveConfig } from "./config.js";
import { ensureAutoMigrated } from "./db/auto-migrate.js";
import type { EdgeAuthEnv } from "./env.js";
import { verifyOAuthAccessToken } from "./routes/oauth-provider.js";

function toIso(value: Date | string | number | null | undefined): string {
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "string") return value;
  if (typeof value === "number") return new Date(value).toISOString();
  return new Date().toISOString();
}

function toBase64Url(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Parses a JSON object column without ever throwing across the RPC boundary. */
function parseJsonObject<T extends object>(value: T | string | null | undefined): T | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== "string") return typeof value === "object" ? value : null;
  try {
    const parsed: unknown = JSON.parse(value);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as T) : null;
  } catch {
    return null;
  }
}

const WS_TICKET_IDENTIFIER_PREFIX = "ws-ticket:";

function fromBase64Url(input: string): string | null {
  try {
    const padded =
      input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

export async function runDoctor(env: EdgeAuthEnv, request?: Request): Promise<DoctorReport> {
  await ensureAutoMigrated(env);
  const checks: DoctorCheck[] = [];

  const rotatedSecrets = parseRotatedSecrets(env.BETTER_AUTH_SECRETS);
  // Mirror resolveConfig(): an empty BETTER_AUTH_SECRET falls back to the first rotated secret
  const secretLen = (env.BETTER_AUTH_SECRET?.trim() || rotatedSecrets[0]?.value || "").length;
  checks.push(
    secretLen >= 32
      ? {
          check: "better_auth_secret",
          status: "pass",
          message: "BETTER_AUTH_SECRET(S) is configured with >= 32 characters.",
        }
      : {
          check: "better_auth_secret",
          status: "fail",
          message: "BETTER_AUTH_SECRET is missing or shorter than 32 characters.",
          fix: "openssl rand -base64 33 | npx wrangler secret put BETTER_AUTH_SECRET",
        },
  );

  const devAllowed = isTripleGatedDevAllowed(env, request);
  checks.push(
    env.BETTER_AUTH_URL?.trim()
      ? {
          check: "better_auth_url",
          status: "pass",
          message: `BETTER_AUTH_URL is explicitly configured (${env.BETTER_AUTH_URL.trim()}).`,
        }
      : devAllowed
        ? {
            check: "better_auth_url",
            status: "warn",
            message: "BETTER_AUTH_URL is unset (allowed in local loopback dev only).",
            fix: 'Set BETTER_AUTH_URL="https://auth.yourdomain.com" in wrangler.jsonc vars for production.',
          }
        : {
            check: "better_auth_url",
            status: "fail",
            message: "BETTER_AUTH_URL must be explicitly set in production.",
            fix: 'Set BETTER_AUTH_URL="https://auth.yourdomain.com" in wrangler.jsonc vars.',
          },
  );

  const orgsEnabled = env.ORGANIZATIONS_ENABLED?.trim().toLowerCase() === "true";
  const deviceEnabled = env.DEVICE_AUTH_ENABLED?.trim().toLowerCase() === "true";
  const oauthEnabled = env.OAUTH_PROVIDER_ENABLED?.trim().toLowerCase() === "true";
  const waitlistEnabled = env.WAITLIST_ENABLED?.trim().toLowerCase() === "true";

  // Check D1 binding & migrations
  try {
    const required = [
      "user",
      "session",
      "account",
      "verification",
      "jwks",
      "apikey",
      "passkey",
      "rateLimit",
      "audit_log",
      "twoFactor",
      ...(orgsEnabled ? ["organization", "member", "invitation"] : []),
      ...(deviceEnabled ? ["deviceCode"] : []),
      ...(oauthEnabled ? ["oauth_client", "oauth_auth_code", "oauth_access_token"] : []),
      ...(waitlistEnabled ? ["waitlist_entry"] : []),
    ];
    const placeholders = required.map(() => "?").join(", ");
    const tables = await env.DB.prepare(
      `SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (${placeholders})`,
    )
      .bind(...required)
      .all<{ name: string }>();
    const found = new Set((tables.results ?? []).map((r) => r.name));
    const missing = required.filter((t) => !found.has(t));
    if (missing.length === 0) {
      checks.push({
        check: "d1_migrations",
        status: "pass",
        message: orgsEnabled
          ? "All required Better Auth 1.7 + audit + organization D1 tables are present."
          : "All required Better Auth 1.7 + audit D1 tables are present.",
      });
    } else {
      checks.push({
        check: "d1_migrations",
        status: "fail",
        message: `Missing D1 tables: ${missing.join(", ")}`,
        fix: "npx wrangler d1 migrations apply edge-auth-db --remote (or set AUTO_MIGRATE=true on self-hosted workerd)",
      });
    }
  } catch {
    checks.push({
      check: "d1_migrations",
      status: "fail",
      message: "Unable to query D1 binding DB.",
      fix: "Verify d1_databases binding 'DB' in wrangler.jsonc and run migrations.",
    });
  }

  let emailTransport = "noop";
  let passwordHasher = "pbkdf2";
  let turnstileEnabled = false;
  let enabledProviders: string[] = [];

  try {
    const cfg = resolveConfig(env, request);
    passwordHasher = cfg.passwordHasher;
    turnstileEnabled = cfg.turnstile.enabled;
    enabledProviders = cfg.oauthProviders.map((p) => p.id);

    if (cfg.emailFrom && env.EMAIL) emailTransport = "cloudflare-email-service";
    else if (cfg.emailFrom && env.RESEND_API_KEY?.trim()) emailTransport = "resend";
    else if (cfg.emailFrom && cfg.emailWebhookUrl) emailTransport = "webhook";
    else if (devAllowed) emailTransport = "dev-inbox";

    checks.push(
      env.EMAIL && !cfg.emailFrom
        ? {
            check: "email_transport",
            status: "warn",
            message:
              "Cloudflare send_email binding (EMAIL) is attached, but EMAIL_FROM is not set.",
            fix: 'Set EMAIL_FROM="Your App <noreply@yourdomain.com>" using your onboarded Cloudflare Email Service domain.',
          }
        : emailTransport === "noop"
          ? {
              check: "email_transport",
              status: "warn",
              message:
                "No production email transport configured; verification, invite, and reset emails will not send.",
              fix: 'Add "send_email": [{ "name": "EMAIL" }] + EMAIL_FROM, or set RESEND_API_KEY / EMAIL_WEBHOOK_URL + EMAIL_FROM.',
            }
          : {
              check: "email_transport",
              status: "pass",
              message: `Email transport active: ${emailTransport}${cfg.emailFrom ? ` (from ${cfg.emailFrom})` : ""}.`,
            },
    );

    if (cfg.cookieDomainIgnoredPsl) {
      checks.push({
        check: "cookie_domain",
        status: "warn",
        message:
          "COOKIE_DOMAIN targets a Public Suffix List domain (e.g. workers.dev) and was ignored. Use proxyAuth() for 1st-party cookies or attach a custom domain.",
      });
    }

    checks.push(
      cfg.adminEmails.size > 0
        ? {
            check: "admin_bootstrap",
            status: "pass",
            message: "ADMIN_EMAILS configured (promotes only after emailVerified === true).",
          }
        : {
            check: "admin_bootstrap",
            status: "warn",
            message: "ADMIN_EMAILS is unset. Promote an admin via wrangler d1 execute if needed.",
            fix: 'Set ADMIN_EMAILS="you@yourdomain.com" or run UPDATE "user" SET role=\'admin\' WHERE email=...;',
          },
    );

    if (!cfg.hostedUiEnabled && env.ASSETS) {
      checks.push({
        check: "hosted_ui",
        status: "warn",
        message:
          "HOSTED_UI_ENABLED is false, but the Static Assets binding still serves the UI bundle (it renders a disabled notice).",
        fix: 'Remove the "assets" block from wrangler.jsonc for strict headless API-only mode.',
      });
    }

    checks.push(
      env.AUTH_RATE_LIMITER
        ? {
            check: "edge_rate_limit",
            status: "pass",
            message: "Workers Rate Limiting flood-shield binding is attached.",
          }
        : {
            check: "edge_rate_limit",
            status: "warn",
            message: "AUTH_RATE_LIMITER binding not attached; relying on D1 rate limiter only.",
          },
    );
  } catch (err) {
    checks.push({
      check: "config_validation",
      status: "fail",
      message: err instanceof Error ? err.message : "Configuration validation failed.",
    });
  }

  return {
    ok: checks.every((c) => c.status !== "fail"),
    checkedAt: new Date().toISOString(),
    transport: {
      email: emailTransport,
      passwordHasher,
      rateLimitBinding: Boolean(env.AUTH_RATE_LIMITER),
      turnstile: turnstileEnabled,
    },
    enabledProviders,
    checks,
  };
}

/**
 * Private WorkerEntrypoint RPC surface for zero-hop Cloudflare Service Bindings.
 * Never exposed on public HTTP routes.
 */
export class EdgeAuthService extends WorkerEntrypoint<EdgeAuthEnv> implements EdgeAuthRpc {
  async verifySession(headers: Record<string, string>): Promise<VerifiedSessionResult | null> {
    await ensureAutoMigrated(this.env);
    const auth = createAuth(this.env, this.ctx);
    const reqHeaders = new Headers();
    for (const [k, v] of Object.entries(headers)) {
      if (typeof v === "string") reqHeaders.set(k, v);
    }

    const result = await auth.api.getSession({
      headers: reqHeaders,
      returnHeaders: true,
    });

    if (!result?.response?.user || !result?.response?.session) {
      return null;
    }

    const { user, session } = result.response;
    const setCookieHeaders =
      typeof result.headers?.getSetCookie === "function" ? result.headers.getSetCookie() : [];

    const userRecord = user as typeof user & {
      role?: string | null;
      banned?: boolean | null;
      isAnonymous?: boolean | null;
    };
    const sessionRecord = session as typeof session & {
      activeOrganizationId?: string | null;
      impersonatedBy?: string | null;
    };

    return {
      user: {
        id: userRecord.id,
        email: userRecord.email,
        name: userRecord.name,
        image: userRecord.image ?? null,
        emailVerified: Boolean(userRecord.emailVerified),
        role: userRecord.role ?? "user",
        banned: Boolean(userRecord.banned),
        isAnonymous: Boolean(userRecord.isAnonymous),
        createdAt: toIso(userRecord.createdAt),
        updatedAt: toIso(userRecord.updatedAt),
      },
      session: {
        id: sessionRecord.id,
        userId: sessionRecord.userId,
        expiresAt: toIso(sessionRecord.expiresAt),
        ipAddress: sessionRecord.ipAddress ?? null,
        userAgent: sessionRecord.userAgent ?? null,
        activeOrganizationId: sessionRecord.activeOrganizationId ?? null,
        impersonatedBy: sessionRecord.impersonatedBy ?? null,
      },
      actorType: "human",
      setCookieHeaders,
    };
  }

  async verifyApiKey(
    key: string,
    options?: { requiredScopes?: string[]; clientIp?: string; organizationId?: string },
  ): Promise<VerifiedApiKeyResult | null> {
    if (!key || key.length > 512) return null;
    await ensureAutoMigrated(this.env);
    const auth = createAuth(this.env, this.ctx);

    const res = await auth.api.verifyApiKey({
      body: { key },
    });

    if (!res?.valid || !res.key) {
      return null;
    }

    const keyRecord = res.key as unknown as {
      id: string;
      referenceId?: string;
      userId?: string;
      name?: string | null;
      permissions?: Record<string, string[]> | string | null;
      metadata?: Record<string, unknown> | string | null;
      expiresAt?: Date | string | null;
      lastRequest?: Date | string | null;
    };

    // Extract flat scopes, optional organizationId, and optional IP allowlist from metadata
    const scopeSet = new Set<string>();
    const rawMeta = parseJsonObject<Record<string, unknown>>(keyRecord.metadata);
    if (Array.isArray(rawMeta?.scopes)) {
      for (const s of rawMeta.scopes) {
        if (typeof s === "string") scopeSet.add(s);
      }
    }
    const keyOrgId =
      typeof rawMeta?.organizationId === "string" && rawMeta.organizationId.trim()
        ? rawMeta.organizationId.trim()
        : null;
    const allowedIps = Array.isArray(rawMeta?.allowedIps)
      ? rawMeta.allowedIps.filter((ip): ip is string => typeof ip === "string" && ip.length > 0)
      : [];

    if (allowedIps.length > 0) {
      if (!options?.clientIp || !allowedIps.includes(options.clientIp)) {
        return null;
      }
    }

    const rawPerms = parseJsonObject<Record<string, string[]>>(keyRecord.permissions);
    if (rawPerms && typeof rawPerms === "object") {
      for (const [resource, actions] of Object.entries(rawPerms)) {
        if (Array.isArray(actions)) {
          for (const action of actions) {
            scopeSet.add(`${resource}:${action}`);
          }
        }
      }
    }

    const scopes = Array.from(scopeSet);
    if (options?.requiredScopes?.length) {
      const hasAll = options.requiredScopes.every((req) => scopeSet.has(req));
      if (!hasAll) return null;
    }

    if (options?.organizationId && keyOrgId && keyOrgId !== options.organizationId) {
      return null;
    }

    const userId = keyRecord.referenceId ?? keyRecord.userId;
    if (!userId) return null;

    // Security invariant: banned or deleted users must never authenticate via API keys
    const owner = await this.env.DB.prepare(`SELECT "banned" FROM "user" WHERE "id" = ? LIMIT 1`)
      .bind(userId)
      .first<{ banned: number | null }>();
    if (!owner || owner.banned) {
      return null;
    }

    // If the key is org-scoped, ensure the owner is still an active member of that organization
    if (keyOrgId) {
      const member = await this.env.DB.prepare(
        `SELECT "id" FROM "member" WHERE "organizationId" = ? AND "userId" = ? LIMIT 1`,
      )
        .bind(keyOrgId, userId)
        .first<{ id: string }>();
      if (!member) {
        return null;
      }
    }

    const nowIso = new Date().toISOString();
    this.ctx.waitUntil(
      this.env.DB.prepare(
        `UPDATE "apikey" SET "lastRequest" = ?, "requestCount" = COALESCE("requestCount", 0) + 1 WHERE "id" = ?`,
      )
        .bind(nowIso, keyRecord.id)
        .run()
        .catch(() => {}),
    );

    return {
      keyId: keyRecord.id,
      userId,
      name: keyRecord.name ?? null,
      scopes,
      actorType: "agent",
      organizationId: keyOrgId,
      expiresAt: keyRecord.expiresAt ? toIso(keyRecord.expiresAt) : null,
      lastRequest: nowIso,
    };
  }

  async verifyOAuthToken(
    token: string,
    options?: { requiredScopes?: string[]; expectedResource?: string },
  ): Promise<VerifiedOAuthTokenResult | null> {
    await ensureAutoMigrated(this.env);
    return verifyOAuthAccessToken(this.env, token, options);
  }

  async verifyOrgMembership(
    userId: string,
    organizationId: string,
    requiredRoles?: string[],
  ): Promise<OrgMembershipResult | null> {
    if (!userId || !organizationId) return null;
    await ensureAutoMigrated(this.env);
    const row = await this.env.DB.prepare(
      `SELECT m."organizationId", m."userId", m."role", o."name" as "organizationName", o."slug" as "organizationSlug", u."banned"
       FROM "member" m
       INNER JOIN "organization" o ON o."id" = m."organizationId"
       INNER JOIN "user" u ON u."id" = m."userId"
       WHERE m."userId" = ? AND m."organizationId" = ? LIMIT 1`,
    )
      .bind(userId, organizationId)
      .first<{
        organizationId: string;
        userId: string;
        role: string;
        organizationName: string;
        organizationSlug: string;
        banned: number | null;
      }>();

    if (!row || row.banned) return null;
    if (requiredRoles?.length && !requiredRoles.includes(row.role)) {
      return null;
    }

    return {
      organizationId: row.organizationId,
      userId: row.userId,
      role: row.role,
      organizationName: row.organizationName,
      organizationSlug: row.organizationSlug,
    };
  }

  async mintWsTicket(
    headers: Record<string, string>,
    audience: string,
  ): Promise<{ ticket: string; expiresAt: string } | null> {
    if (!audience || audience.length > 128) return null;
    const session = await this.verifySession(headers);
    if (!session || session.user.banned) return null;

    const config = resolveConfig(this.env);
    const nowMs = Date.now();
    const expiresAtMs = nowMs + 30_000; // 30-second short-lived WS ticket
    const jti = crypto.randomUUID();
    const payload = JSON.stringify({
      uid: session.user.id,
      role: session.user.role,
      aud: audience,
      exp: expiresAtMs,
      jti,
    });
    const encoded = toBase64Url(payload);
    const sig = await signHmacSha256(config.secret, `ws-ticket:${encoded}`);

    // Single-use: persist the jti so verifyWsTicket can atomically consume it exactly once.
    // Expired rows are swept by the daily cron (`verification.expiresAt`).
    const nowIso = new Date(nowMs).toISOString();
    await this.env.DB.prepare(
      `INSERT INTO "verification" ("id", "identifier", "value", "expiresAt", "createdAt", "updatedAt")
       VALUES (?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        crypto.randomUUID(),
        `${WS_TICKET_IDENTIFIER_PREFIX}${jti}`,
        session.user.id,
        new Date(expiresAtMs).toISOString(),
        nowIso,
        nowIso,
      )
      .run();

    return {
      ticket: `${encoded}.${sig}`,
      expiresAt: new Date(expiresAtMs).toISOString(),
    };
  }

  async verifyWsTicket(ticket: string, audience: string): Promise<VerifiedIdentity | null> {
    if (!ticket || ticket.length > 2048 || !audience || audience.length > 128) return null;
    const parts = ticket.split(".");
    if (parts.length !== 2) return null;
    const [encoded, sig] = parts as [string, string];
    const config = resolveConfig(this.env);

    // Verify against primary secret and any rotated secrets (zero-downtime rotation)
    const candidateSecrets = new Set<string>([
      config.secret,
      ...config.rotatedSecrets.map((s) => s.value),
    ]);
    let valid = false;
    for (const secret of candidateSecrets) {
      if (await verifyHmacSha256(secret, `ws-ticket:${encoded}`, sig)) {
        valid = true;
        break;
      }
    }
    if (!valid) return null;

    const decoded = fromBase64Url(encoded);
    if (!decoded) return null;

    let parsed: { uid?: string; role?: string; aud?: string; exp?: number; jti?: string };
    try {
      parsed = JSON.parse(decoded) as typeof parsed;
    } catch {
      return null;
    }

    if (
      !parsed.uid ||
      !parsed.role ||
      parsed.aud !== audience ||
      typeof parsed.exp !== "number" ||
      parsed.exp <= Date.now() ||
      typeof parsed.jti !== "string" ||
      parsed.jti.length === 0 ||
      parsed.jti.length > 64
    ) {
      return null;
    }

    // Replay protection: atomically consume the jti (only the first verification succeeds)
    const consumed = await this.env.DB.prepare(
      `DELETE FROM "verification" WHERE "identifier" = ? AND "value" = ? AND "expiresAt" > ?`,
    )
      .bind(`${WS_TICKET_IDENTIFIER_PREFIX}${parsed.jti}`, parsed.uid, new Date().toISOString())
      .run();
    if (Number(consumed.meta?.changes ?? 0) !== 1) {
      return null;
    }

    return {
      userId: parsed.uid,
      role: parsed.role,
      actorType: "human",
    };
  }

  async getUser(userId: string): Promise<EdgeAuthUser | null> {
    if (!userId) return null;
    const row = await this.env.DB.prepare(
      `SELECT "id", "email", "name", "image", "emailVerified", "role", "banned", "isAnonymous", "createdAt", "updatedAt"
       FROM "user" WHERE "id" = ? LIMIT 1`,
    )
      .bind(userId)
      .first<{
        id: string;
        email: string;
        name: string;
        image: string | null;
        emailVerified: number;
        role: string | null;
        banned: number | null;
        isAnonymous: number | null;
        createdAt: string;
        updatedAt: string;
      }>();

    if (!row) return null;
    return {
      id: row.id,
      email: row.email,
      name: row.name,
      image: row.image,
      emailVerified: Boolean(row.emailVerified),
      role: row.role ?? "user",
      banned: Boolean(row.banned),
      isAnonymous: Boolean(row.isAnonymous),
      createdAt: row.createdAt,
      updatedAt: row.updatedAt,
    };
  }

  async revokeUserSessions(userId: string): Promise<{ revokedCount: number }> {
    if (!userId) return { revokedCount: 0 };
    const result = await this.env.DB.prepare(`DELETE FROM "session" WHERE "userId" = ?`)
      .bind(userId)
      .run();
    const revokedCount = Number(result.meta?.changes ?? 0);

    this.ctx.waitUntil(
      recordAuditLog(this.env, {
        event: "session.revoked",
        userId,
        metadata: { revokedCount },
      }),
    );

    const config = resolveConfig(this.env);
    emitLifecycleEvent(this.env, config, this.ctx, "session.revoked", {
      userId,
      revokedCount,
    });

    return { revokedCount };
  }

  async doctor(): Promise<DoctorReport> {
    return runDoctor(this.env);
  }
}
