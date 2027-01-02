import type { EdgeAuthEnv } from "../env.js";

/**
 * Idempotent SQLite / D1 DDL matching `migrations/0001_better_auth.sql`,
 * `migrations/0002_indexes_audit.sql`, `migrations/0003_organizations.sql`, and
 * `migrations/0004_two_factor.sql`.
 *
 * Used strictly when `AUTO_MIGRATE="true"` (e.g. self-hosted `workerd` containers,
 * where `workerd` ignores `migrations_dir` and opens an empty D1 SQLite database on first boot).
 * On Cloudflare Workers production, `wrangler d1 migrations apply` remains the canonical path
 * and `AUTO_MIGRATE` is off by default (0ms overhead).
 */
export const AUTO_MIGRATE_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS "user" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "name" TEXT NOT NULL,
    "email" TEXT NOT NULL UNIQUE,
    "emailVerified" INTEGER NOT NULL DEFAULT 0,
    "image" TEXT,
    "createdAt" TEXT NOT NULL,
    "updatedAt" TEXT NOT NULL,
    "role" TEXT DEFAULT 'user',
    "banned" INTEGER DEFAULT 0,
    "banReason" TEXT,
    "banExpires" TEXT,
    "isAnonymous" INTEGER DEFAULT 0,
    "twoFactorEnabled" INTEGER DEFAULT 0
  )`,
  `CREATE TABLE IF NOT EXISTS "session" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "expiresAt" TEXT NOT NULL,
    "token" TEXT NOT NULL UNIQUE,
    "createdAt" TEXT NOT NULL,
    "updatedAt" TEXT NOT NULL,
    "ipAddress" TEXT,
    "userAgent" TEXT,
    "userId" TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
    "impersonatedBy" TEXT,
    "activeOrganizationId" TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS "account" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "accountId" TEXT NOT NULL,
    "providerId" TEXT NOT NULL,
    "userId" TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
    "accessToken" TEXT,
    "refreshToken" TEXT,
    "idToken" TEXT,
    "accessTokenExpiresAt" TEXT,
    "refreshTokenExpiresAt" TEXT,
    "scope" TEXT,
    "password" TEXT,
    "createdAt" TEXT NOT NULL,
    "updatedAt" TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS "verification" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "identifier" TEXT NOT NULL,
    "value" TEXT NOT NULL,
    "expiresAt" TEXT NOT NULL,
    "createdAt" TEXT NOT NULL,
    "updatedAt" TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS "jwks" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "publicKey" TEXT NOT NULL,
    "privateKey" TEXT NOT NULL,
    "createdAt" TEXT NOT NULL,
    "expiresAt" TEXT,
    "alg" TEXT,
    "crv" TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS "apikey" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "configId" TEXT NOT NULL DEFAULT 'default',
    "name" TEXT,
    "start" TEXT,
    "referenceId" TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
    "prefix" TEXT,
    "key" TEXT NOT NULL,
    "refillInterval" INTEGER,
    "refillAmount" INTEGER,
    "lastRefillAt" TEXT,
    "enabled" INTEGER DEFAULT 1,
    "rateLimitEnabled" INTEGER DEFAULT 1,
    "rateLimitTimeWindow" INTEGER,
    "rateLimitMax" INTEGER,
    "requestCount" INTEGER DEFAULT 0,
    "remaining" INTEGER,
    "lastRequest" TEXT,
    "expiresAt" TEXT,
    "createdAt" TEXT NOT NULL,
    "updatedAt" TEXT NOT NULL,
    "permissions" TEXT,
    "metadata" TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS "passkey" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "name" TEXT,
    "publicKey" TEXT NOT NULL,
    "userId" TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
    "credentialID" TEXT NOT NULL,
    "counter" INTEGER NOT NULL DEFAULT 0,
    "deviceType" TEXT NOT NULL,
    "backedUp" INTEGER NOT NULL DEFAULT 0,
    "transports" TEXT,
    "createdAt" TEXT,
    "aaguid" TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS "rateLimit" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "key" TEXT NOT NULL UNIQUE,
    "count" INTEGER NOT NULL,
    "lastRequest" INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS "audit_log" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "event" TEXT NOT NULL,
    "userId" TEXT,
    "actorType" TEXT NOT NULL DEFAULT 'human',
    "ipAddress" TEXT,
    "country" TEXT,
    "colo" TEXT,
    "metadata" TEXT,
    "createdAt" TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS "_edge_auth_dev_emails" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "recipient" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "textBody" TEXT NOT NULL,
    "htmlBody" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "url" TEXT,
    "otp" TEXT,
    "createdAt" TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS "twoFactor" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "secret" TEXT NOT NULL,
    "backupCodes" TEXT NOT NULL,
    "userId" TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
    "verified" INTEGER DEFAULT 1,
    "failedVerificationCount" INTEGER DEFAULT 0,
    "lockedUntil" TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS "organization" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "name" TEXT NOT NULL,
    "slug" TEXT NOT NULL UNIQUE,
    "logo" TEXT,
    "createdAt" TEXT NOT NULL,
    "metadata" TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS "member" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "organizationId" TEXT NOT NULL REFERENCES "organization"("id") ON DELETE CASCADE,
    "userId" TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
    "role" TEXT NOT NULL DEFAULT 'member',
    "createdAt" TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS "invitation" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "organizationId" TEXT NOT NULL REFERENCES "organization"("id") ON DELETE CASCADE,
    "email" TEXT NOT NULL,
    "role" TEXT,
    "status" TEXT NOT NULL DEFAULT 'pending',
    "expiresAt" TEXT NOT NULL,
    "createdAt" TEXT NOT NULL,
    "inviterId" TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE
  )`,
  `CREATE INDEX IF NOT EXISTS "idx_user_email" ON "user"("email")`,
  `CREATE INDEX IF NOT EXISTS "idx_session_token" ON "session"("token")`,
  `CREATE INDEX IF NOT EXISTS "idx_session_user_id" ON "session"("userId")`,
  `CREATE INDEX IF NOT EXISTS "idx_session_expires_at" ON "session"("expiresAt")`,
  `CREATE INDEX IF NOT EXISTS "idx_account_user_id" ON "account"("userId")`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "idx_account_provider_account" ON "account"("providerId", "accountId")`,
  `CREATE INDEX IF NOT EXISTS "idx_verification_identifier" ON "verification"("identifier")`,
  `CREATE INDEX IF NOT EXISTS "idx_verification_expires_at" ON "verification"("expiresAt")`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "idx_apikey_key" ON "apikey"("key")`,
  `CREATE INDEX IF NOT EXISTS "idx_apikey_reference_id" ON "apikey"("referenceId")`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "idx_passkey_credential_id" ON "passkey"("credentialID")`,
  `CREATE INDEX IF NOT EXISTS "idx_passkey_user_id" ON "passkey"("userId")`,
  `CREATE INDEX IF NOT EXISTS "idx_audit_log_created_at" ON "audit_log"("createdAt" DESC)`,
  `CREATE INDEX IF NOT EXISTS "idx_audit_log_user_created" ON "audit_log"("userId", "createdAt" DESC)`,
  `CREATE INDEX IF NOT EXISTS "idx_dev_emails_recipient_created" ON "_edge_auth_dev_emails"("recipient", "createdAt" DESC)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "idx_organization_slug" ON "organization"("slug")`,
  `CREATE INDEX IF NOT EXISTS "idx_member_org_id" ON "member"("organizationId")`,
  `CREATE INDEX IF NOT EXISTS "idx_member_user_id" ON "member"("userId")`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "idx_member_org_user" ON "member"("organizationId", "userId")`,
  `CREATE INDEX IF NOT EXISTS "idx_invitation_org_id" ON "invitation"("organizationId")`,
  `CREATE INDEX IF NOT EXISTS "idx_invitation_email" ON "invitation"("email")`,
  `CREATE INDEX IF NOT EXISTS "idx_two_factor_user_id" ON "twoFactor"("userId")`,
  `CREATE INDEX IF NOT EXISTS "idx_two_factor_secret" ON "twoFactor"("secret")`,
  `CREATE TABLE IF NOT EXISTS "deviceCode" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "deviceCode" TEXT NOT NULL,
    "userCode" TEXT NOT NULL,
    "userId" TEXT REFERENCES "user"("id") ON DELETE CASCADE,
    "expiresAt" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "lastPolledAt" TEXT,
    "pollingInterval" INTEGER,
    "clientId" TEXT,
    "scope" TEXT
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "idx_device_code_device_code" ON "deviceCode"("deviceCode")`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "idx_device_code_user_code" ON "deviceCode"("userCode")`,
  `CREATE INDEX IF NOT EXISTS "idx_device_code_expires_at" ON "deviceCode"("expiresAt")`,
  `CREATE TABLE IF NOT EXISTS "oauth_client" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "clientId" TEXT NOT NULL UNIQUE,
    "clientSecretHash" TEXT,
    "clientName" TEXT NOT NULL,
    "redirectUris" TEXT NOT NULL,
    "grantTypes" TEXT NOT NULL DEFAULT '["authorization_code","refresh_token"]',
    "scopes" TEXT NOT NULL DEFAULT '["openid","profile","email"]',
    "tokenEndpointAuthMethod" TEXT NOT NULL DEFAULT 'none',
    "createdBy" TEXT REFERENCES "user"("id") ON DELETE SET NULL,
    "createdAt" TEXT NOT NULL,
    "updatedAt" TEXT NOT NULL
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "idx_oauth_client_client_id" ON "oauth_client"("clientId")`,
  `CREATE TABLE IF NOT EXISTS "oauth_auth_code" (
    "codeHash" TEXT PRIMARY KEY NOT NULL,
    "clientId" TEXT NOT NULL REFERENCES "oauth_client"("clientId") ON DELETE CASCADE,
    "userId" TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
    "redirectUri" TEXT NOT NULL,
    "scope" TEXT NOT NULL DEFAULT '',
    "codeChallenge" TEXT NOT NULL,
    "codeChallengeMethod" TEXT NOT NULL DEFAULT 'S256',
    "resource" TEXT,
    "expiresAt" TEXT NOT NULL,
    "createdAt" TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS "idx_oauth_auth_code_expires_at" ON "oauth_auth_code"("expiresAt")`,
  `CREATE TABLE IF NOT EXISTS "oauth_access_token" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "tokenHash" TEXT NOT NULL UNIQUE,
    "refreshTokenHash" TEXT UNIQUE,
    "clientId" TEXT NOT NULL REFERENCES "oauth_client"("clientId") ON DELETE CASCADE,
    "userId" TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
    "scope" TEXT NOT NULL DEFAULT '',
    "resource" TEXT,
    "expiresAt" TEXT NOT NULL,
    "refreshExpiresAt" TEXT,
    "revokedAt" TEXT,
    "createdAt" TEXT NOT NULL
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "idx_oauth_access_token_hash" ON "oauth_access_token"("tokenHash")`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "idx_oauth_refresh_token_hash" ON "oauth_access_token"("refreshTokenHash")`,
  `CREATE INDEX IF NOT EXISTS "idx_oauth_access_token_user_id" ON "oauth_access_token"("userId")`,
  `CREATE INDEX IF NOT EXISTS "idx_oauth_access_token_expires_at" ON "oauth_access_token"("expiresAt")`,
  `CREATE TABLE IF NOT EXISTS "webhook_delivery" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "deliveryId" TEXT NOT NULL,
    "event" TEXT NOT NULL,
    "url" TEXT NOT NULL,
    "payload" TEXT NOT NULL,
    "attempt" INTEGER NOT NULL DEFAULT 1,
    "statusCode" INTEGER,
    "ok" INTEGER NOT NULL DEFAULT 0,
    "latencyMs" INTEGER,
    "error" TEXT,
    "createdAt" TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS "idx_webhook_delivery_created_at" ON "webhook_delivery"("createdAt" DESC)`,
  `CREATE INDEX IF NOT EXISTS "idx_webhook_delivery_delivery_id" ON "webhook_delivery"("deliveryId")`,
  `CREATE TABLE IF NOT EXISTS "waitlist_entry" (
    "id" TEXT PRIMARY KEY NOT NULL,
    "email" TEXT NOT NULL UNIQUE,
    "name" TEXT,
    "note" TEXT,
    "status" TEXT NOT NULL DEFAULT 'pending',
    "inviteCode" TEXT UNIQUE,
    "reviewedBy" TEXT REFERENCES "user"("id") ON DELETE SET NULL,
    "reviewedAt" TEXT,
    "createdAt" TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS "idx_waitlist_status_created" ON "waitlist_entry"("status", "createdAt" DESC)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "idx_waitlist_invite_code" ON "waitlist_entry"("inviteCode")`,
];

const migratedDatabases = new WeakMap<D1Database, Promise<void>>();

async function runAutoMigration(db: D1Database): Promise<void> {
  await db.batch(AUTO_MIGRATE_STATEMENTS.map((sql) => db.prepare(sql)));

  // Upgrade older databases in place when columns added by later migrations are missing
  const addColumnIfMissing = async (table: string, column: string, ddl: string) => {
    const cols = await db.prepare(`PRAGMA table_info("${table}")`).all<{ name: string }>();
    if (!(cols.results ?? []).some((col) => col.name === column)) {
      await db.prepare(`ALTER TABLE "${table}" ADD COLUMN ${ddl}`).run();
    }
  };
  await addColumnIfMissing("session", "activeOrganizationId", `"activeOrganizationId" TEXT`); // 0003
  await addColumnIfMissing("user", "twoFactorEnabled", `"twoFactorEnabled" INTEGER DEFAULT 0`); // 0004
}

/**
 * Bootstraps D1 schema idempotently at isolate startup when `AUTO_MIGRATE="true"`.
 * Memoized per D1 binding instance so it runs at most once per isolate lifecycle.
 */
export async function ensureAutoMigrated(env: EdgeAuthEnv): Promise<void> {
  if (env.AUTO_MIGRATE?.trim().toLowerCase() !== "true") {
    return;
  }

  let pending = migratedDatabases.get(env.DB);
  if (!pending) {
    pending = runAutoMigration(env.DB).catch((err) => {
      migratedDatabases.delete(env.DB);
      throw err;
    });
    migratedDatabases.set(env.DB, pending);
  }
  await pending;
}
