-- Platform features: Device Authorization (RFC 8628), OAuth 2.1 / MCP Provider,
-- Webhook Delivery Inspector & Replay, and Waitlist / Invite-Code queue.

CREATE TABLE IF NOT EXISTS "deviceCode" (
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
);

CREATE UNIQUE INDEX IF NOT EXISTS "idx_device_code_device_code" ON "deviceCode"("deviceCode");
CREATE UNIQUE INDEX IF NOT EXISTS "idx_device_code_user_code" ON "deviceCode"("userCode");
CREATE INDEX IF NOT EXISTS "idx_device_code_expires_at" ON "deviceCode"("expiresAt");

CREATE TABLE IF NOT EXISTS "oauth_client" (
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
);

CREATE UNIQUE INDEX IF NOT EXISTS "idx_oauth_client_client_id" ON "oauth_client"("clientId");

CREATE TABLE IF NOT EXISTS "oauth_auth_code" (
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
);

CREATE INDEX IF NOT EXISTS "idx_oauth_auth_code_expires_at" ON "oauth_auth_code"("expiresAt");

CREATE TABLE IF NOT EXISTS "oauth_access_token" (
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
);

CREATE UNIQUE INDEX IF NOT EXISTS "idx_oauth_access_token_hash" ON "oauth_access_token"("tokenHash");
CREATE UNIQUE INDEX IF NOT EXISTS "idx_oauth_refresh_token_hash" ON "oauth_access_token"("refreshTokenHash");
CREATE INDEX IF NOT EXISTS "idx_oauth_access_token_user_id" ON "oauth_access_token"("userId");
CREATE INDEX IF NOT EXISTS "idx_oauth_access_token_expires_at" ON "oauth_access_token"("expiresAt");

CREATE TABLE IF NOT EXISTS "webhook_delivery" (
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
);

CREATE INDEX IF NOT EXISTS "idx_webhook_delivery_created_at" ON "webhook_delivery"("createdAt" DESC);
CREATE INDEX IF NOT EXISTS "idx_webhook_delivery_delivery_id" ON "webhook_delivery"("deliveryId");

CREATE TABLE IF NOT EXISTS "waitlist_entry" (
  "id" TEXT PRIMARY KEY NOT NULL,
  "email" TEXT NOT NULL UNIQUE,
  "name" TEXT,
  "note" TEXT,
  "status" TEXT NOT NULL DEFAULT 'pending',
  "inviteCode" TEXT UNIQUE,
  "reviewedBy" TEXT REFERENCES "user"("id") ON DELETE SET NULL,
  "reviewedAt" TEXT,
  "createdAt" TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS "idx_waitlist_status_created" ON "waitlist_entry"("status", "createdAt" DESC);
CREATE UNIQUE INDEX IF NOT EXISTS "idx_waitlist_invite_code" ON "waitlist_entry"("inviteCode");
