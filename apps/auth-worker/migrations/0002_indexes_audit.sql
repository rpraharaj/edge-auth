-- Cost-optimized covering indexes (ensures 1-2 D1 rows read per auth query)
-- Plus structured audit_log and triple-gated local dev email inbox table

CREATE INDEX IF NOT EXISTS "idx_user_email" ON "user"("email");
CREATE INDEX IF NOT EXISTS "idx_session_token" ON "session"("token");
CREATE INDEX IF NOT EXISTS "idx_session_user_id" ON "session"("userId");
CREATE INDEX IF NOT EXISTS "idx_session_expires_at" ON "session"("expiresAt");
CREATE INDEX IF NOT EXISTS "idx_account_user_id" ON "account"("userId");
CREATE UNIQUE INDEX IF NOT EXISTS "idx_account_provider_account" ON "account"("providerId", "accountId");
CREATE INDEX IF NOT EXISTS "idx_verification_identifier" ON "verification"("identifier");
CREATE INDEX IF NOT EXISTS "idx_verification_expires_at" ON "verification"("expiresAt");
CREATE UNIQUE INDEX IF NOT EXISTS "idx_apikey_key" ON "apikey"("key");
CREATE INDEX IF NOT EXISTS "idx_apikey_reference_id" ON "apikey"("referenceId");
CREATE UNIQUE INDEX IF NOT EXISTS "idx_passkey_credential_id" ON "passkey"("credentialID");
CREATE INDEX IF NOT EXISTS "idx_passkey_user_id" ON "passkey"("userId");

CREATE TABLE IF NOT EXISTS "audit_log" (
  "id" TEXT PRIMARY KEY NOT NULL,
  "event" TEXT NOT NULL,
  "userId" TEXT,
  "actorType" TEXT NOT NULL DEFAULT 'human',
  "ipAddress" TEXT,
  "country" TEXT,
  "colo" TEXT,
  "metadata" TEXT,
  "createdAt" TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS "idx_audit_log_created_at" ON "audit_log"("createdAt" DESC);
CREATE INDEX IF NOT EXISTS "idx_audit_log_user_created" ON "audit_log"("userId", "createdAt" DESC);

-- Used strictly in triple-gated local dev mode (never written or read in production)
CREATE TABLE IF NOT EXISTS "_edge_auth_dev_emails" (
  "id" TEXT PRIMARY KEY NOT NULL,
  "recipient" TEXT NOT NULL,
  "subject" TEXT NOT NULL,
  "textBody" TEXT NOT NULL,
  "htmlBody" TEXT NOT NULL,
  "kind" TEXT NOT NULL,
  "url" TEXT,
  "otp" TEXT,
  "createdAt" TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS "idx_dev_emails_recipient_created" ON "_edge_auth_dev_emails"("recipient", "createdAt" DESC);
