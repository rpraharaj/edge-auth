-- Better Auth 1.7.32 twoFactor plugin (TOTP + backup codes)

ALTER TABLE "user" ADD COLUMN "twoFactorEnabled" INTEGER DEFAULT 0;

CREATE TABLE IF NOT EXISTS "twoFactor" (
  "id" TEXT PRIMARY KEY NOT NULL,
  "secret" TEXT NOT NULL,
  "backupCodes" TEXT NOT NULL,
  "userId" TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
  "verified" INTEGER DEFAULT 1,
  "failedVerificationCount" INTEGER DEFAULT 0,
  "lockedUntil" TEXT
);

CREATE INDEX IF NOT EXISTS "idx_two_factor_user_id" ON "twoFactor"("userId");
CREATE INDEX IF NOT EXISTS "idx_two_factor_secret" ON "twoFactor"("secret");
