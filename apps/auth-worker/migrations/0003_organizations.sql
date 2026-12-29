-- Opt-in Better Auth 1.7.32 Organization (Multi-Tenant Teams & RBAC) Schema
-- Activated at runtime when ORGANIZATIONS_ENABLED="true".

ALTER TABLE "session" ADD COLUMN "activeOrganizationId" TEXT;

CREATE TABLE IF NOT EXISTS "organization" (
  "id" TEXT PRIMARY KEY NOT NULL,
  "name" TEXT NOT NULL,
  "slug" TEXT NOT NULL UNIQUE,
  "logo" TEXT,
  "createdAt" TEXT NOT NULL,
  "metadata" TEXT
);

CREATE TABLE IF NOT EXISTS "member" (
  "id" TEXT PRIMARY KEY NOT NULL,
  "organizationId" TEXT NOT NULL REFERENCES "organization"("id") ON DELETE CASCADE,
  "userId" TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
  "role" TEXT NOT NULL DEFAULT 'member',
  "createdAt" TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS "invitation" (
  "id" TEXT PRIMARY KEY NOT NULL,
  "organizationId" TEXT NOT NULL REFERENCES "organization"("id") ON DELETE CASCADE,
  "email" TEXT NOT NULL,
  "role" TEXT,
  "status" TEXT NOT NULL DEFAULT 'pending',
  "expiresAt" TEXT NOT NULL,
  "createdAt" TEXT NOT NULL,
  "inviterId" TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS "idx_organization_slug" ON "organization"("slug");
CREATE INDEX IF NOT EXISTS "idx_member_org_id" ON "member"("organizationId");
CREATE INDEX IF NOT EXISTS "idx_member_user_id" ON "member"("userId");
CREATE UNIQUE INDEX IF NOT EXISTS "idx_member_org_user" ON "member"("organizationId", "userId");
CREATE INDEX IF NOT EXISTS "idx_invitation_org_id" ON "invitation"("organizationId");
CREATE INDEX IF NOT EXISTS "idx_invitation_email" ON "invitation"("email");
