CREATE TABLE IF NOT EXISTS "note" (
  "id" TEXT PRIMARY KEY NOT NULL,
  "userId" TEXT NOT NULL,
  "body" TEXT NOT NULL,
  "createdAt" TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS "idx_note_user_created" ON "note"("userId", "createdAt" DESC);
