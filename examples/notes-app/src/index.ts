import {
  type EdgeAuthHttpBinding,
  type EdgeAuthRpc,
  edgeAuthMiddleware,
  proxyAuth,
  type VerifiedIdentity,
} from "@edge-auth/client";
import { Hono } from "hono";

/**
 * Notes: a tiny full app protected by edge-auth.
 *
 * - `/api/auth/*` is proxied to edge-auth, so login cookies are first-party on this app's origin.
 * - `/api/notes` is protected with Service Binding RPC; each user only sees their own notes.
 * - The page in `public/index.html` is served by Workers Static Assets.
 */
interface Env {
  AUTH: EdgeAuthRpc;
  AUTH_HTTP: EdgeAuthHttpBinding;
  NOTES_DB: D1Database;
}

type App = { Bindings: Env; Variables: { auth: VerifiedIdentity | null } };

const MAX_NOTE_LENGTH = 500;

const app = new Hono<App>();

// 1. Sign-up, sign-in, sign-out and every other Better Auth route, first-party on this origin
app.all("/api/auth/*", proxyAuth());

// 2. Every other /api route needs a signed-in user (or a scoped ea_ API key)
app.use("/api/*", edgeAuthMiddleware());

app.get("/api/me", (c) => {
  const auth = c.get("auth");
  return c.json({
    userId: auth?.userId,
    email: auth?.user?.email ?? null,
    name: auth?.user?.name ?? null,
  });
});

app.get("/api/notes", async (c) => {
  const userId = c.get("auth")?.userId;
  const { results } = await c.env.NOTES_DB.prepare(
    `SELECT "id", "body", "createdAt" FROM "note" WHERE "userId" = ? ORDER BY "createdAt" DESC LIMIT 100`,
  )
    .bind(userId)
    .all<{ id: string; body: string; createdAt: string }>();
  return c.json({ notes: results ?? [] });
});

app.post("/api/notes", async (c) => {
  const userId = c.get("auth")?.userId;
  const input = (await c.req.json().catch(() => ({}))) as { body?: unknown };
  const body = typeof input.body === "string" ? input.body.trim() : "";
  if (!body || body.length > MAX_NOTE_LENGTH) {
    return c.json({ error: `A note needs 1 to ${MAX_NOTE_LENGTH} characters.` }, 400);
  }
  const note = { id: crypto.randomUUID(), body, createdAt: new Date().toISOString() };
  await c.env.NOTES_DB.prepare(
    `INSERT INTO "note" ("id", "userId", "body", "createdAt") VALUES (?, ?, ?, ?)`,
  )
    .bind(note.id, userId, note.body, note.createdAt)
    .run();
  return c.json({ note }, 201);
});

app.delete("/api/notes/:id", async (c) => {
  const userId = c.get("auth")?.userId;
  // The userId check stops one user from deleting another user's note
  const result = await c.env.NOTES_DB.prepare(`DELETE FROM "note" WHERE "id" = ? AND "userId" = ?`)
    .bind(c.req.param("id"), userId)
    .run();
  if (!result.meta?.changes) return c.json({ error: "Note not found." }, 404);
  return c.json({ ok: true });
});

export default app;
