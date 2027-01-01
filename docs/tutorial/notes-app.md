# Build a notes app

You will build a small app where people sign up, sign in, and keep private notes. It uses edge-auth for every login. The finished code is in [`examples/notes-app`](https://github.com/rpraharaj/edge-auth/tree/main/examples/notes-app).

![The finished notes app](/screenshots/notes-app.png)

**You will learn to:**

- serve sign-in on your own site with `proxyAuth()`
- protect API routes with `edgeAuthMiddleware()`
- keep each user's data apart with their user id
- call the same API with an `ea_` key

**Before you start:** finish [Local development](/guide/local-development), so edge-auth runs on `http://localhost:8787`.

## 1. Look at the files

```
examples/notes-app/
├── wrangler.jsonc          # bindings: edge-auth + the app's own D1
├── migrations/0001_notes.sql
├── src/index.ts            # the API (about 80 lines)
└── public/                 # the page: index.html, app.js, styles.css
```

## 2. Connect the app to edge-auth

`wrangler.jsonc` links the app to edge-auth with two Service Bindings, and gives it a database of its own:

```jsonc
"services": [
  { "binding": "AUTH", "service": "edge-auth", "entrypoint": "EdgeAuthService" },
  { "binding": "AUTH_HTTP", "service": "edge-auth" }
],
"d1_databases": [
  { "binding": "NOTES_DB", "database_name": "notes-db", "migrations_dir": "migrations", "database_id": "..." }
]
```

The app never sees passwords. It only asks edge-auth who the user is.

## 3. Write the API

`src/index.ts` has three parts.

**Sign-in on your own origin.** One line forwards every Better Auth route:

```ts
app.all("/api/auth/*", proxyAuth());
```

**A guard for the rest of the API.** Requests without a valid session or API key get `401`:

```ts
app.use("/api/*", edgeAuthMiddleware());
```

**Routes that use the user id.** Every query filters by the signed-in user, so no one can read or delete someone else's notes:

```ts
app.get("/api/notes", async (c) => {
  const userId = c.get("auth")?.userId;
  const { results } = await c.env.NOTES_DB.prepare(
    `SELECT "id", "body", "createdAt" FROM "note" WHERE "userId" = ? ORDER BY "createdAt" DESC LIMIT 100`,
  ).bind(userId).all();
  return c.json({ notes: results ?? [] });
});

app.delete("/api/notes/:id", async (c) => {
  const userId = c.get("auth")?.userId;
  const result = await c.env.NOTES_DB.prepare(`DELETE FROM "note" WHERE "id" = ? AND "userId" = ?`)
    .bind(c.req.param("id"), userId)
    .run();
  if (!result.meta?.changes) return c.json({ error: "Note not found." }, 404);
  return c.json({ ok: true });
});
```

## 4. Build the page

`public/app.js` is plain JavaScript. It signs in by posting to its **own** origin:

```js
await fetch("/api/auth/sign-in/email", {
  method: "POST",
  credentials: "include",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ email, password }),
});
```

It shows notes with `textContent`, never `innerHTML`, because notes are user input.

## 5. Run it

In `.dev.vars` at the repo root, let edge-auth trust the app's origin:

```bash
PROXY_ORIGINS="http://localhost:8788"
```

Then use two terminals:

```bash
# Terminal 1: edge-auth on :8787
pnpm dev

# Terminal 2: the notes app on :8788
cd examples/notes-app
pnpm db:migrate
pnpm dev
```

Open `http://localhost:8788`, create an account, and add a note.

![Notes app sign-in](/screenshots/notes-sign-in.png)

::: info Dev inbox and the notes app
Emails sent for requests that come through the notes app are not captured in the dev inbox. Password sign-up works without email. To test email flows, use edge-auth's own pages on `:8787`.
:::

## 6. Call it with an API key

Create a key on `http://localhost:8787/auth/sign-in` (account page → **API keys**). Then:

```bash
curl http://localhost:8788/api/notes -H "x-api-key: ea_..."
```

You get the notes of the user who made the key. A wrong key gets `401`.

## 7. Deploy it

```bash
cd examples/notes-app
npx wrangler d1 create notes-db        # paste the id into wrangler.jsonc
pnpm run deploy
```

Then add the app's URL to edge-auth so email and OAuth links stay on it:

```bash
cd ../..
npx wrangler secret put PROXY_ORIGINS   # https://example-notes-app.your-name.workers.dev
```

That's it. You have a real app with sign-up, sign-in, passkeys, two-step codes and API keys, without writing any login code.
