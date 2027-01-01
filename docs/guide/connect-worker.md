# Connect a Cloudflare Worker

This is the best way to use edge-auth. Your Worker talks to edge-auth over a **Service Binding**: a private link between two Workers in the same account, with no network hop.

::: info Package
`@edge-auth/client` is not on npm yet. Until it is, build inside this repo (see `examples/`) or copy `packages/client/src` into your project.
:::

## 1. Add the bindings

In your Worker's `wrangler.jsonc`:

```jsonc
{
  "services": [
    // Private RPC: check sessions, API keys and tickets
    { "binding": "AUTH", "service": "edge-auth", "entrypoint": "EdgeAuthService" },
    // Plain HTTP: used by proxyAuth() for sign-in, sign-out and the rest
    { "binding": "AUTH_HTTP", "service": "edge-auth" }
  ]
}
```

`service` is the name of your edge-auth Worker. It is `edge-auth` unless you renamed it.

## 2. Proxy sign-in and protect routes

```ts
import { Hono } from "hono";
import { edgeAuthMiddleware, proxyAuth, type EdgeAuthRpc, type EdgeAuthHttpBinding } from "@edge-auth/client";

type Env = { AUTH: EdgeAuthRpc; AUTH_HTTP: EdgeAuthHttpBinding };
const app = new Hono<{ Bindings: Env }>();

// 1. Every Better Auth route, served on YOUR origin
app.all("/api/auth/*", proxyAuth());

// 2. Everything else under /api needs a signed-in user (or an ea_ API key)
app.use("/api/*", edgeAuthMiddleware());

app.get("/api/me", (c) => {
  const auth = c.get("auth");
  return c.json({ id: auth?.userId, email: auth?.user?.email });
});

export default app;
```

Your front end now calls `/api/auth/sign-in/email`, `/api/auth/sign-up/email` and `/api/auth/sign-out` on **your own** origin. The session cookie belongs to your site, so it works even on `*.workers.dev`.

## 3. Keep email and OAuth links on your site

Add your app's origin to edge-auth:

```bash
npx wrangler secret put PROXY_ORIGINS   # e.g. https://app.example.com
```

Now magic links, reset links and OAuth callbacks point at your app, not at edge-auth. For each OAuth provider, register this callback:

```
https://app.example.com/api/auth/callback/<provider>
```

## 4. Check the user yourself (optional)

The middleware covers most cases. You can also call the RPC directly:

```ts
const result = await env.AUTH.verifySession({ cookie: request.headers.get("cookie") ?? "" });
if (!result) return new Response("Sign in first", { status: 401 });
console.log(result.user.email, result.user.role);
```

| RPC method | Use it to |
| --- | --- |
| `verifySession(headers)` | Get the signed-in user and session |
| `verifyApiKey(key, { requiredScopes })` | Check an `ea_` key from a script or agent |
| `getUser(userId)` | Look up a user |
| `revokeUserSessions(userId)` | Sign a user out everywhere |
| `mintWsTicket(headers, room)` / `verifyWsTicket(ticket, room)` | Log in a WebSocket with a 30-second, one-use ticket |
| `doctor()` | Run the health checks |

## Options

```ts
edgeAuthMiddleware({ requiredRole: "admin" })            // admins only
edgeAuthMiddleware({ requiredScopes: ["notes:write"] })  // API keys must have this scope
edgeAuthMiddleware({ allowHumanSessions: false })        // API keys only
edgeAuthMiddleware({ optional: true })                   // let guests through, auth is null
```

See it all working in the [notes app tutorial](/tutorial/notes-app).
