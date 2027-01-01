# AI agents and scripts

Scripts, CI jobs and AI agents cannot click a sign-in page. Give them an **API key** instead. Keys start with `ea_`, carry **scopes** (what they may do), and can expire.

## 1. Create a key

Sign in and open your account page. Under **API keys**, enter a name, the scopes and the number of days, then click **Create key**.

![Account page with API keys](/screenshots/account.png)

Copy the key right away. It is shown only once.

Scopes are free text you choose, like `notes:read` or `tasks:write`. You decide what they mean in your app.

## 2. Send the key

```bash
curl https://app.example.com/api/notes -H "x-api-key: ea_..."
# or
curl https://app.example.com/api/notes -H "Authorization: Bearer ea_..."
```

## 3. Check the key in your Worker

`edgeAuthMiddleware()` accepts keys as well as sessions. Require scopes per route:

```ts
app.get("/api/notes", edgeAuthMiddleware({ requiredScopes: ["notes:read"] }), (c) => {
  const auth = c.get("auth");
  // auth.actorType is "agent" for API keys and "human" for sessions
  return c.json({ by: auth?.actorType, user: auth?.userId });
});
```

A key always acts **as the user who made it**. If that user is banned, the key stops working at once.

To check a key yourself:

```ts
const key = await env.AUTH.verifyApiKey(apiKey, { requiredScopes: ["notes:read"] });
if (!key) return new Response("Bad key", { status: 401 });
```

## Tell your coding agent about edge-auth

Every deployment serves a short guide for coding agents:

```
https://auth.example.com/llms.txt
```

Tell your agent: *"Read https://auth.example.com/llms.txt and protect my Worker with edge-auth."* The repo also ships an agent skill at `skills/edge-auth/SKILL.md`.

## Revoke a key

On the account page, click the trash icon next to the key. It stops working right away.
