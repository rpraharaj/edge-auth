# What is edge-auth?

edge-auth is a login service you run on your own Cloudflare account. It is built on [Better Auth](https://better-auth.com) and stores everything in one D1 database.

You deploy it once. Then every app you build can use it to answer one question: **who is this user?**

## The parts

| Part | What it does |
| --- | --- |
| **Auth Worker** | The login service: sign-in pages, admin dashboard, and the `/api/auth/*` API |
| **D1 database** | Users, sessions, passkeys, API keys, signing keys and the audit log |
| **`@edge-auth/client`** | A small library your apps use to check sessions, keys and tokens |
| **`@edge-auth/cloudflare`** | Shared building blocks: password hashing, Turnstile, rate limits, email, webhooks |

## How your apps connect

```
Browser ──► Your Worker ──► proxyAuth()      ──► edge-auth  (sign-in, cookies)
                        └─► verifySession()  ──► edge-auth  (Service Binding RPC)

Other backend ──► checks a JWT locally with /.well-known/jwks.json

Script or AI agent ──► sends an ea_ API key ──► your Worker checks it over RPC
```

Pick the guide that matches your app:

- [Cloudflare Worker](/guide/connect-worker): the usual choice. Fastest and simplest.
- [Single-page app](/guide/connect-spa): a static front end that talks to edge-auth directly.
- [Backend outside Cloudflare](/guide/connect-external-api): Node, Python, Go and others.
- [AI agents and scripts](/guide/ai-agents): machine access with scoped keys.

## When to use something else

edge-auth is a good fit when you want to own your user data and run on Cloudflare. If you need SAML, SCIM, or a support team behind your login system, a hosted service may suit you better.

Next: [Getting started](/guide/getting-started).
