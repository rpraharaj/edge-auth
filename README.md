# `edge-auth`

> **Drop-in, Cloudflare-native authentication powered by Better Auth 1.7+** — **1 Worker + 1 D1 database** (**\$0 Free Tier / \$5 Paid flat**), hardened against Cloudflare's security skills, and built for **both humans and AI agents**.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/rpraharaj/edge-auth)

---

## Why `edge-auth`?

Cloudflare gives you Workers, D1, R2, Queues, Turnstile, and Agents—but **no built-in end-user auth service** like Supabase Auth or Firebase Auth. Existing Better Auth setups on Cloudflare leave developers fighting KV eventual-consistency bugs, 10ms Free Tier `scrypt` crashes, Host-header pitfalls, and duplicated auth boilerplate across every Worker.

`edge-auth` fixes all of it in a single, hardened monorepo:

- **1 Worker + 1 D1 Database Default (Zero Mandatory DOs or KV):** Runs comfortably on the **\$0 Cloudflare Workers Free Plan** (and **\$5/mo flat** up to 10M requests/mo on Workers Paid). No external Redis or database required.
- **Zero-Hop Service Binding RPC (`EdgeAuthService`):** Deploy `edge-auth` once, then bind it to every other Worker in your Cloudflare account (`env.AUTH.verifySession`, `verifyApiKey`, `mintWsTicket`, `revokeUserSessions`).
- **1st-Party Cookies Even on `*.workers.dev`:** One-line `proxyAuth()` helper in `@edge-auth/client` solves the Public Suffix List cookie block on `*.workers.dev` and across separate domains.
- **Free-Tier Fast Cryptography:** Hardware-accelerated **Web Crypto PBKDF2-SHA256** (<2ms CPU) + **EdDSA (`Ed25519`) JWKS** (<1ms CPU), with optional `scrypt` on Paid plans.
- **Human-First + Agent-Native:**
  - **Humans:** 1-click Deploy, zero-code env toggles (OAuth, branding, passwordless, headless), Hosted Login UI + Admin Dashboard on Workers Static Assets (**0ms Worker CPU**), live **"Connect Your App"** code generator, and visual `/__dev/emails` inbox.
  - **Coding Agents:** Installable [`skills/edge-auth/SKILL.md`](./skills/edge-auth/SKILL.md), `AGENTS.md`, toggleable `GET /llms.txt`, admin/RPC `doctor` diagnostics with fix commands, and `GET /__dev/emails/latest?to=...` JSON API for automated E2E tests.
  - **Runtime AI Agents:** Scoped, expiring API keys (`ea_...`), `actorType: "human" | "agent"` metadata, and Turnstile scoped strictly to human forms (never breaks agent endpoints).
- **Hardened Against Cloudflare Security Skills:** Built directly against [`cloudflare/skills`](https://github.com/cloudflare/skills) and [`cloudflare/security-audit-skill`](https://github.com/cloudflare/security-audit-skill) (see [`THREAT-MODEL.md`](./THREAT-MODEL.md)).

---

## Quick Start

### Option A: One-Click Deploy to Cloudflare

Click **Deploy to Cloudflare** above. Cloudflare clones the repo, provisions your D1 database automatically, runs `pnpm build && wrangler d1 migrations apply edge-auth-db --remote && wrangler deploy`, and prompts for:

1. `BETTER_AUTH_SECRET` — 32+ random characters (`openssl rand -base64 33`)
2. `BETTER_AUTH_URL` — your Worker's canonical URL (e.g., `https://auth.yourdomain.com`)
3. *(Optional)* `ADMIN_EMAILS`, social OAuth secrets, `TURNSTILE_*`, `RESEND_API_KEY`, or `WEBHOOK_URL`.

### Option B: Local Development (Zero External Accounts Needed)

```bash
git clone https://github.com/rpraharaj/edge-auth.git
cd edge-auth
cp .dev.vars.example .dev.vars
pnpm install
pnpm build
pnpm db:migrate:local
pnpm dev
```

Visit:
- **Hosted Login UI:** `http://localhost:8787/auth/sign-in`
- **Admin Dashboard:** `http://localhost:8787/admin` (sign up & verify an email listed in `ADMIN_EMAILS`)
- **Dev Email Inbox (local loopback only):** `http://localhost:8787/__dev/emails`
- **Agent Discovery Doc:** `http://localhost:8787/llms.txt`
- **JWKS Endpoint:** `http://localhost:8787/.well-known/jwks.json`

*(Works with both `wrangler` and Cloudflare's `cf` CLI 1.0.)*

---

## Connect Your App in 60 Seconds

### 1. Any Cloudflare Worker (Zero-Hop RPC + 1st-Party Proxy)

```jsonc
// consumer-worker/wrangler.jsonc
{
  "services": [
    { "binding": "AUTH", "service": "edge-auth", "entrypoint": "EdgeAuthService" },
    { "binding": "AUTH_HTTP", "service": "edge-auth" }
  ]
}
```

```ts
import { Hono } from "hono";
import { edgeAuthMiddleware, proxyAuth } from "@edge-auth/client";

const app = new Hono();

// Keep cookies 1st-party (even on *.workers.dev!)
app.all("/api/auth/*", proxyAuth());

// Authenticate humans (sessions + automatic Set-Cookie refresh) & agents (scoped API keys)
app.use("/api/*", edgeAuthMiddleware());
app.get("/api/me", (c) => c.json({ auth: c.get("auth") }));

export default app;
```

### 2. External Backends (Node / Python / Go — Local JWKS)

```ts
import { createJwksVerifier } from "@edge-auth/client/jwks";

const verifier = createJwksVerifier({
  jwksUrl: "https://auth.yourdomain.com/.well-known/jwks.json",
  issuer: "https://auth.yourdomain.com",
});

const payload = await verifier.verify(bearerToken);
```

### 3. Let Your Coding Agent Wire It Automatically

Install the bundled skill (`skills/edge-auth/SKILL.md`), or tell your agent:

> *"Read `https://auth.yourdomain.com/llms.txt` and protect `/api/*` in my Cloudflare Worker using `@edge-auth/client`."*

---

## Monorepo Packages

| Path | Package | Description |
| :--- | :--- | :--- |
| [`packages/cloudflare`](./packages/cloudflare) | `@edge-auth/cloudflare` | Web Crypto PBKDF2-SHA256, `timingSafeEqual`, canonical Turnstile Siteverify, Rate Limiting flood shield, pluggable Email (`send_email` / Resend / Dev Inbox), strict wildcard origins, signed HMAC webhooks, and opt-in fixed-shard SQLite DO (`@edge-auth/cloudflare/do`) |
| [`packages/client`](./packages/client) | `@edge-auth/client` | Zero-dep SDK: typed `EdgeAuthRpc`, `proxyAuth()`, Hono/Fetch middleware, stateless Web Crypto JWKS verifier, and webhook signature verifier |
| [`apps/auth-worker`](./apps/auth-worker) | `@edge-auth/worker` | Better Auth 1.7+ Worker, D1 migrations with covering indexes, `EdgeAuthService` RPC, Hosted UI & Admin Dashboard on Workers Static Assets |
| [`examples/`](./examples) | Examples | `hono-rpc` (Service Binding RPC + 1st-party proxy) and `external-api` (local JWKS + webhook verification) |
| [`skills/edge-auth`](./skills/edge-auth/SKILL.md) | Agent Skill | Installable skill for Antigravity, Claude Code, Cursor, and Codex |

---

## Security & Cost

- **Security Model:** Read [`THREAT-MODEL.md`](./THREAT-MODEL.md) and [`SECURITY.md`](./SECURITY.md).
- **Cost Breakdown:**
  - **Workers Free (\$0/mo):** 100k Worker reqs/day · 5M D1 reads/day · 100k D1 writes/day · 5 GB D1.
  - **Workers Paid (\$5/mo flat):** 10M Worker reqs/mo · **25 Billion** D1 reads/mo · **50 Million** D1 writes/mo · 5 GB D1.
  - Durable Objects are **strictly opt-in** (`@edge-auth/cloudflare/do`) and never required for standard deployments.

## License

MIT — see [`LICENSE`](./LICENSE).
