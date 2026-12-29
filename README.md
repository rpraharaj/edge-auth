<div align="center">

# `edge-auth`

**Drop-in, Cloudflare-native authentication powered by Better Auth 1.7+**

*1 Worker · 1 D1 Database · Zero Mandatory Durable Objects or KV · Built for Humans & AI Agents*

[![CI](https://github.com/rpraharaj/edge-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/rpraharaj/edge-auth/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers%20%2B%20D1-F6821F?logo=cloudflare&logoColor=white)](https://developers.cloudflare.com/workers/)
[![Better Auth](https://img.shields.io/badge/Better%20Auth-1.7%2B-111827)](https://better-auth.com)
[![Bundle Size](https://img.shields.io/badge/Worker%20Bundle-~570%20KiB%20gzip-10B981)](./scripts/check-bundle.mjs)

<br />

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/rpraharaj/edge-auth)

<br />

[Architecture](#architecture) · [Quickstart](#quickstart) · [Connect Your App](#connect-your-app) · [Configuration](#configuration--zero-code-toggles) · [Cost & Limits](#cost--cloudflare-limits) · [Security](#security--threat-model)

</div>

---

## Why `edge-auth`?

Cloudflare gives you Workers, D1, R2, Queues, Turnstile, Email Service, and Agents—but **no built-in end-user auth service** like Supabase Auth or Firebase Auth. Wiring Better Auth into Cloudflare apps manually still hits painful sharp edges: Workers KV breaks Better Auth 1.7's atomic storage requirements, JS `scrypt` exceeds the 10ms Free Tier CPU limit, `*.workers.dev` blocks cross-subdomain cookies (Public Suffix List), and every Worker duplicates auth boilerplate.

`edge-auth` solves all of these out of the box so you can deploy authentication **once** on your Cloudflare account and connect every app, Worker, SPA, Durable Object, or AI Agent in minutes:

| Capability | Rolling Your Own | KV-Based Wrappers | Paid Auth SaaS | **`edge-auth`** |
| :--- | :---: | :---: | :---: | :---: |
| **100% Cloudflare-native (zero external DB / Redis)** | Manual | Breaks BA 1.7 atomic ops | Vendor lock-in | **Yes (1 Worker + 1 D1)** |
| **Runs on Cloudflare Free Tier (10ms CPU cap)** | `scrypt` crashes | `scrypt` crashes | MAU limits | **Yes (Web Crypto PBKDF2 + Ed25519)** |
| **Zero-hop Service Binding RPC across Workers** | DIY | No | Network hop | **Built-in (`EdgeAuthService`)** |
| **1st-party cookies on `*.workers.dev` (PSL-safe)** | Broken | Broken | Custom domain req. | **Built-in (`proxyAuth()`)** |
| **Instant session revocation (zero 60s KV lag)** | DIY | Stale up to 60s | Yes | **Yes (strongly consistent D1)** |
| **Hosted Login UI + Admin Dashboard (0ms Worker CPU)** | DIY | None | Paid branding | **Included (Workers Static Assets)** |
| **Agent-native (`/llms.txt`, `SKILL.md`, scoped API keys)** | DIY | None | Partial | **First-class** |
| **Monthly cost at 100k+ MAU** | Infra time | Infra time | Hundreds–Thousands | **\$0 Free / \$5 Paid flat** |

---

## Architecture

```mermaid
flowchart TB
    subgraph Clients["Clients (Humans & Runtime AI Agents)"]
        Browser["Web / SPA Browser"]
        Mobile["Mobile / Desktop / CLI"]
        Agent["MCP Client / AI Agent"]
    end

    subgraph EdgeAuth["edge-auth Worker (1 Worker + Static Assets)"]
        Assets["Workers Static Assets (0ms Worker CPU)<br/>/auth/* Hosted UI & /admin/* Dashboard"]
        Guard["Edge Guards (run_worker_first)<br/>Rate Limit Flood Shield · Body Cap · Turnstile Siteverify"]
        Core["Better Auth 1.7+ Core<br/>/api/auth/* · /.well-known/jwks.json · /llms.txt"]
        RPC["Private WorkerEntrypoint RPC (EdgeAuthService)<br/>verifySession · verifyApiKey · mintWsTicket · revoke"]
        Hooks["Async Lifecycle Dispatcher (ctx.waitUntil)<br/>HMAC-SHA256 Webhooks / Cloudflare Queues"]
    end

    subgraph Storage["Cloudflare Native Storage"]
        D1["Cloudflare D1 (Indexed SQLite)<br/>Users · Sessions · Accounts · Passkeys · API Keys · JWKS · Audit Log"]
        Email["Pluggable Email Transport<br/>CF Email Service (send_email) · Resend · Dev Inbox"]
    end

    subgraph Consumers["Your Apps & Services"]
        CFWorker["Cloudflare Workers (Hono · TanStack · Next · SvelteKit · DOs)"]
        ExtAPI["External Backends (Node · Python · Go · GPU)"]
    end

    Browser --> Assets
    Browser --> Guard
    Mobile --> Guard
    Agent --> Guard
    Guard --> Core
    Core --> D1
    Core --> Email
    Core --> Hooks
    CFWorker -- "Zero-Hop Service Binding RPC / proxyAuth()" --> RPC
    RPC --> D1
    ExtAPI -- "Local Ed25519 Verify (JWKS)" --> Core
    Hooks -- "Signed user.created / user.deleted" --> ExtAPI
    Hooks -- "Queue / Webhook" --> CFWorker
```

---

## Feature Highlights

### For Humans (Developers & End-Users)
- **One-Click Deploy to Cloudflare OR Self-Host via `workerd`:** Deploy globally to Cloudflare Workers + D1 in one click, **or** self-host the exact same codebase on your own Docker / Kubernetes / VPC infrastructure using Cloudflare's open-source `workerd` runtime ([`docs/self-hosting-workerd.md`](./docs/self-hosting-workerd.md)).
- **Complete Auth Flows Out of the Box:** Email + Password (with zero-downtime `pbkdf2` ↔ `scrypt` migration), Password Reset, Email Verification, Magic Links, 6-Digit Email OTP, Passkeys (WebAuthn), **16 Zero-Code OAuth Providers**, **Unlimited Custom OIDC SSO** with email-domain auto-discovery, opt-in **Multi-Tenant Organizations & RBAC**, Anonymous → Upgraded Guest accounts, and Domain-Restricted / Invite-Only signups.
- **Zero-Rebuild Runtime Branding & Toggles:** Flip OAuth secrets, `ORGANIZATIONS_ENABLED`, `BRAND_NAME`, `BRAND_LOGO_URL`, `BRAND_ACCENT_COLOR`, `PASSWORD_LOGIN=false`, or `HOSTED_UI_ENABLED=false` (headless mode) via Cloudflare env vars—UI updates automatically with zero rebuilds.
- **Hosted Login UI & Admin Dashboard (0ms Worker CPU):** Served from Cloudflare Workers Static Assets with native `color-scheme` light/dark theming, accessible autofill forms, user search/ban/instant-revoke, **Providers & Setup**, **Doctor Diagnostics**, **Audit Logs**, self-service **Agent API Keys**, and a live **"Connect Your App"** code generator.
- **Zero-Account Local Dev Inbox (`/__dev/emails`):** Inspect verification links, magic links, and 6-digit OTPs right in your browser during `pnpm dev`.

### For Coding Agents (Antigravity, Claude Code, Cursor, Codex)
- **Installable Agent Skill:** Ready-to-use [`skills/edge-auth/SKILL.md`](./skills/edge-auth/SKILL.md) + root [`AGENTS.md`](./AGENTS.md) with deterministic playbooks and security guardrails.
- **Dynamic `GET /llms.txt`:** Every deployed instance publishes a clean discovery doc (toggleable via `PUBLIC_LLMS_TXT=false`) so you can tell your agent: *"Read `https://auth.yourdomain.com/llms.txt` and protect my Worker."*
- **Self-Healing Diagnostics (`doctor`):** Admin & private RPC `doctor` returns structured `{ check, status, message, fix }` hints with exact copy-paste repair commands.
- **E2E Dev Inbox JSON API:** In local loopback dev only, agents fetch OTPs & verification URLs via `GET /__dev/emails/latest?to=user@example.com` (triple-gated; returns `404` on any deployed Worker).

### For Runtime AI Agents & M2M
- **Scoped, Expiring API Keys (`ea_...`):** Self-service minting and revocation with per-key scopes (`docs:read`, `tasks:write`) verified via `env.AUTH.verifyApiKey(key, { requiredScopes })`.
- **Explicit Actor Identity:** Every RPC verification returns `actorType: "human" | "agent"` for clean policy enforcement and audit trails.
- **Agent-Safe Bot Protection:** Cloudflare Turnstile protects public human browser forms and **never** blocks cryptographically authenticated agent API-key endpoints.

---

## Quickstart

### Option 1: One-Click Deploy to Cloudflare

1. Click **Deploy to Cloudflare** at the top of this README.
2. Cloudflare clones `edge-auth`, provisions your D1 database (`edge-auth-db`), and prompts for:
   - `BETTER_AUTH_SECRET` — 32+ random characters (`openssl rand -base64 33`)
   - `BETTER_AUTH_URL` — your Worker's canonical URL (e.g. `https://auth.yourdomain.com`)
   - *(Optional)* `ADMIN_EMAILS`, OAuth provider secrets, `TURNSTILE_*`, `RESEND_API_KEY`, or `WEBHOOK_URL`.
3. Workers Builds runs `pnpm deploy` (`pnpm build && wrangler d1 migrations apply edge-auth-db --remote && wrangler deploy`).

### Option 2: Local Development (30 Seconds, Zero External Accounts)

```bash
git clone https://github.com/rpraharaj/edge-auth.git
cd edge-auth
cp .dev.vars.example .dev.vars
pnpm install
pnpm build
pnpm db:migrate:local
pnpm dev
```

Want to test **Service Binding RPC + 1st-party `proxyAuth()`** locally with a live consumer Worker? Run the 1-command multi-worker demo:

```bash
pnpm dev:demo
```

Local URLs:
- **Hosted Login UI:** `http://localhost:8787/auth/sign-in`
- **Admin Dashboard:** `http://localhost:8787/admin` *(sign up & verify an email in `ADMIN_EMAILS`)*
- **Dev Email Inbox (local only):** `http://localhost:8787/__dev/emails`
- **Agent Discovery Doc:** `http://localhost:8787/llms.txt`
- **JWKS Endpoint:** `http://localhost:8787/.well-known/jwks.json`

*(All commands work seamlessly with both `wrangler` and Cloudflare's `cf` CLI 1.0.)*

---

## Connect Your App

### 1. Cloudflare Worker (Zero-Hop Service Binding RPC + 1st-Party Proxy)

Bind `edge-auth` in your consumer Worker's `wrangler.jsonc`:

```jsonc
{
  "services": [
    { "binding": "AUTH", "service": "edge-auth", "entrypoint": "EdgeAuthService" },
    { "binding": "AUTH_HTTP", "service": "edge-auth" }
  ]
}
```

Protect routes and proxy `/api/auth/*` (keeps auth cookies **100% first-party** even on `*.workers.dev`):

```ts
import { Hono } from "hono";
import { edgeAuthMiddleware, proxyAuth } from "@edge-auth/client";

const app = new Hono();

// 1st-party auth proxy (solves *.workers.dev Public Suffix List cookie block)
app.all("/api/auth/*", proxyAuth());

// Authenticate humans (auto-forwards Set-Cookie refreshes) & scoped agent API keys
app.use("/api/*", edgeAuthMiddleware());
app.get("/api/me", (c) => c.json({ auth: c.get("auth") }));

// Require specific scopes for AI Agent / M2M endpoints
app.get(
  "/api/agent/docs",
  edgeAuthMiddleware({ requiredScopes: ["docs:read"] }),
  (c) => c.json({ ok: true, actor: c.get("auth") }),
);

export default app;
```

### 2. WebSockets & Durable Objects (30-Second Signed Tickets)

Avoid querying D1 on every WebSocket message—mint a short-lived audience-bound ticket at upgrade time:

```ts
// Edge Worker (before forwarding to Durable Object)
const ticket = await env.AUTH.mintWsTicket(headers, "chat-room-42");

// Inside Durable Object
const identity = await env.AUTH.verifyWsTicket(ticket, "chat-room-42");
```

### 3. External Backends — Node / Python / Go (Stateless Local JWKS)

Verify Ed25519 (`EdDSA`) JWTs locally in `<1ms` with zero network hop to Cloudflare:

```ts
import { createJwksVerifier } from "@edge-auth/client/jwks";

const verifier = createJwksVerifier({
  jwksUrl: "https://auth.yourdomain.com/.well-known/jwks.json",
  issuer: "https://auth.yourdomain.com",
});

const payload = await verifier.verify(bearerToken);
```

### 4. Downstream DB / Billing Sync (Signed Lifecycle Webhooks)

Configure `WEBHOOK_URL` + `WEBHOOK_SECRET` (or attach `AUTH_EVENTS_QUEUE`) to receive `user.created`, `user.updated`, `user.deleted`, and `session.revoked` events:

```ts
import { verifyWebhookSignature } from "@edge-auth/client";

const valid = await verifyWebhookSignature({
  secret: process.env.WEBHOOK_SECRET!,
  body: rawBody,
  signatureHeader: req.headers.get("x-edge-auth-signature"),
  timestampHeader: req.headers.get("x-edge-auth-timestamp"),
});
```

---

## Optional Native Email (Cloudflare Email Service)

`edge-auth` works out of the box with **zero email bindings** (using a local Dev Inbox in development). When you want production transactional & user-management emails with **no third-party API keys**, enable Cloudflare's native **Email Service**:

1. **Onboard your sending domain** in Cloudflare Dashboard → **Compute** → **Email Service** → **Email Sending** (Cloudflare automatically configures SPF, DKIM, and DMARC records for domains on Cloudflare DNS).
2. **Uncomment the `send_email` binding** in [`wrangler.jsonc`](wrangler.jsonc):
   ```jsonc
   "send_email": [
     {
       "name": "EMAIL",
       "allowed_sender_addresses": ["noreply@yourdomain.com"]
     }
   ]
   ```
3. **Set `EMAIL_FROM`** (e.g. `"My App <noreply@yourdomain.com>"`, automatically parsed into Cloudflare's structured `{ name, email }` format) and optionally `EMAIL_REPLY_TO` or `EMAIL_SECURITY_ALERTS="true"`, then click **Send test email** inside `/admin` → **Doctor Diagnostics** to verify delivery.

**What this unlocks automatically:**
- **Auth flows:** Email verification, password reset, magic links, 6-digit email OTP, email-change confirmation, and account-deletion verification.
- **Admin User Management (`/admin`):** **Invite User** (works even when `ALLOW_SIGNUP="false"`), **Resend Verification**, **Admin-Initiated Password Reset**, and **1-Click Test Email** with structured Cloudflare error-code diagnostics (`E_SENDER_DOMAIN_NOT_AVAILABLE`, `E_RECIPIENT_PLAN_RESTRICTED`, `E_RECIPIENT_SUPPRESSED`, etc.).
- **Opt-in Security Alerts (`EMAIL_SECURITY_ALERTS="true"`):** Welcome emails after verification plus alerts on password changes, role updates, and account suspension/restoration.
- **Free vs Paid note:** Cloudflare Workers Paid (\$5/mo) includes **3,000 outbound emails/month** to any recipient (\$0.35/1k after). On Workers Free, `send_email` delivers to verified Email Routing destination addresses; set `RESEND_API_KEY` + `EMAIL_FROM` if you need arbitrary recipients on the Free tier.

---

## Configuration & Zero-Code Toggles

| Variable / Secret | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `BETTER_AUTH_SECRET` *(secret)* | **Yes** | — | 32+ char CSPRNG signing secret |
| `BETTER_AUTH_SECRETS` *(secret)* | Optional | — | Zero-downtime rotation list (`2:newSecret...,1:oldSecret...`) |
| `BETTER_AUTH_URL` | **Yes (prod)** | Loopback in dev | Canonical public origin (prevents Host-header poisoning) |
| `TRUSTED_ORIGINS` | Recommended | `BETTER_AUTH_URL` | Comma-separated origins; supports strict single-label wildcards (`https://*.pages.dev`) |
| `COOKIE_DOMAIN` | Optional | Host-only | Parent domain for subdomain SSO (e.g. `.myapp.com`; ignored on PSL domains) |
| `ADMIN_EMAILS` | Recommended | — | Comma-separated emails promoted to `admin` **strictly after `emailVerified === true`** |
| `PASSWORD_HASHER` | Optional | `pbkdf2` | `pbkdf2` (Free Tier <2ms Web Crypto) or `scrypt` (Paid tier); verifies both formats seamlessly during migration |
| `SESSION_COOKIE_CACHE_SECONDS` | Optional | `0` | Opt-in signed cookie cache (`60`–`300`) to cut D1 reads ~90%; `0` = instant D1 revocation |
| `REQUIRE_EMAIL_VERIFICATION` | Optional | Auto | Auto-enabled when a real email transport is configured (prevents day-1 lockout) |
| `PASSWORD_LOGIN` / `ALLOW_SIGNUP` | Optional | `true` / `true` | Set `PASSWORD_LOGIN=false` for passwordless; `ALLOW_SIGNUP=false` for invite-only |
| `ORGANIZATIONS_ENABLED` | Optional | `false` | Enables Better Auth multi-tenant Organizations (teams, roles, org invite emails, `activeOrganizationId`) |
| `ALLOWED_EMAIL_DOMAINS` | Optional | Any | Restrict signups to specific domains (e.g. `company.com,subsidiary.io`) |
| `HOSTED_UI_ENABLED` / `PUBLIC_LLMS_TXT` | Optional | `true` / `true` | Set `HOSTED_UI_ENABLED=false` (and omit `"assets"` in `wrangler.jsonc`) for strict headless API-only mode |
| `BRAND_NAME` / `BRAND_LOGO_URL` / `BRAND_ACCENT_COLOR` | Optional | `edge-auth` / `#f6821f` | Runtime branding for `/auth/*`, `/admin`, and transactional emails |
| `TURNSTILE_SITE_KEY` + `TURNSTILE_SECRET` + `TURNSTILE_HOSTNAMES` | Optional | Disabled | Auto-enables Turnstile widget + strict action & hostname Siteverify |
| `<PROVIDER>_CLIENT_ID` + `<PROVIDER>_CLIENT_SECRET` | Optional | Disabled | Auto-enables any of **16 built-in providers** (`GOOGLE`, `GITHUB`, `APPLE`, `MICROSOFT`, `DISCORD`, `LINKEDIN`, `TWITTER`, `SLACK`, `GITLAB`, `LINEAR`, `NOTION`, `FIGMA`, `FACEBOOK`, `SPOTIFY`, `TWITCH`, `CLOUDFLARE`). Run `pnpm setup:provider` or see [`docs/providers.md`](docs/providers.md) |
| `CUSTOM_OAUTH_PROVIDERS` *(secret)* | Optional | Disabled | Zero-code JSON array for **any OIDC / OAuth 2.0 IdP** (Okta, Auth0, Keycloak, Cognito) with optional `domains` SSO auto-discovery and `hideFromLoginButtons` |
| `EMAIL_FROM` + (`EMAIL`, `RESEND_API_KEY`, or `EMAIL_WEBHOOK_URL`) | Optional | Dev Inbox in dev | Auto-picks Cloudflare Email Service → Resend HTTP → Signed Email Webhook → triple-gated Dev Inbox |
| `EMAIL_REPLY_TO` / `EMAIL_SECURITY_ALERTS` | Optional | Unset / `false` | Optional Reply-To header and opt-in welcome / password-change / role / ban alert emails |
| `AUTO_MIGRATE` / `TRUSTED_PROXY_IP_HEADER` | Optional | `false` / `cf-connecting-ip` | For self-hosted `workerd` containers/K8s behind Caddy/Nginx — see [`docs/self-hosting-workerd.md`](docs/self-hosting-workerd.md) |
| `WEBHOOK_URL` + `WEBHOOK_SECRET` | Optional | Disabled | Sends HMAC-SHA256 signed lifecycle webhooks via `ctx.waitUntil()` |
| `AUDIT_LOG_RETENTION_DAYS` | Optional | `90` | Daily cron trigger prunes expired sessions, verifications, rate limits, and old audit logs |

---

## Cost & Cloudflare Limits

`edge-auth` is engineered to keep your Cloudflare bill **\$0 on Free** and **\$5/mo flat on Paid**, even at high traffic:

| Plan | Architecture | Included Monthly Capacity | Estimated Cost |
| :--- | :--- | :--- | :--- |
| **Workers Free** | 1 Worker + Static Assets + 1 Indexed D1 + Turnstile + PBKDF2 + Ed25519 | 100k Worker reqs/day · 5M D1 reads/day · 100k D1 writes/day · 5 GB D1 | **\$0 / month** |
| **Workers Paid** | Same (+ optional CF Email Service & D1 Read Replicas) | 10M Worker reqs/mo · **25 Billion** D1 reads/mo · **50 Million** D1 writes/mo · 5 GB D1 | **\$5 / month flat** |
| **Optional Opt-In DO** | Fixed 16-shard SQLite DO (`@edge-auth/cloudflare/do`, off by default) | 1M DO reqs/mo + 400k GB-s included | **\$0 extra** for moderate use |

**Built-in Cost Guardrails:**
- **Zero mandatory Durable Objects or KV** (no per-request DO charges, no 12 KB/user empty-DO storage tax, no \$12.50 GB-s rounding cliffs).
- **Covering SQL indexes** on every table ensure 1–2 rows read per query.
- **Wallet-DoS shield:** Workers Rate Limiting binding + Turnstile drop abusive traffic **before any D1 write**.
- **Static Assets UI:** Login & Admin bundles are served from Cloudflare's CDN at **0ms Worker CPU**.
- **Daily Cron Cleanup (`0 3 * * *`):** Automatically prunes expired `session`, `verification`, `rateLimit`, and aged `audit_log` rows.

---

## Security & Threat Model

`edge-auth` is built directly against Cloudflare's official skills ([`cloudflare/skills`](https://github.com/cloudflare/skills)) and invariant-driven auditing ([`cloudflare/security-audit-skill`](https://github.com/cloudflare/security-audit-skill)). Key guarantees enforced in code and tested inside real `workerd` via `@cloudflare/vitest-plugin`:

- **Zero module-level mutable request state** across Worker isolates.
- **Verified-email-only `ADMIN_EMAILS` bootstrap** (blocks unverified signup admin takeover) + self-ban & self-demotion guards.
- **Strict CSRF `Origin` + `Sec-Fetch-Site` enforcement** on all custom admin & API-key write endpoints.
- **Canonical Turnstile Siteverify** (`action` + `hostname` + `1..2048` length + 10s timeout + fail-closed `403`; loopback stripped in prod).
- **Host-header poisoning protection** (`BETTER_AUTH_URL` required outside local loopback dev) + strict single-label wildcard `TRUSTED_ORIGINS`.
- **Constant-time secret verification** (SHA-256 + `crypto.subtle.timingSafeEqual()`) and Web Crypto CSPRNG everywhere.
- **CSP, HSTS, bounded 128 KiB request bodies, redacted JSON audit logs, and fail-closed error handling** (zero `passThroughOnException()`).
- **Triple-gated `/__dev/*` routes** (unreachable on any non-loopback hostname).

Read [`THREAT-MODEL.md`](./THREAT-MODEL.md) and [`SECURITY.md`](./SECURITY.md) for the complete invariant ledger.

---

## Monorepo Structure

| Path | Package | Description |
| :--- | :--- | :--- |
| [`packages/cloudflare`](./packages/cloudflare) | `@edge-auth/cloudflare` | Web Crypto PBKDF2-SHA256, `timingSafeEqual`, Turnstile Siteverify, Rate Limiting flood shield, pluggable Email, strict wildcard origins, signed webhooks, and opt-in fixed-shard SQLite DO (`@edge-auth/cloudflare/do`) |
| [`packages/client`](./packages/client) | `@edge-auth/client` | Zero-dependency SDK: typed `EdgeAuthRpc`, `proxyAuth()`, Hono/Fetch auth middleware, stateless Web Crypto JWKS verifier (`@edge-auth/client/jwks`), and webhook verifier |
| [`apps/auth-worker`](./apps/auth-worker) | `@edge-auth/worker` | Better Auth 1.7+ Worker, D1 SQL migrations with covering indexes, `EdgeAuthService` RPC, Hosted Login UI & Admin Dashboard on Workers Static Assets |
| [`examples/`](./examples) | Examples | [`hono-rpc`](./examples/hono-rpc) (Service Binding RPC + 1st-party proxy) and [`external-api`](./examples/external-api) (local JWKS + webhook verification) |
| [`skills/edge-auth`](./skills/edge-auth/SKILL.md) | Agent Skill | Installable skill for Antigravity, Claude Code, Cursor, and Codex |

---

## Roadmap

- **v0.2 (Current):** Hardened Core Worker, D1 migrations, Service Binding RPC, 1st-party `proxyAuth()`, Free-Tier PBKDF2 + Ed25519 JWKS, Hosted UI (Password, Reset, Magic Link, 6-Digit Email OTP, Social OAuth, Agent API Keys), Admin Dashboard, Secret Rotation, Cookie Cache opt-in, Daily Cron Cleanup, and `workerd` security test suite.
- **v0.3:** Full OAuth 2.1 / Remote MCP Server Authorization + Scoped Human Consent UI + RFC 8628 CLI Device Code Flow.
- **v0.4:** B2B Organizations / Teams (`organization` plugin) + 2FA / TOTP (`twoFactor` plugin) + Opt-in D1 Global Read Replication Sessions API.
- **v1.0:** `npx edge-auth` interactive & `--yes --json` CLI (`init`, `connect`, `doctor`, `migrate`), npm Trusted Publishing, and Clerk/Supabase/Firebase migration importers.

---

## Contributing & License

Contributions, bug reports, and security audits are welcome! See [`CONTRIBUTING.md`](./CONTRIBUTING.md) and [`AGENTS.md`](./AGENTS.md) for local setup and required verification checks (`pnpm build && pnpm typecheck && pnpm test && pnpm bundle:check`).

Released under the [MIT License](./LICENSE).
