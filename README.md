<div align="center">

# `edge-auth`

**Drop-in, Cloudflare-native authentication powered by Better Auth 1.7+**

*Deploy Globally on Cloudflare Workers + D1 · Or Self-Host on Docker / Kubernetes via `workerd` · Zero Mandatory DOs or KV · Built for Humans & AI Agents*

[![CI](https://github.com/rpraharaj/edge-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/rpraharaj/edge-auth/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers%20%2B%20D1-F6821F?logo=cloudflare&logoColor=white)](https://developers.cloudflare.com/workers/)
[![Self-Host with workerd](https://img.shields.io/badge/Self--Host-workerd%20%2F%20Docker-0EA5E9)](./docs/self-hosting-workerd.md)
[![Better Auth](https://img.shields.io/badge/Better%20Auth-1.7%2B-111827)](https://better-auth.com)
[![Bundle Size](https://img.shields.io/badge/Worker%20Bundle-~586%20KiB%20gzip-10B981)](./scripts/check-bundle.mjs)

<br />

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/rpraharaj/edge-auth)

<br />

[**Docs**](https://rpraharaj.github.io/edge-auth/) · [Tutorial](https://rpraharaj.github.io/edge-auth/tutorial/notes-app) · [Architecture](#architecture) · [Quickstart](#quickstart) · [Providers & SSO](#login-providers--enterprise-sso-zero-code) · [Connect Your App](#connect-your-app) · [Configuration](#configuration--zero-code-toggles) · [Cost & Limits](#cost--cloudflare-limits) · [Security](#security--threat-model)

</div>

---

## Why `edge-auth`?

Cloudflare gives you Workers, D1, R2, Queues, Turnstile, Email Service, and Agents—but **no built-in end-user auth service** like Supabase Auth or Firebase Auth. Wiring Better Auth into Cloudflare apps manually hits painful sharp edges: Workers KV breaks Better Auth 1.7's atomic storage requirements, JS `scrypt` exceeds the 10ms Free Tier CPU limit, `*.workers.dev` blocks cross-subdomain cookies (Public Suffix List), and every Worker duplicates auth boilerplate.

`edge-auth` solves all of these out of the box—deploy authentication **once** on your own Cloudflare account (or self-host the exact same codebase on your own Docker/Kubernetes infrastructure via `workerd`) and connect every Worker, SPA, Durable Object, external backend, or AI Agent in minutes:

| Capability | Rolling Your Own | KV-Based Wrappers | Paid Auth SaaS | **`edge-auth`** |
| :--- | :---: | :---: | :---: | :---: |
| **100% Own Data & Zero Vendor Lock-In** | Manual | Breaks BA 1.7 atomic ops | Vendor lock-in | **Cloudflare Edge OR Self-Host (`workerd` / Docker / K8s)** |
| **Runs on Cloudflare Free Tier (10ms CPU cap)** | `scrypt` crashes | `scrypt` crashes | MAU caps | **Web Crypto PBKDF2 + Ed25519 (seamless `pbkdf2` ↔ `scrypt` migration)** |
| **Zero-hop Service Binding RPC across Workers** | DIY | No | Network hop | **Built-in (`EdgeAuthService`)** |
| **1st-party cookies on `*.workers.dev` (PSL-safe)** | Broken | Broken | Custom domain req. | **Built-in (`proxyAuth()`)** |
| **16 OAuth + Custom OIDC SSO & Domain Discovery** | DIY | DIY | Paid "SSO tax" | **Zero-code secrets + `pnpm setup:provider` CLI** |
| **Multi-Tenant Organizations & RBAC** | DIY | None | Paid tier | **Opt-in (`ORGANIZATIONS_ENABLED=true`)** |
| **Instant session & API-key revocation** | DIY | Stale up to 60s | Yes | **Yes (strongly consistent D1)** |
| **Hosted Login UI + Admin Dashboard (0ms CPU)** | DIY | None | Paid branding | **Included (Workers Static Assets, light/dark)** |
| **Agent-native (`/llms.txt`, `SKILL.md`, `ea_` keys)** | DIY | None | Partial | **First-class** |
| **Monthly cost at 100k+ MAU** | Infra time | Infra time | \$1,000–\$2,500+/mo | **\$0 Free / \$5 Paid flat** |

---

## Architecture

```mermaid
flowchart TB
    subgraph Clients["Clients (Humans & Runtime AI Agents)"]
        Browser["Web / SPA Browser"]
        Mobile["Mobile / Desktop / CLI"]
        Agent["MCP Client / AI Agent"]
    end

    subgraph EdgeAuth["edge-auth Worker (Cloudflare Edge OR Self-Hosted workerd)"]
        Assets["Workers Static Assets (0ms Worker CPU)<br/>/auth/* Hosted UI & /admin/* Dashboard"]
        Guard["Edge Guards (run_worker_first)<br/>Rate Limit Flood Shield · Body Cap · Turnstile Siteverify"]
        Core["Better Auth 1.7+ Core<br/>/api/auth/* · /sso/discover · /.well-known/jwks.json · /llms.txt"]
        RPC["Private WorkerEntrypoint RPC (EdgeAuthService)<br/>verifySession · verifyApiKey · mintWsTicket · revoke"]
        Hooks["Async Lifecycle Dispatcher (ctx.waitUntil)<br/>HMAC-SHA256 Webhooks / Cloudflare Queues"]
    end

    subgraph Storage["Storage & Delivery"]
        D1["Cloudflare D1 (or Self-Hosted workerd SQLite / S3 Cluster)<br/>Users · Sessions · Orgs · Passkeys · API Keys · JWKS · Audit Log"]
        Email["Pluggable Email Transport<br/>CF Email Service · Resend · Signed Webhook · Dev Inbox"]
    end

    subgraph Consumers["Your Apps & Services"]
        CFWorker["Cloudflare Workers (Hono · TanStack · Next · SvelteKit · DOs)"]
        ExtAPI["External Backends (Node · Python · Go · Docker · K8s)"]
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
- **Complete Auth Flows Out of the Box:** Email + Password (with zero-downtime `pbkdf2` ↔ `scrypt` migration), Password Reset, Email Verification, Magic Links, 6-Digit Email OTP, Passkeys (WebAuthn), **TOTP two-step sign-in with backup codes**, **16 Zero-Code OAuth Providers**, **Unlimited Custom OIDC SSO** with email-domain auto-discovery, opt-in **Multi-Tenant Organizations & RBAC**, opt-in Anonymous → Upgraded Guest accounts (`ANONYMOUS_LOGIN=true`), and Domain-Restricted / Invite-Only signups.
- **Zero-Rebuild Runtime Branding & Toggles:** Flip OAuth secrets, `ORGANIZATIONS_ENABLED`, `BRAND_NAME`, `BRAND_LOGO_URL`, `BRAND_ACCENT_COLOR`, `PASSWORD_LOGIN=false`, or `HOSTED_UI_ENABLED=false` (headless mode) via env vars—UI updates automatically with zero rebuilds.
- **Hosted Login UI & Admin Dashboard (0ms Worker CPU):** Served from Cloudflare Workers Static Assets with native `color-scheme` light/dark theming, accessible autofill forms, user search/ban/instant-revoke, **Providers & Setup**, **Doctor Diagnostics**, **Audit Logs**, self-service **Agent API Keys**, and a live **"Connect Your App"** code generator.
- **Zero-Account Local Dev Inbox (`/__dev/emails`):** Inspect verification links, magic links, org invites, and 6-digit OTPs right in your browser during `pnpm dev`.

### For Coding Agents (Antigravity, Claude Code, Cursor, Codex)
- **Installable Agent Skill:** Ready-to-use [`skills/edge-auth/SKILL.md`](./skills/edge-auth/SKILL.md) + root [`AGENTS.md`](./AGENTS.md) with deterministic playbooks and security guardrails.
- **Dynamic `GET /llms.txt`:** Every deployed instance publishes a clean discovery doc (toggleable via `PUBLIC_LLMS_TXT=false`) so you can tell your agent: *"Read `https://auth.yourdomain.com/llms.txt` and protect my Worker."*
- **Deterministic Provider CLI:** Run `pnpm setup:provider --list --json --base-url <url>` to discover exact Callback URLs and secret names, or pass non-interactive flags to configure OAuth, Custom OIDC, Email, or Turnstile.
- **Self-Healing Diagnostics (`doctor`):** Admin & private RPC `doctor` returns structured `{ check, status, message, fix }` hints with exact copy-paste repair commands.
- **E2E Dev Inbox JSON API:** In local loopback dev only, agents fetch OTPs & verification URLs via `GET /__dev/emails/latest?to=user@example.com` (triple-gated; returns `404` on any deployed Worker).

### For Runtime AI Agents & M2M
- **Scoped, Expiring API Keys (`ea_...`):** Self-service minting and revocation with per-key scopes (`docs:read`, `tasks:write`) verified via `env.AUTH.verifyApiKey(key, { requiredScopes })` with instant ban enforcement.
- **Explicit Actor Identity:** Every RPC verification returns `actorType: "human" | "agent"` (plus `activeOrganizationId` when Organizations are enabled) for clean policy enforcement and audit trails.
- **Agent-Safe Bot Protection:** Cloudflare Turnstile protects public human browser forms and **never** blocks cryptographically authenticated agent API-key endpoints.

---

## Quickstart

> New here? Follow the step-by-step [Getting started guide](https://rpraharaj.github.io/edge-auth/guide/getting-started), then [build the example notes app](https://rpraharaj.github.io/edge-auth/tutorial/notes-app).

### Option 1: One-Click Deploy to Cloudflare

1. Click **Deploy to Cloudflare** at the top of this README.
2. Cloudflare clones `edge-auth`, provisions your D1 database (`edge-auth-db`), and prompts for:
   - `BETTER_AUTH_SECRET` — 32+ random characters (`openssl rand -base64 33`)
   - `BETTER_AUTH_URL` — your Worker's canonical URL (e.g. `https://auth.yourdomain.com`)
   - *(Optional)* `ADMIN_EMAILS`, OAuth provider secrets, `CUSTOM_OAUTH_PROVIDERS`, `ORGANIZATIONS_ENABLED`, `TURNSTILE_*`, `RESEND_API_KEY`, or `WEBHOOK_URL`.
3. Workers Builds runs `pnpm run deploy` (`pnpm build && wrangler d1 migrations apply edge-auth-db --remote && wrangler deploy`).

### Option 2: Self-Host on Your Own Infrastructure (Docker / Kubernetes via `workerd`)

Run the **exact same codebase** on your own Linux server, VPC, Docker host, or Kubernetes cluster using Cloudflare's official distroless `docker.io/cloudflare/workerd` runtime:

```bash
git clone https://github.com/rpraharaj/edge-auth.git
cd edge-auth
cp .dev.vars.example .env.workerd   # set BETTER_AUTH_SECRET, BETTER_AUTH_URL, TRUSTED_PROXY_IP_HEADER
docker compose up --build -d
```

- Bootstraps SQLite/D1 tables automatically via `AUTO_MIGRATE="true"`, persists state to `/data` (or scales across multiple nodes via a shared S3 / R2 / GCS bucket), and serves the Static Assets UI with `_headers`.
- See [`docs/self-hosting-workerd.md`](./docs/self-hosting-workerd.md) for Caddy/Nginx reverse-proxy TLS, multi-node clustering, and Kubernetes manifests. *(Note: Cloudflare currently labels `workerd`'s built-in D1, Static Assets, Rate Limits, Cron, and clustering as experimental.)*

### Option 3: Local Development (30 Seconds, Zero External Accounts)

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

> `pnpm dev` / `pnpm dev:demo` pass `--define __EDGE_AUTH_DEV_BUILD__:true` (gate 1 of the `/__dev/*` triple-gate). A plain `wrangler dev`, `wrangler deploy`, or `pnpm build:workerd` bundle never sets it, so the Dev Inbox stays off even if `EDGE_AUTH_DEV_MODE="true"` leaks into a deployed environment.

Local URLs:
- **Hosted Login UI:** `http://localhost:8787/auth/sign-in`
- **Admin Dashboard:** `http://localhost:8787/admin` *(sign up & verify an email in `ADMIN_EMAILS`)*
- **Dev Email Inbox (local only):** `http://localhost:8787/__dev/emails`
- **Agent Discovery Doc:** `http://localhost:8787/llms.txt`
- **JWKS Endpoint:** `http://localhost:8787/.well-known/jwks.json`

*(All commands work seamlessly with both `wrangler` and Cloudflare's `cf` CLI 1.0.)*

---

## Login Providers & Enterprise SSO (Zero-Code)

Enable any of **16 built-in OAuth providers** (`google`, `github`, `apple`, `microsoft`, `discord`, `linkedin`, `twitter`, `slack`, `gitlab`, `linear`, `notion`, `figma`, `facebook`, `spotify`, `twitch`, `cloudflare`) or **unlimited Custom OIDC / OAuth 2.0 providers** (Okta, Auth0, Keycloak, Authentik, AWS Cognito) with **zero code changes**:

```bash
# Humans — interactive wizard (shows exact Developer Console link & Callback URL, writes .dev.vars or wrangler secret)
pnpm setup:provider
pnpm setup:provider --provider google

# AI Coding Agents / CI — deterministic JSON discovery & non-interactive flags
pnpm setup:provider --list --json --base-url https://auth.yourdomain.com
```

- **Callback URL for every provider:** `https://<YOUR_BETTER_AUTH_URL>/api/auth/callback/<providerId>` (also 1-click copyable inside `/admin` → **Providers & Setup**).
- **Enterprise Email-Domain Auto-Discovery:** Add `"domains": ["acme.com"]` (and optional `"hideFromLoginButtons": true`) to any `CUSTOM_OAUTH_PROVIDERS` entry so entering `alice@acme.com` on `/auth/sign-in` calls `POST /api/edge-auth/sso/discover` and prompts **"Continue with Acme SSO"**.
- Full provider catalog, OIDC discovery URLs, and 1-file custom extension guide: [`docs/providers.md`](./docs/providers.md).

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

**Full first-party flows with `proxyAuth()`:** list each consumer origin in `PROXY_ORIGINS` (exact origins, comma-separated). A request that arrives through `proxyAuth()` on one of those origins uses it as the Better Auth base URL, so OAuth/OIDC callbacks, magic links, and verification and reset links all stay on the consumer origin and its cookies stay first-party. Register that origin's callback URL (`https://app.example.com/api/auth/callback/<provider>`) with each OAuth provider. Requests on any other host use `BETTER_AUTH_URL`. For passkeys across origins, set `PASSKEY_RP_ID` to a registrable parent domain shared by both.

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

## Optional Email (Cloudflare Email Service, Resend, or Signed Webhook)

`edge-auth` works out of the box with **zero email bindings** (using a local Dev Inbox in development). For production transactional & user-management emails, choose any of three built-in transports (auto-selected in priority order):

1. **Cloudflare Email Service (`send_email` binding — zero API keys on Cloudflare):**
   - Onboard your sending domain in Cloudflare Dashboard → **Compute** → **Email Service** → **Email Sending** (auto-configures SPF/DKIM/DMARC on Cloudflare DNS).
   - Uncomment the `send_email` binding in [`wrangler.jsonc`](wrangler.jsonc):
     ```jsonc
     "send_email": [
       {
         "name": "EMAIL",
         "allowed_sender_addresses": ["noreply@yourdomain.com"]
       }
     ]
     ```
   - Set `EMAIL_FROM` (e.g. `"My App <noreply@yourdomain.com>"`, automatically parsed into Cloudflare's structured `{ name, email }` format).
2. **Resend HTTP API:** Set `RESEND_API_KEY` + `EMAIL_FROM` (ideal for arbitrary recipients on Workers Free or self-hosted `workerd`).
3. **Vendor-Neutral Signed Email Webhook (Self-Hosted / Custom Relays):** Set `EMAIL_WEBHOOK_URL` + `EMAIL_WEBHOOK_SECRET` + `EMAIL_FROM` to forward HMAC-SHA256 signed JSON email payloads (`X-Edge-Auth-Signature` + `X-Edge-Auth-Timestamp`) to Postmark, Mailgun, AWS SES, or an internal SMTP bridge (set `EMAIL_WEBHOOK_ALLOW_PRIVATE="true"` only for private VPC/Docker relays).

**What this unlocks automatically:**
- **Auth & Org flows:** Email verification, password reset, magic links, 6-digit email OTP, email-change confirmation, account-deletion verification, and multi-tenant organization invitations.
- **Admin User Management (`/admin`):** **Invite User** (works even when `ALLOW_SIGNUP="false"`), **Resend Verification**, **Admin-Initiated Password Reset**, and **1-Click Test Email** with structured Cloudflare error-code diagnostics (`E_SENDER_DOMAIN_NOT_AVAILABLE`, `E_RECIPIENT_PLAN_RESTRICTED`, `E_RECIPIENT_SUPPRESSED`, etc.).
- **Opt-in Security Alerts (`EMAIL_SECURITY_ALERTS="true"`):** Welcome emails after verification plus alerts on password changes, role updates, and account suspension/restoration.
- **Free vs Paid note:** Cloudflare Workers Paid (\$5/mo) includes **3,000 outbound emails/month** to any recipient (\$0.35/1k after). On Workers Free, `send_email` delivers to verified Email Routing destination addresses; use `RESEND_API_KEY` or `EMAIL_WEBHOOK_URL` for arbitrary recipients.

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
| `ANONYMOUS_LOGIN` | Optional | `false` | Opt-in Better Auth anonymous guests (`POST /api/auth/sign-in/anonymous`). Each call writes a user + session row to D1, so it is Turnstile-protected (action `anonymous`) and limited to 5/min/IP. Guests get `@anonymous.invalid` emails, a domain real sign-ups can never use |
| `HOSTED_UI_ENABLED` / `PUBLIC_LLMS_TXT` | Optional | `true` / `true` | `HOSTED_UI_ENABLED=false` makes the UI render a "disabled" notice; Static Assets still serve the bundle, so also omit `"assets"` in `wrangler.jsonc` for strict headless API-only mode (`doctor` warns about this) |
| `BRAND_NAME` / `BRAND_LOGO_URL` / `BRAND_ACCENT_COLOR` | Optional | `edge-auth` / `#f6821f` | Runtime branding for `/auth/*`, `/admin`, and transactional emails |
| `TURNSTILE_SITE_KEY` + `TURNSTILE_SECRET` + `TURNSTILE_HOSTNAMES` | Optional | Disabled | Auto-enables Turnstile widget + strict action & hostname Siteverify |
| `<PROVIDER>_CLIENT_ID` + `<PROVIDER>_CLIENT_SECRET` | Optional | Disabled | Auto-enables any of **16 built-in providers** (`GOOGLE`, `GITHUB`, `APPLE`, `MICROSOFT`, `DISCORD`, `LINKEDIN`, `TWITTER`, `SLACK`, `GITLAB`, `LINEAR`, `NOTION`, `FIGMA`, `FACEBOOK`, `SPOTIFY`, `TWITCH`, `CLOUDFLARE`). Run `pnpm setup:provider` or see [`docs/providers.md`](docs/providers.md) |
| `CUSTOM_OAUTH_PROVIDERS` *(secret)* | Optional | Disabled | Zero-code JSON array for **any OIDC / OAuth 2.0 IdP** (Okta, Auth0, Keycloak, Cognito) with optional `domains` SSO auto-discovery and `hideFromLoginButtons`. An IdP's `email_verified` claim is trusted **only for its `domains`** (or everywhere with explicit `"trustEmailVerified": true`), which blocks account takeover via implicit linking and `ADMIN_EMAILS` promotion from other domains |
| `EMAIL_FROM` + (`EMAIL`, `RESEND_API_KEY`, or `EMAIL_WEBHOOK_URL`) | Optional | Dev Inbox in dev | Auto-picks Cloudflare Email Service → Resend HTTP → Signed Email Webhook → triple-gated Dev Inbox |
| `EMAIL_REPLY_TO` / `EMAIL_SECURITY_ALERTS` | Optional | Unset / `false` | Optional Reply-To header and opt-in welcome / password-change / role / ban alert emails |
| `AUTO_MIGRATE` / `TRUSTED_PROXY_IP_HEADER` | Optional | `false` / `cf-connecting-ip` | For self-hosted `workerd` containers/K8s behind Caddy/Nginx — see [`docs/self-hosting-workerd.md`](docs/self-hosting-workerd.md) |
| `WEBHOOK_URL` + `WEBHOOK_SECRET` | Optional | Disabled | Retries network, 408, 429 and 5xx failures up to 3 times (same `X-Edge-Auth-Delivery-Id`, `X-Edge-Auth-Attempt` header). Sends HMAC-SHA256 signed lifecycle webhooks via `ctx.waitUntil()` |
| `PROXY_ORIGINS` | Optional | Unset | Exact consumer origins that mount `proxyAuth()`; redirects and email links stay on them |
| `D1_RATE_LIMIT` | Optional | `sensitive` | `sensitive`: Better Auth's D1 limiter counts only credential and email-sending routes (no D1 write per `get-session`). `all`: every auth request |
| `EMAIL_TEMPLATES` | Optional | Built-in copy | JSON keyed by email kind (`verify-email`, `reset-password`, `magic-link`, `otp`, `change-email`, `delete-account`, `welcome`, `security-alert`, `org-invite`) with `subject` / `heading` / `body` / `ctaLabel`. Placeholders: `{brand}` `{name}` `{email}` `{otp}` `{newEmail}` |
| `DEVICE_AUTH_ENABLED` | Optional | `false` | Enables RFC 8628 Device Authorization Flow (`/api/auth/device/*` + `/auth/device` UI) for CLIs and headless AI agents |
| `OAUTH_PROVIDER_ENABLED` / `OAUTH_DYNAMIC_CLIENT_REGISTRATION` | Optional | `false` / `true` | Enables OAuth 2.1 / MCP Authorization Server (`/.well-known/oauth-authorization-server`, mandatory PKCE S256, DCR, `/auth/consent` UI) |
| `WAITLIST_ENABLED` | Optional | `false` | Enables public waitlist (`POST /api/edge-auth/waitlist`), admin approval queue, and single-use `EA-XXXX-XXXX` invite codes |
| `CHECK_BREACHED_PASSWORDS` | Optional | `false` | Enables Have I Been Pwned k-anonymity SHA-1 prefix screening on password sign-up, reset, and change |
| `ADMIN_IMPERSONATION` | Optional | `false` | Enables opt-in 1-hour audited admin user impersonation (non-admin targets only) with a sticky banner |
| `AUDIT_LOG_RETENTION_DAYS` | Optional | `90` | Daily cron trigger prunes expired sessions, verifications, rate limits, device/OAuth tokens, webhook deliveries, and old audit logs |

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

`edge-auth` is built directly against Cloudflare's official skills ([`cloudflare/skills`](https://github.com/cloudflare/skills)) and invariant-driven auditing ([`cloudflare/security-audit-skill`](https://github.com/cloudflare/security-audit-skill)). Key guarantees enforced in code and verified across 34 unit & real `workerd` runtime tests:

- **Zero module-level mutable request state** across Worker isolates.
- **Verified-email-only `ADMIN_EMAILS` bootstrap** (blocks unverified signup admin takeover), self-ban & self-demotion guards, and **instant session + API-key revocation** on ban (`verifyApiKey` rejects banned users immediately).
- **Strict fail-closed CSRF (`Origin` + `Sec-Fetch-Site`)** on custom admin & API-key write endpoints, normalized `/api/auth/*` paths, and 25-key per-user cap.
- **Canonical Turnstile Siteverify** (`action` + `hostname` + `1..2048` length + 10s timeout + fail-closed `403`; loopback stripped in prod).
- **Host-header poisoning & SSRF defense:** `BETTER_AUTH_URL` required outside local loopback dev; strict single-label wildcard `TRUSTED_ORIGINS`; IPv6/CGNAT/metadata/redirect anti-SSRF on webhooks, custom OIDC discovery URLs, and email webhooks.
- **Spoofing-resistant client IP resolution:** Strictly `cf-connecting-ip` on Cloudflare Workers; opt-in allowlisted `TRUSTED_PROXY_IP_HEADER` (using right-most trusted hop for `X-Forwarded-For`) for self-hosted `workerd`.
- **Zero secrets in D1 or browser:** OAuth client secrets stay strictly in encrypted Wrangler Secrets or mounted container env files; `/llms.txt` and `/api/edge-auth/admin/providers` expose zero secret values.
- **Static Assets & Worker hardening headers:** Strict CSP, HSTS, `X-Frame-Options: DENY`, and `Referrer-Policy` on both Worker responses and Static Assets ([`ui/public/_headers`](./apps/auth-worker/ui/public/_headers)), constant-time secret verification (SHA-256 + `crypto.subtle.timingSafeEqual()`), rotated WebSocket ticket secrets, bounded 128 KiB request bodies, CRLF email header stripping, and triple-gated `/__dev/*` routes.

Read [`THREAT-MODEL.md`](./THREAT-MODEL.md) and [`SECURITY.md`](./SECURITY.md) for the complete invariant ledger.

---

## Monorepo Structure

| Path | Package / Artifact | Description |
| :--- | :--- | :--- |
| [`packages/cloudflare`](./packages/cloudflare) | `@edge-auth/cloudflare` | Web Crypto PBKDF2-SHA256, `timingSafeEqual`, Turnstile Siteverify, Rate Limiting + proxy IP helper, pluggable Email (CF Email / Resend / Signed Webhook), strict wildcard origins, anti-SSRF signed webhooks, and opt-in fixed-shard SQLite DO |
| [`packages/client`](./packages/client) | `@edge-auth/client` | Zero-dependency SDK: typed `EdgeAuthRpc`, `proxyAuth()`, Hono/Fetch auth middleware, stateless Web Crypto JWKS verifier (`@edge-auth/client/jwks`), and webhook verifier |
| [`apps/auth-worker`](./apps/auth-worker) | `@edge-auth/worker` | Better Auth 1.7+ Worker, D1 SQL migrations + opt-in `AUTO_MIGRATE`, 16 OAuth + Custom OIDC SSO discovery, opt-in Organizations, `EdgeAuthService` RPC, Hosted Login UI & Admin Dashboard on Static Assets |
| [`Dockerfile`](./Dockerfile) / [`docker-compose.yml`](./docker-compose.yml) | Self-Hosted `workerd` | Multi-stage distroless `docker.io/cloudflare/workerd` build + hardened Compose config (`pnpm build:workerd`) |
| [`scripts/setup-provider.mjs`](./scripts/setup-provider.mjs) | Setup CLI | Interactive & deterministic JSON CLI (`pnpm setup:provider`) for OAuth, Custom OIDC, Email, and Turnstile |
| [`docs/`](./docs) | Guides | [`providers.md`](./docs/providers.md) (16 OAuth + Custom OIDC + SSO discovery) & [`self-hosting-workerd.md`](./docs/self-hosting-workerd.md) (Docker, Kubernetes & S3/R2 clustering) |
| [`examples/`](./examples) | Examples | [`hono-rpc`](./examples/hono-rpc) (Service Binding RPC + 1st-party proxy) and [`external-api`](./examples/external-api) (local JWKS + webhook verification) |
| [`skills/edge-auth`](./skills/edge-auth/SKILL.md) | Agent Skill | Installable skill for Antigravity, Claude Code, Cursor, and Codex |

---

## Contributing & License

Contributions, bug reports, and security audits are welcome! See [`CONTRIBUTING.md`](./CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md), [`CHANGELOG.md`](./CHANGELOG.md), and [`AGENTS.md`](./AGENTS.md) for local setup and required verification checks (`pnpm lint && pnpm build && pnpm build:workerd && pnpm typecheck && pnpm test && pnpm bundle:check && pnpm test:e2e`).

Released under the [MIT License](./LICENSE).
