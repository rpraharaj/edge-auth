---
name: edge-auth
description: Integrate, configure, or troubleshoot edge-auth (Better Auth 1.7+ on Cloudflare Workers + D1) in Cloudflare Workers, SPAs, Durable Objects, or external APIs using zero-hop Service Binding RPC, first-party /api/auth/* proxying, or local JWKS verification.
---

# `edge-auth` Integration Skill

Follow this deterministic playbook whenever adding authentication to a Cloudflare app backed by `edge-auth`.

## 1. Check Live Deployment Discovery First (Optional)

If the user provides an existing `edge-auth` URL (e.g. `https://auth.myapp.com`), fetch `GET <AUTH_URL>/llms.txt` first to confirm enabled providers, JWKS URL, and public endpoints.

## 2. Choose the Integration Pattern

| Consumer App Type | Recommended Pattern |
| :--- | :--- |
| **Cloudflare Worker API / Full-stack (Hono, Astro, SvelteKit, React Router, TanStack Start, Next.js)** | **Service Binding RPC (`EdgeAuthService`) + `proxyAuth()`** (drop-in adapters in `@edge-auth/client/adapters`) |
| **Static SPA on Workers Assets / Pages (no API Worker)** | Point `better-auth/client` directly at `https://auth.yourdomain.com` and add SPA origin to `TRUSTED_ORIGINS` |
| **WebSocket / Durable Object Room** | `createDurableObjectAuth()` from `@edge-auth/client/adapters` (`prepareUpgrade` / `verifyUpgrade`) or `mintWsTicket` / `verifyWsTicket` |
| **External Backend (Node / Python / Go / AWS / Cloud Run)** | Verify EdDSA JWTs locally via `/.well-known/jwks.json` using `@edge-auth/client/jwks` |
| **AI Agents / M2M** | Pass scoped (optional org/IP-locked) API key in `x-api-key` or `Authorization: Bearer ea_...`; verify via `env.AUTH.verifyApiKey(key, { requiredScopes, organizationId, clientIp })` |
| **MCP Servers / OAuth 2.1 Clients** | Enable `OAUTH_PROVIDER_ENABLED="true"` (optional `OAUTH_DYNAMIC_CLIENT_REGISTRATION="true"`), discover via `/.well-known/oauth-authorization-server`, verify `ea_at_*` tokens via `env.AUTH.verifyOAuthToken()` or `edgeAuthMiddleware({ allowOAuthTokens: true })` |
| **CLIs & Headless Agents (RFC 8628)** | Enable `DEVICE_AUTH_ENABLED="true"`, request code via `POST /api/auth/device/code`, user approves at `/auth/device` |

## 3. Wire a Cloudflare Worker Consumer (Deterministic Steps)

1. Install `@edge-auth/client`:
   ```bash
   pnpm add @edge-auth/client
   ```
2. Add Service Bindings to the consumer Worker's `wrangler.jsonc`:
   ```jsonc
   {
     "services": [
       { "binding": "AUTH", "service": "edge-auth", "entrypoint": "EdgeAuthService" },
       { "binding": "AUTH_HTTP", "service": "edge-auth" }
     ]
   }
   ```
3. Mount `proxyAuth` (keeps cookies 1st-party even on `*.workers.dev` where browsers block shared PSL cookies) and `edgeAuthMiddleware` (auto-forwards `Set-Cookie` session refreshes):
   ```ts
   import { Hono } from "hono";
   import { edgeAuthMiddleware, proxyAuth } from "@edge-auth/client";

   app.all("/api/auth/*", proxyAuth());
   app.use("/api/*", edgeAuthMiddleware());
   ```
4. For local multi-worker dev:
   ```bash
   pnpm exec wrangler dev --define __EDGE_AUTH_DEV_BUILD__:true -c <path-to-edge-auth>/wrangler.jsonc -c ./wrangler.jsonc
   ```

## 4. Automated E2E Testing in Local Dev (Agents)

When running local loopback dev (`EDGE_AUTH_DEV_MODE="true"` on `localhost`), retrieve magic links, verification links, and 6-digit OTPs programmatically:
```bash
curl "http://localhost:8787/__dev/emails/latest?to=test@example.com"
```
This endpoint is triple-gated and returns `404` on any deployed Worker.

## 5. Adding Login Providers & Enterprise SSO (Zero-Code)

- **16 built-in OAuth providers** auto-enable when `<PREFIX>_CLIENT_ID` and `<PREFIX>_CLIENT_SECRET` are set: `google`, `github`, `apple`, `microsoft`, `discord`, `linkedin`, `twitter`, `slack`, `gitlab`, `linear`, `notion`, `figma`, `facebook`, `spotify`, `twitch`, `cloudflare`.
- **Callback URL for every provider (built-in and custom):** `https://<BETTER_AUTH_URL>/api/auth/callback/<providerId>`.
- **Any Custom OIDC / OAuth 2.0 IdP** (Okta, Auth0, Keycloak, Cognito): set `CUSTOM_OAUTH_PROVIDERS` JSON array (`[{"providerId":"okta","name":"Okta SSO","discoveryUrl":"https://.../.well-known/openid-configuration","clientId":"...","clientSecret":"...","domains":["acme.com"],"hideFromLoginButtons":false}]`).
- **Enterprise SSO Domain Discovery:** `POST /api/edge-auth/sso/discover` with `{"email":"alice@acme.com"}` resolves domain-mapped OIDC providers automatically.
- **Two-Step Sign-In:** TOTP + backup codes are built in. When `sign-in/email` returns `twoFactorRedirect: true`, call `POST /api/auth/two-factor/verify-totp` with `{"code":"123456"}`.
- **First-Party Redirect Flows via `proxyAuth()`:** add each consumer origin to `PROXY_ORIGINS` so OAuth callbacks, magic links, and email links stay on that origin; register `<consumer-origin>/api/auth/callback/<providerId>` with each OAuth provider.
- **Multi-Tenant Organizations:** set `ORGANIZATIONS_ENABLED="true"` to enable teams, roles, org invite emails, hosted org management, `activeOrganizationId` on sessions/RPC, and `env.AUTH.verifyOrgMembership()`.
- **Optional Platform Capabilities (all opt-in, default off):** `DEVICE_AUTH_ENABLED="true"` (RFC 8628 CLI login), `OAUTH_PROVIDER_ENABLED="true"` (MCP / OAuth 2.1 + PKCE), `WAITLIST_ENABLED="true"` (waitlist & single-use invite codes when `ALLOW_SIGNUP="false"`), `ADMIN_IMPERSONATION="true"` (audited admin support sessions), `CHECK_BREACHED_PASSWORDS="true"` (HIBP k-anonymity check).
- **Deterministic CLIs:** run `pnpm setup:cloudflare` to provision D1 + secrets + migrations + deploy in one command, or `pnpm setup:provider --list --json --base-url <url>` to inspect/configure OAuth providers.

## 6. Email Transports & Self-Hosted `workerd` (Docker / Kubernetes)

- **Cloudflare Email Service (`send_email`):** Onboard domain in Dashboard → Compute → Email Service, add `"send_email": [{ "name": "EMAIL", "allowed_sender_addresses": ["noreply@yourdomain.com"] }]` in `wrangler.jsonc`, and set `EMAIL_FROM`.
- **Resend / Signed Email Webhook:** Set `RESEND_API_KEY` or `EMAIL_WEBHOOK_URL` (+ `EMAIL_WEBHOOK_SECRET`) + `EMAIL_FROM` (works on both Cloudflare Workers and self-hosted `workerd`).
- **Self-Hosting on Your Own Infrastructure:** Run `pnpm build && pnpm build:workerd` or `docker compose up --build` (see `docs/self-hosting-workerd.md`). Uses `AUTO_MIGRATE="true"` and opt-in `TRUSTED_PROXY_IP_HEADER` behind Caddy/Nginx/K8s Ingress.

## 7. Security & Cost Guardrails (Never Violate)

- **Never** set `COOKIE_DOMAIN=.workers.dev` or `.pages.dev` (browsers reject PSL cookies—use `proxyAuth()` or a custom domain).
- **Never** leave `BETTER_AUTH_URL` unset in production (prevents Host-header poisoning).
- **Never** set `TRUSTED_PROXY_IP_HEADER` on Cloudflare Workers—use `cf-connecting-ip` on Cloudflare and set `TRUSTED_PROXY_IP_HEADER` strictly behind your own reverse proxy on self-hosted `workerd`.
- **Never** add Workers KV for Better Auth 1.7 `secondaryStorage` (breaks atomic ops and revocation). Keep the default D1-only architecture (**\$0 Free Tier / \$5 Paid flat**).
- Switching `PASSWORD_HASHER` between `pbkdf2` and `scrypt` verifies both hash formats automatically (zero user lockouts).
- Verify outbound lifecycle webhooks with `verifyWebhookSignature()` from `@edge-auth/client` (enforces constant-time HMAC-SHA256 + 5-minute replay window).
