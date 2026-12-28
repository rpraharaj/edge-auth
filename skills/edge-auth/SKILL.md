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
| **Cloudflare Worker API / Full-stack (Hono, TanStack, React Router, SvelteKit, Astro, Next)** | **Service Binding RPC (`EdgeAuthService`) + `proxyAuth()`** |
| **Static SPA on Workers Assets / Pages (no API Worker)** | Point `better-auth/client` directly at `https://auth.yourdomain.com` and add SPA origin to `TRUSTED_ORIGINS` |
| **WebSocket / Durable Object Room** | Verify session on upgrade via `env.AUTH.verifySession()` OR mint/verify 30s ticket via `mintWsTicket` / `verifyWsTicket` |
| **External Backend (Node / Python / Go / AWS / Cloud Run)** | Verify EdDSA JWTs locally via `/.well-known/jwks.json` using `@edge-auth/client/jwks` |
| **AI Agents / M2M** | Pass scoped API key in `x-api-key` or `Authorization: Bearer ea_...`; verify via `env.AUTH.verifyApiKey(key, { requiredScopes })` |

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
   pnpm exec wrangler dev -c <path-to-edge-auth>/wrangler.jsonc -c ./wrangler.jsonc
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
- **Any Custom OIDC / OAuth 2.0 IdP** (Okta, Auth0, Keycloak, Cognito): set `CUSTOM_OAUTH_PROVIDERS` JSON array (`[{"providerId":"okta","name":"Okta SSO","discoveryUrl":"https://.../.well-known/openid-configuration","clientId":"...","clientSecret":"..."}]`).
- **Deterministic CLI:** run `pnpm setup:provider --list --json --base-url <url>` to inspect all callback URLs and secret names, or `pnpm setup:provider --provider <id> --target local|prod --client-id ... --client-secret ...`.

## 6. Optional Cloudflare Email Service (User Management)

To enable zero-API-key transactional & user-management emails (invites, verification, password resets, email changes, and optional security alerts):
1. Onboard the sending domain in Cloudflare Dashboard → Compute → Email Service → Email Sending.
2. Add `"send_email": [{ "name": "EMAIL", "allowed_sender_addresses": ["noreply@yourdomain.com"] }]` in `wrangler.jsonc`.
3. Set `EMAIL_FROM="Brand <noreply@yourdomain.com>"` (and optionally `EMAIL_REPLY_TO` / `EMAIL_SECURITY_ALERTS="true"`).
4. Verify delivery via `POST /api/edge-auth/admin/test-email` or `/admin` → **Doctor Diagnostics**.

## 7. Security & Cost Guardrails (Never Violate)

- **Never** set `COOKIE_DOMAIN=.workers.dev` or `.pages.dev` (browsers reject PSL cookies—use `proxyAuth()` or a custom domain).
- **Never** leave `BETTER_AUTH_URL` unset in production (prevents Host-header poisoning).
- **Never** trust `x-forwarded-for` on Cloudflare Workers—always use `cf-connecting-ip`.
- **Never** add Workers KV for Better Auth 1.7 `secondaryStorage` (breaks atomic ops and revocation). Keep the default D1-only architecture (**\$0 Free Tier / \$5 Paid flat**).
- Verify outbound lifecycle webhooks with `verifyWebhookSignature()` from `@edge-auth/client` (enforces constant-time HMAC-SHA256 + 5-minute replay window).
