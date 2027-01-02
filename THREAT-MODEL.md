# Threat Model — `edge-auth`

This threat model defines the assets, trust boundaries, attacker capabilities, and non-negotiable security invariants enforced by `edge-auth`. It is structured for use by both human reviewers and [`cloudflare/security-audit-skill`](https://github.com/cloudflare/security-audit-skill).

## 1. Protected Assets

1. **Signing & Encryption Secrets:** `BETTER_AUTH_SECRET`, `BETTER_AUTH_SECRETS`, OAuth client secrets, `TURNSTILE_SECRET`, `WEBHOOK_SECRET`, `RESEND_API_KEY`, and JWKS private keys stored in D1.
2. **User Credentials & Identity Records:** Password hashes (`pbkdf2-sha256` / `scrypt`), WebAuthn passkey credentials, active session tokens, OTP/verification codes, and scoped API keys.
3. **Privileged Operations:** Admin user/role/ban management, bulk session revocation, `doctor` diagnostics, and private `WorkerEntrypoint` RPC methods.
4. **Cloudflare Account Quota (Wallet-DoS Protection):** D1 daily/monthly write quotas and Worker CPU time limits.

## 2. Trust Boundaries

| Boundary | Trusted Side | Untrusted Side | Control |
| :--- | :--- | :--- | :--- |
| **Public HTTP Edge** | `edge-auth` Worker | Browsers, bots, mobile clients, external agents | Bounded request body, Workers Rate Limiting flood shield, strict `TRUSTED_ORIGINS`, Turnstile Siteverify, Better Auth CSRF/cookie/session verification |
| **Static Assets vs. Worker** | Worker (`run_worker_first`) | Public CDN requests | `/api/*`, `/.well-known/*`, `/llms.txt`, `/__dev/*` always execute Worker first; static UI contains zero secrets |
| **Private Service Binding RPC** | Explicitly bound consumer Workers in the same Cloudflare account | Public internet | Exposed exclusively via named `EdgeAuthService extends WorkerEntrypoint`; never routed through `fetch()` |
| **Admin Surface** | Verified `role === "admin"` session | Anonymous & non-admin users | Strict session + `role === "admin"` gate on every `/api/edge-auth/admin/*` and `/api/edge-auth/doctor` route; `ADMIN_EMAILS` requires `emailVerified === true` |
| **Dev-Only Routes (`/__dev/*`)** | Local `wrangler dev` on loopback | Any deployed Worker (`*.workers.dev` or custom domain) | Triple-gated: build-time guard (`__EDGE_AUTH_DEV_BUILD__`, defined only by `pnpm dev` / Vitest; never by `wrangler deploy` or `build:workerd`) + `EDGE_AUTH_DEV_MODE === "true"` + strict loopback hostname check (`localhost` / `127.0.0.1`) |
| **Outbound Webhooks & Email** | Admin-configured HTTPS endpoints / Cloudflare bindings | User-controlled input | Never accept user-supplied webhook URLs; sign with HMAC-SHA256 + timestamp; enforce `AbortSignal.timeout` inside `ctx.waitUntil()` |

## 3. Non-Negotiable Security Invariants

Every invariant must be enforced **at the sink** where data is used—never relying on upstream callers or proxy assumptions:

1. **No Module-Level Mutable Request State:** Never store `env`, `cf`, headers, cookies, or per-request clients in module-level mutable variables (`workers-best-practices`).
2. **Verified-Email-Only Admin Promotion:** Auto-promoting an email in `ADMIN_EMAILS` MUST check `user.emailVerified === true`.
3. **Host-Header Poisoning Prevention:** Production deployments MUST reject requests if `BETTER_AUTH_URL` is unset (never derive password-reset or magic-link origins from untrusted `Host` / `X-Forwarded-Host` headers in production). The only per-request base URL is a request origin that exactly equals a `PROXY_ORIGINS` entry (no wildcards, HTTPS in production); every other host falls back to `BETTER_AUTH_URL`.
4. **Strict Single-Label Wildcard Origins:** `TRUSTED_ORIGINS` wildcards (e.g., `https://*.pages.dev`) MUST match exact scheme and a single valid DNS label only (`[a-z0-9-]+`), preventing suffix/prefix spoofing.
5. **Canonical Turnstile Siteverify:** On protected human auth mutations, validate token length (`1..2048`), enforce `AbortSignal.timeout(10_000)`, fail closed (`403`) on any error, pass `remoteip` from `cf-connecting-ip`, and strictly assert `result.success === true`, `result.action === expectedAction`, and `result.hostname` in `TURNSTILE_HOSTNAMES` (never allowing `localhost` in production). Never accept a client bypass header.
6. **Constant-Time Secret Comparisons:** Every signature, token, or secret comparison hashes both inputs with SHA-256 and uses `crypto.subtle.timingSafeEqual()`. Zero `Math.random()` in security code.
7. **Free-Tier Safe Cryptography:** Default password hashing uses Web Crypto `PBKDF2-SHA256` (100,000 iterations, 16-byte CSPRNG salt). Default JWT/JWKS signing uses `EdDSA` (`Ed25519`) to avoid 2048-bit RSA CPU timeouts. Never sign custom JWT payloads containing user-controlled `azp` claims.
8. **Zero Unauthenticated Info Disclosure:** Public `GET /api/edge-auth/health` returns only `{ status: "ok" }`. Stack traces, SQL errors, missing secret names, and binding diagnostics are never returned publicly.
9. **Fail-Closed Error Handling & Bounded Bodies:** Never call `ctx.passThroughOnException()`. Enforce explicit request body byte limits before parsing JSON/text.
10. **Zero Floating Promises:** Every background email, webhook, or audit write is either `await`ed or passed to `ctx.waitUntil(...)` (never destructured).
11. **Parameterized SQL Only:** All D1 and optional Durable Object SQL queries use bound parameters (`?`), never string interpolation.
12. **Redacted Audit Logging:** Structured JSON logs must never include passwords, session cookies, raw API keys, OTPs, magic-link URLs, or secrets.
13. **Scoped IdP Email Authority:** A custom OIDC / OAuth provider's `email_verified` claim is honored only for emails inside its declared `domains` (or with explicit per-provider `trustEmailVerified: true`). Otherwise the user is unverified, so implicit account linking and `ADMIN_EMAILS` promotion are impossible.
14. **Single-Use WebSocket Tickets:** Every `mintWsTicket` `jti` is persisted and atomically consumed by the first successful `verifyWsTicket`; replays fail.
15. **Reserved Guest Domain & Opt-In Guests:** Anonymous sign-in is off unless `ANONYMOUS_LOGIN="true"` (it writes D1 rows without credentials). Only anonymous-plugin users may hold `@anonymous.invalid` emails.
16. **Bounded Webhook Retries:** Lifecycle webhooks retry only network errors, 408, 429 and 5xx, at most 5 attempts with short backoff inside `ctx.waitUntil()`, re-signing each attempt and keeping one `X-Edge-Auth-Delivery-Id` so receivers can dedupe.
17. **Mandatory PKCE S256 & Hashed OAuth 2.1 / MCP Tokens:** When `OAUTH_PROVIDER_ENABLED="true"`, authorization codes require `code_challenge_method=S256` (verified in constant time), are atomically single-use, and all client secrets, auth codes, access tokens, and refresh tokens are stored in D1 exclusively as SHA-256 digests with refresh-token rotation and instant ban enforcement.
18. **Zero Open Redirects on Hosted Auth:** `?redirect=` / `?returnTo=` targets are strictly validated server-side (`POST /api/edge-auth/redirect/check`) against `BETTER_AUTH_URL`, `TRUSTED_ORIGINS`, and `PROXY_ORIGINS`, rejecting protocol-relative (`//`), backslash (`/\`), credentialed, and non-HTTPS production URLs.
19. **Opt-In Audited Admin Impersonation:** User impersonation is blocked at the sink (`403 EDGE_AUTH_IMPERSONATION_DISABLED`) unless `ADMIN_IMPERSONATION="true"`, cannot target self or other administrators, expires in 1 hour, and emits `admin.impersonate_started` / `admin.impersonate_stopped` audit logs.
20. **Single-Use Waitlist Invite Codes & Non-Enumerating Waitlist:** Public waitlist submission never discloses whether an email already exists, honors Turnstile + `ALLOWED_EMAIL_DOMAINS`, and approved invite codes (`EA-XXXX-XXXX`) are cleared on first redemption.
21. **CSV Formula-Injection Neutralization:** Admin audit log CSV exports neutralize leading `=`, `+`, `-`, `@`, tab, and carriage-return characters to prevent spreadsheet formula injection.
