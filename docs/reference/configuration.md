# Configuration reference

Set plain values in `vars` in `wrangler.jsonc`. Set secrets with `npx wrangler secret put NAME`. For local dev, put both in `.dev.vars`.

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
| `<PROVIDER>_CLIENT_ID` + `<PROVIDER>_CLIENT_SECRET` | Optional | Disabled | Auto-enables any of **16 built-in providers** (`GOOGLE`, `GITHUB`, `APPLE`, `MICROSOFT`, `DISCORD`, `LINKEDIN`, `TWITTER`, `SLACK`, `GITLAB`, `LINEAR`, `NOTION`, `FIGMA`, `FACEBOOK`, `SPOTIFY`, `TWITCH`, `CLOUDFLARE`). Run `pnpm setup:provider` or see [`docs/providers.md`](/providers) |
| `CUSTOM_OAUTH_PROVIDERS` *(secret)* | Optional | Disabled | Zero-code JSON array for **any OIDC / OAuth 2.0 IdP** (Okta, Auth0, Keycloak, Cognito) with optional `domains` SSO auto-discovery and `hideFromLoginButtons`. An IdP's `email_verified` claim is trusted **only for its `domains`** (or everywhere with explicit `"trustEmailVerified": true`), which blocks account takeover via implicit linking and `ADMIN_EMAILS` promotion from other domains |
| `EMAIL_FROM` + (`EMAIL`, `RESEND_API_KEY`, or `EMAIL_WEBHOOK_URL`) | Optional | Dev Inbox in dev | Auto-picks Cloudflare Email Service → Resend HTTP → Signed Email Webhook → triple-gated Dev Inbox |
| `EMAIL_REPLY_TO` / `EMAIL_SECURITY_ALERTS` | Optional | Unset / `false` | Optional Reply-To header and opt-in welcome / password-change / role / ban alert emails |
| `AUTO_MIGRATE` / `TRUSTED_PROXY_IP_HEADER` | Optional | `false` / `cf-connecting-ip` | For self-hosted `workerd` containers/K8s behind Caddy/Nginx — see [`docs/self-hosting-workerd.md`](/self-hosting-workerd) |
| `WEBHOOK_URL` + `WEBHOOK_SECRET` | Optional | Disabled | Retries network, 408, 429 and 5xx failures up to 3 times (same `X-Edge-Auth-Delivery-Id`, `X-Edge-Auth-Attempt` header). Sends HMAC-SHA256 signed lifecycle webhooks via `ctx.waitUntil()` |
| `PROXY_ORIGINS` | Optional | Unset | Exact consumer origins that mount `proxyAuth()`; redirects and email links stay on them |
| `D1_RATE_LIMIT` | Optional | `sensitive` | `sensitive`: Better Auth's D1 limiter counts only credential and email-sending routes (no D1 write per `get-session`). `all`: every auth request |
| `EMAIL_TEMPLATES` | Optional | Built-in copy | JSON keyed by email kind (`verify-email`, `reset-password`, `magic-link`, `otp`, `change-email`, `delete-account`, `welcome`, `security-alert`, `org-invite`) with `subject` / `heading` / `body` / `ctaLabel`. Placeholders: `{brand}` `{name}` `{email}` `{otp}` `{newEmail}` |
| `DEVICE_AUTH_ENABLED` | Optional | `false` | Enables RFC 8628 Device Authorization Flow (`/api/auth/device/*` + hosted `/auth/device` UI) for CLIs and headless AI agents |
| `OAUTH_PROVIDER_ENABLED` | Optional | `false` | Enables OAuth 2.1 / MCP Authorization Server (`/.well-known/oauth-authorization-server`, mandatory PKCE S256, refresh rotation, `/auth/consent` UI) |
| `OAUTH_DYNAMIC_CLIENT_REGISTRATION` | Optional | `true` | Allows RFC 7591 Dynamic Client Registration (`POST /api/oauth/register`) when `OAUTH_PROVIDER_ENABLED=true` |
| `WAITLIST_ENABLED` | Optional | `false` | Enables public waitlist (`POST /api/edge-auth/waitlist`), admin approval queue, and single-use `EA-XXXX-XXXX` invite codes that bypass `ALLOW_SIGNUP=false` |
| `CHECK_BREACHED_PASSWORDS` | Optional | `false` | Enables Have I Been Pwned k-anonymity SHA-1 prefix screening on sign-up, password reset, and password change |
| `ADMIN_IMPERSONATION` | Optional | `false` | Enables 1-hour audited admin user impersonation (`POST /api/edge-auth/admin/users/:id/impersonate`; non-admin targets only) |
| `AUDIT_LOG_RETENTION_DAYS` | Optional | `90` | Daily cron trigger prunes expired sessions, verifications, rate limits, device/OAuth tokens, webhook deliveries, and old audit logs |

## Local development only

| Variable | Default | Description |
| :--- | :--- | :--- |
| `EDGE_AUTH_DEV_MODE` | `false` | Turns on the dev inbox and loopback URLs. Works only with `pnpm dev` on `localhost` |
| `AUTO_MIGRATE` | `false` | Creates tables on first request. For self-hosted `workerd` only |

## Changing secrets safely

To replace `BETTER_AUTH_SECRET` without signing everyone out, set the new and old values together:

```bash
npx wrangler secret put BETTER_AUTH_SECRETS   # 2:new-secret-value...,1:old-secret-value...
```

Put the new secret **first**, and set `BETTER_AUTH_SECRET` to the same new value. The first entry signs new data; later entries only read old data. Remove the old entry once old sessions have expired.
