# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Hosted Account Settings, Passkey Management & Organizations UI:** Self-service profile editing, change email, change/set password, connected OAuth accounts, delete account, passkey list/rename/delete with WebAuthn Signal API synchronization, and a full Multi-Tenant Organizations workspace switcher & member/invitation manager.
- **Safe Hosted `?redirect=` / `?returnTo=` Flow:** Server-validated redirect support against `TRUSTED_ORIGINS` & `PROXY_ORIGINS`.
- **OAuth 2.1 / MCP Authorization Server (`OAUTH_PROVIDER_ENABLED=true`):** RFC 8414/9728 metadata, RFC 7591 Dynamic Client Registration, mandatory PKCE `S256`, rotating refresh tokens, revocation, `/api/oauth/userinfo`, hosted `/auth/consent` screen, and `verifyOAuthToken` RPC.
- **RFC 8628 Device Authorization Flow (`DEVICE_AUTH_ENABLED=true`):** CLI & headless AI agent sign-in with hosted `/auth/device` verification UI.
- **Org-Scoped & Observable Agent API Keys:** Optional `organizationId` and `allowedIps` allowlist per key, plus `lastRequest` and `requestCount` usage tracking.
- **Admin Dashboard Ops Suite:** Native `<dialog>` User Detail side-drawer (sessions, passkeys, API keys, orgs, audit history, verify email, reset 2FA, delete user), opt-in audited **Admin Impersonation** (`ADMIN_IMPERSONATION=true`) with sticky banner, **Webhooks Delivery Inspector** with live test & replay, **Organizations** overview, **Waitlist & Single-Use Invite Codes** (`WAITLIST_ENABLED=true`), **OAuth / MCP Clients** view, and **Audit Log CSV/JSON Export**.
- **`@edge-auth/client` Org RBAC & Framework Adapters:** `requireOrg` / `requiredOrgRole` / `verifyOrgMembership` RPC enforcement plus zero-dep adapters in `@edge-auth/client/adapters` for Astro, SvelteKit, React Router v7, TanStack Start, Next.js/OpenNext, and Cloudflare Durable Objects / Agents SDK.
- **Opt-in HIBP Breached Password Check (`CHECK_BREACHED_PASSWORDS=true`)** and one-command Cloudflare bootstrap CLI (`pnpm setup:cloudflare`).
- TOTP two-step sign-in with backup codes (`twoFactor` plugin, migration `0004_two_factor.sql`), sign-in step, and account setup screen.
- `PROXY_ORIGINS`: per-request base URL so OAuth callbacks, magic links, and email links stay on first-party `proxyAuth()` origins.
- `D1_RATE_LIMIT` (`sensitive` by default): Better Auth's D1 limiter counts only credential and email-sending routes.
- Lifecycle webhook retries for network, 408, 429, and 5xx failures with a stable `X-Edge-Auth-Delivery-Id` and `X-Edge-Auth-Attempt` header.
- Admin user and audit-log pagination, filters, and server-side counts.
- Devices panel to list and sign out sessions, a passkey prompt, and `EMAIL_TEMPLATES` for owner-editable email copy.
- Biome lint and format (`pnpm lint`), Playwright browser tests (`pnpm test:e2e`), and an npm release workflow with provenance.

### Security
- Upgraded `docs` VitePress to `2.0.0-alpha.21` (Vite 8 / esbuild 0.28), resolving all 10 Dependabot vulnerabilities (`pnpm audit`: 0 vulnerabilities).

### Upgrade notes
- Run `pnpm db:migrate:remote` before deploying to apply `0004_two_factor.sql` and `0005_platform_features.sql`.

## [0.1.0] - 2026-12-31

### Added
- First public release: Better Auth 1.7 on Cloudflare Workers + D1, hosted sign-in UI and admin dashboard, Service Binding RPC, `proxyAuth()`, JWKS verifier, scoped API keys, 16 built-in OAuth providers, custom OIDC SSO, organizations, and self-hosted `workerd`.

### Security
- Fixed magic-link routing, guest email domain checks, custom IdP email trust, and WebSocket ticket replay; added a build-time guard for dev-only routes.

[Unreleased]: https://github.com/rpraharaj/edge-auth/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rpraharaj/edge-auth/releases/tag/v0.1.0
