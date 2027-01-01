# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- TOTP two-step sign-in with backup codes (`twoFactor` plugin, migration `0004_two_factor.sql`), sign-in step, and account setup screen.
- `PROXY_ORIGINS`: per-request base URL so OAuth callbacks, magic links, and email links stay on first-party `proxyAuth()` origins.
- `D1_RATE_LIMIT` (`sensitive` by default): Better Auth's D1 limiter counts only credential and email-sending routes.
- Lifecycle webhook retries for network, 408, 429, and 5xx failures with a stable `X-Edge-Auth-Delivery-Id` and `X-Edge-Auth-Attempt` header.
- Admin user and audit-log pagination, filters, and server-side counts.
- Devices panel to list and sign out sessions, a passkey prompt, and `EMAIL_TEMPLATES` for owner-editable email copy.
- Biome lint and format (`pnpm lint`), Playwright browser tests (`pnpm test:e2e`), and an npm release workflow with provenance.

### Upgrade notes
- Run `pnpm db:migrate:remote` before deploying to add the two-factor tables.

## [0.1.0] - 2026-12-31

### Added
- First public release: Better Auth 1.7 on Cloudflare Workers + D1, hosted sign-in UI and admin dashboard, Service Binding RPC, `proxyAuth()`, JWKS verifier, scoped API keys, 16 built-in OAuth providers, custom OIDC SSO, organizations, and self-hosted `workerd`.

### Security
- Fixed magic-link routing, guest email domain checks, custom IdP email trust, and WebSocket ticket replay; added a build-time guard for dev-only routes.

[Unreleased]: https://github.com/rpraharaj/edge-auth/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rpraharaj/edge-auth/releases/tag/v0.1.0
