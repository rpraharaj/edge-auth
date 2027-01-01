# AGENTS.md — `edge-auth`

Guidance for coding agents working in or integrating `edge-auth`.

## Repository Overview

`edge-auth` is a `pnpm` monorepo providing a drop-in, Cloudflare-native Better Auth 1.7+ service (**1 Worker + 1 D1 database** by default—zero mandatory KV or Durable Objects) plus composable Cloudflare primitives and a tiny consumer SDK.

- `wrangler.jsonc` — **Root** Wrangler config (intentionally at root so Cloudflare's 1-click Deploy button works without monorepo subdirectory issues).
- `packages/cloudflare` (`@edge-auth/cloudflare`) — Hardened Cloudflare primitives: Web Crypto PBKDF2-SHA256 hasher, `timingSafeEqual`, Turnstile Siteverify, Workers Rate Limiting binding flood shield, pluggable Email transports (`send_email`, Resend, Dev Inbox), strict wildcard `TRUSTED_ORIGINS` matcher, HMAC-SHA256 webhook dispatcher, and opt-in fixed-shard SQLite Durable Object adapter (`@edge-auth/cloudflare/do`).
- `packages/client` (`@edge-auth/client`) — Tiny zero-heavy-dep SDK for consumer Workers & external APIs: typed `EdgeAuthRpc` Service Binding client, `proxyAuth()` 1st-party `/api/auth/*` proxy (solves `*.workers.dev` PSL cookie limits), Hono/Fetch auth middleware (auto-forwards `Set-Cookie` refreshes), stateless Web Crypto JWKS JWT verifier, WebSocket ticket helpers, and webhook verifier.
- `apps/auth-worker` — Auth Worker (`src/index.ts` exports default `fetch()` + named `EdgeAuthService extends WorkerEntrypoint`), D1 migrations (`migrations/`), and Vite + React + Tailwind v4 Static Assets UI (`ui/`).
- `skills/edge-auth/SKILL.md` — Installable Agent Skill for integrating `edge-auth` into external Cloudflare projects.

## Commands

```bash
pnpm install              # Install all workspace dependencies
pnpm lint                 # Biome lint + format check (pnpm lint:fix to apply)
pnpm typecheck            # Strict TypeScript check across all packages
pnpm build                # Build packages + Static Assets UI
pnpm test                 # Run unit + Cloudflare Workers runtime tests
pnpm test:e2e             # Playwright browser tests (run pnpm build first)
pnpm dev                  # Local Worker dev (apply local D1 migrations first)
pnpm db:migrate:local     # Apply D1 migrations locally
pnpm db:migrate:remote    # Apply D1 migrations to remote D1
pnpm run deploy               # Build + remote D1 migrations + wrangler deploy
```

## Non-Negotiable Rules (Do Not Violate)

1. **Read `THREAT-MODEL.md` before modifying auth, RPC, Turnstile, origin, or dev-route code.**
2. **Never store request-scoped state (`env`, `cf`, headers, cookies, Better Auth instances) in module-level mutable variables.**
3. **Never weaken the triple-gate on `/__dev/*` routes** (build-time guard `__EDGE_AUTH_DEV_BUILD__`, defined only by `pnpm dev` / Vitest + `EDGE_AUTH_DEV_MODE === "true"` + loopback host check).
4. **Never expose secrets, binding names, or fix commands on public `/api/edge-auth/health`**—diagnostics belong exclusively on admin/RPC `doctor`.
5. **Never promote `ADMIN_EMAILS` without verifying `user.emailVerified === true`.**
6. **Always use SHA-256 + `crypto.subtle.timingSafeEqual()` for secret/signature comparisons**, and `crypto.randomUUID()` / `crypto.getRandomValues()` (never `Math.random()`).
7. **Always attach background tasks via `ctx.waitUntil(...)` (never destructure `ctx`)** and never call `ctx.passThroughOnException()`.
8. **Never add KV or mandatory Durable Objects to the default `wrangler.jsonc`.** Default deployment must remain **1 Worker + 1 D1 database** (\$0 Free Tier compatible).
9. **Keep `apps/auth-worker/migrations/0001_better_auth.sql` aligned with Better Auth 1.7+** and add custom indexes/tables in `0002_indexes_audit.sql`; plugin tables get their own numbered migration (`0003_organizations.sql`, `0004_two_factor.sql`) mirrored in `src/db/auto-migrate.ts`.
