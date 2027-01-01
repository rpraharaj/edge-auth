# Contributing to `edge-auth`

Thanks for your interest in contributing to `edge-auth`!

## Development Setup

```bash
git clone https://github.com/rpraharaj/edge-auth.git
cd edge-auth
cp .dev.vars.example .dev.vars
pnpm install
pnpm build
pnpm db:migrate:local
pnpm dev
```

## Required Checks Before Opening a Pull Request

```bash
pnpm lint          # Biome lint + format check (pnpm lint:fix to apply)
pnpm build
pnpm typecheck
pnpm test
pnpm bundle:check
pnpm test:e2e      # Playwright against a local Worker (PW_CHANNEL=chrome to reuse local Chrome)
```

## Security Guidelines

Before modifying authentication, RPC, Turnstile, origin handling, email, or dev-only routes:
1. Read [`THREAT-MODEL.md`](./THREAT-MODEL.md) and [`AGENTS.md`](./AGENTS.md).
2. Add or update runtime security tests in `apps/auth-worker/test/worker.test.ts` (using `@cloudflare/vitest-plugin`).
3. Keep the default deployment strictly **1 Worker + 1 D1 database** (no mandatory KV or Durable Objects) and within the **3 MiB** Cloudflare Workers Free Tier compressed bundle limit.

By taking part you agree to the [Code of Conduct](./CODE_OF_CONDUCT.md). Add a line under `[Unreleased]` in [`CHANGELOG.md`](./CHANGELOG.md) for any user-facing change.
