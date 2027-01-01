## What changed

<!-- One or two sentences. Link the issue if there is one. -->

## How it was tested

- [ ] `pnpm lint`
- [ ] `pnpm typecheck`
- [ ] `pnpm test`
- [ ] `pnpm test:e2e` (for UI changes)

## Checklist

- [ ] Read [`THREAT-MODEL.md`](../THREAT-MODEL.md) if this touches auth, RPC, Turnstile, origins, or dev routes
- [ ] New D1 tables or columns have a migration and matching `src/db/auto-migrate.ts` statements
- [ ] Docs and `CHANGELOG.md` updated for user-facing changes
