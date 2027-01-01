# Local development

Run edge-auth on your laptop with no Cloudflare account and no email provider.

## Start it

```bash
cp .dev.vars.example .dev.vars
pnpm install
pnpm build
pnpm db:migrate:local
pnpm dev
```

Open these pages:

| Page | URL |
| --- | --- |
| Sign in | `http://localhost:8787/auth/sign-in` |
| Admin | `http://localhost:8787/admin` |
| Dev inbox (every email sent) | `http://localhost:8787/__dev/emails` |
| Agent discovery doc | `http://localhost:8787/llms.txt` |

`.dev.vars` sets `ADMIN_EMAILS="admin@example.com"`. Sign up with that email, then open the verify link in the dev inbox. You are now admin.

## The dev inbox

In local dev, every email lands in the dev inbox instead of being sent. Scripts and coding agents can read the latest one as JSON:

```bash
curl "http://localhost:8787/__dev/emails/latest?to=admin@example.com"
```

The inbox only works when all three are true:

1. You started with `pnpm dev` (it sets a build flag that real deploys never have).
2. `EDGE_AUTH_DEV_MODE="true"` is in `.dev.vars`.
3. The request goes to `localhost` or `127.0.0.1`.

A deployed Worker always answers `404` on `/__dev/*`.

## Run the checks

```bash
pnpm lint        # style and lint (pnpm lint:fix to fix)
pnpm typecheck
pnpm test        # unit and Workers runtime tests
pnpm test:e2e    # browser tests (run pnpm build first)
```

`pnpm test:e2e` downloads Chromium the first time. To use your own Chrome instead, run `PW_CHANNEL=chrome pnpm test:e2e`.

## Run a second Worker beside it

Start edge-auth with `pnpm dev`. In another terminal, start your app with `wrangler dev`. Wrangler connects their Service Bindings for you. The [notes app tutorial](/tutorial/notes-app) walks through this.
