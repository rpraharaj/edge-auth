# Notes app example

A small full app that uses edge-auth for every login: sign-up, sign-in, private notes per user, and API-key access.

Step-by-step tutorial: https://rpraharaj.github.io/edge-auth/tutorial/notes-app

```bash
# Terminal 1 (repo root): edge-auth on :8787, with PROXY_ORIGINS="http://localhost:8788" in .dev.vars
pnpm dev

# Terminal 2: this app on :8788
cd examples/notes-app
pnpm db:migrate
pnpm dev
```
