#!/usr/bin/env node
/**
 * Starts an isolated local edge-auth Worker for Playwright:
 * fresh D1 state under .wrangler/e2e-state, migrations applied, dev-only build flag on,
 * and test-only vars (never real secrets). Bound to 127.0.0.1 only.
 */
import { execFileSync, spawn } from "node:child_process";
import { rmSync } from "node:fs";

const port = process.env.E2E_PORT ?? "8799";
const persist = ".wrangler/e2e-state";
rmSync(persist, { recursive: true, force: true });

execFileSync(
  "pnpm",
  [
    "exec",
    "wrangler",
    "d1",
    "migrations",
    "apply",
    "edge-auth-db",
    "--local",
    "--persist-to",
    persist,
  ],
  { stdio: "inherit", env: { ...process.env, CI: "1" } },
);

const vars = {
  BETTER_AUTH_SECRET: "e2e-only-secret-value-with-at-least-32-characters",
  BETTER_AUTH_URL: `http://localhost:${port}`,
  TRUSTED_ORIGINS: `http://localhost:${port}`,
  EDGE_AUTH_DEV_MODE: "true",
  ADMIN_EMAILS: "e2e-admin@example.com",
};

const child = spawn(
  "pnpm",
  [
    "exec",
    "wrangler",
    "dev",
    "--define",
    "__EDGE_AUTH_DEV_BUILD__:true",
    "--ip",
    "127.0.0.1",
    "--port",
    port,
    "--persist-to",
    persist,
    "--show-interactive-dev-session=false",
    ...Object.entries(vars).flatMap(([k, v]) => ["--var", `${k}:${v}`]),
  ],
  { stdio: "inherit" },
);

const stop = () => child.kill("SIGTERM");
process.on("SIGINT", stop);
process.on("SIGTERM", stop);
child.on("exit", (code) => process.exit(code ?? 0));
