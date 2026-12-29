#!/usr/bin/env node
/**
 * Builds a self-contained, pre-bundled `workerd` artifact directory at
 * `apps/auth-worker/dist/workerd/` ready for:
 *   - `docker.io/cloudflare/workerd` (distroless, no esbuild)
 *   - `workerd serve --experimental apps/auth-worker/dist/workerd --env-file .dev.vars`
 *   - Multi-machine `workerd` clustering backed by S3 / R2 / GCS
 */
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = process.cwd();
const outDir = join(root, "apps", "auth-worker", "dist", "workerd");
const uiDistDir = join(root, "apps", "auth-worker", "dist", "client");

if (!existsSync(uiDistDir)) {
  console.error(
    "[build:workerd] Static UI assets missing at apps/auth-worker/dist/client. Run `pnpm build` first.",
  );
  process.exit(1);
}

rmSync(outDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });

// Bundle Worker entrypoint & dependencies into a single ES module using Wrangler's esbuild pipeline
execFileSync(
  "pnpm",
  ["exec", "wrangler", "deploy", "--dry-run", "--outdir", outDir],
  { stdio: "inherit" },
);

const entryFile = join(outDir, "index.js");
if (!existsSync(entryFile)) {
  console.error(`[build:workerd] Expected bundled Worker entrypoint at ${entryFile}, but it was not found.`);
  process.exit(1);
}

// Copy prebuilt Static Assets UI (including `_headers`) so dist/workerd is 100% self-contained
cpSync(uiDistDir, join(outDir, "client"), { recursive: true });

// Emit a clean workerd-compatible wrangler.json (omits Cloudflare-deploy-only fields like `observability`
// and sets `no_bundle: true` + `AUTO_MIGRATE: "true"` for zero-config D1 SQLite bootstrap).
const workerdConfig = {
  name: "edge-auth",
  main: "index.js",
  no_bundle: true,
  compatibility_date: "2026-10-01",
  compatibility_flags: ["nodejs_compat"],
  assets: {
    directory: "./client",
    binding: "ASSETS",
    not_found_handling: "single-page-application",
    run_worker_first: ["/api/*", "/.well-known/*", "/llms.txt", "/__dev/*"],
  },
  d1_databases: [
    {
      binding: "DB",
      database_name: "edge-auth-db",
      database_id: "edge-auth-db",
    },
  ],
  ratelimits: [
    {
      name: "AUTH_RATE_LIMITER",
      namespace_id: "1001",
      simple: {
        limit: 30,
        period: 60,
      },
    },
  ],
  triggers: {
    crons: ["0 3 * * *"],
  },
  vars: {
    AUTO_MIGRATE: "true",
    BRAND_NAME: "edge-auth",
    HOSTED_UI_ENABLED: "true",
    PUBLIC_LLMS_TXT: "true",
    PASSWORD_HASHER: "pbkdf2",
    PASSWORD_LOGIN: "true",
    ALLOW_SIGNUP: "true",
    ORGANIZATIONS_ENABLED: "false",
    SESSION_COOKIE_CACHE_SECONDS: "0",
    AUDIT_LOG_RETENTION_DAYS: "90",
    EMAIL_SECURITY_ALERTS: "false",
  },
};

writeFileSync(
  join(outDir, "wrangler.json"),
  `${JSON.stringify(workerdConfig, null, 2)}\n`,
  "utf8",
);

console.log(`[build:workerd] Self-hosted workerd bundle ready at ${outDir}`);
