#!/usr/bin/env node
/**
 * Interactive & CI-friendly one-command Cloudflare bootstrap CLI for `edge-auth`.
 *
 * Usage:
 *   pnpm setup:cloudflare
 *   pnpm setup:cloudflare --admin you@example.com --url https://edge-auth.you.workers.dev --non-interactive
 *   pnpm setup:cloudflare --no-cron   # skip daily cron trigger if at Workers Free 5-cron limit
 */
import { randomBytes } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { createInterface } from "node:readline/promises";

const ROOT = resolve(process.cwd());
const WRANGLER_PATH = resolve(ROOT, "wrangler.jsonc");
const DB_NAME = "edge-auth-db";

function parseArgs(argv) {
  const opts = {
    admin: "",
    url: "",
    noCron: false,
    skipDeploy: false,
    nonInteractive: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") opts.help = true;
    else if (arg === "--no-cron") opts.noCron = true;
    else if (arg === "--skip-deploy") opts.skipDeploy = true;
    else if (arg === "--non-interactive" || arg === "-y") opts.nonInteractive = true;
    else if (arg === "--admin" && argv[i + 1]) opts.admin = argv[++i];
    else if (arg === "--url" && argv[i + 1]) opts.url = argv[++i];
  }
  return opts;
}

function runWrangler(args, options = {}) {
  const res = spawnSync("pnpm", ["exec", "wrangler", ...args], {
    cwd: ROOT,
    encoding: "utf8",
    input: options.input,
    stdio: options.inherit ? "inherit" : ["pipe", "pipe", "pipe"],
  });
  return res;
}

function findOrCreateD1() {
  const listRes = runWrangler(["d1", "list", "--json"]);
  if (listRes.status !== 0) {
    throw new Error(
      `Unable to list D1 databases. Make sure you ran 'npx wrangler login' or set CLOUDFLARE_API_TOKEN.\n${listRes.stderr}`,
    );
  }
  const existing = JSON.parse(listRes.stdout || "[]").find((db) => db.name === DB_NAME);
  if (existing?.uuid) {
    console.log(`✓ Reusing existing D1 database '${DB_NAME}' (${existing.uuid})`);
    return existing.uuid;
  }

  console.log(`→ Creating D1 database '${DB_NAME}'...`);
  const createRes = runWrangler(["d1", "create", DB_NAME]);
  if (createRes.status !== 0) {
    throw new Error(`Failed to create D1 database:\n${createRes.stderr || createRes.stdout}`);
  }
  const match = (createRes.stdout || "").match(/"database_id"\s*:\s*"([0-9a-f-]{36})"/i);
  if (!match?.[1]) {
    throw new Error(`Created '${DB_NAME}', but could not parse database_id from output.`);
  }
  console.log(`✓ Created D1 database '${DB_NAME}' (${match[1]})`);
  return match[1];
}

function patchWranglerConfig(databaseId, noCron) {
  let content = readFileSync(WRANGLER_PATH, "utf8");
  content = content.replace(/("database_id"\s*:\s*")[^"]+(")/, `$1${databaseId}$2`);
  if (noCron) {
    content = content.replace(
      /\s*"triggers"\s*:\s*\{\s*"crons"\s*:\s*\["[^"]*"\]\s*\},?/,
      '\n  // "triggers": { "crons": ["0 3 * * *"] }, // disabled via --no-cron (Workers Free 5-cron limit)',
    );
  }
  writeFileSync(WRANGLER_PATH, content, "utf8");
  console.log(`✓ Updated wrangler.jsonc with database_id=${databaseId}`);
}

function putSecret(name, value) {
  const res = runWrangler(["secret", "put", name], { input: `${value}\n` });
  if (res.status !== 0) {
    throw new Error(`Failed to set secret ${name}:\n${res.stderr || res.stdout}`);
  }
  console.log(`✓ Set Cloudflare secret ${name}`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    console.log(`edge-auth Cloudflare Bootstrap CLI

Usage:
  pnpm setup:cloudflare [options]

Options:
  --admin <email>      Admin email(s) to set in ADMIN_EMAILS (comma-separated)
  --url <https://...>  Canonical BETTER_AUTH_URL (auto-detected from deploy if omitted)
  --no-cron            Comment out the daily cron trigger (useful at Workers Free 5-cron limit)
  --skip-deploy        Create D1 & update wrangler.jsonc without deploying
  --non-interactive    Run without interactive prompts
`);
    return;
  }

  console.log("→ Checking Cloudflare authentication...");
  const whoami = runWrangler(["whoami"]);
  if (whoami.status !== 0) {
    throw new Error(
      "Not logged into Cloudflare. Run `npx wrangler login` or set CLOUDFLARE_API_TOKEN.",
    );
  }

  const rl = opts.nonInteractive
    ? null
    : createInterface({ input: process.stdin, output: process.stdout });

  try {
    let adminEmail = opts.admin.trim();
    if (!adminEmail && rl) {
      adminEmail = (await rl.question("Admin email (for ADMIN_EMAILS, optional): ")).trim();
    }

    const databaseId = findOrCreateD1();
    patchWranglerConfig(databaseId, opts.noCron);

    if (opts.skipDeploy) {
      console.log("✓ Skipping build & deploy (--skip-deploy).");
      return;
    }

    console.log("→ Building packages & UI...");
    execFileSync("pnpm", ["build"], { cwd: ROOT, stdio: "inherit" });

    console.log("→ Applying remote D1 migrations...");
    const migrate = runWrangler(["d1", "migrations", "apply", DB_NAME, "--remote"], {
      input: "y\n",
    });
    if (migrate.status !== 0) {
      throw new Error(`D1 migrations failed:\n${migrate.stderr || migrate.stdout}`);
    }
    console.log("✓ Remote D1 migrations applied");

    console.log("→ Deploying Worker to Cloudflare...");
    const deploy = runWrangler(["deploy"]);
    const deployOut = `${deploy.stdout ?? ""}\n${deploy.stderr ?? ""}`;
    process.stdout.write(deploy.stdout ?? "");
    if (deploy.status !== 0) {
      if (deployOut.includes("code: 10072")) {
        console.warn(
          "\n⚠ Worker deployed, but account hit Workers Free 5-cron limit (error 10072). Re-run with --no-cron if you want clean exit status.\n",
        );
      } else {
        throw new Error(`Wrangler deploy failed:\n${deploy.stderr}`);
      }
    }

    let canonicalUrl = opts.url.trim();
    if (!canonicalUrl) {
      const urlMatch = deployOut.match(/https:\/\/[a-z0-9.-]+\.workers\.dev/i);
      canonicalUrl = urlMatch?.[0] ?? "";
    }
    if (!canonicalUrl && rl) {
      canonicalUrl = (
        await rl.question("Canonical BETTER_AUTH_URL (e.g. https://edge-auth.you.workers.dev): ")
      ).trim();
    }

    const generatedSecret = randomBytes(33).toString("base64");
    putSecret("BETTER_AUTH_SECRET", generatedSecret);
    if (canonicalUrl) {
      putSecret("BETTER_AUTH_URL", canonicalUrl.replace(/\/+$/, ""));
    }
    if (adminEmail) {
      putSecret("ADMIN_EMAILS", adminEmail);
    }

    console.log("\n✅ edge-auth is live on Cloudflare!");
    if (canonicalUrl) {
      console.log(`   Sign-in UI: ${canonicalUrl}/auth/sign-in`);
      console.log(`   Admin UI:   ${canonicalUrl}/admin`);
      console.log(`   llms.txt:   ${canonicalUrl}/llms.txt`);
    }
    if (adminEmail) {
      console.log(
        `\nNext: sign up with ${adminEmail}. If you haven't configured email yet, verify your admin user with:`,
      );
      console.log(
        `  npx wrangler d1 execute ${DB_NAME} --remote --command "UPDATE \\"user\\" SET \\"emailVerified\\" = 1, \\"role\\" = 'admin' WHERE \\"email\\" = '${adminEmail.split(",")[0]}'"`,
      );
    }
  } finally {
    rl?.close();
  }
}

main().catch((err) => {
  console.error(`\n✖ ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
