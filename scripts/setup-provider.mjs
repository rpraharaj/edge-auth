#!/usr/bin/env node
/**
 * Interactive & agent-friendly provider setup wizard for edge-auth.
 *
 * Usage (Humans):
 *   pnpm setup:provider
 *   pnpm setup:provider --provider github
 *
 * Usage (Coding Agents / CI — deterministic & non-interactive):
 *   pnpm setup:provider --list --json --base-url https://auth.yourdomain.com
 *   pnpm setup:provider --provider github --target local --client-id ... --client-secret ...
 *   pnpm setup:provider --provider custom-oidc --id okta --name "Okta SSO" \
 *     --discovery-url https://your-org.okta.com/.well-known/openid-configuration \
 *     --client-id ... --client-secret ... --target prod
 */

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { stdin as input, stdout as output } from "node:process";
import { createInterface } from "node:readline/promises";

const BUILTIN_PROVIDERS = [
  {
    id: "google",
    name: "Google",
    prefix: "GOOGLE",
    consoleUrl: "https://console.cloud.google.com/apis/credentials",
  },
  {
    id: "github",
    name: "GitHub",
    prefix: "GITHUB",
    consoleUrl: "https://github.com/settings/developers",
  },
  {
    id: "apple",
    name: "Apple",
    prefix: "APPLE",
    consoleUrl: "https://developer.apple.com/account/resources/identifiers/list/serviceId",
  },
  {
    id: "microsoft",
    name: "Microsoft",
    prefix: "MICROSOFT",
    consoleUrl:
      "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade",
    optionalVars: ["MICROSOFT_TENANT_ID"],
  },
  {
    id: "discord",
    name: "Discord",
    prefix: "DISCORD",
    consoleUrl: "https://discord.com/developers/applications",
  },
  {
    id: "linkedin",
    name: "LinkedIn",
    prefix: "LINKEDIN",
    consoleUrl: "https://www.linkedin.com/developers/apps",
  },
  {
    id: "twitter",
    name: "X (Twitter)",
    prefix: "TWITTER",
    consoleUrl: "https://developer.x.com/en/portal/dashboard",
  },
  { id: "slack", name: "Slack", prefix: "SLACK", consoleUrl: "https://api.slack.com/apps" },
  {
    id: "gitlab",
    name: "GitLab",
    prefix: "GITLAB",
    consoleUrl: "https://gitlab.com/-/user_settings/applications",
  },
  {
    id: "linear",
    name: "Linear",
    prefix: "LINEAR",
    consoleUrl: "https://linear.app/settings/api/applications",
  },
  {
    id: "notion",
    name: "Notion",
    prefix: "NOTION",
    consoleUrl: "https://www.notion.so/profile/integrations",
  },
  {
    id: "figma",
    name: "Figma",
    prefix: "FIGMA",
    consoleUrl: "https://www.figma.com/developers/apps",
  },
  {
    id: "facebook",
    name: "Facebook",
    prefix: "FACEBOOK",
    consoleUrl: "https://developers.facebook.com/apps/",
  },
  {
    id: "spotify",
    name: "Spotify",
    prefix: "SPOTIFY",
    consoleUrl: "https://developer.spotify.com/dashboard",
  },
  {
    id: "twitch",
    name: "Twitch",
    prefix: "TWITCH",
    consoleUrl: "https://dev.twitch.tv/console/apps",
  },
  {
    id: "cloudflare",
    name: "Cloudflare",
    prefix: "CLOUDFLARE",
    consoleUrl: "https://dash.cloudflare.com/",
  },
];

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token?.startsWith("--")) continue;
    const key = token.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith("--")) {
      args[key] = true;
    } else {
      args[key] = next;
      i++;
    }
  }
  return args;
}

function upsertDevVars(pairs) {
  const devVarsPath = resolve(process.cwd(), ".dev.vars");
  const examplePath = resolve(process.cwd(), ".dev.vars.example");
  let content = "";
  if (existsSync(devVarsPath)) {
    content = readFileSync(devVarsPath, "utf8");
  } else if (existsSync(examplePath)) {
    content = readFileSync(examplePath, "utf8");
  }

  const lines = content ? content.split(/\r?\n/) : [];
  for (const [key, value] of Object.entries(pairs)) {
    const escaped = value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
    const serialized = `${key}="${escaped}"`;
    const activeIdx = lines.findIndex((line) => line.startsWith(`${key}=`));
    if (activeIdx !== -1) {
      lines[activeIdx] = serialized;
    } else {
      lines.push(serialized);
    }
  }
  writeFileSync(devVarsPath, `${lines.join("\n").replace(/\n+$/, "")}\n`, "utf8");
}

function pushWranglerSecret(key, value) {
  const res = spawnSync("npx", ["wrangler", "secret", "put", key], {
    input: `${value}\n`,
    stdio: ["pipe", "inherit", "inherit"],
    encoding: "utf8",
  });
  if (res.status !== 0) {
    throw new Error(`wrangler secret put ${key} failed with exit code ${res.status ?? 1}`);
  }
}

async function applySecrets(target, pairs) {
  if (target === "local") {
    upsertDevVars(pairs);
    console.log(`\nSaved ${Object.keys(pairs).join(", ")} to .dev.vars (local dev only).`);
    return;
  }
  for (const [key, value] of Object.entries(pairs)) {
    console.log(`Uploading secret ${key} to Cloudflare Workers...`);
    pushWranglerSecret(key, value);
  }
  console.log(`\nUploaded ${Object.keys(pairs).join(", ")} to Cloudflare Workers secrets.`);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const baseUrl = String(args["base-url"] || "http://localhost:8787").replace(/\/+$/, "");

  if (args.help || args.h) {
    console.log(`edge-auth provider setup CLI

Usage:
  pnpm setup:provider                          Interactive provider wizard
  pnpm setup:provider --list [--json]          List all supported providers, callback URLs, and env vars
  pnpm setup:provider --provider <id>          Configure a built-in OAuth provider, custom-oidc, email, or turnstile

Options:
  --base-url <url>        Public edge-auth origin (default: http://localhost:8787)
  --target <local|prod>   Write to .dev.vars (local) or wrangler secret put (prod)
  --client-id <id>        OAuth Client ID (non-interactive)
  --client-secret <sec>   OAuth Client Secret (non-interactive)
  --tenant-id <id>        Microsoft tenant ID (optional)
  --id <providerId>       Custom OIDC providerId (e.g. okta, auth0, keycloak)
  --name <displayName>    Custom OIDC button label (e.g. "Okta SSO")
  --discovery-url <url>   Custom OIDC /.well-known/openid-configuration URL
  --scopes <csv>          Custom OIDC scopes (default: openid,email,profile)
`);
    return;
  }

  if (args.list) {
    const payload = {
      baseUrl,
      builtinProviders: BUILTIN_PROVIDERS.map((p) => ({
        id: p.id,
        name: p.name,
        callbackUrl: `${baseUrl}/api/auth/callback/${p.id}`,
        consoleUrl: p.consoleUrl,
        envVars: [`${p.prefix}_CLIENT_ID`, `${p.prefix}_CLIENT_SECRET`, ...(p.optionalVars ?? [])],
      })),
      extras: [
        {
          id: "custom-oidc",
          name: "Custom OIDC / OAuth 2.0 (Okta, Auth0, Keycloak, Cognito, SSO)",
          callbackUrl: `${baseUrl}/api/auth/callback/<providerId>`,
          envVars: ["CUSTOM_OAUTH_PROVIDERS"],
        },
        {
          id: "email",
          name: "Cloudflare Email Service / Resend",
          envVars: ["EMAIL_FROM", "EMAIL_REPLY_TO", "EMAIL_SECURITY_ALERTS", "RESEND_API_KEY"],
        },
        {
          id: "turnstile",
          name: "Cloudflare Turnstile Bot Protection",
          envVars: ["TURNSTILE_SITE_KEY", "TURNSTILE_SECRET", "TURNSTILE_HOSTNAMES"],
        },
      ],
    };

    if (args.json) {
      console.log(JSON.stringify(payload, null, 2));
      return;
    }

    console.log(`\nSupported OAuth providers (Base URL: ${baseUrl}):\n`);
    for (const p of payload.builtinProviders) {
      console.log(`  ${p.id.padEnd(12)} ${p.name.padEnd(14)} Callback: ${p.callbackUrl}`);
      console.log(`  ${"".padEnd(12)} Console: ${p.consoleUrl}`);
      console.log(`  ${"".padEnd(12)} Secrets: ${p.envVars.join(", ")}\n`);
    }
    console.log(`  custom-oidc  Any OIDC/OAuth 2.0 IdP -> CUSTOM_OAUTH_PROVIDERS JSON array`);
    console.log(`  email        Cloudflare Email Service (send_email) or Resend`);
    console.log(`  turnstile    Cloudflare Turnstile WAF protection\n`);
    return;
  }

  const rl = createInterface({ input, output });
  try {
    const ask = async (label, fallback = "") => {
      const suffix = fallback ? ` [${fallback}]` : "";
      const answer = (await rl.question(`${label}${suffix}: `)).trim();
      return answer || fallback;
    };

    let providerId = typeof args.provider === "string" ? args.provider.toLowerCase() : "";
    if (!providerId) {
      console.log("\nedge-auth Setup Wizard");
      console.log("Available providers:", BUILTIN_PROVIDERS.map((p) => p.id).join(", "));
      console.log("Special setups:      custom-oidc, email, turnstile\n");
      providerId = (
        await ask("Which provider or service would you like to configure?", "github")
      ).toLowerCase();
    }

    let target = typeof args.target === "string" ? args.target.toLowerCase() : "";
    if (target !== "local" && target !== "prod") {
      target = (
        await ask("Save target (local = .dev.vars, prod = wrangler secret put)", "local")
      ).toLowerCase();
    }
    if (target !== "local" && target !== "prod") {
      throw new Error("Target must be 'local' or 'prod'.");
    }

    const effectiveBase =
      typeof args["base-url"] === "string"
        ? baseUrl
        : target === "prod"
          ? (
              await ask(
                "Production BETTER_AUTH_URL (for exact Callback URL)",
                "https://auth.yourdomain.com",
              )
            ).replace(/\/+$/, "")
          : baseUrl;

    if (providerId === "custom-oidc") {
      const id = (
        typeof args.id === "string"
          ? args.id
          : await ask("Provider ID (lowercase, e.g. okta, auth0, keycloak)")
      ).toLowerCase();
      const name =
        typeof args.name === "string"
          ? args.name
          : await ask("Display name on Sign-In button", id.toUpperCase());
      console.log(`\nRegister this Callback URL in ${name}:`);
      console.log(`  ${effectiveBase}/api/auth/callback/${id}\n`);
      const discoveryUrl =
        typeof args["discovery-url"] === "string"
          ? args["discovery-url"]
          : await ask("OIDC Discovery URL (https://.../.well-known/openid-configuration)");
      const clientId =
        typeof args["client-id"] === "string" ? args["client-id"] : await ask("Client ID");
      const clientSecret =
        typeof args["client-secret"] === "string"
          ? args["client-secret"]
          : await ask("Client Secret");
      const scopesCsv =
        typeof args.scopes === "string"
          ? args.scopes
          : await ask("Scopes (comma-separated)", "openid,email,profile");
      const scopes = scopesCsv
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const domainsCsv =
        typeof args.domains === "string"
          ? args.domains
          : typeof args["client-id"] === "string"
            ? ""
            : await ask(
                "Enterprise SSO email domains (optional comma-separated, e.g. acme.com)",
                "",
              );
      const domains = domainsCsv
        .split(",")
        .map((d) => d.trim().toLowerCase().replace(/^@+/, ""))
        .filter(Boolean);
      const hideFromLoginButtons = args["hide-button"] === true || args["hide-button"] === "true";

      const entry = {
        providerId: id,
        name,
        discoveryUrl,
        clientId,
        clientSecret,
        scopes,
        pkce: true,
        ...(domains.length > 0 ? { domains } : {}),
        ...(hideFromLoginButtons ? { hideFromLoginButtons: true } : {}),
      };
      await applySecrets(target, { CUSTOM_OAUTH_PROVIDERS: JSON.stringify([entry]) });
      console.log(`Custom OIDC provider "${name}" (${id}) configured.`);
      return;
    }

    if (providerId === "email") {
      console.log(
        "\nEmail transport setup (Cloudflare Email Service, Resend, or Signed Email Webhook):",
      );
      console.log(
        "  - Native CF Email: onboard domain in Dashboard -> Compute -> Email Service & uncomment send_email in wrangler.jsonc",
      );
      console.log("  - Resend: set RESEND_API_KEY + EMAIL_FROM");
      console.log(
        "  - Self-hosted / custom relay: set EMAIL_WEBHOOK_URL + EMAIL_WEBHOOK_SECRET + EMAIL_FROM\n",
      );
      const emailFrom =
        typeof args.from === "string"
          ? args.from
          : await ask("EMAIL_FROM", "edge-auth <noreply@yourdomain.com>");
      const replyTo =
        typeof args["reply-to"] === "string"
          ? args["reply-to"]
          : await ask("EMAIL_REPLY_TO (optional)", "");
      const resendKey =
        typeof args["resend-key"] === "string"
          ? args["resend-key"]
          : await ask("RESEND_API_KEY (optional)", "");
      const webhookUrl =
        typeof args["webhook-url"] === "string"
          ? args["webhook-url"]
          : await ask("EMAIL_WEBHOOK_URL (optional custom relay)", "");
      const webhookSecret =
        webhookUrl && typeof args["webhook-secret"] === "string"
          ? args["webhook-secret"]
          : webhookUrl
            ? await ask("EMAIL_WEBHOOK_SECRET (optional HMAC-SHA256 secret)", "")
            : "";
      const pairs = { EMAIL_FROM: emailFrom };
      if (replyTo) pairs.EMAIL_REPLY_TO = replyTo;
      if (resendKey) pairs.RESEND_API_KEY = resendKey;
      if (webhookUrl) pairs.EMAIL_WEBHOOK_URL = webhookUrl;
      if (webhookSecret) pairs.EMAIL_WEBHOOK_SECRET = webhookSecret;
      await applySecrets(target, pairs);
      return;
    }

    if (providerId === "turnstile") {
      const siteKey =
        typeof args["site-key"] === "string" ? args["site-key"] : await ask("TURNSTILE_SITE_KEY");
      const secret = typeof args.secret === "string" ? args.secret : await ask("TURNSTILE_SECRET");
      const hostnames =
        typeof args.hostnames === "string"
          ? args.hostnames
          : await ask("TURNSTILE_HOSTNAMES", new URL(effectiveBase).hostname);
      await applySecrets(target, {
        TURNSTILE_SITE_KEY: siteKey,
        TURNSTILE_SECRET: secret,
        TURNSTILE_HOSTNAMES: hostnames,
      });
      return;
    }

    const builtin = BUILTIN_PROVIDERS.find((p) => p.id === providerId);
    if (!builtin) {
      throw new Error(
        `Unknown provider "${providerId}". Run "pnpm setup:provider --list" to see supported providers, or use "--provider custom-oidc".`,
      );
    }

    console.log(`\nConfigure ${builtin.name}:`);
    console.log(`  Developer Console: ${builtin.consoleUrl}`);
    console.log(`  Callback URL:      ${effectiveBase}/api/auth/callback/${builtin.id}\n`);

    const clientId =
      typeof args["client-id"] === "string"
        ? args["client-id"]
        : await ask(`${builtin.prefix}_CLIENT_ID`);
    const clientSecret =
      typeof args["client-secret"] === "string"
        ? args["client-secret"]
        : await ask(`${builtin.prefix}_CLIENT_SECRET`);

    if (!clientId || !clientSecret) {
      throw new Error("Both Client ID and Client Secret are required.");
    }

    const pairs = {
      [`${builtin.prefix}_CLIENT_ID`]: clientId,
      [`${builtin.prefix}_CLIENT_SECRET`]: clientSecret,
    };

    if (builtin.id === "microsoft") {
      const tenantId =
        typeof args["tenant-id"] === "string"
          ? args["tenant-id"]
          : await ask("MICROSOFT_TENANT_ID (optional, leave blank for 'common')", "");
      if (tenantId) pairs.MICROSOFT_TENANT_ID = tenantId;
    }

    await applySecrets(target, pairs);
    console.log(`${builtin.name} login will activate automatically on next dev start / deploy.`);
  } finally {
    rl.close();
  }
}

main().catch((err) => {
  console.error(`\n[setup] Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
