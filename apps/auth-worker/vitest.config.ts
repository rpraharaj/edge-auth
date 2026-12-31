import { resolve } from "node:path";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig(async () => {
  const migrationsPath = resolve(import.meta.dirname, "migrations");
  const migrations = await readD1Migrations(migrationsPath);

  return {
    // Build-time dev guard (gate 1 of the `/__dev/*` triple-gate); production bundles never set it
    define: {
      __EDGE_AUTH_DEV_BUILD__: "true",
    },
    plugins: [
      cloudflareTest({
        wrangler: {
          configPath: resolve(import.meta.dirname, "../../wrangler.jsonc"),
        },
        miniflare: {
          bindings: {
            TEST_MIGRATIONS: migrations,
            BETTER_AUTH_SECRET: "test-secret-key-with-at-least-32-characters-1234",
            BETTER_AUTH_URL: "http://localhost:8787",
            TRUSTED_ORIGINS: "http://localhost:5173,https://*.pages.dev",
            ADMIN_EMAILS: "founder@example.com",
            EDGE_AUTH_DEV_MODE: "true",
          },
        },
      }),
    ],
  };
});
