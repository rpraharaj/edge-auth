import { defineConfig, devices } from "@playwright/test";

const port = process.env.E2E_PORT ?? "8799";
const baseURL = `http://localhost:${port}`;

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? "github" : "list",
  timeout: 45_000,
  use: {
    baseURL,
    trace: "retain-on-failure",
    // Local runs can reuse an installed Chrome: PW_CHANNEL=chrome pnpm test:e2e
    ...(process.env.PW_CHANNEL ? { channel: process.env.PW_CHANNEL } : {}),
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    // Requires `pnpm build` first so the Static Assets UI exists in apps/auth-worker/dist/client
    command: "node scripts/e2e-server.mjs",
    url: `${baseURL}/api/edge-auth/health`,
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
    env: { E2E_PORT: port },
  },
});
