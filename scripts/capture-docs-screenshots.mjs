#!/usr/bin/env node
/**
 * Captures the screenshots used in docs/ from a running local setup:
 *   terminal 1: pnpm dev                                  (edge-auth on :8787)
 *   terminal 2: pnpm --filter example-notes-app dev       (notes app on :8788, optional)
 *   terminal 3: ADMIN_PASSWORD=... node scripts/capture-docs-screenshots.mjs
 *
 * ADMIN_EMAIL must be a verified admin in your local D1 (see docs/guide/getting-started.md).
 * Set PW_CHANNEL=chrome to reuse an installed Chrome instead of Playwright's Chromium.
 */
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { chromium } from "@playwright/test";

const base = process.env.BASE_URL ?? "http://localhost:8787";
const notes = process.env.NOTES_URL ?? "http://localhost:8788";
const adminEmail = process.env.ADMIN_EMAIL ?? "admin@example.com";
const adminPassword = process.env.ADMIN_PASSWORD;
const outDir = join(process.cwd(), "docs", "public", "screenshots");
mkdirSync(outDir, { recursive: true });

if (!adminPassword) {
  console.error("Set ADMIN_PASSWORD for the local admin account.");
  process.exit(1);
}

const browser = await chromium.launch(
  process.env.PW_CHANNEL ? { channel: process.env.PW_CHANNEL } : {},
);

async function newPage(colorScheme = "light", width = 1280, height = 820) {
  const context = await browser.newContext({
    viewport: { width, height },
    colorScheme,
    deviceScaleFactor: 2,
  });
  return { context, page: await context.newPage() };
}

async function shot(page, name) {
  await page.waitForTimeout(500);
  await page.screenshot({ path: join(outDir, `${name}.png`) });
  console.log(`docs/public/screenshots/${name}.png`);
}

// Signed-out screens
{
  const { context, page } = await newPage();
  await page.goto(`${base}/auth/sign-in`);
  await shot(page, "sign-in");
  await page.getByRole("tab", { name: "Create account" }).click();
  await shot(page, "sign-up");
  await context.close();
}
{
  const { context, page } = await newPage("dark");
  await page.goto(`${base}/auth/sign-in`);
  await shot(page, "sign-in-dark");
  await context.close();
}

// Signed-in account and admin screens
{
  const { context, page } = await newPage();
  await page.goto(`${base}/auth/sign-in`);
  await page.getByLabel("Email").fill(adminEmail);
  await page.getByLabel("Password", { exact: true }).fill(adminPassword);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByRole("heading", { name: "Security" }).waitFor();
  await page
    .getByRole("button", { name: "Not now" })
    .click()
    .catch(() => {});
  await shot(page, "account");

  // Two-step setup (cancelled before confirming, so nothing changes)
  const turnOn = page.getByRole("button", { name: "Turn on" });
  if (await turnOn.isVisible()) {
    await turnOn.click();
    await page.getByLabel("Confirm your password").fill(adminPassword);
    await page.getByRole("button", { name: "Continue" }).click();
    await page.getByRole("img", { name: "QR code for your authenticator app" }).waitFor();
    await page.getByText("Two-step sign-in").scrollIntoViewIfNeeded();
    await shot(page, "two-factor-setup");
    await page.getByRole("button", { name: "Cancel" }).click();
  }

  await page.goto(`${base}/admin`);
  await page.getByRole("heading", { name: "Users", level: 1 }).waitFor();
  await shot(page, "admin-users");
  for (const [tab, name] of [
    ["Providers & Setup", "admin-providers"],
    ["Connect Your App", "admin-connect"],
    ["Doctor Diagnostics", "admin-doctor"],
    ["Audit Logs", "admin-audit"],
  ]) {
    await page.getByRole("button", { name: tab }).first().click();
    await page.waitForLoadState("networkidle");
    await shot(page, name);
  }
  await context.close();
}

// Example notes app (skipped when it is not running)
try {
  const { context, page } = await newPage("light", 1100, 720);
  await page.goto(notes, { timeout: 3000 });
  await shot(page, "notes-sign-in");
  await page.getByRole("tab", { name: "Create account" }).click();
  const email = `notes-${Date.now()}@example.com`;
  await page.getByLabel("Name").fill("Lena Park");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill("NotesPass123!");
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByLabel("New note").waitFor();
  for (const note of ["Book the team offsite", "Renew the domain", "Send the Q1 report"]) {
    await page.getByLabel("New note").fill(note);
    await page.getByRole("button", { name: "Add" }).click();
    await page.getByText(note).waitFor();
  }
  await shot(page, "notes-app");
  await context.close();
} catch (err) {
  console.warn(`Skipped notes app screenshots: ${err instanceof Error ? err.message : err}`);
}

await browser.close();
