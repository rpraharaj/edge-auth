import { type APIRequestContext, expect, type Page, test } from "@playwright/test";

async function latestEmailUrl(request: APIRequestContext, to: string): Promise<string> {
  for (let i = 0; i < 20; i++) {
    const res = await request.get(`/__dev/emails/latest?to=${encodeURIComponent(to)}`);
    if (res.ok()) {
      const body = (await res.json()) as { email: { url: string | null } };
      if (body.email.url) return body.email.url;
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`No dev inbox email for ${to}`);
}

async function signUp(page: Page, name: string, email: string, password: string) {
  await page.goto("/auth/sign-in");
  await page.getByRole("tab", { name: "Create account" }).click();
  await page.getByLabel("Full name").fill(name);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Create account", exact: true }).click();
}

test("sign up, verify email from the dev inbox, and see the account page", async ({ page }) => {
  const email = `e2e-${Date.now()}@example.com`;
  await signUp(page, "Mira Okonkwo", email, "E2ePassword123!");

  const verifyUrl = await latestEmailUrl(page.request, email);
  await page.goto(verifyUrl);
  await page.goto("/auth/sign-in");

  await expect(page.getByRole("heading", { name: "Mira Okonkwo" })).toBeVisible();
  await expect(page.getByText("Verified", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Devices" })).toBeVisible();
  await expect(page.getByText("This device", { exact: true })).toBeVisible();
  await expect(page.getByText("Two-step sign-in")).toBeVisible();

  await page.getByRole("button", { name: "Sign out" }).first().click();
  await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible();
});

test("wrong password shows an inline error", async ({ page }) => {
  await page.goto("/auth/sign-in");
  await page.getByLabel("Email").fill("nobody@example.com");
  await page.getByLabel("Password", { exact: true }).fill("WrongPassword123!");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible();
});

test("verified admin opens the dashboard and the user row menu", async ({ page }) => {
  await signUp(page, "E2E Admin", "e2e-admin@example.com", "E2eAdminPass123!");
  const verifyUrl = await latestEmailUrl(page.request, "e2e-admin@example.com");
  await page.goto(verifyUrl);
  await page.goto("/auth/sign-in");

  await page.getByRole("button", { name: "Open admin" }).click();
  await expect(page.getByRole("heading", { name: "Users", level: 1 })).toBeVisible();
  await expect(page.getByRole("cell", { name: /E2E Admin \(you\)/ })).toBeVisible();

  await page.getByRole("button", { name: "Actions for e2e-admin@example.com" }).click();
  const menu = page.getByRole("menu");
  await expect(menu.getByRole("menuitem", { name: "Ban user" })).toBeDisabled();
  await expect(menu.getByRole("menuitem", { name: "Sign out everywhere" })).toBeEnabled();
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();

  await page.getByRole("button", { name: "Doctor Diagnostics" }).click();
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
});
