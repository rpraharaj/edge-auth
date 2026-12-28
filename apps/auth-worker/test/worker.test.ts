import { applyD1Migrations, env, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import worker from "../src/index.js";
import type { EdgeAuthEnv } from "../src/env.js";

const testEnv = env as EdgeAuthEnv & {
  TEST_MIGRATIONS: Parameters<typeof applyD1Migrations>[1];
};

beforeAll(async () => {
  await applyD1Migrations(testEnv.DB, testEnv.TEST_MIGRATIONS);
});

describe("edge-auth Worker runtime & security invariants", () => {
  it("exposes minimal public /health with security headers and locks /doctor behind admin auth", async () => {
    const health = await SELF.fetch("http://localhost:8787/api/edge-auth/health");
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({ status: "ok" });
    expect(health.headers.get("x-content-type-options")).toBe("nosniff");
    expect(health.headers.get("x-frame-options")).toBe("DENY");

    const unauthDoctor = await SELF.fetch("http://localhost:8787/api/edge-auth/doctor");
    expect(unauthDoctor.status).toBe(401);
  });

  it("enforces triple-gate lockdown on /__dev/emails for non-loopback hostnames", async () => {
    // Non-loopback host MUST return 404 even when EDGE_AUTH_DEV_MODE="true"
    const prodRes = await SELF.fetch("https://edge-auth.example.workers.dev/__dev/emails/latest");
    expect(prodRes.status).toBe(404);

    // Loopback host works in dev mode
    const localRes = await SELF.fetch("http://localhost:8787/__dev/emails", {
      headers: { Accept: "application/json" },
    });
    expect(localRes.status).toBe(200);
  });

  it("serves public /llms.txt without leaking secrets and serves EdDSA /.well-known/jwks.json", async () => {
    const llms = await SELF.fetch("http://localhost:8787/llms.txt");
    expect(llms.status).toBe(200);
    const text = await llms.text();
    expect(text).toContain("edge-auth");
    expect(text).not.toContain("test-secret-key");

    const jwks = await SELF.fetch("http://localhost:8787/.well-known/jwks.json");
    expect(jwks.status).toBe(200);
    const body = (await jwks.json()) as { keys: Array<{ kty: string; crv?: string }> };
    expect(Array.isArray(body.keys)).toBe(true);
    expect(body.keys.length).toBeGreaterThanOrEqual(1);
    expect(body.keys[0]?.crv).toBe("Ed25519");
  });

  it("rejects oversized request bodies (>128 KiB) before buffering", async () => {
    const res = await SELF.fetch("http://localhost:8787/api/auth/sign-in/email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "a@b.com", password: "x".repeat(140 * 1024) }),
    });
    expect(res.status).toBe(413);
  });

  it("enforces strict single-label wildcard CORS and blocks spoofed suffix origins", async () => {
    const okRes = await SELF.fetch("http://localhost:8787/api/edge-auth/config", {
      headers: { Origin: "https://preview-123.pages.dev" },
    });
    expect(okRes.headers.get("access-control-allow-origin")).toBe("https://preview-123.pages.dev");

    const spoofRes = await SELF.fetch("http://localhost:8787/api/edge-auth/config", {
      headers: { Origin: "https://preview-123.pages.dev.attacker.com" },
    });
    expect(spoofRes.headers.get("access-control-allow-origin")).toBeNull();
  });

  it("fails closed when BETTER_AUTH_URL is unset outside loopback dev mode (Host-header protection)", async () => {
    const prodEnv: EdgeAuthEnv = {
      ...testEnv,
      EDGE_AUTH_DEV_MODE: "false",
      BETTER_AUTH_URL: undefined,
    };
    const ctx = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;
    const res = await worker.fetch(
      new Request("https://evil.attacker.com/api/edge-auth/config"),
      prodEnv,
      ctx,
    );
    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({ error: "EDGE_AUTH_INTERNAL_ERROR" });
  });

  it("completes Free-Tier PBKDF2 sign-up, dev-inbox capture, verified-only admin bootstrap, and instant session revocation", async () => {
    // Clear dev inbox first
    await SELF.fetch("http://localhost:8787/__dev/emails", { method: "DELETE" });

    // 1. Sign up with ADMIN_EMAILS address (unverified initially!)
    const signUpRes = await SELF.fetch("http://localhost:8787/api/auth/sign-up/email", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "http://localhost:8787",
      },
      body: JSON.stringify({
        name: "Founder",
        email: "founder@example.com",
        password: "SuperSecurePassword123!",
      }),
    });
    expect(signUpRes.status).toBe(200);
    const cookieHeader = signUpRes.headers.get("set-cookie");
    expect(cookieHeader).toBeTruthy();
    const sessionCookie = cookieHeader!.split(";")[0]!;

    // 2. SECURITY INVARIANT: Unverified user matching ADMIN_EMAILS MUST NOT get admin access!
    const deniedDoctor = await SELF.fetch("http://localhost:8787/api/edge-auth/doctor", {
      headers: { Cookie: sessionCookie },
    });
    expect(deniedDoctor.status).toBe(403);

    // 3. Coding agent fetches verification URL from triple-gated Dev Email Inbox JSON API
    const inboxRes = await SELF.fetch(
      "http://localhost:8787/__dev/emails/latest?to=founder@example.com",
    );
    expect(inboxRes.status).toBe(200);
    const inboxBody = (await inboxRes.json()) as {
      email: { url: string | null; kind: string } | null;
    };
    expect(inboxBody.email?.kind).toBe("verify-email");
    expect(inboxBody.email?.url).toBeTruthy();

    // 4. Verify email via the captured link -> triggers verified-email admin bootstrap!
    const verifyRes = await SELF.fetch(inboxBody.email!.url!, {
      headers: { Cookie: sessionCookie },
      redirect: "manual",
    });
    expect([200, 302]).toContain(verifyRes.status);

    // 5. Now verified founder@example.com CAN access /api/edge-auth/doctor
    const okDoctor = await SELF.fetch("http://localhost:8787/api/edge-auth/doctor", {
      headers: { Cookie: sessionCookie },
    });
    expect(okDoctor.status).toBe(200);
    const report = (await okDoctor.json()) as { ok: boolean; transport: { passwordHasher: string } };
    expect(report.ok).toBe(true);
    expect(report.transport.passwordHasher).toBe("pbkdf2");

    // 6. Verify password hash stored in D1 uses Free-Tier PBKDF2-SHA256
    const accountRow = await testEnv.DB.prepare(
      `SELECT "password" FROM "account" WHERE "providerId" = 'credential' LIMIT 1`,
    ).first<{ password: string }>();
    expect(accountRow?.password.startsWith("pbkdf2-sha256:100000:")).toBe(true);

    // 7. Instant D1 session revocation via admin API
    const usersRes = await SELF.fetch("http://localhost:8787/api/edge-auth/admin/users", {
      headers: { Cookie: sessionCookie },
    });
    expect(usersRes.status).toBe(200);
    const { users } = (await usersRes.json()) as { users: Array<{ id: string }> };
    const userId = users[0]!.id;

    const revokeRes = await SELF.fetch(
      `http://localhost:8787/api/edge-auth/admin/users/${userId}/revoke`,
      {
        method: "POST",
        headers: { Cookie: sessionCookie },
      },
    );
    expect(revokeRes.status).toBe(200);

    // Session MUST be immediately invalid (zero KV eventual-consistency lag!)
    const afterRevoke = await SELF.fetch("http://localhost:8787/api/edge-auth/doctor", {
      headers: { Cookie: sessionCookie },
    });
    expect(afterRevoke.status).toBe(401);
  });
});
