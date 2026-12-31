import { applyD1Migrations, createExecutionContext, env, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import worker, { EdgeAuthService } from "../src/index.js";
import type { EdgeAuthEnv } from "../src/env.js";
import { createCustomProviderProfileMapper } from "../src/providers.js";
import { runDoctor } from "../src/rpc.js";

const testEnv = env as EdgeAuthEnv & {
  TEST_MIGRATIONS: Parameters<typeof applyD1Migrations>[1];
};

beforeAll(async () => {
  await applyD1Migrations(testEnv.DB, testEnv.TEST_MIGRATIONS);
});

describe("edge-auth Worker runtime & security invariants", () => {
  it("exposes minimal public /health with CSP/security headers and locks /doctor behind admin auth", async () => {
    const health = await SELF.fetch("http://localhost:8787/api/edge-auth/health");
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({ status: "ok" });
    expect(health.headers.get("x-content-type-options")).toBe("nosniff");
    expect(health.headers.get("x-frame-options")).toBe("DENY");
    expect(health.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");

    const unauthDoctor = await SELF.fetch("http://localhost:8787/api/edge-auth/doctor");
    expect(unauthDoctor.status).toBe(401);
  });

  it("enforces triple-gate lockdown on /__dev/emails for non-loopback hostnames", async () => {
    const prodRes = await SELF.fetch("https://edge-auth.example.workers.dev/__dev/emails/latest");
    expect(prodRes.status).toBe(404);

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
    const ctx = createExecutionContext();
    const res = await worker.fetch(
      new Request("https://evil.attacker.com/api/edge-auth/config"),
      prodEnv,
      ctx,
    );
    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({ error: "EDGE_AUTH_INTERNAL_ERROR" });
    expect(res.headers.get("strict-transport-security")).toContain("max-age=31536000");
  });

  it("completes Free-Tier PBKDF2 sign-up, verified-only admin bootstrap, CSRF checks, Agent API keys, RPC, WS tickets, and instant revocation", async () => {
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

    // 4. Verify email -> triggers verified-email admin bootstrap!
    const verifyRes = await SELF.fetch(inboxBody.email!.url!, {
      headers: { Cookie: sessionCookie },
      redirect: "manual",
    });
    expect([200, 302]).toContain(verifyRes.status);

    // 5. Verified admin unlocks /api/edge-auth/doctor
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

    // 7. Admin CSRF protection rejects cross-site mutations
    const usersRes = await SELF.fetch("http://localhost:8787/api/edge-auth/admin/users", {
      headers: { Cookie: sessionCookie },
    });
    expect(usersRes.status).toBe(200);
    const { users } = (await usersRes.json()) as { users: Array<{ id: string }> };
    const userId = users[0]!.id;

    const csrfBlocked = await SELF.fetch(
      `http://localhost:8787/api/edge-auth/admin/users/${userId}/revoke`,
      {
        method: "POST",
        headers: {
          Cookie: sessionCookie,
          Origin: "https://evil.attacker.com",
          "Sec-Fetch-Site": "cross-site",
        },
      },
    );
    expect(csrfBlocked.status).toBe(403);

    // 8. Admin cannot demote their own account
    const selfDemote = await SELF.fetch(
      `http://localhost:8787/api/edge-auth/admin/users/${userId}/role`,
      {
        method: "POST",
        headers: {
          Cookie: sessionCookie,
          Origin: "http://localhost:8787",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ role: "user" }),
      },
    );
    expect(selfDemote.status).toBe(400);

    // 8b. Admin email management: test-email, invite user end-to-end setup, and admin password reset
    const testEmailRes = await SELF.fetch("http://localhost:8787/api/edge-auth/admin/test-email", {
      method: "POST",
      headers: {
        Cookie: sessionCookie,
        Origin: "http://localhost:8787",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ to: "ops@example.com" }),
    });
    expect(testEmailRes.status).toBe(200);
    const testEmailBody = (await testEmailRes.json()) as { ok: boolean; transport: string };
    expect(testEmailBody.ok).toBe(true);
    expect(testEmailBody.transport).toBe("dev-inbox");

    const inviteRes = await SELF.fetch("http://localhost:8787/api/edge-auth/admin/users/invite", {
      method: "POST",
      headers: {
        Cookie: sessionCookie,
        Origin: "http://localhost:8787",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        email: "invited@example.com",
        name: "Invited Member",
        role: "user",
      }),
    });
    expect(inviteRes.status).toBe(201);
    const invitedData = (await inviteRes.json()) as { ok: boolean; userId: string };
    expect(invitedData.ok).toBe(true);

    // Invited user opens their invite link token and sets a password via Better Auth
    const devInviteRes = await SELF.fetch(
      "http://localhost:8787/__dev/emails/latest?to=invited@example.com",
    );
    const devInviteBody = (await devInviteRes.json()) as {
      email: { kind: string; url: string | null } | null;
    };
    expect(devInviteBody.email?.kind).toBe("invite");
    expect(devInviteBody.email?.url).toBeTruthy();
    const inviteToken = new URL(devInviteBody.email!.url!).searchParams.get("token");
    expect(inviteToken).toBeTruthy();

    const setPwRes = await SELF.fetch("http://localhost:8787/api/auth/reset-password", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "http://localhost:8787",
      },
      body: JSON.stringify({
        token: inviteToken,
        newPassword: "InvitedStrongPassword123!",
      }),
    });
    expect(setPwRes.status).toBe(200);

    const invitedLoginRes = await SELF.fetch("http://localhost:8787/api/auth/sign-in/email", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "http://localhost:8787",
      },
      body: JSON.stringify({
        email: "invited@example.com",
        password: "InvitedStrongPassword123!",
      }),
    });
    expect(invitedLoginRes.status).toBe(200);

    // Admin can also send a password reset email to any user
    const adminResetRes = await SELF.fetch(
      `http://localhost:8787/api/edge-auth/admin/users/${invitedData.userId}/send-reset`,
      {
        method: "POST",
        headers: {
          Cookie: sessionCookie,
          Origin: "http://localhost:8787",
        },
      },
    );
    expect(adminResetRes.status).toBe(200);

    // 9. Mint a scoped Agent API key via self-service route & verify via EdgeAuthService RPC
    const keyRes = await SELF.fetch("http://localhost:8787/api/edge-auth/api-keys", {
      method: "POST",
      headers: {
        Cookie: sessionCookie,
        Origin: "http://localhost:8787",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        name: "MCP Agent",
        scopes: ["docs:read", "notes:write"],
        expiresInDays: 7,
      }),
    });
    expect(keyRes.status).toBe(201);
    const createdKey = (await keyRes.json()) as { id: string; key: string };
    expect(createdKey.key.startsWith("ea_")).toBe(true);

    const rpcCtx = createExecutionContext();
    const rpc = new EdgeAuthService(rpcCtx, testEnv);

    // RPC verifySession returns plain DTO + verified admin role
    const rpcSession = await rpc.verifySession({ cookie: sessionCookie });
    expect(rpcSession?.user.id).toBe(userId);
    expect(rpcSession?.user.role).toBe("admin");
    expect(rpcSession?.actorType).toBe("human");

    // RPC verifyApiKey enforces scopes and returns actorType="agent"
    const okAgent = await rpc.verifyApiKey(createdKey.key, { requiredScopes: ["docs:read"] });
    expect(okAgent?.actorType).toBe("agent");
    expect(okAgent?.userId).toBe(userId);
    const missingScope = await rpc.verifyApiKey(createdKey.key, { requiredScopes: ["billing:admin"] });
    expect(missingScope).toBeNull();

    // RPC mintWsTicket & verifyWsTicket enforces audience binding
    const wsTicket = await rpc.mintWsTicket({ cookie: sessionCookie }, "chat-room-1");
    expect(wsTicket?.ticket).toBeTruthy();
    const wrongAud = await rpc.verifyWsTicket(wsTicket!.ticket, "chat-room-2");
    expect(wrongAud).toBeNull();
    // A wrong-audience attempt must not burn the ticket; the first correct use succeeds...
    const wsIdentity = await rpc.verifyWsTicket(wsTicket!.ticket, "chat-room-1");
    expect(wsIdentity?.userId).toBe(userId);
    // ...and every replay after that is rejected (single-use jti)
    const replayed = await rpc.verifyWsTicket(wsTicket!.ticket, "chat-room-1");
    expect(replayed).toBeNull();

    // 10. Banning a user immediately disables their API keys and blocks RPC verifyApiKey
    const invitedUserApiKey = await SELF.fetch("http://localhost:8787/api/edge-auth/api-keys", {
      method: "POST",
      headers: {
        Cookie: invitedLoginRes.headers.get("set-cookie")?.split(";")[0] ?? "",
        Origin: "http://localhost:8787",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name: "Invited Key", scopes: ["docs:read"] }),
    });
    expect(invitedUserApiKey.status).toBe(201);
    const invitedKeyData = (await invitedUserApiKey.json()) as { key: string };
    expect(await rpc.verifyApiKey(invitedKeyData.key, { requiredScopes: ["docs:read"] })).not.toBeNull();

    const banInvited = await SELF.fetch(
      `http://localhost:8787/api/edge-auth/admin/users/${invitedData.userId}/ban`,
      {
        method: "POST",
        headers: {
          Cookie: sessionCookie,
          Origin: "http://localhost:8787",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ banned: true, reason: "compromised" }),
      },
    );
    expect(banInvited.status).toBe(200);
    expect(await rpc.verifyApiKey(invitedKeyData.key, { requiredScopes: ["docs:read"] })).toBeNull();

    // 11. Instant D1 session revocation via RPC
    const revoked = await rpc.revokeUserSessions(userId);
    expect(revoked.revokedCount).toBeGreaterThanOrEqual(1);

    const afterRevoke = await SELF.fetch("http://localhost:8787/api/edge-auth/doctor", {
      headers: { Cookie: sessionCookie },
    });
    expect(afterRevoke.status).toBe(401);
  });

  it("enforces Turnstile on trailing-slash paths, fail-closed CSRF in production, and rotated WS ticket verification", async () => {
    const prodEnv = {
      ...testEnv,
      EDGE_AUTH_DEV_MODE: "false",
      BETTER_AUTH_URL: "https://auth.example.com",
      TURNSTILE_SITE_KEY: "0x4AAAAAAA_sitekey",
      TURNSTILE_SECRET: "0x4AAAAAAA_secret",
      TURNSTILE_HOSTNAMES: "auth.example.com",
    };

    // 1. Trailing slash & mixed-case path must NOT bypass Turnstile verification
    const trailingSlashReq = new Request("https://auth.example.com/api/auth/SIGN-UP/email/", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://auth.example.com",
      },
      body: JSON.stringify({
        name: "Bot",
        email: "bot@example.com",
        password: "BotPassword123!",
      }),
    });
    const turnstileRes = await worker.fetch(trailingSlashReq, prodEnv, createExecutionContext());
    expect(turnstileRes.status).toBe(403);
    expect(await turnstileRes.json()).toEqual({ error: "EDGE_AUTH_TURNSTILE_FAILED" });

    // 2. Cookie-bearing admin mutation in production without Origin/Referer/Sec-Fetch-Site must fail closed
    const missingHeadersReq = new Request("https://auth.example.com/api/edge-auth/admin/test-email", {
      method: "POST",
      headers: {
        Cookie: "better-auth.session_token=fake",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({}),
    });
    const csrfMissingRes = await worker.fetch(missingHeadersReq, prodEnv, createExecutionContext());
    expect(csrfMissingRes.status).toBe(403);
    expect(await csrfMissingRes.json()).toEqual({ error: "EDGE_AUTH_CSRF_REJECTED" });

    // 3. Sibling subdomain (Sec-Fetch-Site: same-site) without trusted Origin must fail closed
    const sameSiteReq = new Request("https://auth.example.com/api/edge-auth/admin/test-email", {
      method: "POST",
      headers: {
        Cookie: "better-auth.session_token=fake",
        "Sec-Fetch-Site": "same-site",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({}),
    });
    const csrfSameSiteRes = await worker.fetch(sameSiteReq, prodEnv, createExecutionContext());
    expect(csrfSameSiteRes.status).toBe(403);
    expect(await csrfSameSiteRes.json()).toEqual({ error: "EDGE_AUTH_CSRF_REJECTED" });

    // 4. WS tickets remain valid during BETTER_AUTH_SECRETS rotation
    const oldSecret = testEnv.BETTER_AUTH_SECRET!;
    const newSecret = "new-secret-value-at-least-32-characters-long-2222";
    const signEnv = {
      ...testEnv,
      BETTER_AUTH_SECRET: oldSecret,
    };
    const signUpForWs = await worker.fetch(
      new Request("http://localhost:8787/api/auth/sign-up/email", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
        body: JSON.stringify({
          name: "WS User",
          email: "ws-rotate@example.com",
          password: "WsPassword123!",
        }),
      }),
      signEnv,
      createExecutionContext(),
    );
    const wsCookie = signUpForWs.headers.get("set-cookie")?.split(";")[0] ?? "";
    const oldRpc = new EdgeAuthService(createExecutionContext(), signEnv);
    const minted = await oldRpc.mintWsTicket({ cookie: wsCookie }, "room-rotation");
    expect(minted?.ticket).toBeTruthy();

    const rotatedEnv = {
      ...testEnv,
      BETTER_AUTH_SECRET: newSecret,
      BETTER_AUTH_SECRETS: `2:${newSecret},1:${oldSecret}`,
    };
    const rotatedRpc = new EdgeAuthService(createExecutionContext(), rotatedEnv);
    const verifiedAfterRotation = await rotatedRpc.verifyWsTicket(minted!.ticket, "room-rotation");
    expect(verifiedAfterRotation?.actorType).toBe("human");
  });

  it("auto-enables 16 built-in providers and Custom OIDC SSO while rejecting SSRF discovery URLs", async () => {
    const providerEnv = {
      ...testEnv,
      EDGE_AUTH_DEV_MODE: "false",
      BETTER_AUTH_URL: "https://auth.example.com",
      LINKEDIN_CLIENT_ID: "li_client_123",
      LINKEDIN_CLIENT_SECRET: "li_secret_456",
      CUSTOM_OAUTH_PROVIDERS: JSON.stringify([
        {
          providerId: "okta",
          name: "Okta SSO",
          discoveryUrl: "https://acme.okta.com/.well-known/openid-configuration",
          clientId: "okta_id",
          clientSecret: "okta_secret",
          scopes: ["openid", "email", "profile"],
        },
        {
          providerId: "evil-ssrf",
          name: "Blocked SSRF",
          discoveryUrl: "https://169.254.169.254/.well-known/openid-configuration",
          clientId: "bad",
          clientSecret: "bad",
        },
      ]),
    };

    const cfgRes = await worker.fetch(
      new Request("https://auth.example.com/api/edge-auth/config"),
      providerEnv,
      createExecutionContext(),
    );
    expect(cfgRes.status).toBe(200);
    const cfg = (await cfgRes.json()) as {
      socialProviders: string[];
      oauthProviders: Array<{ id: string; name: string; kind: string }>;
    };
    expect(cfg.socialProviders).toContain("linkedin");
    expect(cfg.socialProviders).toContain("okta");
    expect(cfg.socialProviders).not.toContain("evil-ssrf");
    expect(cfg.oauthProviders.find((p) => p.id === "okta")).toEqual({
      id: "okta",
      name: "Okta SSO",
      kind: "custom",
    });

    const llmsRes = await worker.fetch(
      new Request("https://auth.example.com/llms.txt"),
      providerEnv,
      createExecutionContext(),
    );
    const llmsText = await llmsRes.text();
    expect(llmsText).toContain("okta (Okta SSO)");
    expect(llmsText).toContain("https://auth.example.com/api/auth/callback/<providerId>");
    expect(llmsText).not.toContain("okta_secret");
    expect(llmsText).not.toContain("li_secret_456");
  });

  it("supports zero-downtime bidirectional pbkdf2 <-> scrypt password verification", async () => {
    const baseDevEnv: EdgeAuthEnv = {
      ...testEnv,
      BETTER_AUTH_URL: "http://localhost:8787",
      EDGE_AUTH_DEV_MODE: "true",
      REQUIRE_EMAIL_VERIFICATION: "false",
    };

    // 1. Sign up under pbkdf2 (Free Tier default)
    const pbkdf2Signup = await worker.fetch(
      new Request("http://localhost:8787/api/auth/sign-up/email", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
        body: JSON.stringify({
          name: "PBKDF2 User",
          email: "pbkdf2-migrate@example.com",
          password: "SuperStrongPassword123!",
        }),
      }),
      { ...baseDevEnv, PASSWORD_HASHER: "pbkdf2" },
      createExecutionContext(),
    );
    expect(pbkdf2Signup.status).toBe(200);

    // 2. Sign in with that same user AFTER switching to scrypt (Paid Tier)
    const scryptLoginOfPbkdf2 = await worker.fetch(
      new Request("http://localhost:8787/api/auth/sign-in/email", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
        body: JSON.stringify({
          email: "pbkdf2-migrate@example.com",
          password: "SuperStrongPassword123!",
        }),
      }),
      { ...baseDevEnv, PASSWORD_HASHER: "scrypt" },
      createExecutionContext(),
    );
    expect(scryptLoginOfPbkdf2.status).toBe(200);

    // 3. Sign up new user under scrypt, then sign in AFTER switching back to pbkdf2
    const scryptSignup = await worker.fetch(
      new Request("http://localhost:8787/api/auth/sign-up/email", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
        body: JSON.stringify({
          name: "Scrypt User",
          email: "scrypt-migrate@example.com",
          password: "AnotherStrongPassword456!",
        }),
      }),
      { ...baseDevEnv, PASSWORD_HASHER: "scrypt" },
      createExecutionContext(),
    );
    expect(scryptSignup.status).toBe(200);

    const pbkdf2LoginOfScrypt = await worker.fetch(
      new Request("http://localhost:8787/api/auth/sign-in/email", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
        body: JSON.stringify({
          email: "scrypt-migrate@example.com",
          password: "AnotherStrongPassword456!",
        }),
      }),
      { ...baseDevEnv, PASSWORD_HASHER: "pbkdf2" },
      createExecutionContext(),
    );
    expect(pbkdf2LoginOfScrypt.status).toBe(200);
  });

  it("discovers hidden enterprise OIDC SSO providers by email domain without leaking tenant buttons", async () => {
    const ssoEnv: EdgeAuthEnv = {
      ...testEnv,
      BETTER_AUTH_URL: "https://auth.example.com",
      EDGE_AUTH_DEV_MODE: "false",
      CUSTOM_OAUTH_PROVIDERS: JSON.stringify([
        {
          providerId: "acme-okta",
          name: "Acme Okta SSO",
          discoveryUrl: "https://acme.okta.com/.well-known/openid-configuration",
          clientId: "acme_cid",
          clientSecret: "acme_csec",
          domains: ["acme.com", "acme.io"],
          hideFromLoginButtons: true,
        },
      ]),
    };

    const cfgRes = await worker.fetch(
      new Request("https://auth.example.com/api/edge-auth/config"),
      ssoEnv,
      createExecutionContext(),
    );
    const cfg = (await cfgRes.json()) as {
      socialProviders: string[];
      ssoDiscoveryEnabled: boolean;
    };
    expect(cfg.ssoDiscoveryEnabled).toBe(true);
    expect(cfg.socialProviders).not.toContain("acme-okta");

    const hitRes = await worker.fetch(
      new Request("https://auth.example.com/api/edge-auth/sso/discover", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "Alice@ACME.com" }),
      }),
      ssoEnv,
      createExecutionContext(),
    );
    expect(hitRes.status).toBe(200);
    expect(await hitRes.json()).toEqual({
      provider: { id: "acme-okta", name: "Acme Okta SSO" },
    });

    const missRes = await worker.fetch(
      new Request("https://auth.example.com/api/edge-auth/sso/discover", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "bob@other.org" }),
      }),
      ssoEnv,
      createExecutionContext(),
    );
    expect(await missRes.json()).toEqual({ provider: null });
  });

  it("enables opt-in multi-tenant organizations, invite emails, and AUTO_MIGRATE idempotency", async () => {
    const orgEnv: EdgeAuthEnv = {
      ...testEnv,
      BETTER_AUTH_URL: "http://localhost:8787",
      EDGE_AUTH_DEV_MODE: "true",
      REQUIRE_EMAIL_VERIFICATION: "false",
      ORGANIZATIONS_ENABLED: "true",
      AUTO_MIGRATE: "true",
    };

    const signup = await worker.fetch(
      new Request("http://localhost:8787/api/auth/sign-up/email", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
        body: JSON.stringify({
          name: "Org Founder",
          email: "founder@orgtest.example",
          password: "FounderPassword123!",
        }),
      }),
      orgEnv,
      createExecutionContext(),
    );
    expect(signup.status).toBe(200);
    const cookie = signup.headers.get("set-cookie")?.split(";")[0] ?? "";
    expect(cookie).toContain("better-auth.session_token=");

    // Create organization
    const createOrg = await worker.fetch(
      new Request("http://localhost:8787/api/auth/organization/create", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:8787",
          Cookie: cookie,
        },
        body: JSON.stringify({ name: "Acme Corp", slug: "acme-corp" }),
      }),
      orgEnv,
      createExecutionContext(),
    );
    expect(createOrg.status).toBe(200);
    const orgData = (await createOrg.json()) as { id: string; slug: string };
    expect(orgData.slug).toBe("acme-corp");

    // Invite member and confirm org-invite email arrives in Dev Inbox
    const inviteRes = await worker.fetch(
      new Request("http://localhost:8787/api/auth/organization/invite-member", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:8787",
          Cookie: cookie,
        },
        body: JSON.stringify({
          organizationId: orgData.id,
          email: "teammate@orgtest.example",
          role: "member",
        }),
      }),
      orgEnv,
      createExecutionContext(),
    );
    expect(inviteRes.status).toBe(200);

    const inboxRes = await worker.fetch(
      new Request("http://localhost:8787/__dev/emails/latest?to=teammate@orgtest.example"),
      orgEnv,
      createExecutionContext(),
    );
    expect(inboxRes.status).toBe(200);
    const inboxData = (await inboxRes.json()) as { email: { kind: string; subject: string } };
    expect(inboxData.email.kind).toBe("org-invite");
    expect(inboxData.email.subject).toContain("Acme Corp");
  });

  it("serves magic links on Better Auth's real /sign-in/magic-link path and Turnstile-protects it", async () => {
    const sendRes = await SELF.fetch("http://localhost:8787/api/auth/sign-in/magic-link", {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
      body: JSON.stringify({ email: "magic@example.com", callbackURL: "http://localhost:8787" }),
    });
    expect(sendRes.status).toBe(200);

    const inbox = await SELF.fetch("http://localhost:8787/__dev/emails/latest?to=magic@example.com");
    expect(inbox.status).toBe(200);
    const inboxBody = (await inbox.json()) as { email: { kind: string; url: string | null } };
    expect(inboxBody.email.kind).toBe("magic-link");
    expect(inboxBody.email.url).toContain("/api/auth/magic-link/verify");

    const turnstileEnv = {
      ...testEnv,
      EDGE_AUTH_DEV_MODE: "false",
      BETTER_AUTH_URL: "https://auth.example.com",
      TURNSTILE_SITE_KEY: "0x4AAAAAAA_sitekey",
      TURNSTILE_SECRET: "0x4AAAAAAA_secret",
      TURNSTILE_HOSTNAMES: "auth.example.com",
    };
    const botRes = await worker.fetch(
      new Request("https://auth.example.com/api/auth/sign-in/magic-link/", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "https://auth.example.com" },
        body: JSON.stringify({ email: "victim@example.com" }),
      }),
      turnstileEnv,
      createExecutionContext(),
    );
    expect(botRes.status).toBe(403);
    expect(await botRes.json()).toEqual({ error: "EDGE_AUTH_TURNSTILE_FAILED" });
  });

  it("keeps anonymous sign-in opt-in and reserves the guest email domain for real guests only", async () => {
    // Default: endpoint is not mounted (no unauthenticated D1 user-row writes)
    const disabled = await SELF.fetch("http://localhost:8787/api/auth/sign-in/anonymous", {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
      body: "{}",
    });
    expect(disabled.status).toBe(404);

    const guestEnv = {
      ...testEnv,
      ANONYMOUS_LOGIN: "true",
      ALLOWED_EMAIL_DOMAINS: "example.com",
    };

    // Opt-in guests work even with an email-domain allowlist...
    const guestRes = await worker.fetch(
      new Request("http://localhost:8787/api/auth/sign-in/anonymous", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
        body: "{}",
      }),
      guestEnv,
      createExecutionContext(),
    );
    expect(guestRes.status).toBe(200);
    const guestBody = (await guestRes.json()) as { user: { email: string } };
    expect(guestBody.user.email.endsWith("@anonymous.invalid")).toBe(true);

    // ...but a real sign-up can never borrow the guest domain to bypass the allowlist
    for (const env of [guestEnv, testEnv]) {
      const sneaky = await worker.fetch(
        new Request("http://localhost:8787/api/auth/sign-up/email", {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
          body: JSON.stringify({
            name: "Sneaky",
            email: "sneaky@anonymous.invalid",
            password: "SneakyPassword123!",
          }),
        }),
        env,
        createExecutionContext(),
      );
      expect(sneaky.status).not.toBe(200);
    }
    const sneakyRow = await testEnv.DB.prepare(`SELECT "id" FROM "user" WHERE "email" = ?`)
      .bind("sneaky@anonymous.invalid")
      .first();
    expect(sneakyRow).toBeNull();
  });

  it("doctor accepts BETTER_AUTH_SECRETS-only configs and custom IdPs are authoritative only for their domains", async () => {
    const report = await runDoctor(
      {
        ...testEnv,
        BETTER_AUTH_SECRET: "",
        BETTER_AUTH_SECRETS: "1:rotated-only-secret-with-at-least-32-characters",
      },
      new Request("http://localhost:8787/api/edge-auth/doctor"),
    );
    expect(report.checks.find((c) => c.check === "better_auth_secret")?.status).toBe("pass");

    const scoped = createCustomProviderProfileMapper({ domains: ["acme.com"] });
    expect(scoped({ email: "alice@acme.com", emailVerified: true })).toEqual({});
    expect(scoped({ email: "founder@example.com", emailVerified: true })).toEqual({
      emailVerified: false,
    });
    expect(scoped({ email: "alice@acme.com.evil.io", emailVerified: true })).toEqual({
      emailVerified: false,
    });

    const unscoped = createCustomProviderProfileMapper({});
    expect(unscoped({ email: "founder@example.com", emailVerified: true })).toEqual({
      emailVerified: false,
    });

    const optedIn = createCustomProviderProfileMapper({ trustEmailVerified: true });
    expect(optedIn({ email: "anyone@anywhere.io", emailVerified: true })).toEqual({});
  });
});
