import { applyD1Migrations, createExecutionContext, env } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import type { EdgeAuthEnv } from "../src/env.js";
import worker, { EdgeAuthService } from "../src/index.js";

const baseEnv = env as EdgeAuthEnv & {
  TEST_MIGRATIONS: Parameters<typeof applyD1Migrations>[1];
};

function makePlatformEnv(overrides: Partial<EdgeAuthEnv> = {}): EdgeAuthEnv {
  return {
    ...baseEnv,
    ORGANIZATIONS_ENABLED: "true",
    DEVICE_AUTH_ENABLED: "true",
    OAUTH_PROVIDER_ENABLED: "true",
    OAUTH_DYNAMIC_CLIENT_REGISTRATION: "true",
    WAITLIST_ENABLED: "true",
    ADMIN_IMPERSONATION: "true",
    ...overrides,
  };
}

async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  let bin = "";
  for (const b of new Uint8Array(digest)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function callWorker(req: Request, customEnv: EdgeAuthEnv): Promise<Response> {
  const ctx = createExecutionContext();
  return worker.fetch(req, customEnv, ctx);
}

beforeAll(async () => {
  await applyD1Migrations(baseEnv.DB, baseEnv.TEST_MIGRATIONS);
});

describe("edge-auth platform features & security invariants", () => {
  it("validates hosted ?redirect= URLs strictly and blocks open redirects", async () => {
    const customEnv = makePlatformEnv();

    const allowed = await callWorker(
      new Request("http://localhost:8787/api/edge-auth/redirect/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://preview-1.pages.dev/dashboard" }),
      }),
      customEnv,
    );
    expect(allowed.status).toBe(200);
    expect(await allowed.json()).toEqual({
      allowed: true,
      url: "https://preview-1.pages.dev/dashboard",
    });

    for (const evil of [
      "https://evil.attacker.com/phish",
      "//evil.attacker.com/phish",
      "/\\evil.attacker.com",
      "javascript:alert(1)",
      "https://user:pass@localhost:8787/ok",
    ]) {
      const blocked = await callWorker(
        new Request("http://localhost:8787/api/edge-auth/redirect/check", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: evil }),
        }),
        customEnv,
      );
      expect(await blocked.json()).toEqual({ allowed: false, url: null });
    }
  });

  it("runs complete OAuth 2.1 / MCP flow with DCR, mandatory PKCE S256, token rotation, RPC verify, and revocation", async () => {
    // 1. Disabled by default
    const disabledMeta = await callWorker(
      new Request("http://localhost:8787/.well-known/oauth-authorization-server"),
      baseEnv,
    );
    expect(disabledMeta.status).toBe(404);

    const customEnv = makePlatformEnv();

    // 2. RFC 8414 & RFC 9728 discovery metadata
    const metaRes = await callWorker(
      new Request("http://localhost:8787/.well-known/oauth-authorization-server"),
      customEnv,
    );
    expect(metaRes.status).toBe(200);
    const meta = (await metaRes.json()) as {
      code_challenge_methods_supported: string[];
      registration_endpoint: string;
    };
    expect(meta.code_challenge_methods_supported).toEqual(["S256"]);
    expect(meta.registration_endpoint).toContain("/api/oauth/register");

    const prmRes = await callWorker(
      new Request("http://localhost:8787/.well-known/oauth-protected-resource"),
      customEnv,
    );
    expect(prmRes.status).toBe(200);

    // 3. RFC 7591 Dynamic Client Registration
    const regRes = await callWorker(
      new Request("http://localhost:8787/api/oauth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: "Claude MCP Test",
          redirect_uris: ["http://127.0.0.1:4321/callback"],
          scope: "openid profile email mcp:tools",
        }),
      }),
      customEnv,
    );
    expect(regRes.status).toBe(201);
    const client = (await regRes.json()) as { client_id: string };
    expect(client.client_id).toMatch(/^ea_cid_/);

    // 4. Sign up a user to authorize the MCP client
    const email = `mcp-${Date.now()}@example.com`;
    const signUp = await callWorker(
      new Request("http://localhost:8787/api/auth/sign-up/email", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
        body: JSON.stringify({ name: "MCP User", email, password: "McpPassword123!" }),
      }),
      customEnv,
    );
    expect(signUp.status).toBe(200);
    const userCookie = signUp.headers.get("set-cookie")!.split(";")[0]!;

    // 5. Consent approves & mints single-use PKCE S256 code
    const codeVerifier = "verifier-with-plenty-of-entropy-1234567890abcdef";
    const codeChallenge = await sha256Base64Url(codeVerifier);
    const consentRes = await callWorker(
      new Request("http://localhost:8787/api/oauth/consent", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: userCookie,
          Origin: "http://localhost:8787",
        },
        body: JSON.stringify({
          approve: true,
          clientId: client.client_id,
          redirectUri: "http://127.0.0.1:4321/callback",
          scope: "openid email mcp:tools",
          state: "xyz123",
          codeChallenge,
          codeChallengeMethod: "S256",
          resource: "https://mcp.example.com",
        }),
      }),
      customEnv,
    );
    expect(consentRes.status).toBe(200);
    const { redirectTo } = (await consentRes.json()) as { redirectTo: string };
    const code = new URL(redirectTo).searchParams.get("code")!;
    expect(code).toMatch(/^ea_code_/);

    // 6. Wrong PKCE verifier fails & burns single-use code; mint a fresh code for valid exchange
    const badExchange = await callWorker(
      new Request("http://localhost:8787/api/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: client.client_id,
          redirect_uri: "http://127.0.0.1:4321/callback",
          code,
          code_verifier: "wrong-verifier-value",
        }).toString(),
      }),
      customEnv,
    );
    expect(badExchange.status).toBe(400);

    // Mint fresh code and exchange with valid PKCE verifier
    const consentRes2 = await callWorker(
      new Request("http://localhost:8787/api/oauth/consent", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: userCookie,
          Origin: "http://localhost:8787",
        },
        body: JSON.stringify({
          approve: true,
          clientId: client.client_id,
          redirectUri: "http://127.0.0.1:4321/callback",
          scope: "openid email mcp:tools",
          codeChallenge,
          codeChallengeMethod: "S256",
          resource: "https://mcp.example.com",
        }),
      }),
      customEnv,
    );
    const code2 = new URL(
      ((await consentRes2.json()) as { redirectTo: string }).redirectTo,
    ).searchParams.get("code")!;

    const tokenRes = await callWorker(
      new Request("http://localhost:8787/api/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: client.client_id,
          redirect_uri: "http://127.0.0.1:4321/callback",
          code: code2,
          code_verifier: codeVerifier,
        }).toString(),
      }),
      customEnv,
    );
    expect(tokenRes.status).toBe(200);
    const tokens = (await tokenRes.json()) as { access_token: string; refresh_token: string };
    expect(tokens.access_token).toMatch(/^ea_at_/);
    expect(tokens.refresh_token).toMatch(/^ea_rt_/);

    // 7. UserInfo & RPC verifyOAuthToken succeed
    const uiRes = await callWorker(
      new Request("http://localhost:8787/api/oauth/userinfo", {
        headers: { Authorization: `Bearer ${tokens.access_token}` },
      }),
      customEnv,
    );
    expect(uiRes.status).toBe(200);
    expect(((await uiRes.json()) as { email: string }).email).toBe(email);

    const ctx = createExecutionContext();
    const rpc = new EdgeAuthService(ctx, customEnv);
    const verified = await rpc.verifyOAuthToken(tokens.access_token, {
      requiredScopes: ["mcp:tools"],
      expectedResource: "https://mcp.example.com",
    });
    expect(verified?.clientId).toBe(client.client_id);

    // 8. Refresh token rotates and invalidates old refresh token
    const refreshRes = await callWorker(
      new Request("http://localhost:8787/api/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: client.client_id,
          refresh_token: tokens.refresh_token,
        }).toString(),
      }),
      customEnv,
    );
    expect(refreshRes.status).toBe(200);
    const rotated = (await refreshRes.json()) as { access_token: string };

    const replayRefresh = await callWorker(
      new Request("http://localhost:8787/api/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: client.client_id,
          refresh_token: tokens.refresh_token,
        }).toString(),
      }),
      customEnv,
    );
    expect(replayRefresh.status).toBe(400);

    // 9. Revocation invalidates rotated access token immediately
    const revokeRes = await callWorker(
      new Request("http://localhost:8787/api/oauth/revoke", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: rotated.access_token }),
      }),
      customEnv,
    );
    expect(revokeRes.status).toBe(200);
    expect(await rpc.verifyOAuthToken(rotated.access_token)).toBeNull();
  });

  it("supports RFC 8628 Device Authorization flow when DEVICE_AUTH_ENABLED=true", async () => {
    const customEnv = makePlatformEnv();
    const email = `cli-${Date.now()}@example.com`;
    const signUp = await callWorker(
      new Request("http://localhost:8787/api/auth/sign-up/email", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
        body: JSON.stringify({ name: "CLI User", email, password: "CliPassword123!" }),
      }),
      customEnv,
    );
    const cookie = signUp.headers.get("set-cookie")!.split(";")[0]!;

    const codeRes = await callWorker(
      new Request("http://localhost:8787/api/auth/device/code", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client_id: "edge-cli", scope: "openid" }),
      }),
      customEnv,
    );
    expect(codeRes.status).toBe(200);
    const codeData = (await codeRes.json()) as {
      device_code: string;
      user_code: string;
      verification_uri: string;
    };
    expect(codeData.verification_uri).toContain("/auth/device");

    // Verify/claim user_code as authenticated user (Better Auth 1.7 requires claim before approve)
    const verifyRes = await callWorker(
      new Request(
        `http://localhost:8787/api/auth/device?user_code=${encodeURIComponent(codeData.user_code)}`,
        {
          method: "GET",
          headers: { Cookie: cookie },
        },
      ),
      customEnv,
    );
    expect(verifyRes.status).toBe(200);
    const verifiedInfo = (await verifyRes.json()) as { client_id?: string; status?: string };
    expect(verifiedInfo.client_id).toBe("edge-cli");
    expect(verifiedInfo.status).toBe("pending");

    const approveRes = await callWorker(
      new Request("http://localhost:8787/api/auth/device/approve", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          Origin: "http://localhost:8787",
        },
        body: JSON.stringify({ userCode: codeData.user_code }),
      }),
      customEnv,
    );
    expect(approveRes.status).toBe(200);

    const tokenRes = await callWorker(
      new Request("http://localhost:8787/api/auth/device/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          grant_type: "urn:ietf:params:oauth:grant-type:device_code",
          device_code: codeData.device_code,
          client_id: "edge-cli",
        }),
      }),
      customEnv,
    );
    expect(tokenRes.status).toBe(200);
    const tokenBody = (await tokenRes.json()) as { access_token?: string };
    expect(typeof tokenBody.access_token).toBe("string");
  });

  it("enforces Waitlist invite-only signup, Admin user recovery & impersonation gates, CSV formula escaping, and Org-scoped IP-locked API keys", async () => {
    const customEnv = makePlatformEnv({
      ALLOW_SIGNUP: "false",
      ADMIN_EMAILS: "boss@example.com",
    });

    // 1. Admin email can still bootstrap when ALLOW_SIGNUP=false
    const adminSignUp = await callWorker(
      new Request("http://localhost:8787/api/auth/sign-up/email", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
        body: JSON.stringify({
          name: "Boss Admin",
          email: "boss@example.com",
          password: "BossPassword123!",
        }),
      }),
      customEnv,
    );
    expect(adminSignUp.status).toBe(200);
    const adminCookie = adminSignUp.headers.get("set-cookie")!.split(";")[0]!;
    await customEnv.DB.prepare(
      `UPDATE "user" SET "emailVerified" = 1, "role" = 'admin' WHERE "email" = 'boss@example.com'`,
    ).run();

    // 2. Uninvited user blocked when ALLOW_SIGNUP=false
    const waitEmail = `wait-${Date.now()}@example.com`;
    const blockedSignUp = await callWorker(
      new Request("http://localhost:8787/api/auth/sign-up/email", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "http://localhost:8787" },
        body: JSON.stringify({
          name: "Early User",
          email: waitEmail,
          password: "WaitPassword123!",
        }),
      }),
      customEnv,
    );
    expect(blockedSignUp.ok).toBe(false);

    // 3. Join waitlist & Admin approves to issue single-use invite code
    const joinRes = await callWorker(
      new Request("http://localhost:8787/api/edge-auth/waitlist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: waitEmail, name: "Early User", note: "Building on Workers" }),
      }),
      customEnv,
    );
    expect(joinRes.status).toBe(201);

    const listWl = await callWorker(
      new Request("http://localhost:8787/api/edge-auth/admin/waitlist?status=pending", {
        headers: { Cookie: adminCookie },
      }),
      customEnv,
    );
    const wlEntries = ((await listWl.json()) as { entries: Array<{ id: string; email: string }> })
      .entries;
    const entry = wlEntries.find((e) => e.email === waitEmail)!;
    expect(entry).toBeTruthy();

    const approveWl = await callWorker(
      new Request(`http://localhost:8787/api/edge-auth/admin/waitlist/${entry.id}/approve`, {
        method: "POST",
        headers: { Cookie: adminCookie, Origin: "http://localhost:8787" },
      }),
      customEnv,
    );
    expect(approveWl.status).toBe(200);
    const { inviteCode } = (await approveWl.json()) as { inviteCode: string };
    expect(inviteCode).toMatch(/^EA-[A-Z0-9]{4}-[A-Z0-9]{4}$/);

    // 4. Approved user signs up with invite code
    const invitedSignUp = await callWorker(
      new Request("http://localhost:8787/api/auth/sign-up/email", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:8787",
          "X-Edge-Auth-Invite-Code": inviteCode,
        },
        body: JSON.stringify({
          name: "Early User",
          email: waitEmail,
          password: "WaitPassword123!",
        }),
      }),
      customEnv,
    );
    expect(invitedSignUp.status).toBe(200);
    const invitedUserCookie = invitedSignUp.headers.get("set-cookie")!.split(";")[0]!;
    const invitedUserId = ((await invitedSignUp.json()) as { user: { id: string } }).user.id;

    // 5. Account passkeys endpoint returns valid Base64URL userId + rpId
    const pkRes = await callWorker(
      new Request("http://localhost:8787/api/edge-auth/account/passkeys", {
        headers: { Cookie: invitedUserCookie },
      }),
      customEnv,
    );
    expect(pkRes.status).toBe(200);
    const pkBody = (await pkRes.json()) as { rpId: string; userId: string; passkeys: unknown[] };
    expect(pkBody.rpId).toBe("localhost");
    expect(pkBody.userId).toMatch(/^[A-Za-z0-9_-]+$/);

    // 6. Admin User Detail Drawer, manual verify email, and impersonation gate
    const detailRes = await callWorker(
      new Request(`http://localhost:8787/api/edge-auth/admin/users/${invitedUserId}`, {
        headers: { Cookie: adminCookie },
      }),
      customEnv,
    );
    expect(detailRes.status).toBe(200);

    const verifyRes = await callWorker(
      new Request(`http://localhost:8787/api/edge-auth/admin/users/${invitedUserId}/verify-email`, {
        method: "POST",
        headers: { Cookie: adminCookie, Origin: "http://localhost:8787" },
      }),
      customEnv,
    );
    expect(verifyRes.status).toBe(200);

    // Impersonation blocked when ADMIN_IMPERSONATION is false
    const impBlocked = await callWorker(
      new Request("http://localhost:8787/api/auth/admin/impersonate-user", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: adminCookie,
          Origin: "http://localhost:8787",
        },
        body: JSON.stringify({ userId: invitedUserId }),
      }),
      makePlatformEnv({ ADMIN_IMPERSONATION: "false" }),
    );
    expect(impBlocked.status).toBe(403);

    // Impersonation succeeds when ADMIN_IMPERSONATION=true
    const impOk = await callWorker(
      new Request(`http://localhost:8787/api/edge-auth/admin/users/${invitedUserId}/impersonate`, {
        method: "POST",
        headers: { Cookie: adminCookie, Origin: "http://localhost:8787" },
      }),
      customEnv,
    );
    expect(impOk.status).toBe(200);

    // 7. Audit log CSV export neutralizes formula injection
    await customEnv.DB.prepare(
      `INSERT INTO "audit_log" ("id", "event", "actorType", "metadata", "createdAt")
       VALUES (?, '=cmd|test', 'human', '+1+1', ?)`,
    )
      .bind(crypto.randomUUID(), new Date().toISOString())
      .run();
    const csvRes = await callWorker(
      new Request("http://localhost:8787/api/edge-auth/admin/audit-logs/export?format=csv", {
        headers: { Cookie: adminCookie },
      }),
      customEnv,
    );
    expect(csvRes.status).toBe(200);
    const csvText = await csvRes.text();
    expect(csvText).toContain('"\'=cmd|test"');
    expect(csvText).toContain('"\'+1+1"');

    // 8. Org-scoped + IP-allowlisted API key & verifyOrgMembership RPC
    const orgRes = await callWorker(
      new Request("http://localhost:8787/api/auth/organization/create", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: invitedUserCookie,
          Origin: "http://localhost:8787",
        },
        body: JSON.stringify({ name: "Test Org", slug: `test-org-${Date.now()}` }),
      }),
      customEnv,
    );
    expect(orgRes.status).toBe(200);
    const orgId = ((await orgRes.json()) as { id: string }).id;

    const keyRes = await callWorker(
      new Request("http://localhost:8787/api/edge-auth/api-keys", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: invitedUserCookie,
          Origin: "http://localhost:8787",
        },
        body: JSON.stringify({
          name: "Org IP Key",
          scopes: ["docs:read"],
          organizationId: orgId,
          allowedIps: ["203.0.113.55"],
        }),
      }),
      customEnv,
    );
    expect(keyRes.status).toBe(201);
    const { key: apiKey } = (await keyRes.json()) as { key: string };

    const rpcCtx = createExecutionContext();
    const rpc = new EdgeAuthService(rpcCtx, customEnv);
    expect(await rpc.verifyApiKey(apiKey, { clientIp: "198.51.100.9" })).toBeNull();
    const validKey = await rpc.verifyApiKey(apiKey, {
      clientIp: "203.0.113.55",
      requiredScopes: ["docs:read"],
    });
    expect(validKey?.organizationId).toBe(orgId);

    const membership = await rpc.verifyOrgMembership(invitedUserId, orgId, ["owner"]);
    expect(membership?.organizationId).toBe(orgId);
    expect(await rpc.verifyOrgMembership(invitedUserId, orgId, ["member"])).toBeNull();

    // 9. Admin cannot self-delete, can delete another user
    const bossRow = await customEnv.DB.prepare(
      `SELECT "id" FROM "user" WHERE "email" = 'boss@example.com'`,
    ).first<{ id: string }>();
    const selfDel = await callWorker(
      new Request(`http://localhost:8787/api/edge-auth/admin/users/${bossRow!.id}`, {
        method: "DELETE",
        headers: { Cookie: adminCookie, Origin: "http://localhost:8787" },
      }),
      customEnv,
    );
    expect(selfDel.status).toBe(400);

    const delOther = await callWorker(
      new Request(`http://localhost:8787/api/edge-auth/admin/users/${invitedUserId}`, {
        method: "DELETE",
        headers: { Cookie: adminCookie, Origin: "http://localhost:8787" },
      }),
      customEnv,
    );
    expect(delOther.status).toBe(200);
  });
});
