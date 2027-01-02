import { describe, expect, it, vi } from "vitest";
import {
  authenticateRequest,
  createAstroAuthMiddleware,
  createDurableObjectAuth,
  createSvelteKitAuthHandle,
  createTanStackAuthHandler,
  getNextServerAuth,
  requireReactRouterAuth,
  type EdgeAuthRpc,
} from "../src/index.js";

function createMockRpc(overrides: Partial<EdgeAuthRpc> = {}): EdgeAuthRpc {
  return {
    verifySession: vi.fn(async () => ({
      user: {
        id: "user-1",
        email: "alice@example.com",
        name: "Alice",
        image: null,
        emailVerified: true,
        role: "user",
        banned: false,
        createdAt: "2027-01-01T00:00:00Z",
        updatedAt: "2027-01-01T00:00:00Z",
      },
      session: {
        id: "sess-1",
        userId: "user-1",
        expiresAt: "2027-01-02T00:00:00Z",
        ipAddress: "203.0.113.1",
        userAgent: "Test",
        activeOrganizationId: "org-1",
      },
      actorType: "human",
      setCookieHeaders: ["better-auth.session_token=refreshed; Path=/; HttpOnly"],
    })),
    verifyApiKey: vi.fn(async () => null),
    verifyOAuthToken: vi.fn(async () => null),
    verifyOrgMembership: vi.fn(async (userId, organizationId, requiredRoles) => {
      if (organizationId !== "org-1") return null;
      if (requiredRoles && !requiredRoles.includes("admin")) return null;
      return {
        organizationId,
        userId,
        role: "admin",
        organizationName: "Acme",
        organizationSlug: "acme",
      };
    }),
    mintWsTicket: vi.fn(async () => ({
      ticket: "ticket.sig",
      expiresAt: "2027-01-01T00:00:30Z",
    })),
    verifyWsTicket: vi.fn(async (ticket) =>
      ticket === "ticket.sig"
        ? { userId: "user-1", role: "user", actorType: "human" as const }
        : null,
    ),
    getUser: vi.fn(async () => null),
    revokeUserSessions: vi.fn(async () => ({ revokedCount: 1 })),
    doctor: vi.fn(async () => ({
      ok: true,
      checkedAt: "2027-01-01T00:00:00Z",
      transport: {
        email: "noop",
        passwordHasher: "pbkdf2",
        rateLimitBinding: true,
        turnstile: false,
      },
      enabledProviders: [],
      checks: [],
    })),
    ...overrides,
  };
}

describe("@edge-auth/client Org RBAC, OAuth tokens, and framework adapters", () => {
  it("enforces requireOrg and requiredOrgRole via verifyOrgMembership RPC", async () => {
    const rpc = createMockRpc();
    const req = new Request("https://app.example.com/api/projects", {
      headers: { cookie: "better-auth.session_token=abc" },
    });

    const ok = await authenticateRequest(rpc, req, { requiredOrgRole: ["owner", "admin"] });
    expect(ok.identity?.activeOrganizationId).toBe("org-1");
    expect(ok.identity?.organizationRole).toBe("admin");

    const forbidden = await authenticateRequest(rpc, req, { requiredOrgRole: "owner" });
    expect(forbidden.identity).toBeNull();
    expect(forbidden.status).toBe(403);
    expect(forbidden.errorCode).toBe("EDGE_AUTH_ORG_FORBIDDEN");
  });

  it("authenticates OAuth 2.1 / MCP Bearer tokens (ea_at_...) via verifyOAuthToken RPC", async () => {
    const rpc = createMockRpc({
      verifyOAuthToken: vi.fn(async (token, opts) => {
        if (token !== "ea_at_valid" || !opts?.requiredScopes?.includes("mcp:tools")) return null;
        return {
          tokenId: "tok-1",
          clientId: "ea_cid_mcp",
          userId: "user-1",
          scopes: ["mcp:tools"],
          resource: "https://mcp.example.com",
          actorType: "agent" as const,
          expiresAt: "2027-01-02T00:00:00Z",
        };
      }),
    });

    const req = new Request("https://mcp.example.com/mcp", {
      headers: { authorization: "Bearer ea_at_valid" },
    });
    const res = await authenticateRequest(rpc, req, {
      allowHumanSessions: false,
      requiredScopes: ["mcp:tools"],
      expectedResource: "https://mcp.example.com",
    });
    expect(res.identity?.actorType).toBe("agent");
    expect(res.identity?.oauthClientId).toBe("ea_cid_mcp");
    expect(res.identity?.scopes).toEqual(["mcp:tools"]);
  });

  it("supports Astro, SvelteKit, React Router, TanStack Start, Next.js, and Durable Object adapters", async () => {
    const rpc = createMockRpc();

    // Astro
    const astroMw = createAstroAuthMiddleware({ protectPrefixes: ["/api"] });
    const astroCtx = {
      request: new Request("https://app.example.com/api/me"),
      locals: { runtime: { env: { AUTH: rpc } }, auth: null as unknown },
    };
    const astroRes = await astroMw(
      astroCtx as Parameters<typeof astroMw>[0],
      async () => new Response(JSON.stringify({ ok: true })),
    );
    expect(astroRes.status).toBe(200);
    expect(astroRes.headers.get("set-cookie")).toContain("refreshed");

    // SvelteKit
    const skHandle = createSvelteKitAuthHandle({ protectPrefixes: ["/api"] });
    const skEvent = {
      request: new Request("https://app.example.com/api/me"),
      locals: {},
      platform: { env: { AUTH: rpc } },
    };
    const skRes = await skHandle({
      event: skEvent,
      resolve: async () => new Response("ok"),
    });
    expect(skRes.status).toBe(200);
    expect((skEvent.locals as { auth?: { userId: string } }).auth?.userId).toBe("user-1");

    // React Router v7 redirect on unauthenticated
    const unauthRpc = createMockRpc({ verifySession: vi.fn(async () => null) });
    await expect(
      requireReactRouterAuth(
        {
          request: new Request("https://app.example.com/dashboard"),
          context: { cloudflare: { env: { AUTH: unauthRpc } } },
        },
        { redirectTo: "https://auth.example.com/auth/sign-in" },
      ),
    ).rejects.toSatisfy((res: Response) => {
      return (
        res instanceof Response &&
        res.status === 302 &&
        (res.headers.get("location") ?? "").includes(
          "redirect=https%3A%2F%2Fapp.example.com%2Fdashboard",
        )
      );
    });

    // TanStack Start
    const tsHandler = createTanStackAuthHandler(
      (_req, _env, identity) => new Response(identity?.userId ?? "none"),
    );
    const tsRes = await tsHandler(new Request("https://app.example.com/api/x"), { AUTH: rpc });
    expect(await tsRes.text()).toBe("user-1");

    // Next.js / OpenNext
    const nextAuth = await getNextServerAuth(new Request("https://app.example.com/"), {
      AUTH: rpc,
    });
    expect(nextAuth.identity?.userId).toBe("user-1");

    // Durable Objects WS ticket helper
    const doAuth = createDurableObjectAuth(rpc);
    const prepared = await doAuth.prepareUpgrade(
      new Request("https://app.example.com/ws/room-1", {
        headers: { cookie: "better-auth.session_token=abc" },
      }),
      "room-1",
    );
    expect(prepared).not.toBeNull();
    const verified = await doAuth.verifyUpgrade(prepared!.request, "room-1");
    expect(verified?.userId).toBe("user-1");
  });
});
