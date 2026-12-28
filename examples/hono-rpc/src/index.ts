import { Hono } from "hono";
import {
  edgeAuthMiddleware,
  proxyAuth,
  type EdgeAuthHttpBinding,
  type EdgeAuthRpc,
  type VerifiedIdentity,
} from "@edge-auth/client";

interface Env {
  AUTH: EdgeAuthRpc;
  AUTH_HTTP: EdgeAuthHttpBinding;
}

const app = new Hono<{ Bindings: Env; Variables: { auth: VerifiedIdentity | null } }>();

// 1st-party `/api/auth/*` proxy: keeps cookies first-party even on *.workers.dev (reads env.AUTH_HTTP)
app.all("/api/auth/*", proxyAuth());

// Protect all `/api/*` routes via zero-hop Service Binding RPC (reads env.AUTH)
app.use("/api/*", edgeAuthMiddleware());

app.get("/api/me", (c) => {
  const auth = c.get("auth");
  return c.json({
    userId: auth?.userId,
    role: auth?.role,
    actorType: auth?.actorType,
    scopes: auth?.scopes ?? [],
    email: auth?.user?.email ?? null,
  });
});

// Example: Agent-scoped endpoint requiring `docs:read`
app.get(
  "/api/agent/docs",
  edgeAuthMiddleware({ requiredScopes: ["docs:read"] }),
  (c) => {
    return c.json({ ok: true, actor: c.get("auth") });
  },
);

export default app;
