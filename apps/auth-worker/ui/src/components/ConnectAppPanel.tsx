import { Check, Copy } from "lucide-react";
import { useState } from "react";

type StackTab = "worker-rpc" | "vite-spa" | "external-jwks" | "agent-llms";

export function ConnectAppPanel() {
  const [tab, setTab] = useState<StackTab>("worker-rpc");
  const [copied, setCopied] = useState(false);
  const origin = window.location.origin;

  const snippets: Record<StackTab, { title: string; subtitle: string; code: string }> = {
    "worker-rpc": {
      title: "Cloudflare Worker (Service Binding RPC + 1st-Party Proxy)",
      subtitle:
        "Zero network hops between Workers and 1st-party cookies—even on *.workers.dev domains.",
      code: `// 1. wrangler.jsonc (consumer Worker)
{
  "services": [
    { "binding": "AUTH", "service": "edge-auth", "entrypoint": "EdgeAuthService" },
    { "binding": "AUTH_HTTP", "service": "edge-auth" }
  ]
}

// 2. src/index.ts
import { Hono } from "hono";
import { edgeAuthMiddleware, proxyAuth } from "@edge-auth/client";

const app = new Hono<{ Bindings: { AUTH: any; AUTH_HTTP: any } }>();

app.all("/api/auth/*", proxyAuth());
app.use("/api/*", edgeAuthMiddleware());
app.get("/api/me", (c) => c.json({ identity: c.get("auth") }));

export default app;`,
    },
    "vite-spa": {
      title: "Static SPA / Frontend (Better Auth Client)",
      subtitle:
        "Point directly at your Auth Worker (or same-origin if using proxyAuth on your app Worker).",
      code: `import { createAuthClient } from "better-auth/client";

export const authClient = createAuthClient({
  baseURL: "${origin}",
});

// Sign in
await authClient.signIn.email({ email, password });

// Current session
const { data } = await authClient.getSession();`,
    },
    "external-jwks": {
      title: "External Backend (Node / Python / Go — Local JWKS)",
      subtitle:
        "Verify EdDSA (Ed25519) JWTs locally in <1ms with zero network call per request.",
      code: `import { createJwksVerifier } from "@edge-auth/client/jwks";

const verifier = createJwksVerifier({
  jwksUrl: "${origin}/.well-known/jwks.json",
  issuer: "${origin}",
});

const payload = await verifier.verify(bearerToken);
if (!payload) throw new Error("Unauthorized");`,
    },
    "agent-llms": {
      title: "Coding Agent Prompt (Zero-Friction Integration)",
      subtitle:
        "Paste this single instruction into Antigravity, Claude Code, Cursor, or Codex.",
      code: `Read ${origin}/llms.txt and integrate edge-auth into my Cloudflare Worker using @edge-auth/client with Service Binding RPC and proxyAuth() for /api/auth/*.`,
    },
  };

  const active = snippets[tab];

  const handleCopy = async () => {
    await navigator.clipboard.writeText(active.code);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2">
        {(
          [
            ["worker-rpc", "Cloudflare Worker RPC"],
            ["vite-spa", "Frontend / SPA"],
            ["external-jwks", "External API (JWKS)"],
            ["agent-llms", "AI Coding Agent"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className="rounded-lg border px-3 py-1.5 text-sm font-medium transition cursor-pointer"
            style={{
              background: tab === id ? "var(--brand-accent)" : "var(--bg-muted)",
              color: tab === id ? "#0f172a" : "var(--text-primary)",
              borderColor: tab === id ? "var(--brand-accent)" : "var(--border-subtle)",
            }}
          >
            {label}
          </button>
        ))}
      </div>

      <div
        className="rounded-xl border p-4"
        style={{ background: "var(--bg-card)", borderColor: "var(--border-subtle)" }}
      >
        <div className="mb-3 flex items-start justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold">{active.title}</h3>
            <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
              {active.subtitle}
            </p>
          </div>
          <button
            type="button"
            onClick={() => void handleCopy()}
            className="inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium cursor-pointer"
            style={{ background: "var(--bg-muted)", borderColor: "var(--border-subtle)" }}
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
        <pre className="overflow-x-auto rounded-lg bg-zinc-950 p-4 text-xs leading-relaxed text-zinc-100">
          <code>{active.code}</code>
        </pre>
      </div>
    </div>
  );
}
