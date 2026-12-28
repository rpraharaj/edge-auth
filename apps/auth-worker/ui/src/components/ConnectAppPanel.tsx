import { Check, Copy, Terminal } from "lucide-react";
import { useState } from "react";

type StackTab = "worker-rpc" | "vite-spa" | "external-jwks" | "agent-llms";

interface ConnectAppPanelProps {
  onToast?: (kind: "success" | "error" | "info", text: string) => void;
}

export function ConnectAppPanel({ onToast }: ConnectAppPanelProps) {
  const [tab, setTab] = useState<StackTab>("worker-rpc");
  const [copied, setCopied] = useState(false);
  const origin = window.location.origin;

  const snippets: Record<
    StackTab,
    { title: string; subtitle: string; lang: string; code: string }
  > = {
    "worker-rpc": {
      title: "Cloudflare Worker (Service Binding RPC + 1st-Party Proxy)",
      subtitle:
        "Zero network hops between Workers and 1st-party cookies—even on *.workers.dev domains.",
      lang: "wrangler.jsonc + src/index.ts",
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
      lang: "src/auth-client.ts",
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
      lang: "src/verify.ts",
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
      lang: "prompt",
      code: `Read ${origin}/llms.txt and integrate edge-auth into my Cloudflare Worker using @edge-auth/client with Service Binding RPC and proxyAuth() for /api/auth/*.`,
    },
  };

  const active = snippets[tab];

  const handleCopy = async () => {
    await navigator.clipboard.writeText(active.code);
    setCopied(true);
    onToast?.("info", "Snippet copied to clipboard.");
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="space-y-4">
      <div
        className="flex gap-1.5 overflow-x-auto pb-1"
        role="tablist"
        aria-label="Integration targets"
      >
        {(
          [
            ["worker-rpc", "Worker RPC"],
            ["vite-spa", "Frontend / SPA"],
            ["external-jwks", "External API (JWKS)"],
            ["agent-llms", "AI Coding Agent"],
          ] as const
        ).map(([id, label]) => {
          const selected = tab === id;
          return (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={selected}
              onClick={() => setTab(id)}
              className="min-h-[40px] shrink-0 rounded-xl border px-3.5 text-sm font-medium transition cursor-pointer"
              style={{
                background: selected ? "var(--brand-accent)" : "var(--bg-surface)",
                color: selected ? "var(--brand-ink)" : "var(--text-primary)",
                borderColor: selected ? "var(--brand-accent)" : "var(--border-subtle)",
              }}
            >
              {label}
            </button>
          );
        })}
      </div>

      <div className="ea-card overflow-hidden rounded-2xl">
        <div
          className="flex flex-col gap-3 border-b p-4 sm:flex-row sm:items-center sm:justify-between sm:p-5"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          <div className="min-w-0">
            <h3 className="text-sm font-semibold tracking-tight">{active.title}</h3>
            <p className="mt-0.5 text-xs leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              {active.subtitle}
            </p>
          </div>
          <button
            type="button"
            onClick={() => void handleCopy()}
            className="ea-btn-secondary min-h-[38px] shrink-0 px-3 text-xs"
          >
            {copied ? (
              <Check className="h-3.5 w-3.5 text-emerald-500" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
            {copied ? "Copied" : "Copy snippet"}
          </button>
        </div>

        <div className="bg-[#0d0e12]">
          <div className="flex items-center gap-2 border-b border-zinc-800/80 px-4 py-2 text-[11px] text-zinc-400">
            <Terminal className="h-3.5 w-3.5" />
            <span className="font-mono">{active.lang}</span>
          </div>
          <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-zinc-100 sm:p-5">
            <code>{active.code}</code>
          </pre>
        </div>
      </div>
    </div>
  );
}
