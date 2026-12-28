import { Check, Copy, ExternalLink, Search, Terminal } from "lucide-react";
import { useMemo, useState } from "react";
import { SocialProviderIcon } from "./SocialIcons.js";

export interface CoreAuthMethodStatus {
  id: string;
  name: string;
  enabled: boolean;
  note: string;
  envVars: string[];
}

export interface AdminProviderItem {
  id: string;
  name: string;
  category: "popular" | "developer" | "social" | "enterprise" | "custom";
  kind: "builtin" | "custom";
  enabled: boolean;
  callbackUrl: string;
  consoleUrl: string | null;
  envVars: string[];
  setupNote: string;
}

export interface ProvidersCatalog {
  baseUrl: string;
  methods: CoreAuthMethodStatus[];
  providers: AdminProviderItem[];
}

interface ProvidersPanelProps {
  catalog: ProvidersCatalog;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

type CategoryFilter = "all" | "active" | "popular" | "developer" | "enterprise" | "social";

export function ProvidersPanel({ catalog, onToast }: ProvidersPanelProps) {
  const [filter, setFilter] = useState<CategoryFilter>("all");
  const [query, setQuery] = useState("");
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const activeCount = useMemo(
    () => catalog.providers.filter((p) => p.enabled).length,
    [catalog.providers],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return catalog.providers.filter((p) => {
      if (filter === "active" && !p.enabled) return false;
      if (filter !== "all" && filter !== "active" && p.category !== filter) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.id.toLowerCase().includes(q) ||
        p.envVars.some((v) => v.toLowerCase().includes(q))
      );
    });
  }, [catalog.providers, filter, query]);

  const copyText = async (key: string, text: string, label: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedId(key);
    onToast("info", `${label} copied to clipboard.`);
    window.setTimeout(() => setCopiedId((prev) => (prev === key ? null : prev)), 1800);
  };

  const customOidcExample = JSON.stringify(
    [
      {
        providerId: "okta",
        name: "Okta SSO",
        discoveryUrl: "https://your-org.okta.com/.well-known/openid-configuration",
        clientId: "YOUR_CLIENT_ID",
        clientSecret: "YOUR_CLIENT_SECRET",
        scopes: ["openid", "email", "profile"],
      },
    ],
    null,
    2,
  );

  return (
    <section className="space-y-6">
      {/* Built-in Core Auth Methods */}
      <div>
        <h2 className="mb-3 text-sm font-semibold tracking-tight">Core Authentication Methods</h2>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {catalog.methods.map((method) => (
            <article key={method.id} className="ea-card rounded-2xl p-4">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold">{method.name}</h3>
                <span
                  className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                    method.enabled
                      ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
                      : "bg-zinc-500/15 text-zinc-600 dark:text-zinc-400"
                  }`}
                >
                  {method.enabled ? "Active" : "Optional"}
                </span>
              </div>
              <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                {method.note}
              </p>
              <div className="mt-2.5 flex flex-wrap gap-1.5">
                {method.envVars.map((envVar) => (
                  <code
                    key={envVar}
                    className="rounded-md border px-1.5 py-0.5 font-mono text-[10px]"
                    style={{
                      background: "var(--bg-muted)",
                      borderColor: "var(--border-subtle)",
                      color: "var(--text-secondary)",
                    }}
                  >
                    {envVar}
                  </code>
                ))}
              </div>
            </article>
          ))}
        </div>
      </div>

      {/* Zero-Code OAuth Providers Catalog */}
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold tracking-tight">
              Social & Enterprise OAuth Providers
            </h2>
            <p className="mt-0.5 text-xs" style={{ color: "var(--text-secondary)" }}>
              Zero-code activation — set the two Wrangler secrets (or run{" "}
              <code className="font-mono">pnpm setup:provider</code>) and the login button appears
              automatically.
            </p>
          </div>
          <span
            className="rounded-full px-2.5 py-1 font-mono text-xs font-semibold"
            style={{
              background: "var(--bg-muted)",
              color: "var(--brand-accent-text)",
            }}
          >
            {activeCount} / {catalog.providers.length} active
          </span>
        </div>

        {/* Search + Category Pills */}
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
          <div className="relative flex-1">
            <Search
              className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2"
              style={{ color: "var(--text-tertiary)" }}
            />
            <input
              type="search"
              aria-label="Filter OAuth providers"
              placeholder="Search providers (Google, GitHub, Slack, Okta...)"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="ea-input pl-10"
            />
          </div>
          <div className="flex gap-1.5 overflow-x-auto pb-0.5">
            {(
              [
                ["all", "All"],
                ["active", "Active"],
                ["popular", "Popular"],
                ["developer", "Developer"],
                ["enterprise", "Enterprise"],
                ["social", "Social"],
              ] as const
            ).map(([id, label]) => {
              const selected = filter === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => setFilter(id)}
                  className="min-h-[38px] shrink-0 rounded-xl border px-3 text-xs font-medium transition cursor-pointer"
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
        </div>

        {/* Provider Cards Grid */}
        <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2">
          {filtered.map((provider) => {
            const cliCmd =
              provider.kind === "builtin"
                ? `pnpm setup:provider --provider ${provider.id}`
                : `npx wrangler secret put CUSTOM_OAUTH_PROVIDERS`;
            const cbKey = `cb-${provider.id}`;
            const cmdKey = `cmd-${provider.id}`;

            return (
              <article key={provider.id} className="ea-card flex flex-col justify-between rounded-2xl p-4">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <div
                        className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border"
                        style={{
                          background: "var(--bg-muted)",
                          borderColor: "var(--border-subtle)",
                        }}
                      >
                        <SocialProviderIcon provider={provider.id} />
                      </div>
                      <div>
                        <h3 className="text-sm font-semibold leading-tight">{provider.name}</h3>
                        <span
                          className="font-mono text-[11px]"
                          style={{ color: "var(--text-tertiary)" }}
                        >
                          {provider.id}
                        </span>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      {provider.consoleUrl && (
                        <a
                          href={provider.consoleUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex min-h-[32px] items-center gap-1 rounded-lg px-2 text-xs font-medium hover:underline"
                          style={{ color: "var(--brand-accent-text)" }}
                        >
                          Console
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      )}
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                          provider.enabled
                            ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
                            : "bg-zinc-500/15 text-zinc-600 dark:text-zinc-400"
                        }`}
                      >
                        {provider.enabled ? "Active" : "Off"}
                      </span>
                    </div>
                  </div>

                  <p
                    className="mt-2.5 text-xs leading-relaxed"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {provider.setupNote}
                  </p>
                </div>

                <div className="mt-3.5 space-y-2">
                  {/* Exact Copyable Callback URL */}
                  <div
                    className="flex items-center justify-between gap-2 rounded-xl border px-3 py-2"
                    style={{
                      background: "var(--bg-muted)",
                      borderColor: "var(--border-subtle)",
                    }}
                  >
                    <div className="min-w-0">
                      <div
                        className="text-[10px] font-semibold uppercase tracking-wider"
                        style={{ color: "var(--text-tertiary)" }}
                      >
                        Callback URL
                      </div>
                      <code className="block truncate font-mono text-[11px]">
                        {provider.callbackUrl}
                      </code>
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        void copyText(cbKey, provider.callbackUrl, `${provider.name} Callback URL`)
                      }
                      className="ea-btn-secondary h-8 !min-h-0 shrink-0 px-2.5 text-xs"
                    >
                      {copiedId === cbKey ? (
                        <Check className="h-3.5 w-3.5 text-emerald-500" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      Copy
                    </button>
                  </div>

                  {/* Env Vars & CLI Command */}
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
                    <div className="flex flex-wrap gap-1">
                      {provider.envVars.slice(0, 2).map((envVar) => (
                        <code
                          key={envVar}
                          className="rounded border px-1.5 py-0.5 font-mono text-[10px]"
                          style={{
                            background: "var(--bg-surface)",
                            borderColor: "var(--border-subtle)",
                            color: "var(--text-secondary)",
                          }}
                        >
                          {envVar}
                        </code>
                      ))}
                    </div>
                    <button
                      type="button"
                      onClick={() => void copyText(cmdKey, cliCmd, "CLI setup command")}
                      className="inline-flex min-h-[32px] items-center gap-1 rounded-lg px-2 font-mono text-[11px] hover:underline cursor-pointer"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      <Terminal className="h-3 w-3" />
                      {copiedId === cmdKey ? "Copied!" : "Copy CLI"}
                    </button>
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      </div>

      {/* Custom OIDC / Enterprise SSO Card */}
      <div className="ea-card overflow-hidden rounded-2xl">
        <div
          className="flex flex-col gap-3 border-b p-4 sm:flex-row sm:items-center sm:justify-between sm:p-5"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          <div>
            <h3 className="text-sm font-semibold tracking-tight">
              Extend with Any Custom OIDC / OAuth 2.0 Provider (Zero Code)
            </h3>
            <p className="mt-0.5 text-xs leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              Connect Okta, Auth0, Keycloak, Authentik, AWS Cognito, or internal corporate SSO via{" "}
              <code className="font-mono">CUSTOM_OAUTH_PROVIDERS</code>. Callback URL is{" "}
              <code className="font-mono">{catalog.baseUrl}/api/auth/callback/&lt;providerId&gt;</code>.
            </p>
          </div>
          <button
            type="button"
            onClick={() =>
              void copyText("custom-oidc", customOidcExample, "Custom OIDC JSON template")
            }
            className="ea-btn-secondary min-h-[38px] shrink-0 px-3 text-xs"
          >
            {copiedId === "custom-oidc" ? (
              <Check className="h-3.5 w-3.5 text-emerald-500" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
            {copiedId === "custom-oidc" ? "Copied" : "Copy JSON"}
          </button>
        </div>
        <pre className="overflow-x-auto bg-[#0d0e12] p-4 font-mono text-xs leading-relaxed text-zinc-100">
          <code>{`# Save via Wrangler secret (or run: pnpm setup:provider --provider custom-oidc)\nnpx wrangler secret put CUSTOM_OAUTH_PROVIDERS\n\n# Paste JSON array:\n${customOidcExample}`}</code>
        </pre>
      </div>
    </section>
  );
}
