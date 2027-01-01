import { Check, ChevronDown, Copy, ExternalLink, Search, Terminal } from "lucide-react";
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
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const activeCount = useMemo(
    () => catalog.providers.filter((p) => p.enabled).length,
    [catalog.providers],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const sorted = [...catalog.providers].sort((a, b) => Number(b.enabled) - Number(a.enabled));
    return sorted.filter((p) => {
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
    <section className="ea-rise space-y-8">
      {/* Built-in Core Auth Methods */}
      <div>
        <h2 className="mb-3 text-sm font-semibold">Sign-in methods</h2>
        <div className="ea-card overflow-hidden">
          <ul className="-mb-px grid sm:grid-cols-2">
            {catalog.methods.map((method, idx) => (
              <li
                key={method.id}
                className={`flex flex-col gap-2 border-b p-4 sm:p-5 ${idx % 2 === 0 ? "sm:border-r" : ""}`}
                style={{ borderColor: "var(--border-subtle)" }}
              >
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-sm font-medium">{method.name}</h3>
                  <span className={`ea-badge ${method.enabled ? "ea-badge-success" : ""}`}>
                    {method.enabled ? "On" : "Off"}
                  </span>
                </div>
                <p className="ea-hint">{method.note}</p>
                <div className="mt-auto flex flex-wrap gap-1 pt-1">
                  {method.envVars.map((envVar) => (
                    <code key={envVar} className="ea-chip">
                      {envVar}
                    </code>
                  ))}
                </div>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Zero-Code OAuth Providers Catalog */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold">Social and enterprise providers</h2>
            <p className="ea-hint mt-0.5">
              Set two secrets or run <code className="font-mono">pnpm setup:provider</code>. The
              button appears on the sign-in page automatically.
            </p>
          </div>
          <span className="ea-badge tabular-nums">
            {activeCount} of {catalog.providers.length} on
          </span>
        </div>

        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <div className="relative flex-1">
            <Search
              className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2"
              style={{ color: "var(--text-tertiary)" }}
            />
            <input
              type="search"
              aria-label="Filter OAuth providers"
              placeholder="Search providers"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="ea-input min-h-10 pl-9 text-sm"
            />
          </div>
          <div
            className="ea-segmented max-w-full overflow-x-auto"
            role="group"
            aria-label="Provider category"
          >
            {(
              [
                ["all", "All"],
                ["active", "On"],
                ["popular", "Popular"],
                ["developer", "Developer"],
                ["enterprise", "Enterprise"],
                ["social", "Social"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                aria-pressed={filter === id}
                onClick={() => setFilter(id)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {filtered.length === 0 ? (
          <div
            className="ea-card px-6 py-10 text-center text-sm"
            style={{ color: "var(--text-secondary)" }}
          >
            No providers match.
          </div>
        ) : (
          <ul className="ea-card overflow-hidden">
            {filtered.map((provider) => {
              const cliCmd =
                provider.kind === "builtin"
                  ? `pnpm setup:provider --provider ${provider.id}`
                  : `npx wrangler secret put CUSTOM_OAUTH_PROVIDERS`;
              const cbKey = `cb-${provider.id}`;
              const cmdKey = `cmd-${provider.id}`;
              const expanded = expandedId === provider.id;
              const panelId = `provider-panel-${provider.id}`;

              return (
                <li
                  key={provider.id}
                  className="border-b last:border-b-0"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div className="flex items-center gap-3 px-4 py-3 sm:px-5">
                    <span
                      className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg"
                      style={{
                        background: "var(--bg-muted)",
                        boxShadow: "inset 0 0 0 1px var(--border-subtle)",
                      }}
                    >
                      <SocialProviderIcon provider={provider.id} />
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-medium">{provider.name}</div>
                      <div
                        className="truncate font-mono text-[11px]"
                        style={{ color: "var(--text-tertiary)" }}
                      >
                        {provider.id}
                      </div>
                    </div>
                    <span className={`ea-badge ${provider.enabled ? "ea-badge-success" : ""}`}>
                      {provider.enabled ? "On" : "Off"}
                    </span>
                    <button
                      type="button"
                      aria-expanded={expanded}
                      aria-controls={panelId}
                      onClick={() => setExpandedId(expanded ? null : provider.id)}
                      className="ea-btn-ghost min-h-8 shrink-0 px-2.5 text-[13px]"
                    >
                      Setup
                      <ChevronDown
                        className={`h-3.5 w-3.5 transition-transform ${expanded ? "rotate-180" : ""}`}
                      />
                    </button>
                  </div>

                  {expanded && (
                    <div id={panelId} className="ea-rise space-y-3 px-4 pb-4 sm:px-5 sm:pl-[68px]">
                      <p className="ea-hint">{provider.setupNote}</p>

                      <div
                        className="flex items-center gap-2 rounded-[10px] py-1.5 pr-1.5 pl-3"
                        style={{
                          background: "var(--bg-muted)",
                          boxShadow: "inset 0 0 0 1px var(--border-subtle)",
                        }}
                      >
                        <span
                          className="shrink-0 text-xs"
                          style={{ color: "var(--text-tertiary)" }}
                        >
                          Callback
                        </span>
                        <code className="min-w-0 flex-1 truncate font-mono text-xs">
                          {provider.callbackUrl}
                        </code>
                        <button
                          type="button"
                          onClick={() =>
                            void copyText(
                              cbKey,
                              provider.callbackUrl,
                              `${provider.name} callback URL`,
                            )
                          }
                          className="ea-btn-secondary min-h-7 shrink-0 px-2.5 text-xs"
                        >
                          {copiedId === cbKey ? (
                            <Check className="h-3.5 w-3.5 text-emerald-500" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                          {copiedId === cbKey ? "Copied" : "Copy"}
                        </button>
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap gap-1">
                          {provider.envVars.map((envVar) => (
                            <code key={envVar} className="ea-chip">
                              {envVar}
                            </code>
                          ))}
                        </div>
                        <div className="flex items-center gap-1">
                          {provider.consoleUrl && (
                            <a
                              href={provider.consoleUrl}
                              target="_blank"
                              rel="noreferrer"
                              className="ea-btn-ghost min-h-8 px-2.5 text-xs"
                            >
                              Open console
                              <ExternalLink className="h-3 w-3" />
                            </a>
                          )}
                          <button
                            type="button"
                            onClick={() => void copyText(cmdKey, cliCmd, "CLI setup command")}
                            className="ea-btn-ghost min-h-8 px-2.5 text-xs"
                          >
                            <Terminal className="h-3.5 w-3.5" />
                            {copiedId === cmdKey ? "Copied" : "Copy CLI"}
                          </button>
                        </div>
                      </div>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </div>

      {/* Custom OIDC / Enterprise SSO Card */}
      <div className="ea-card overflow-hidden">
        <div className="flex flex-col gap-3 p-5 sm:flex-row sm:items-start sm:justify-between sm:p-6">
          <div className="min-w-0">
            <h3 className="text-sm font-semibold">Custom OIDC or OAuth 2.0</h3>
            <p className="ea-hint mt-0.5">
              Okta, Auth0, Keycloak, Cognito or your own IdP via{" "}
              <code className="font-mono">CUSTOM_OAUTH_PROVIDERS</code>. Callback:{" "}
              <code className="font-mono break-all">
                {catalog.baseUrl}/api/auth/callback/&lt;providerId&gt;
              </code>
            </p>
          </div>
          <button
            type="button"
            onClick={() =>
              void copyText("custom-oidc", customOidcExample, "Custom OIDC JSON template")
            }
            className="ea-btn-secondary min-h-9 shrink-0 px-3 text-[13px]"
          >
            {copiedId === "custom-oidc" ? (
              <Check className="h-3.5 w-3.5 text-emerald-500" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
            {copiedId === "custom-oidc" ? "Copied" : "Copy JSON"}
          </button>
        </div>
        <details className="group px-5 pb-5 sm:px-6 sm:pb-6">
          <summary className="ea-btn-ghost -ml-2.5 min-h-8 w-fit cursor-pointer list-none px-2.5 text-[13px] [&::-webkit-details-marker]:hidden">
            <ChevronDown className="h-3.5 w-3.5 transition-transform group-open:rotate-180" />
            Show template
          </summary>
          <pre className="ea-code mt-2 overflow-x-auto p-4">
            <code>{`# Save as a Wrangler secret (or run: pnpm setup:provider --provider custom-oidc)\nnpx wrangler secret put CUSTOM_OAUTH_PROVIDERS\n\n# Paste a JSON array:\n${customOidcExample}`}</code>
          </pre>
        </details>
      </div>
    </section>
  );
}
