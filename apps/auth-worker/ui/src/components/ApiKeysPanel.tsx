import { Building2, Check, Copy, Globe, Key, Plus, Trash2 } from "lucide-react";
import { type FormEvent, useCallback, useEffect, useState } from "react";
import { ConfirmDialog } from "./ConfirmDialog.js";
import type { OrganizationSummary } from "./OrganizationsPanel.js";

interface ApiKeyItem {
  id: string;
  name: string | null;
  start: string | null;
  scopes: string[];
  organizationId?: string | null;
  allowedIps?: string[];
  expiresAt: string | null;
  lastRequest?: string | null;
  requestCount?: number;
  createdAt: string;
}

interface ApiKeysPanelProps {
  organizations?: OrganizationSummary[];
  onToast?: (kind: "success" | "error" | "info", text: string) => void;
}

function formatShortTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function ApiKeysPanel({ organizations = [], onToast }: ApiKeysPanelProps) {
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [name, setName] = useState("");
  const [scopesInput, setScopesInput] = useState("docs:read");
  const [expiresInDays, setExpiresInDays] = useState("30");
  const [organizationId, setOrganizationId] = useState("");
  const [allowedIpsInput, setAllowedIpsInput] = useState("");
  const [createdKey, setCreatedKey] = useState<{ id?: string; key: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pendingRevoke, setPendingRevoke] = useState<ApiKeyItem | null>(null);

  const loadKeys = useCallback(async () => {
    try {
      const res = await fetch("/api/edge-auth/api-keys", { credentials: "include" });
      if (!res.ok) return;
      const data = (await res.json()) as { keys: ApiKeyItem[] };
      setKeys(data.keys);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadKeys();
  }, [loadKeys]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setCreatedKey(null);
    try {
      const scopes = scopesInput
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const allowedIps = allowedIpsInput
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const days = Number.parseInt(expiresInDays, 10);
      const res = await fetch("/api/edge-auth/api-keys", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: name.trim() || "Agent Key",
          scopes,
          ...(organizationId ? { organizationId } : {}),
          ...(allowedIps.length > 0 ? { allowedIps } : {}),
          ...(Number.isFinite(days) && days > 0 ? { expiresInDays: days } : {}),
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        id?: string;
        key?: string;
        error?: string;
      };
      if (!res.ok || !data.key) {
        const msg = data.error || "Unable to create API key.";
        setError(msg);
        onToast?.("error", msg);
        return;
      }
      setCreatedKey({ id: data.id, key: data.key });
      setCopied(false);
      setName("");
      setAllowedIpsInput("");
      onToast?.("success", "API key created. Copy it now, it will not be shown again.");
      await loadKeys();
    } finally {
      setBusy(false);
    }
  };

  const confirmRevoke = async () => {
    if (!pendingRevoke) return;
    setBusy(true);
    try {
      const res = await fetch(`/api/edge-auth/api-keys/${encodeURIComponent(pendingRevoke.id)}`, {
        method: "DELETE",
        credentials: "include",
      });
      if (res.ok) {
        if (
          createdKey &&
          ((createdKey.id && createdKey.id === pendingRevoke.id) ||
            (pendingRevoke.start && createdKey.key.startsWith(pendingRevoke.start)))
        ) {
          setCreatedKey(null);
          setCopied(false);
        }
        onToast?.("success", `Revoked "${pendingRevoke.name || "API Key"}".`);
        await loadKeys();
      } else {
        onToast?.("error", "Unable to revoke API key.");
      }
    } finally {
      setBusy(false);
      setPendingRevoke(null);
    }
  };

  const copyNewKey = async () => {
    if (!createdKey) return;
    await navigator.clipboard.writeText(createdKey.key);
    setCopied(true);
    onToast?.("info", "API key copied to clipboard.");
    window.setTimeout(() => setCopied(false), 1800);
  };

  const orgNameById = new Map(organizations.map((o) => [o.id, o.name]));

  return (
    <section className="ea-card overflow-hidden">
      <div className="flex items-start justify-between gap-3 px-5 pt-5 sm:px-6">
        <div>
          <h2 className="text-sm font-semibold">API keys</h2>
          <p className="ea-hint mt-0.5">Scoped keys for scripts, CI and AI agents.</p>
        </div>
        <span className="ea-badge tabular-nums">{keys.length} active</span>
      </div>

      <form onSubmit={(e) => void handleCreate(e)} className="space-y-3 px-5 pt-4 pb-5 sm:px-6">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_1fr_96px]">
          <div>
            <label htmlFor="api-key-name" className="ea-label text-xs">
              Name
            </label>
            <input
              id="api-key-name"
              type="text"
              placeholder="Claude MCP agent"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="ea-input min-h-10 text-sm"
            />
          </div>
          <div>
            <label htmlFor="api-key-scopes" className="ea-label text-xs">
              Scopes
            </label>
            <input
              id="api-key-scopes"
              type="text"
              spellCheck={false}
              placeholder="docs:read, tasks:write"
              value={scopesInput}
              onChange={(e) => setScopesInput(e.target.value)}
              className="ea-input min-h-10 font-mono text-[13px]"
            />
          </div>
          <div>
            <label htmlFor="api-key-expiry" className="ea-label text-xs">
              Days
            </label>
            <input
              id="api-key-expiry"
              type="number"
              min={1}
              max={365}
              value={expiresInDays}
              onChange={(e) => setExpiresInDays(e.target.value)}
              className="ea-input min-h-10 text-sm tabular-nums"
            />
          </div>
        </div>
        <div
          className={`grid grid-cols-1 gap-3 ${organizations.length > 0 ? "sm:grid-cols-2" : ""}`}
        >
          {organizations.length > 0 && (
            <div>
              <label htmlFor="api-key-org" className="ea-label text-xs">
                Workspace scope (optional)
              </label>
              <select
                id="api-key-org"
                value={organizationId}
                onChange={(e) => setOrganizationId(e.target.value)}
                className="ea-input min-h-10 text-sm"
              >
                <option value="">Personal (all workspaces)</option>
                {organizations.map((org) => (
                  <option key={org.id} value={org.id}>
                    {org.name}
                  </option>
                ))}
              </select>
            </div>
          )}
          <div>
            <label htmlFor="api-key-ips" className="ea-label text-xs">
              Allowed IPs (optional, comma-separated)
            </label>
            <input
              id="api-key-ips"
              type="text"
              spellCheck={false}
              placeholder="203.0.113.10, 198.51.100.4"
              value={allowedIpsInput}
              onChange={(e) => setAllowedIpsInput(e.target.value)}
              className="ea-input min-h-10 font-mono text-[13px]"
            />
          </div>
        </div>
        <div className="flex justify-end">
          <button
            type="submit"
            disabled={busy}
            className="ea-btn-primary min-h-9 px-3.5 text-[13px]"
          >
            <Plus className="h-3.5 w-3.5" />
            Create key
          </button>
        </div>
      </form>

      {error && (
        <div className="px-5 pb-4 sm:px-6">
          <p role="alert" className="ea-alert ea-alert-error">
            {error}
          </p>
        </div>
      )}

      {createdKey && (
        <div className="px-5 pb-5 sm:px-6">
          <div className="ea-alert ea-alert-success flex-col gap-2">
            <div className="flex items-center justify-between gap-2 font-medium">
              <span>Copy this key now. It will not be shown again.</span>
              <button
                type="button"
                onClick={() => void copyNewKey()}
                className="ea-btn-secondary min-h-8 shrink-0 px-2.5 text-xs"
              >
                {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? "Copied" : "Copy"}
              </button>
            </div>
            <pre className="ea-code overflow-x-auto px-3 py-2.5 break-all whitespace-pre-wrap">
              <code>{createdKey.key}</code>
            </pre>
          </div>
        </div>
      )}

      {loading ? (
        <div className="border-t px-5 py-4 sm:px-6" style={{ borderColor: "var(--border-subtle)" }}>
          <div className="ea-skeleton h-10 w-full" />
        </div>
      ) : keys.length > 0 ? (
        <ul className="border-t" style={{ borderColor: "var(--border-subtle)" }}>
          {keys.map((k) => (
            <li
              key={k.id}
              className="flex items-center justify-between gap-3 border-b px-5 py-3 last:border-b-0 sm:px-6"
              style={{ borderColor: "var(--border-subtle)" }}
            >
              <div className="flex min-w-0 items-center gap-3">
                <span
                  className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg"
                  style={{ background: "var(--bg-muted)", color: "var(--text-secondary)" }}
                >
                  <Key className="h-3.5 w-3.5" />
                </span>
                <div className="min-w-0">
                  <div className="truncate text-sm font-medium">{k.name || "API key"}</div>
                  <div className="mt-1 flex flex-wrap items-center gap-1.5">
                    <span
                      className="font-mono text-[11px]"
                      style={{ color: "var(--text-tertiary)" }}
                    >
                      {k.start ?? "ea_"}...
                    </span>
                    {k.scopes.map((scope) => (
                      <span key={scope} className="ea-chip h-5">
                        {scope}
                      </span>
                    ))}
                    {k.organizationId && (
                      <span className="ea-badge text-[11px]">
                        <Building2 className="h-3 w-3" />
                        {orgNameById.get(k.organizationId) ?? "Workspace"}
                      </span>
                    )}
                    {k.allowedIps && k.allowedIps.length > 0 && (
                      <span className="ea-badge text-[11px]">
                        <Globe className="h-3 w-3" />
                        {k.allowedIps.length} IP{k.allowedIps.length === 1 ? "" : "s"}
                      </span>
                    )}
                  </div>
                  <div className="ea-hint mt-1">
                    {k.lastRequest
                      ? `Last used ${formatShortTime(k.lastRequest)} · ${k.requestCount ?? 0} calls`
                      : "Never used yet"}
                  </div>
                </div>
              </div>
              <button
                type="button"
                aria-label={`Revoke ${k.name ?? "API key"}`}
                title="Revoke key"
                onClick={() => setPendingRevoke(k)}
                className="ea-icon-btn shrink-0 hover:!text-red-500"
              >
                <Trash2 className="h-4 w-4" />
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <div
          className="flex items-center gap-3 border-t px-5 py-4 text-sm sm:px-6"
          style={{ borderColor: "var(--border-subtle)", color: "var(--text-secondary)" }}
        >
          <Key className="h-4 w-4 shrink-0" style={{ color: "var(--text-tertiary)" }} />
          No keys yet.
        </div>
      )}

      <ConfirmDialog
        open={Boolean(pendingRevoke)}
        title="Revoke API key?"
        description={`"${pendingRevoke?.name || "API key"}" (${pendingRevoke?.start ?? "ea_"}...) will stop working immediately. This cannot be undone.`}
        confirmLabel="Revoke key"
        tone="danger"
        busy={busy}
        onConfirm={() => void confirmRevoke()}
        onCancel={() => setPendingRevoke(null)}
      />
    </section>
  );
}
