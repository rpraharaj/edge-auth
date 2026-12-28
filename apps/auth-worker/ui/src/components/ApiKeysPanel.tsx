import { Check, Copy, Key, Plus, Trash2 } from "lucide-react";
import { type FormEvent, useCallback, useEffect, useState } from "react";
import { ConfirmDialog } from "./ConfirmDialog.js";

interface ApiKeyItem {
  id: string;
  name: string | null;
  start: string | null;
  scopes: string[];
  expiresAt: string | null;
  createdAt: string;
}

interface ApiKeysPanelProps {
  onToast?: (kind: "success" | "error" | "info", text: string) => void;
}

export function ApiKeysPanel({ onToast }: ApiKeysPanelProps) {
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [name, setName] = useState("");
  const [scopesInput, setScopesInput] = useState("docs:read");
  const [expiresInDays, setExpiresInDays] = useState("30");
  const [createdKey, setCreatedKey] = useState<string | null>(null);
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
      const days = Number.parseInt(expiresInDays, 10);
      const res = await fetch("/api/edge-auth/api-keys", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: name.trim() || "Agent Key",
          scopes,
          ...(Number.isFinite(days) && days > 0 ? { expiresInDays: days } : {}),
        }),
      });
      const data = (await res.json().catch(() => ({}))) as { key?: string; error?: string };
      if (!res.ok || !data.key) {
        const msg = data.error || "Unable to create API key.";
        setError(msg);
        onToast?.("error", msg);
        return;
      }
      setCreatedKey(data.key);
      setName("");
      onToast?.("success", "Scoped API key created. Copy it now—it will not be shown again.");
      await loadKeys();
    } finally {
      setBusy(false);
    }
  };

  const confirmRevoke = async () => {
    if (!pendingRevoke) return;
    setBusy(true);
    try {
      const res = await fetch(
        `/api/edge-auth/api-keys/${encodeURIComponent(pendingRevoke.id)}`,
        {
          method: "DELETE",
          credentials: "include",
        },
      );
      if (res.ok) {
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
    await navigator.clipboard.writeText(createdKey);
    setCopied(true);
    onToast?.("info", "API key copied to clipboard.");
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <section
      className="mt-6 border-t pt-6"
      style={{ borderColor: "var(--border-subtle)" }}
    >
      <div className="mb-4 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Key className="h-4 w-4" style={{ color: "var(--brand-accent)" }} />
          <h2 className="text-sm font-semibold tracking-tight">Agent & M2M API Keys</h2>
        </div>
        <span className="text-xs" style={{ color: "var(--text-tertiary)" }}>
          {keys.length} active
        </span>
      </div>

      <form onSubmit={(e) => void handleCreate(e)} className="space-y-3">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div>
            <label
              htmlFor="api-key-name"
              className="mb-1.5 block text-xs font-medium"
              style={{ color: "var(--text-secondary)" }}
            >
              Key label
            </label>
            <input
              id="api-key-name"
              type="text"
              placeholder="e.g. Claude MCP Agent"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="ea-input min-h-[40px] text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="api-key-scopes"
              className="mb-1.5 block text-xs font-medium"
              style={{ color: "var(--text-secondary)" }}
            >
              Scopes (comma-separated)
            </label>
            <input
              id="api-key-scopes"
              type="text"
              placeholder="docs:read, tasks:write"
              value={scopesInput}
              onChange={(e) => setScopesInput(e.target.value)}
              className="ea-input min-h-[40px] font-mono text-xs"
            />
          </div>
        </div>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <div className="sm:w-32">
            <label
              htmlFor="api-key-expiry"
              className="mb-1.5 block text-xs font-medium"
              style={{ color: "var(--text-secondary)" }}
            >
              Expires (days)
            </label>
            <input
              id="api-key-expiry"
              type="number"
              min={1}
              max={365}
              value={expiresInDays}
              onChange={(e) => setExpiresInDays(e.target.value)}
              className="ea-input min-h-[40px] text-sm"
            />
          </div>
          <button
            type="submit"
            disabled={busy}
            className="ea-btn-primary min-h-[40px] flex-1 px-4 text-sm"
          >
            <Plus className="h-4 w-4" />
            Create scoped key
          </button>
        </div>
      </form>

      {error && (
        <p role="alert" className="mt-3 text-xs text-red-500">
          {error}
        </p>
      )}

      {createdKey && (
        <div className="mt-4 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs">
          <div className="mb-2 flex items-center justify-between gap-2 font-medium text-emerald-600 dark:text-emerald-400">
            <span>Copy your API key now (shown once)</span>
            <button
              type="button"
              onClick={() => void copyNewKey()}
              className="inline-flex min-h-[32px] items-center gap-1.5 rounded-lg px-2 font-semibold hover:underline cursor-pointer"
            >
              {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
          <code className="block break-all rounded-lg bg-[#0d0e12] p-2.5 font-mono text-[11px] text-zinc-100">
            {createdKey}
          </code>
        </div>
      )}

      {loading ? (
        <div className="mt-4 space-y-2">
          <div className="ea-skeleton h-12 w-full" />
        </div>
      ) : keys.length > 0 ? (
        <ul className="mt-4 space-y-2">
          {keys.map((k) => (
            <li
              key={k.id}
              className="flex items-center justify-between gap-3 rounded-xl border px-3 py-2.5"
              style={{
                background: "var(--bg-muted)",
                borderColor: "var(--border-subtle)",
              }}
            >
              <div className="min-w-0">
                <div className="truncate text-sm font-medium">{k.name || "API Key"}</div>
                <div
                  className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-[11px]"
                  style={{ color: "var(--text-secondary)" }}
                >
                  <span>{k.start ?? "ea_"}…</span>
                  {k.scopes.map((scope) => (
                    <span
                      key={scope}
                      className="rounded-md border px-1.5 py-0.5 text-[10px]"
                      style={{
                        background: "var(--bg-surface)",
                        borderColor: "var(--border-subtle)",
                      }}
                    >
                      {scope}
                    </span>
                  ))}
                </div>
              </div>
              <button
                type="button"
                aria-label={`Revoke ${k.name ?? "API key"}`}
                onClick={() => setPendingRevoke(k)}
                className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg text-red-500 transition hover:bg-red-500/10 cursor-pointer"
              >
                <Trash2 className="h-4 w-4" />
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-4 text-xs" style={{ color: "var(--text-tertiary)" }}>
          No active API keys yet. Create a scoped key for scripts, CI, or MCP agents.
        </p>
      )}

      <ConfirmDialog
        open={Boolean(pendingRevoke)}
        title="Revoke API key?"
        description={`"${pendingRevoke?.name || "API Key"}" (${pendingRevoke?.start ?? "ea_"}…) will immediately stop authenticating requests. This cannot be undone.`}
        confirmLabel="Revoke key"
        tone="danger"
        busy={busy}
        onConfirm={() => void confirmRevoke()}
        onCancel={() => setPendingRevoke(null)}
      />
    </section>
  );
}
