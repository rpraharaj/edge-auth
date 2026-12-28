import { Check, Copy, Key, Plus, Trash2 } from "lucide-react";
import { type FormEvent, useCallback, useEffect, useState } from "react";

interface ApiKeyItem {
  id: string;
  name: string | null;
  start: string | null;
  scopes: string[];
  expiresAt: string | null;
  createdAt: string;
}

export function ApiKeysPanel() {
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [name, setName] = useState("");
  const [scopesInput, setScopesInput] = useState("docs:read");
  const [expiresInDays, setExpiresInDays] = useState("30");
  const [createdKey, setCreatedKey] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadKeys = useCallback(async () => {
    const res = await fetch("/api/edge-auth/api-keys", { credentials: "include" });
    if (!res.ok) return;
    const data = (await res.json()) as { keys: ApiKeyItem[] };
    setKeys(data.keys);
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
        setError(data.error || "Unable to create API key.");
        return;
      }
      setCreatedKey(data.key);
      setName("");
      await loadKeys();
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async (id: string) => {
    setBusy(true);
    try {
      await fetch(`/api/edge-auth/api-keys/${encodeURIComponent(id)}`, {
        method: "DELETE",
        credentials: "include",
      });
      await loadKeys();
    } finally {
      setBusy(false);
    }
  };

  const copyNewKey = async () => {
    if (!createdKey) return;
    await navigator.clipboard.writeText(createdKey);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <section
      className="mt-5 rounded-xl border p-4"
      style={{ background: "var(--bg-muted)", borderColor: "var(--border-subtle)" }}
    >
      <div className="mb-3 flex items-center gap-2">
        <Key className="h-4 w-4" style={{ color: "var(--brand-accent)" }} />
        <h2 className="text-sm font-semibold">Agent / M2M API Keys</h2>
      </div>

      <form onSubmit={(e) => void handleCreate(e)} className="space-y-2.5">
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <div>
            <label htmlFor="api-key-name" className="mb-1 block text-xs font-medium">
              Key label
            </label>
            <input
              id="api-key-name"
              type="text"
              placeholder="e.g. Claude MCP Agent"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full rounded-lg border px-2.5 py-1.5 text-xs"
              style={{ background: "var(--bg-card)", borderColor: "var(--border-subtle)" }}
            />
          </div>
          <div>
            <label htmlFor="api-key-scopes" className="mb-1 block text-xs font-medium">
              Scopes (comma-separated)
            </label>
            <input
              id="api-key-scopes"
              type="text"
              placeholder="docs:read, tasks:write"
              value={scopesInput}
              onChange={(e) => setScopesInput(e.target.value)}
              className="w-full rounded-lg border px-2.5 py-1.5 text-xs font-mono"
              style={{ background: "var(--bg-card)", borderColor: "var(--border-subtle)" }}
            />
          </div>
        </div>
        <div className="flex items-end gap-2">
          <div className="w-28">
            <label htmlFor="api-key-expiry" className="mb-1 block text-xs font-medium">
              Expires (days)
            </label>
            <input
              id="api-key-expiry"
              type="number"
              min={1}
              max={365}
              value={expiresInDays}
              onChange={(e) => setExpiresInDays(e.target.value)}
              className="w-full rounded-lg border px-2.5 py-1.5 text-xs"
              style={{ background: "var(--bg-card)", borderColor: "var(--border-subtle)" }}
            />
          </div>
          <button
            type="submit"
            disabled={busy}
            className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold cursor-pointer disabled:opacity-60"
            style={{ background: "var(--brand-accent)", color: "#0f172a" }}
          >
            <Plus className="h-3.5 w-3.5" />
            Create scoped key
          </button>
        </div>
      </form>

      {error && <p className="mt-2 text-xs text-red-500">{error}</p>}

      {createdKey && (
        <div className="mt-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-2.5 text-xs">
          <div className="mb-1 flex items-center justify-between font-medium text-emerald-500">
            <span>Copy your API key now (shown once):</span>
            <button
              type="button"
              onClick={() => void copyNewKey()}
              className="inline-flex items-center gap-1 underline cursor-pointer"
            >
              {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
          <code className="block break-all rounded bg-zinc-950 p-2 text-[11px] text-zinc-100">
            {createdKey}
          </code>
        </div>
      )}

      {keys.length > 0 && (
        <ul className="mt-3 space-y-1.5">
          {keys.map((k) => (
            <li
              key={k.id}
              className="flex items-center justify-between gap-2 rounded-lg border px-2.5 py-2 text-xs"
              style={{ background: "var(--bg-card)", borderColor: "var(--border-subtle)" }}
            >
              <div className="min-w-0">
                <div className="truncate font-medium">{k.name || "API Key"}</div>
                <div className="font-mono text-[11px]" style={{ color: "var(--text-secondary)" }}>
                  {k.start ?? "ea_"}… {k.scopes.length > 0 ? `· ${k.scopes.join(", ")}` : ""}
                </div>
              </div>
              <button
                type="button"
                aria-label={`Revoke ${k.name ?? "API key"}`}
                onClick={() => void handleRevoke(k.id)}
                className="rounded p-1 text-red-500 hover:bg-red-500/10 cursor-pointer"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
