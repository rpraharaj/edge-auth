import {
  Building2,
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  RefreshCw,
  Send,
  Trash2,
  Webhook,
  XCircle,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";

type ToastFn = (kind: "success" | "error" | "info", text: string) => void;

function formatTime(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

// ---------------------------------------------------------------------------
// 1. Admin Organizations Overview Tab
// ---------------------------------------------------------------------------
export function AdminOrganizationsTab({ onToast }: { onToast: ToastFn }) {
  const [orgs, setOrgs] = useState<
    Array<{
      id: string;
      name: string;
      slug: string;
      memberCount: number;
      pendingInvites: number;
      createdAt: string;
    }>
  >([]);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/edge-auth/admin/organizations", { credentials: "include" });
      if (!res.ok) throw new Error("Unable to load organizations.");
      const data = (await res.json()) as { organizations: typeof orgs };
      setOrgs(data.organizations);
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Failed to load organizations.");
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="ea-card overflow-hidden">
      <div className="flex items-center justify-between gap-3 px-5 py-4 sm:px-6">
        <div>
          <h2 className="text-sm font-semibold">Organizations ({orgs.length})</h2>
          <p className="ea-hint mt-0.5">Workspaces created under ORGANIZATIONS_ENABLED=true.</p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="ea-btn-secondary min-h-8 px-3 text-xs"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>
      {loading ? (
        <div className="p-5">
          <div className="ea-skeleton h-12 w-full" />
        </div>
      ) : orgs.length === 0 ? (
        <div
          className="flex items-center gap-3 border-t px-5 py-6 text-sm"
          style={{ borderColor: "var(--border-subtle)", color: "var(--text-secondary)" }}
        >
          <Building2 className="h-4 w-4" />
          No organizations created yet.
        </div>
      ) : (
        <div className="overflow-x-auto border-t" style={{ borderColor: "var(--border-subtle)" }}>
          <table className="ea-table">
            <thead>
              <tr>
                <th>Workspace</th>
                <th>Members</th>
                <th>Pending invites</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {orgs.map((org) => (
                <tr key={org.id}>
                  <td>
                    <div className="font-medium">{org.name}</div>
                    <div className="ea-hint font-mono">/{org.slug}</div>
                  </td>
                  <td className="tabular-nums">{org.memberCount}</td>
                  <td className="tabular-nums">{org.pendingInvites}</td>
                  <td className="ea-hint">{formatTime(org.createdAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 2. Admin Webhooks Delivery Inspector, Test Ping & Replay Tab
// ---------------------------------------------------------------------------
export function AdminWebhooksTab({ onToast }: { onToast: ToastFn }) {
  const [configured, setConfigured] = useState(false);
  const [webhookHost, setWebhookHost] = useState<string | null>(null);
  const [deliveries, setDeliveries] = useState<
    Array<{
      id: string;
      deliveryId: string;
      event: string;
      attempt: number;
      statusCode: number | null;
      ok: number;
      latencyMs: number | null;
      error: string | null;
      createdAt: string;
    }>
  >([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/edge-auth/admin/webhooks", { credentials: "include" });
      if (!res.ok) throw new Error("Unable to load webhook deliveries.");
      const data = (await res.json()) as {
        configured: boolean;
        webhookHost: string | null;
        deliveries: typeof deliveries;
      };
      setConfigured(data.configured);
      setWebhookHost(data.webhookHost);
      setDeliveries(data.deliveries);
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Failed to load webhooks.");
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    void load();
  }, [load]);

  const sendTest = async () => {
    setBusyId("test");
    try {
      const res = await fetch("/api/edge-auth/admin/webhooks/test", {
        method: "POST",
        credentials: "include",
      });
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        statusCode?: number | null;
        latencyMs?: number;
        error?: string | null;
      };
      if (data.ok) {
        onToast(
          "success",
          `Test webhook delivered (HTTP ${data.statusCode}, ${data.latencyMs}ms).`,
        );
      } else {
        onToast("error", data.error || `Test webhook failed (HTTP ${data.statusCode ?? "ERR"}).`);
      }
      await load();
    } finally {
      setBusyId(null);
    }
  };

  const replay = async (id: string) => {
    setBusyId(id);
    try {
      const res = await fetch(`/api/edge-auth/admin/webhooks/${encodeURIComponent(id)}/replay`, {
        method: "POST",
        credentials: "include",
      });
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        statusCode?: number | null;
        error?: string | null;
      };
      if (data.ok) {
        onToast("success", `Replayed delivery (HTTP ${data.statusCode}).`);
      } else {
        onToast("error", data.error || "Replay failed.");
      }
      await load();
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-4">
      <div className="ea-card flex flex-col gap-3 p-5 sm:flex-row sm:items-center sm:justify-between sm:p-6">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-semibold">Lifecycle webhooks</h2>
            <span className={`ea-badge ${configured ? "ea-badge-success" : ""}`}>
              {configured ? "Configured" : "Not configured"}
            </span>
          </div>
          <p className="ea-hint mt-0.5">
            {configured && webhookHost
              ? `Delivering HMAC-SHA256 signed events to ${webhookHost}.`
              : "Set WEBHOOK_URL and WEBHOOK_SECRET to receive user.created, user.updated, user.deleted, and session.revoked events."}
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <button
            type="button"
            disabled={!configured || busyId === "test"}
            onClick={() => void sendTest()}
            className="ea-btn-primary min-h-9 px-3.5 text-xs"
          >
            <Send className="h-3.5 w-3.5" />
            {busyId === "test" ? "Sending..." : "Send test event"}
          </button>
          <button
            type="button"
            aria-label="Refresh webhook deliveries"
            onClick={() => void load()}
            className="ea-btn-secondary min-h-9 px-3 text-xs"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      <div className="ea-card overflow-hidden">
        {loading ? (
          <div className="p-5">
            <div className="ea-skeleton h-14 w-full" />
          </div>
        ) : deliveries.length === 0 ? (
          <div
            className="flex items-center gap-3 px-5 py-6 text-sm"
            style={{ color: "var(--text-secondary)" }}
          >
            <Webhook className="h-4 w-4" />
            No webhook deliveries logged yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="ea-table">
              <thead>
                <tr>
                  <th>Event</th>
                  <th>Status</th>
                  <th>Attempt</th>
                  <th>Latency</th>
                  <th>When</th>
                  <th className="text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {deliveries.map((d) => (
                  <tr key={d.id}>
                    <td>
                      <div className="font-mono text-xs font-medium">{d.event}</div>
                      {d.error && <div className="ea-hint text-red-500">{d.error}</div>}
                    </td>
                    <td>
                      {d.ok ? (
                        <span className="ea-badge ea-badge-success">
                          <CheckCircle2 className="h-3 w-3" />
                          {d.statusCode ?? 200}
                        </span>
                      ) : (
                        <span className="ea-badge ea-badge-danger">
                          <XCircle className="h-3 w-3" />
                          {d.statusCode ?? "ERR"}
                        </span>
                      )}
                    </td>
                    <td className="tabular-nums">#{d.attempt}</td>
                    <td className="ea-hint tabular-nums">
                      {d.latencyMs !== null ? `${d.latencyMs}ms` : "—"}
                    </td>
                    <td className="ea-hint">{formatTime(d.createdAt)}</td>
                    <td className="text-right">
                      <button
                        type="button"
                        disabled={!configured || busyId === d.id}
                        onClick={() => void replay(d.id)}
                        className="ea-btn-secondary min-h-8 px-2.5 text-xs"
                      >
                        <RefreshCw className="h-3 w-3" />
                        Replay
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 3. Admin Waitlist Approval Queue Tab
// ---------------------------------------------------------------------------
export function AdminWaitlistTab({ onToast }: { onToast: ToastFn }) {
  const [entries, setEntries] = useState<
    Array<{
      id: string;
      email: string;
      name: string | null;
      note: string | null;
      status: string;
      inviteCode: string | null;
      createdAt: string;
    }>
  >([]);
  const [filter, setFilter] = useState<"" | "pending" | "approved" | "redeemed" | "rejected">("");
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch(
        `/api/edge-auth/admin/waitlist${filter ? `?status=${encodeURIComponent(filter)}` : ""}`,
        { credentials: "include" },
      );
      if (!res.ok) throw new Error("Unable to load waitlist.");
      const data = (await res.json()) as { entries: typeof entries };
      setEntries(data.entries);
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Failed to load waitlist.");
    } finally {
      setLoading(false);
    }
  }, [filter, onToast]);

  useEffect(() => {
    void load();
  }, [load]);

  const approve = async (id: string) => {
    setBusyId(id);
    try {
      const res = await fetch(`/api/edge-auth/admin/waitlist/${encodeURIComponent(id)}/approve`, {
        method: "POST",
        credentials: "include",
      });
      const data = (await res.json().catch(() => ({}))) as {
        inviteCode?: string;
        emailSent?: boolean;
        error?: string;
      };
      if (!res.ok) {
        onToast("error", data.error || "Unable to approve entry.");
        return;
      }
      onToast(
        "success",
        `Approved! Invite code ${data.inviteCode}${data.emailSent ? " (emailed)" : ""}.`,
      );
      await load();
    } finally {
      setBusyId(null);
    }
  };

  const reject = async (id: string) => {
    setBusyId(id);
    try {
      const res = await fetch(`/api/edge-auth/admin/waitlist/${encodeURIComponent(id)}/reject`, {
        method: "POST",
        credentials: "include",
      });
      if (!res.ok) {
        onToast("error", "Unable to reject entry.");
        return;
      }
      onToast("info", "Waitlist entry rejected.");
      await load();
    } finally {
      setBusyId(null);
    }
  };

  const copyCode = async (id: string, email: string, code: string) => {
    const link = `${window.location.origin}/auth/sign-up?email=${encodeURIComponent(email)}&invite=${encodeURIComponent(code)}`;
    await navigator.clipboard.writeText(link);
    setCopiedId(id);
    onToast("info", "Invite signup link copied.");
    window.setTimeout(() => setCopiedId(null), 1800);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div
          className="ea-segmented max-w-full overflow-x-auto"
          role="group"
          aria-label="Filter waitlist entries"
        >
          {(
            [
              ["", "All"],
              ["pending", "Pending"],
              ["approved", "Approved"],
              ["redeemed", "Redeemed"],
              ["rejected", "Rejected"],
            ] as const
          ).map(([val, label]) => (
            <button
              key={val}
              type="button"
              aria-pressed={filter === val}
              onClick={() => setFilter(val)}
            >
              {label}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="ea-btn-secondary min-h-9 px-3 text-xs"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      <div className="ea-card overflow-hidden">
        {loading ? (
          <div className="p-5">
            <div className="ea-skeleton h-14 w-full" />
          </div>
        ) : entries.length === 0 ? (
          <div className="px-5 py-6 text-sm" style={{ color: "var(--text-secondary)" }}>
            No waitlist entries found.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="ea-table">
              <thead>
                <tr>
                  <th>Applicant</th>
                  <th>Status</th>
                  <th>Invite code</th>
                  <th>Requested</th>
                  <th className="text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => (
                  <tr key={entry.id}>
                    <td>
                      <div className="font-medium">{entry.name || entry.email}</div>
                      {entry.name && <div className="ea-hint">{entry.email}</div>}
                      {entry.note && <div className="ea-hint mt-0.5">{entry.note}</div>}
                    </td>
                    <td>
                      <span
                        className={`ea-badge ${
                          entry.status === "approved" || entry.status === "redeemed"
                            ? "ea-badge-success"
                            : entry.status === "rejected"
                              ? "ea-badge-danger"
                              : "ea-badge-warning"
                        }`}
                      >
                        {entry.status}
                      </span>
                    </td>
                    <td>
                      {entry.inviteCode ? (
                        <button
                          type="button"
                          onClick={() => void copyCode(entry.id, entry.email, entry.inviteCode!)}
                          className="ea-chip inline-flex items-center gap-1 font-mono"
                        >
                          {entry.inviteCode}
                          {copiedId === entry.id ? (
                            <Check className="h-3 w-3" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                        </button>
                      ) : (
                        <span className="ea-hint">—</span>
                      )}
                    </td>
                    <td className="ea-hint">{formatTime(entry.createdAt)}</td>
                    <td className="text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {entry.status !== "approved" && entry.status !== "redeemed" && (
                          <button
                            type="button"
                            disabled={busyId === entry.id}
                            onClick={() => void approve(entry.id)}
                            className="ea-btn-primary min-h-8 px-2.5 text-xs"
                          >
                            Approve
                          </button>
                        )}
                        {entry.status === "pending" && (
                          <button
                            type="button"
                            disabled={busyId === entry.id}
                            onClick={() => void reject(entry.id)}
                            className="ea-btn-secondary min-h-8 px-2.5 text-xs"
                          >
                            Reject
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 4. Admin OAuth 2.1 / MCP Clients Tab
// ---------------------------------------------------------------------------
export function AdminOAuthClientsTab({ onToast }: { onToast: ToastFn }) {
  const [clients, setClients] = useState<
    Array<{
      id: string;
      clientId: string;
      clientName: string;
      redirectUris: string[];
      scopes: string[];
      tokenEndpointAuthMethod: string;
      createdAt: string;
    }>
  >([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/edge-auth/admin/oauth-clients", { credentials: "include" });
      if (!res.ok) throw new Error("Unable to load OAuth clients.");
      const data = (await res.json()) as { clients: typeof clients };
      setClients(data.clients);
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Failed to load OAuth clients.");
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    void load();
  }, [load]);

  const revokeClient = async (clientId: string, name: string) => {
    setBusyId(clientId);
    try {
      const res = await fetch(
        `/api/edge-auth/admin/oauth-clients/${encodeURIComponent(clientId)}`,
        { method: "DELETE", credentials: "include" },
      );
      if (!res.ok) {
        onToast("error", "Unable to revoke OAuth client.");
        return;
      }
      onToast("success", `Revoked client "${name}".`);
      await load();
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="ea-card overflow-hidden">
      <div className="flex items-center justify-between gap-3 px-5 py-4 sm:px-6">
        <div>
          <h2 className="text-sm font-semibold">OAuth 2.1 / MCP clients ({clients.length})</h2>
          <p className="ea-hint mt-0.5">
            Discovery:{" "}
            <span className="font-mono">
              {window.location.origin}/.well-known/oauth-authorization-server
            </span>
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="ea-btn-secondary min-h-8 px-3 text-xs"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>
      {loading ? (
        <div className="p-5">
          <div className="ea-skeleton h-12 w-full" />
        </div>
      ) : clients.length === 0 ? (
        <div
          className="flex items-center gap-3 border-t px-5 py-6 text-sm"
          style={{ borderColor: "var(--border-subtle)", color: "var(--text-secondary)" }}
        >
          <KeyRound className="h-4 w-4" />
          No OAuth 2.1 / MCP clients registered yet.
        </div>
      ) : (
        <div className="overflow-x-auto border-t" style={{ borderColor: "var(--border-subtle)" }}>
          <table className="ea-table">
            <thead>
              <tr>
                <th>Client</th>
                <th>Redirect URIs</th>
                <th>Auth</th>
                <th>Registered</th>
                <th className="text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {clients.map((cl) => (
                <tr key={cl.id}>
                  <td>
                    <div className="font-medium">{cl.clientName}</div>
                    <div className="ea-hint font-mono">{cl.clientId}</div>
                  </td>
                  <td>
                    <div className="space-y-0.5 font-mono text-[11px]">
                      {cl.redirectUris.map((u) => (
                        <div key={u} className="truncate max-w-[260px]">
                          {u}
                        </div>
                      ))}
                    </div>
                  </td>
                  <td>
                    <span className="ea-chip">{cl.tokenEndpointAuthMethod}</span>
                  </td>
                  <td className="ea-hint">{formatTime(cl.createdAt)}</td>
                  <td className="text-right">
                    <button
                      type="button"
                      disabled={busyId === cl.clientId}
                      onClick={() => void revokeClient(cl.clientId, cl.clientName)}
                      className="ea-icon-btn hover:!text-red-500"
                      aria-label={`Revoke ${cl.clientName}`}
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
