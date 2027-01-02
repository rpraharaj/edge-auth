import {
  Building2,
  CheckCircle2,
  Fingerprint,
  Key,
  Link2,
  Monitor,
  ShieldAlert,
  Trash2,
  UserCheck,
  X,
} from "lucide-react";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { ConfirmDialog } from "./ConfirmDialog.js";

interface UserDetailPayload {
  user: {
    id: string;
    name: string;
    email: string;
    emailVerified: number;
    role: string | null;
    banned: number | null;
    banReason: string | null;
    twoFactorEnabled: number | null;
    createdAt: string;
  };
  sessions: Array<{
    id: string;
    ipAddress: string | null;
    userAgent: string | null;
    expiresAt: string;
    createdAt: string;
    impersonatedBy: string | null;
  }>;
  accounts: Array<{ id: string; providerId: string; createdAt: string }>;
  passkeys: Array<{
    id: string;
    name: string | null;
    deviceType: string;
    createdAt: string | null;
  }>;
  apiKeys: Array<{
    id: string;
    name: string | null;
    start: string | null;
    scopes: string[];
    lastRequest: string | null;
    requestCount: number;
  }>;
  organizations: Array<{ organizationId: string; role: string; name: string; slug: string }>;
  auditLogs: Array<{
    id: string;
    event: string;
    actorType: string;
    country: string | null;
    createdAt: string;
  }>;
}

interface UserDetailDialogProps {
  userId: string | null;
  currentUserId: string;
  impersonationEnabled: boolean;
  onClose: () => void;
  onMutated: () => Promise<void>;
  onImpersonated: () => Promise<void>;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

function formatShort(iso: string | null): string {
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

/**
 * Native `<dialog>` side drawer inspecting a single user's sessions, passkeys, API keys,
 * organizations, audit history, and admin recovery actions (verify email, reset 2FA, impersonate, delete).
 */
export function UserDetailDialog({
  userId,
  currentUserId,
  impersonationEnabled,
  onClose,
  onMutated,
  onImpersonated,
  onToast,
}: UserDetailDialogProps) {
  const ref = useRef<HTMLDialogElement | null>(null);
  const titleId = useId();
  const [data, setData] = useState<UserDetailPayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [confirmKind, setConfirmKind] = useState<"reset-2fa" | "delete" | null>(null);

  const loadDetail = useCallback(
    async (id: string) => {
      setLoading(true);
      try {
        const res = await fetch(`/api/edge-auth/admin/users/${encodeURIComponent(id)}`, {
          credentials: "include",
        });
        if (!res.ok) throw new Error("Unable to load user details.");
        setData((await res.json()) as UserDetailPayload);
      } catch (err) {
        onToast("error", err instanceof Error ? err.message : "Failed to load user.");
      } finally {
        setLoading(false);
      }
    },
    [onToast],
  );

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (userId) {
      if (!dialog.open) dialog.showModal();
      void loadDetail(userId);
    } else if (dialog.open) {
      dialog.close();
      setData(null);
    }
  }, [userId, loadDetail]);

  const handleVerifyEmail = async () => {
    if (!userId) return;
    setBusy(true);
    try {
      const res = await fetch(
        `/api/edge-auth/admin/users/${encodeURIComponent(userId)}/verify-email`,
        {
          method: "POST",
          credentials: "include",
        },
      );
      if (!res.ok) {
        onToast("error", "Unable to verify user email.");
        return;
      }
      onToast("success", "Email marked as verified.");
      await Promise.all([loadDetail(userId), onMutated()]);
    } finally {
      setBusy(false);
    }
  };

  const handleReset2fa = async () => {
    if (!userId) return;
    setBusy(true);
    try {
      const res = await fetch(
        `/api/edge-auth/admin/users/${encodeURIComponent(userId)}/reset-2fa`,
        {
          method: "POST",
          credentials: "include",
        },
      );
      if (!res.ok) {
        onToast("error", "Unable to reset two-step sign-in.");
        return;
      }
      onToast("success", "Two-step sign-in reset and sessions revoked.");
      setConfirmKind(null);
      await Promise.all([loadDetail(userId), onMutated()]);
    } finally {
      setBusy(false);
    }
  };

  const handleImpersonate = async () => {
    if (!userId) return;
    setBusy(true);
    try {
      const res = await fetch(
        `/api/edge-auth/admin/users/${encodeURIComponent(userId)}/impersonate`,
        {
          method: "POST",
          credentials: "include",
        },
      );
      const body = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        onToast("error", body.error || "Unable to impersonate user.");
        return;
      }
      onToast("info", `Impersonating ${data?.user.email ?? "user"}.`);
      onClose();
      await onImpersonated();
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteUser = async () => {
    if (!userId) return;
    setBusy(true);
    try {
      const res = await fetch(`/api/edge-auth/admin/users/${encodeURIComponent(userId)}`, {
        method: "DELETE",
        credentials: "include",
      });
      const body = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        onToast("error", body.error || "Unable to delete user.");
        return;
      }
      onToast("success", "User permanently deleted.");
      setConfirmKind(null);
      onClose();
      await onMutated();
    } finally {
      setBusy(false);
    }
  };

  const isSelf = userId === currentUserId;
  const isTargetAdmin = data?.user.role === "admin";

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      {...({ closedby: "any" } as Record<string, string>)}
      onClose={() => {
        if (ref.current) ref.current.returnValue = "";
        if (userId) onClose();
      }}
      className="ea-drawer"
    >
      <div className="flex h-full flex-col">
        <div
          className="flex items-center justify-between gap-3 border-b px-5 py-4"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          <div className="min-w-0">
            <h2 id={titleId} className="truncate text-base font-semibold tracking-tight">
              {data?.user.name || data?.user.email || "User details"}
            </h2>
            {data?.user.email && <p className="ea-hint truncate">{data.user.email}</p>}
          </div>
          <button
            type="button"
            aria-label="Close user details"
            onClick={onClose}
            className="ea-icon-btn h-8 w-8 shrink-0"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-5 overflow-y-auto p-5">
          {loading || !data ? (
            <div className="space-y-3">
              <div className="ea-skeleton h-16 w-full rounded-xl" />
              <div className="ea-skeleton h-28 w-full rounded-xl" />
              <div className="ea-skeleton h-28 w-full rounded-xl" />
            </div>
          ) : (
            <>
              {/* Status Badges & Recovery Actions */}
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="ea-badge">{data.user.role || "user"}</span>
                  {data.user.emailVerified ? (
                    <span className="ea-badge ea-badge-success">Verified</span>
                  ) : (
                    <span className="ea-badge ea-badge-warning">Unverified</span>
                  )}
                  {data.user.twoFactorEnabled ? (
                    <span className="ea-badge ea-badge-success">2FA On</span>
                  ) : (
                    <span className="ea-badge">2FA Off</span>
                  )}
                  {data.user.banned ? (
                    <span className="ea-badge ea-badge-danger">Banned</span>
                  ) : null}
                </div>

                <div className="flex flex-wrap gap-2">
                  {!data.user.emailVerified && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleVerifyEmail()}
                      className="ea-btn-secondary min-h-8 px-3 text-xs"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Verify email
                    </button>
                  )}
                  {Boolean(data.user.twoFactorEnabled) && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => setConfirmKind("reset-2fa")}
                      className="ea-btn-secondary min-h-8 px-3 text-xs"
                    >
                      <ShieldAlert className="h-3.5 w-3.5" />
                      Reset 2FA
                    </button>
                  )}
                  {impersonationEnabled && !isSelf && !isTargetAdmin && !data.user.banned && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleImpersonate()}
                      className="ea-btn-secondary min-h-8 px-3 text-xs"
                    >
                      <UserCheck className="h-3.5 w-3.5" />
                      Impersonate
                    </button>
                  )}
                  {!isSelf && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => setConfirmKind("delete")}
                      className="ea-btn-danger min-h-8 px-3 text-xs"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      Delete user
                    </button>
                  )}
                </div>
              </div>

              {/* Active Sessions */}
              <section className="space-y-2">
                <h2 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide">
                  <Monitor className="h-3.5 w-3.5" />
                  Sessions ({data.sessions.length})
                </h2>
                {data.sessions.length === 0 ? (
                  <p className="ea-hint">No active sessions.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {data.sessions.map((s) => (
                      <li
                        key={s.id}
                        className="rounded-lg border px-3 py-2 text-xs"
                        style={{
                          borderColor: "var(--border-subtle)",
                          background: "var(--bg-muted)",
                        }}
                      >
                        <div className="truncate font-medium">
                          {s.userAgent || "Unknown client"}
                        </div>
                        <div className="ea-hint mt-0.5">
                          {s.ipAddress || "No IP"} · Expires {formatShort(s.expiresAt)}
                          {s.impersonatedBy ? " · Impersonated" : ""}
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              {/* Linked Providers & Passkeys */}
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <section className="space-y-2">
                  <h2 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide">
                    <Link2 className="h-3.5 w-3.5" />
                    Auth Methods ({data.accounts.length})
                  </h2>
                  <div className="flex flex-wrap gap-1.5">
                    {data.accounts.map((a) => (
                      <span key={a.id} className="ea-chip">
                        {a.providerId}
                      </span>
                    ))}
                  </div>
                </section>
                <section className="space-y-2">
                  <h2 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide">
                    <Fingerprint className="h-3.5 w-3.5" />
                    Passkeys ({data.passkeys.length})
                  </h2>
                  {data.passkeys.length === 0 ? (
                    <p className="ea-hint">None registered.</p>
                  ) : (
                    <ul className="space-y-1 text-xs">
                      {data.passkeys.map((pk) => (
                        <li key={pk.id} className="truncate">
                          {pk.name || pk.deviceType}
                        </li>
                      ))}
                    </ul>
                  )}
                </section>
              </div>

              {/* API Keys */}
              <section className="space-y-2">
                <h2 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide">
                  <Key className="h-3.5 w-3.5" />
                  API Keys ({data.apiKeys.length})
                </h2>
                {data.apiKeys.length === 0 ? (
                  <p className="ea-hint">No API keys.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {data.apiKeys.map((k) => (
                      <li
                        key={k.id}
                        className="rounded-lg border px-3 py-2 text-xs"
                        style={{
                          borderColor: "var(--border-subtle)",
                          background: "var(--bg-muted)",
                        }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium">{k.name || "API Key"}</span>
                          <span className="font-mono text-[11px]">{k.start ?? "ea_"}...</span>
                        </div>
                        <div className="ea-hint mt-0.5">
                          {k.lastRequest
                            ? `Last used ${formatShort(k.lastRequest)} (${k.requestCount} calls)`
                            : "Never used"}
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              {/* Organizations */}
              {data.organizations.length > 0 && (
                <section className="space-y-2">
                  <h2 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide">
                    <Building2 className="h-3.5 w-3.5" />
                    Organizations ({data.organizations.length})
                  </h2>
                  <div className="flex flex-wrap gap-1.5">
                    {data.organizations.map((org) => (
                      <span key={org.organizationId} className="ea-badge">
                        {org.name} ({org.role})
                      </span>
                    ))}
                  </div>
                </section>
              )}

              {/* Recent Audit Activity */}
              <section className="space-y-2">
                <h2 className="text-xs font-semibold uppercase tracking-wide">
                  Recent activity ({data.auditLogs.length})
                </h2>
                {data.auditLogs.length === 0 ? (
                  <p className="ea-hint">No audit events recorded.</p>
                ) : (
                  <ul className="space-y-1">
                    {data.auditLogs.map((log) => (
                      <li key={log.id} className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-mono">{log.event}</span>
                        <span className="ea-hint">{formatShort(log.createdAt)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </>
          )}
        </div>
      </div>

      <ConfirmDialog
        open={confirmKind === "reset-2fa"}
        title="Reset two-step sign-in?"
        description={`This removes TOTP and backup codes for ${data?.user.email ?? "this user"} and signs them out everywhere.`}
        confirmLabel="Reset 2FA"
        tone="danger"
        busy={busy}
        onConfirm={() => void handleReset2fa()}
        onCancel={() => setConfirmKind(null)}
      />
      <ConfirmDialog
        open={confirmKind === "delete"}
        title="Permanently delete user?"
        description={`Delete ${data?.user.email ?? "this user"} and all associated sessions, passkeys, and API keys? This cannot be undone.`}
        confirmLabel="Delete user"
        tone="danger"
        busy={busy}
        onConfirm={() => void handleDeleteUser()}
        onCancel={() => setConfirmKind(null)}
      />
    </dialog>
  );
}
