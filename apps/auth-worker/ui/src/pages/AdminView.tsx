import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  Ban,
  CheckCircle2,
  Code2,
  KeyRound,
  Layers,
  Mail,
  RefreshCw,
  Search,
  Send,
  Shield,
  ShieldAlert,
  UserCheck,
  UserMinus,
  UserPlus,
  Users,
  XCircle,
} from "lucide-react";
import { type FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { ConfirmDialog } from "../components/ConfirmDialog.js";
import { ConnectAppPanel } from "../components/ConnectAppPanel.js";
import { InviteUserDialog } from "../components/InviteUserDialog.js";
import { type ProvidersCatalog, ProvidersPanel } from "../components/ProvidersPanel.js";
import { ThemeToggle } from "../components/ThemeToggle.js";
import type { PublicAuthConfig } from "../lib/api.js";

type AdminTab = "users" | "providers" | "connect" | "doctor" | "audit";

interface AdminUser {
  id: string;
  name: string;
  email: string;
  emailVerified: number;
  role: string;
  banned: number;
  createdAt: string;
}

interface DoctorCheck {
  check: string;
  status: "pass" | "warn" | "fail";
  message: string;
  fix?: string;
}

interface DoctorReport {
  ok: boolean;
  checkedAt: string;
  transport: {
    email: string;
    passwordHasher: string;
    rateLimitBinding: boolean;
    turnstile: boolean;
  };
  enabledProviders: string[];
  checks: DoctorCheck[];
}

interface AuditLogEntry {
  id: string;
  event: string;
  userId: string | null;
  actorType: string;
  country: string | null;
  colo: string | null;
  createdAt: string;
}

interface PendingAction {
  kind: "ban" | "revoke" | "role" | "send-reset" | "resend-verification";
  user: AdminUser;
  nextRole?: "admin" | "user";
}

interface AdminViewProps {
  config: PublicAuthConfig;
  currentUserId: string;
  onBackToAuth: () => void;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

function getInitials(name: string, email: string): string {
  const source = (name || email).trim();
  const parts = source.split(/\s+/).filter(Boolean);
  const first = parts[0];
  const second = parts[1];
  if (first && second) return `${first.charAt(0)}${second.charAt(0)}`.toUpperCase();
  return source.slice(0, 2).toUpperCase() || "U";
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

const NAV_ITEMS: Array<{
  id: AdminTab;
  label: string;
  shortLabel: string;
  description: string;
  Icon: typeof Users;
}> = [
  {
    id: "users",
    label: "Users",
    shortLabel: "Users",
    description: "Search accounts, invite users, manage roles, revoke sessions, or enforce bans.",
    Icon: Users,
  },
  {
    id: "providers",
    label: "Providers & Setup",
    shortLabel: "Providers",
    description: "Enable 16+ social logins or custom OIDC SSO with exact Callback URLs and CLI setup.",
    Icon: Layers,
  },
  {
    id: "connect",
    label: "Connect Your App",
    shortLabel: "Connect",
    description: "Drop-in snippets for Cloudflare Workers RPC, SPAs, external APIs, and AI agents.",
    Icon: Code2,
  },
  {
    id: "doctor",
    label: "Doctor Diagnostics",
    shortLabel: "Doctor",
    description: "Live security, database, email transport, and Cloudflare binding checks.",
    Icon: Activity,
  },
  {
    id: "audit",
    label: "Audit Logs",
    shortLabel: "Audit",
    description: "Recent security and authentication activity captured at the Cloudflare edge.",
    Icon: Shield,
  },
];

export function AdminView({ config, currentUserId, onBackToAuth, onToast }: AdminViewProps) {
  const [tab, setTab] = useState<AdminTab>("users");
  const [search, setSearch] = useState("");
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [providersCatalog, setProvidersCatalog] = useState<ProvidersCatalog | null>(null);
  const [doctor, setDoctor] = useState<DoctorReport | null>(null);
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [actionBusy, setActionBusy] = useState(false);
  const [pendingAction, setPendingAction] = useState<PendingAction | null>(null);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [dismissedBanner, setDismissedBanner] = useState(false);
  const [testEmailTo, setTestEmailTo] = useState("");
  const [testEmailBusy, setTestEmailBusy] = useState(false);
  const [testEmailResult, setTestEmailResult] = useState<{
    ok: boolean;
    message: string;
    code?: string;
    remediation?: string;
  } | null>(null);

  const loadDoctor = useCallback(async () => {
    const res = await fetch("/api/edge-auth/admin/doctor", { credentials: "include" });
    if (!res.ok) throw new Error("Unable to run doctor diagnostics.");
    const report = (await res.json()) as DoctorReport;
    setDoctor(report);
    return report;
  }, []);

  const loadTab = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      if (tab === "users") {
        const res = await fetch(
          `/api/edge-auth/admin/users?q=${encodeURIComponent(search)}`,
          { credentials: "include" },
        );
        if (!res.ok) throw new Error("Admin access required.");
        const data = (await res.json()) as { users: AdminUser[] };
        setUsers(data.users);
      } else if (tab === "providers") {
        const res = await fetch("/api/edge-auth/admin/providers", { credentials: "include" });
        if (!res.ok) throw new Error("Unable to load provider setup catalog.");
        setProvidersCatalog((await res.json()) as ProvidersCatalog);
      } else if (tab === "doctor") {
        await loadDoctor();
      } else if (tab === "audit") {
        const res = await fetch("/api/edge-auth/admin/audit-logs", { credentials: "include" });
        if (!res.ok) throw new Error("Unable to load audit logs.");
        const data = (await res.json()) as { logs: AuditLogEntry[] };
        setLogs(data.logs);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load admin data.");
    } finally {
      setLoading(false);
    }
  }, [tab, search, loadDoctor]);

  useEffect(() => {
    if (tab !== "connect") {
      void loadTab();
    }
  }, [tab, loadTab]);

  // Run lightweight initial doctor fetch once for the first-run onboarding callout
  useEffect(() => {
    if (!doctor) {
      void loadDoctor().catch(() => {
        // Non-blocking for initial dashboard load
      });
    }
  }, [doctor, loadDoctor]);

  const warningCount = useMemo(
    () => doctor?.checks.filter((c) => c.status !== "pass").length ?? 0,
    [doctor],
  );

  const userStats = useMemo(() => {
    let verified = 0;
    let admins = 0;
    for (const u of users) {
      if (u.emailVerified) verified++;
      if (u.role === "admin") admins++;
    }
    return { total: users.length, verified, admins };
  }, [users]);

  const handleSendTestEmail = async (e: FormEvent) => {
    e.preventDefault();
    setTestEmailBusy(true);
    setTestEmailResult(null);
    try {
      const res = await fetch("/api/edge-auth/admin/test-email", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(testEmailTo.trim() ? { to: testEmailTo.trim() } : {}),
      });
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        transport?: string;
        to?: string;
        code?: string;
        error?: string;
        remediation?: string;
      };
      if (res.ok && data.ok) {
        const msg = `Test email sent to ${data.to ?? "your email"} via ${data.transport ?? "active transport"}.`;
        setTestEmailResult({ ok: true, message: msg });
        onToast("success", msg);
      } else {
        const msg = data.error || "Test email delivery failed.";
        setTestEmailResult({
          ok: false,
          message: msg,
          code: data.code,
          remediation: data.remediation,
        });
        onToast("error", msg);
      }
    } finally {
      setTestEmailBusy(false);
    }
  };

  const executePendingAction = async () => {
    if (!pendingAction) return;
    setActionBusy(true);
    try {
      const { kind, user, nextRole } = pendingAction;
      if (kind === "ban") {
        const willBan = !user.banned;
        const res = await fetch(
          `/api/edge-auth/admin/users/${encodeURIComponent(user.id)}/ban`,
          {
            method: "POST",
            credentials: "include",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ banned: willBan }),
          },
        );
        const data = (await res.json().catch(() => ({}))) as { error?: string };
        if (!res.ok) {
          onToast("error", data.error || "Unable to update ban status.");
          return;
        }
        onToast("success", willBan ? `Banned ${user.email}.` : `Unbanned ${user.email}.`);
      } else if (kind === "revoke") {
        const res = await fetch(
          `/api/edge-auth/admin/users/${encodeURIComponent(user.id)}/revoke`,
          {
            method: "POST",
            credentials: "include",
          },
        );
        const data = (await res.json().catch(() => ({}))) as {
          revokedCount?: number;
          error?: string;
        };
        if (!res.ok) {
          onToast("error", data.error || "Unable to revoke sessions.");
          return;
        }
        onToast(
          "success",
          `Revoked ${data.revokedCount ?? 0} active session${data.revokedCount === 1 ? "" : "s"} for ${user.email}.`,
        );
      } else if (kind === "role" && nextRole) {
        const res = await fetch(
          `/api/edge-auth/admin/users/${encodeURIComponent(user.id)}/role`,
          {
            method: "POST",
            credentials: "include",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ role: nextRole }),
          },
        );
        const data = (await res.json().catch(() => ({}))) as { error?: string };
        if (!res.ok) {
          onToast("error", data.error || "Unable to update role.");
          return;
        }
        onToast("success", `Updated ${user.email} role to ${nextRole}.`);
      } else if (kind === "send-reset") {
        const res = await fetch(
          `/api/edge-auth/admin/users/${encodeURIComponent(user.id)}/send-reset`,
          {
            method: "POST",
            credentials: "include",
          },
        );
        const data = (await res.json().catch(() => ({}))) as {
          transport?: string;
          error?: string;
        };
        if (!res.ok) {
          onToast("error", data.error || "Unable to send password reset email.");
          return;
        }
        onToast(
          "success",
          `Password reset email sent to ${user.email}${data.transport ? ` via ${data.transport}` : ""}.`,
        );
      } else if (kind === "resend-verification") {
        const res = await fetch(
          `/api/edge-auth/admin/users/${encodeURIComponent(user.id)}/resend-verification`,
          {
            method: "POST",
            credentials: "include",
          },
        );
        const data = (await res.json().catch(() => ({}))) as {
          transport?: string;
          error?: string;
        };
        if (!res.ok) {
          onToast("error", data.error || "Unable to resend verification email.");
          return;
        }
        onToast(
          "success",
          `Verification email resent to ${user.email}${data.transport ? ` via ${data.transport}` : ""}.`,
        );
      }
      await loadTab();
    } finally {
      setActionBusy(false);
      setPendingAction(null);
    }
  };

  const activeNav = NAV_ITEMS.find((item) => item.id === tab) ?? {
    id: "users" as const,
    label: "Users",
    shortLabel: "Users",
    description: "Search accounts, manage admin roles, revoke sessions, or enforce bans.",
    Icon: Users,
  };

  const dialogCopy = useMemo(() => {
    if (!pendingAction) return null;
    const { kind, user, nextRole } = pendingAction;
    if (kind === "ban") {
      return user.banned
        ? {
            title: "Unban user account?",
            description: `${user.email} will be allowed to sign in again.`,
            confirmLabel: "Unban user",
            tone: "default" as const,
          }
        : {
            title: "Ban user and revoke sessions?",
            description: `${user.email} will be blocked from signing in and all active sessions will be terminated immediately.`,
            confirmLabel: "Ban user",
            tone: "danger" as const,
          };
    }
    if (kind === "revoke") {
      return {
        title: "Revoke all active sessions?",
        description: `${user.email} will be signed out across every browser and device immediately.`,
        confirmLabel: "Revoke sessions",
        tone: "danger" as const,
      };
    }
    if (kind === "send-reset") {
      return {
        title: "Send password reset email?",
        description: `Send a password reset link to ${user.email} using your active email transport.`,
        confirmLabel: "Send reset link",
        tone: "default" as const,
      };
    }
    if (kind === "resend-verification") {
      return {
        title: "Resend email verification?",
        description: `Send a fresh email verification link to ${user.email}.`,
        confirmLabel: "Resend verification",
        tone: "default" as const,
      };
    }
    return {
      title: nextRole === "admin" ? "Promote user to admin?" : "Demote admin to user?",
      description:
        nextRole === "admin"
          ? `${user.email} will gain full access to the Admin Dashboard, user management, and diagnostics.`
          : `${user.email} will lose access to the Admin Dashboard.`,
      confirmLabel: nextRole === "admin" ? "Promote to admin" : "Demote to user",
      tone: nextRole === "admin" ? ("default" as const) : ("danger" as const),
    };
  }, [pendingAction]);

  return (
    <div className="min-h-screen lg:flex">
      {/* Desktop Left Navigation Rail */}
      <aside
        className="hidden lg:sticky lg:top-0 lg:flex lg:h-screen lg:w-64 lg:shrink-0 lg:flex-col lg:border-r"
        style={{ background: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
      >
        <div
          className="flex items-center gap-3 border-b px-5 py-5"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          <div
            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl"
            style={{ background: "var(--brand-accent)", color: "var(--brand-ink)" }}
          >
            <Shield className="h-4.5 w-4.5" />
          </div>
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold tracking-tight">{config.brandName}</div>
            <div className="text-[11px]" style={{ color: "var(--text-tertiary)" }}>
              Admin Console
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3" aria-label="Admin sections">
          {NAV_ITEMS.map(({ id, label, Icon }) => {
            const active = tab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                className="flex min-h-[42px] w-full items-center justify-between gap-2.5 rounded-xl px-3 text-sm font-medium transition cursor-pointer"
                style={{
                  background: active ? "var(--bg-muted)" : "transparent",
                  color: active ? "var(--text-primary)" : "var(--text-secondary)",
                }}
              >
                <span className="flex items-center gap-2.5">
                  <Icon
                    className="h-4 w-4"
                    style={{ color: active ? "var(--brand-accent)" : "var(--text-tertiary)" }}
                  />
                  {label}
                </span>
                {id === "doctor" && warningCount > 0 && (
                  <span className="rounded-full bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-600 dark:text-amber-400">
                    {warningCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div
          className="space-y-2 border-t p-3"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          {config.devInboxEnabled && (
            <a
              href="/__dev/emails"
              className="ea-btn-secondary min-h-[38px] w-full justify-start px-3 font-mono text-xs"
            >
              Dev Email Inbox
            </a>
          )}
          <button
            type="button"
            onClick={onBackToAuth}
            className="ea-btn-secondary min-h-[38px] w-full justify-start px-3 text-xs"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Account View
          </button>
        </div>
      </aside>

      {/* Main Content Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Mobile & Tablet Sticky Header + Horizontal Pill Nav */}
        <header
          className="sticky top-0 z-20 border-b backdrop-blur-md lg:hidden"
          style={{
            background: "color-mix(in srgb, var(--bg-surface) 90%, transparent)",
            borderColor: "var(--border-subtle)",
          }}
        >
          <div className="flex items-center justify-between gap-3 px-4 py-3">
            <div className="flex min-w-0 items-center gap-2.5">
              <div
                className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg"
                style={{ background: "var(--brand-accent)", color: "var(--brand-ink)" }}
              >
                <Shield className="h-4 w-4" />
              </div>
              <span className="truncate text-sm font-semibold tracking-tight">
                {config.brandName} Admin
              </span>
            </div>
            <div className="flex items-center gap-2">
              {config.devInboxEnabled && (
                <a
                  href="/__dev/emails"
                  className="ea-btn-secondary h-10 !min-h-0 px-2.5 font-mono text-xs"
                >
                  Inbox
                </a>
              )}
              <button
                type="button"
                onClick={onBackToAuth}
                className="ea-btn-secondary h-10 !min-h-0 px-2.5 text-xs"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                Account
              </button>
              <ThemeToggle />
            </div>
          </div>

          <nav
            className="flex gap-1.5 overflow-x-auto px-4 pb-3"
            aria-label="Admin sections"
          >
            {NAV_ITEMS.map(({ id, shortLabel, Icon }) => {
              const active = tab === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => setTab(id)}
                  className="inline-flex min-h-[40px] shrink-0 items-center gap-1.5 rounded-xl border px-3 text-xs font-medium transition cursor-pointer"
                  style={{
                    background: active ? "var(--brand-accent)" : "var(--bg-muted)",
                    color: active ? "var(--brand-ink)" : "var(--text-primary)",
                    borderColor: active ? "var(--brand-accent)" : "var(--border-subtle)",
                  }}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {shortLabel}
                  {id === "doctor" && warningCount > 0 && (
                    <span
                      className="rounded-full px-1.5 py-0.2 font-mono text-[10px] font-bold"
                      style={{
                        background: active ? "rgba(0,0,0,0.14)" : "rgba(245, 158, 11, 0.2)",
                        color: active ? "var(--brand-ink)" : "#d97706",
                      }}
                    >
                      {warningCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </header>

        {/* Desktop Content Top Bar */}
        <div
          className="hidden items-center justify-between border-b px-8 py-5 lg:flex"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          <div>
            <h1 className="text-lg font-semibold tracking-tight">{activeNav.label}</h1>
            <p className="mt-0.5 text-xs" style={{ color: "var(--text-secondary)" }}>
              {activeNav.description}
            </p>
          </div>
          <ThemeToggle />
        </div>

        {/* Page Body */}
        <main className="mx-auto w-full max-w-5xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {/* Mobile Section Title */}
          <div className="mb-5 lg:hidden">
            <h1 className="text-lg font-semibold tracking-tight">{activeNav.label}</h1>
            <p className="mt-0.5 text-xs" style={{ color: "var(--text-secondary)" }}>
              {activeNav.description}
            </p>
          </div>

          {/* First-Run Onboarding Callout Banner */}
          {!dismissedBanner && doctor && warningCount > 0 && tab !== "doctor" && (
            <div
              className="mb-6 flex flex-col gap-3 rounded-2xl border p-4 sm:flex-row sm:items-center sm:justify-between"
              style={{
                background: "color-mix(in srgb, var(--brand-accent) 8%, var(--bg-surface))",
                borderColor: "color-mix(in srgb, var(--brand-accent) 30%, var(--border-subtle))",
              }}
            >
              <div className="flex items-start gap-3">
                <ShieldAlert
                  className="mt-0.5 h-5 w-5 shrink-0"
                  style={{ color: "var(--brand-accent)" }}
                />
                <div className="text-xs leading-relaxed">
                  <div className="font-semibold">
                    {warningCount} production setup recommendation{warningCount === 1 ? "" : "s"}
                  </div>
                  <p className="mt-0.5" style={{ color: "var(--text-secondary)" }}>
                    Review email delivery, OAuth providers, and Turnstile protection before going live.
                  </p>
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <button
                  type="button"
                  onClick={() => setTab("doctor")}
                  className="ea-btn-primary min-h-[36px] px-3 text-xs"
                >
                  Open Doctor
                </button>
                <button
                  type="button"
                  onClick={() => setDismissedBanner(true)}
                  className="ea-btn-secondary min-h-[36px] px-2.5 text-xs"
                >
                  Dismiss
                </button>
              </div>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="mb-5 rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-600 dark:text-red-400"
            >
              {error}
            </div>
          )}

          {/* PROVIDERS TAB */}
          {tab === "providers" &&
            (loading && !providersCatalog ? (
              <div className="space-y-3">
                <div className="ea-skeleton h-28 w-full rounded-2xl" />
                <div className="ea-skeleton h-40 w-full rounded-2xl" />
              </div>
            ) : providersCatalog ? (
              <ProvidersPanel catalog={providersCatalog} onToast={onToast} />
            ) : null)}

          {/* CONNECT TAB */}
          {tab === "connect" && <ConnectAppPanel onToast={onToast} />}

          {/* USERS TAB */}
          {tab === "users" && (
            <section className="space-y-5">
              {/* Compact Metrics Strip */}
              <div className="grid grid-cols-3 gap-3">
                {[
                  { label: "Loaded users", value: userStats.total },
                  { label: "Verified", value: userStats.verified },
                  { label: "Admins", value: userStats.admins },
                ].map((stat) => (
                  <div key={stat.label} className="ea-card rounded-xl px-4 py-3">
                    <div className="text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                      {stat.label}
                    </div>
                    <div className="mt-1 font-mono text-xl font-semibold tabular-nums">
                      {stat.value}
                    </div>
                  </div>
                ))}
              </div>

              {/* Search, Refresh & Invite Bar */}
              <div className="flex flex-col gap-2.5 sm:flex-row">
                <div className="relative flex-1">
                  <Search
                    className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2"
                    style={{ color: "var(--text-tertiary)" }}
                  />
                  <input
                    type="search"
                    enterKeyHint="search"
                    aria-label="Search users"
                    placeholder="Search users by email or name..."
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    className="ea-input pl-10"
                  />
                </div>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => void loadTab()}
                    className="ea-btn-secondary min-h-[44px] flex-1 px-4 sm:flex-none"
                  >
                    <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
                    Refresh
                  </button>
                  <button
                    type="button"
                    onClick={() => setInviteOpen(true)}
                    className="ea-btn-primary min-h-[44px] flex-1 px-4 text-sm sm:flex-none"
                  >
                    <UserPlus className="h-4 w-4" />
                    Invite user
                  </button>
                </div>
              </div>

              {loading && users.length === 0 ? (
                <div className="space-y-2.5">
                  <div className="ea-skeleton h-16 w-full rounded-xl" />
                  <div className="ea-skeleton h-16 w-full rounded-xl" />
                  <div className="ea-skeleton h-16 w-full rounded-xl" />
                </div>
              ) : (
                <>
                  {/* Desktop Table */}
                  <div className="ea-card hidden overflow-x-auto rounded-2xl md:block">
                    <table className="w-full text-left text-sm">
                      <thead
                        className="border-b text-[11px] font-semibold uppercase tracking-wider"
                        style={{
                          background: "var(--bg-muted)",
                          borderColor: "var(--border-subtle)",
                          color: "var(--text-secondary)",
                        }}
                      >
                        <tr>
                          <th className="px-4 py-3">User</th>
                          <th className="px-4 py-3">Role</th>
                          <th className="px-4 py-3">Status</th>
                          <th className="px-4 py-3 text-right">Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {users.map((u) => {
                          const isSelf = u.id === currentUserId;
                          const nextRole = u.role === "admin" ? "user" : "admin";
                          return (
                            <tr
                              key={u.id}
                              className="border-b last:border-b-0"
                              style={{ borderColor: "var(--border-subtle)" }}
                            >
                              <td className="px-4 py-3.5">
                                <div className="flex items-center gap-3">
                                  <div
                                    className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-xs font-semibold"
                                    style={{
                                      background: "var(--bg-muted)",
                                      color: "var(--text-primary)",
                                    }}
                                  >
                                    {getInitials(u.name, u.email)}
                                  </div>
                                  <div className="min-w-0">
                                    <div className="flex items-center gap-1.5 font-medium">
                                      <span className="truncate">{u.name || "Unnamed"}</span>
                                      {isSelf && (
                                        <span
                                          className="rounded px-1.5 py-0.5 text-[10px] font-semibold"
                                          style={{
                                            background: "var(--bg-muted)",
                                            color: "var(--text-secondary)",
                                          }}
                                        >
                                          You
                                        </span>
                                      )}
                                    </div>
                                    <div
                                      className="truncate text-xs"
                                      style={{ color: "var(--text-secondary)" }}
                                    >
                                      {u.email}
                                    </div>
                                  </div>
                                </div>
                              </td>
                              <td className="px-4 py-3.5">
                                <span
                                  className="inline-flex rounded-full px-2.5 py-0.5 font-mono text-[11px] font-semibold uppercase"
                                  style={{
                                    background:
                                      u.role === "admin"
                                        ? "color-mix(in srgb, var(--brand-accent) 16%, transparent)"
                                        : "var(--bg-muted)",
                                    color:
                                      u.role === "admin"
                                        ? "var(--brand-accent-text)"
                                        : "var(--text-secondary)",
                                  }}
                                >
                                  {u.role}
                                </span>
                              </td>
                              <td className="px-4 py-3.5 text-xs">
                                {u.banned ? (
                                  <span className="inline-flex rounded-full bg-red-500/15 px-2.5 py-0.5 font-medium text-red-600 dark:text-red-400">
                                    Banned
                                  </span>
                                ) : u.emailVerified ? (
                                  <span className="inline-flex rounded-full bg-emerald-500/15 px-2.5 py-0.5 font-medium text-emerald-700 dark:text-emerald-400">
                                    Verified
                                  </span>
                                ) : (
                                  <span className="inline-flex rounded-full bg-amber-500/15 px-2.5 py-0.5 font-medium text-amber-700 dark:text-amber-400">
                                    Unverified
                                  </span>
                                )}
                              </td>
                              <td className="px-4 py-3.5 text-right">
                                <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                                  {!u.emailVerified && (
                                    <button
                                      type="button"
                                      title="Resend email verification link"
                                      onClick={() =>
                                        setPendingAction({ kind: "resend-verification", user: u })
                                      }
                                      className="ea-btn-secondary min-h-[34px] px-2.5 text-xs"
                                    >
                                      <Send className="h-3.5 w-3.5" />
                                      Verify
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    title="Send password reset email"
                                    onClick={() =>
                                      setPendingAction({ kind: "send-reset", user: u })
                                    }
                                    className="ea-btn-secondary min-h-[34px] px-2.5 text-xs"
                                  >
                                    <Mail className="h-3.5 w-3.5" />
                                    Reset
                                  </button>
                                  <button
                                    type="button"
                                    disabled={isSelf && u.role === "admin"}
                                    title={
                                      isSelf && u.role === "admin"
                                        ? "Cannot demote your own account"
                                        : nextRole === "admin"
                                          ? "Promote to admin"
                                          : "Demote to user"
                                    }
                                    onClick={() =>
                                      setPendingAction({ kind: "role", user: u, nextRole })
                                    }
                                    className="ea-btn-secondary min-h-[34px] px-2.5 text-xs"
                                  >
                                    {nextRole === "admin" ? (
                                      <UserCheck className="h-3.5 w-3.5" />
                                    ) : (
                                      <UserMinus className="h-3.5 w-3.5" />
                                    )}
                                    {nextRole === "admin" ? "Promote" : "Demote"}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setPendingAction({ kind: "revoke", user: u })}
                                    className="ea-btn-secondary min-h-[34px] px-2.5 text-xs"
                                  >
                                    <KeyRound className="h-3.5 w-3.5" />
                                    Revoke
                                  </button>
                                  <button
                                    type="button"
                                    disabled={isSelf}
                                    title={isSelf ? "Cannot ban your own account" : undefined}
                                    onClick={() => setPendingAction({ kind: "ban", user: u })}
                                    className="inline-flex min-h-[34px] items-center gap-1 rounded-[10px] border px-2.5 text-xs font-medium text-red-600 transition hover:bg-red-500/10 disabled:opacity-40 dark:text-red-400 cursor-pointer disabled:cursor-not-allowed"
                                    style={{ borderColor: "var(--border-subtle)" }}
                                  >
                                    <Ban className="h-3.5 w-3.5" />
                                    {u.banned ? "Unban" : "Ban"}
                                  </button>
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                        {users.length === 0 && (
                          <tr>
                            <td
                              colSpan={4}
                              className="px-4 py-10 text-center text-sm"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              No users match your search.
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>

                  {/* Mobile Card Stack */}
                  <div className="space-y-3 md:hidden">
                    {users.map((u) => {
                      const isSelf = u.id === currentUserId;
                      const nextRole = u.role === "admin" ? "user" : "admin";
                      return (
                        <article key={u.id} className="ea-card rounded-2xl p-4">
                          <div className="flex items-start justify-between gap-3">
                            <div className="flex min-w-0 items-center gap-3">
                              <div
                                className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full text-xs font-semibold"
                                style={{ background: "var(--bg-muted)" }}
                              >
                                {getInitials(u.name, u.email)}
                              </div>
                              <div className="min-w-0">
                                <div className="truncate text-sm font-semibold">
                                  {u.name || "Unnamed"} {isSelf ? "(You)" : ""}
                                </div>
                                <div
                                  className="truncate text-xs"
                                  style={{ color: "var(--text-secondary)" }}
                                >
                                  {u.email}
                                </div>
                              </div>
                            </div>
                          </div>

                          <div className="mt-3 flex flex-wrap gap-1.5 text-[11px]">
                            <span
                              className="rounded-full px-2 py-0.5 font-mono font-semibold uppercase"
                              style={{
                                background:
                                  u.role === "admin"
                                    ? "color-mix(in srgb, var(--brand-accent) 16%, transparent)"
                                    : "var(--bg-muted)",
                                color:
                                  u.role === "admin"
                                    ? "var(--brand-accent-text)"
                                    : "var(--text-secondary)",
                              }}
                            >
                              {u.role}
                            </span>
                            {u.banned ? (
                              <span className="rounded-full bg-red-500/15 px-2 py-0.5 font-medium text-red-600 dark:text-red-400">
                                Banned
                              </span>
                            ) : u.emailVerified ? (
                              <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 font-medium text-emerald-700 dark:text-emerald-400">
                                Verified
                              </span>
                            ) : (
                              <span className="rounded-full bg-amber-500/15 px-2 py-0.5 font-medium text-amber-700 dark:text-amber-400">
                                Unverified
                              </span>
                            )}
                          </div>

                          <div className="mt-4 grid grid-cols-3 gap-2">
                            <button
                              type="button"
                              onClick={() => setPendingAction({ kind: "send-reset", user: u })}
                              className="ea-btn-secondary min-h-[40px] px-2 text-xs"
                            >
                              Reset pw
                            </button>
                            {!u.emailVerified ? (
                              <button
                                type="button"
                                onClick={() =>
                                  setPendingAction({ kind: "resend-verification", user: u })
                                }
                                className="ea-btn-secondary min-h-[40px] px-2 text-xs"
                              >
                                Verify
                              </button>
                            ) : (
                              <button
                                type="button"
                                disabled={isSelf && u.role === "admin"}
                                onClick={() =>
                                  setPendingAction({ kind: "role", user: u, nextRole })
                                }
                                className="ea-btn-secondary min-h-[40px] px-2 text-xs"
                              >
                                {nextRole === "admin" ? "Promote" : "Demote"}
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => setPendingAction({ kind: "revoke", user: u })}
                              className="ea-btn-secondary min-h-[40px] px-2 text-xs"
                            >
                              Revoke
                            </button>
                          </div>

                          <div className="mt-2 grid grid-cols-2 gap-2">
                            {!u.emailVerified && (
                              <button
                                type="button"
                                disabled={isSelf && u.role === "admin"}
                                onClick={() =>
                                  setPendingAction({ kind: "role", user: u, nextRole })
                                }
                                className="ea-btn-secondary min-h-[40px] px-2 text-xs"
                              >
                                {nextRole === "admin" ? "Promote" : "Demote"}
                              </button>
                            )}
                            <button
                              type="button"
                              disabled={isSelf}
                              onClick={() => setPendingAction({ kind: "ban", user: u })}
                              className={`inline-flex min-h-[40px] items-center justify-center gap-1 rounded-[10px] border px-2 text-xs font-medium text-red-600 transition hover:bg-red-500/10 disabled:opacity-40 dark:text-red-400 cursor-pointer disabled:cursor-not-allowed ${
                                u.emailVerified ? "col-span-2" : ""
                              }`}
                              style={{ borderColor: "var(--border-subtle)" }}
                            >
                              {u.banned ? "Unban user" : "Ban user"}
                            </button>
                          </div>
                        </article>
                      );
                    })}
                    {users.length === 0 && (
                      <div
                        className="ea-card rounded-2xl p-8 text-center text-sm"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        No users match your search.
                      </div>
                    )}
                  </div>
                </>
              )}
            </section>
          )}

          {/* DOCTOR TAB */}
          {tab === "doctor" && (
            <section className="space-y-5">
              {loading && !doctor ? (
                <div className="space-y-3">
                  <div className="ea-skeleton h-20 w-full rounded-2xl" />
                  <div className="ea-skeleton h-24 w-full rounded-2xl" />
                  <div className="ea-skeleton h-24 w-full rounded-2xl" />
                </div>
              ) : doctor ? (
                <>
                  {/* Runtime Configuration Summary */}
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                    {[
                      { label: "Email transport", value: doctor.transport.email },
                      { label: "Password hasher", value: doctor.transport.passwordHasher },
                      {
                        label: "Edge rate limit",
                        value: doctor.transport.rateLimitBinding ? "Active" : "Optional",
                      },
                      {
                        label: "Turnstile WAF",
                        value: doctor.transport.turnstile ? "Active" : "Off",
                      },
                    ].map((item) => (
                      <div key={item.label} className="ea-card rounded-xl p-3.5">
                        <div
                          className="text-[11px] font-medium"
                          style={{ color: "var(--text-secondary)" }}
                        >
                          {item.label}
                        </div>
                        <div className="mt-1 truncate font-mono text-xs font-semibold">
                          {item.value}
                        </div>
                      </div>
                    ))}
                  </div>

                  {/* Send Test Email Card (verifies Cloudflare Email Service / Resend / Dev Inbox) */}
                  <div className="ea-card rounded-2xl p-4 sm:p-5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Mail className="h-4 w-4" style={{ color: "var(--brand-accent-text)" }} />
                        <h2 className="text-sm font-semibold tracking-tight">
                          Test Email Delivery
                        </h2>
                      </div>
                      <span
                        className="rounded-full px-2.5 py-0.5 font-mono text-[11px] font-medium"
                        style={{
                          background: "var(--bg-muted)",
                          color: "var(--text-secondary)",
                        }}
                      >
                        {doctor.transport.email}
                      </span>
                    </div>
                    <p
                      className="mt-1 text-xs leading-relaxed"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      Verify Cloudflare Email Service domain onboarding, DNS (SPF/DKIM/DMARC), or
                      Resend delivery in one click. Leave blank to send to your admin email.
                    </p>
                    <form
                      onSubmit={(e) => void handleSendTestEmail(e)}
                      className="mt-3.5 flex flex-col gap-2.5 sm:flex-row"
                    >
                      <input
                        type="email"
                        spellCheck={false}
                        aria-label="Test email recipient"
                        placeholder="Recipient email (defaults to your admin email)"
                        value={testEmailTo}
                        onChange={(e) => setTestEmailTo(e.target.value)}
                        className="ea-input flex-1"
                      />
                      <button
                        type="submit"
                        disabled={testEmailBusy}
                        className="ea-btn-primary min-h-[44px] shrink-0 px-4 text-sm"
                      >
                        <Send className="h-4 w-4" />
                        {testEmailBusy ? "Sending..." : "Send test email"}
                      </button>
                    </form>
                    {testEmailResult && (
                      <div
                        role="status"
                        className={`mt-3 rounded-xl border p-3 text-xs leading-relaxed ${
                          testEmailResult.ok
                            ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                            : "border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400"
                        }`}
                      >
                        <div className="font-medium">
                          {testEmailResult.code ? `[${testEmailResult.code}] ` : ""}
                          {testEmailResult.message}
                        </div>
                        {testEmailResult.remediation && (
                          <div className="mt-1 opacity-90">{testEmailResult.remediation}</div>
                        )}
                      </div>
                    )}
                  </div>

                  {/* Diagnostic Checks */}
                  <div className="space-y-3">
                    {doctor.checks.map((chk) => (
                      <article key={chk.check} className="ea-card rounded-2xl p-4 sm:p-5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            {chk.status === "pass" ? (
                              <CheckCircle2 className="h-4 w-4 text-emerald-500" />
                            ) : chk.status === "warn" ? (
                              <AlertTriangle className="h-4 w-4 text-amber-500" />
                            ) : (
                              <XCircle className="h-4 w-4 text-red-500" />
                            )}
                            <span className="font-mono text-sm font-semibold">{chk.check}</span>
                          </div>
                          <span
                            className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase ${
                              chk.status === "pass"
                                ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
                                : chk.status === "warn"
                                  ? "bg-amber-500/15 text-amber-700 dark:text-amber-400"
                                  : "bg-red-500/15 text-red-600 dark:text-red-400"
                            }`}
                          >
                            {chk.status}
                          </span>
                        </div>
                        <p
                          className="mt-2 text-sm leading-relaxed"
                          style={{ color: "var(--text-secondary)" }}
                        >
                          {chk.message}
                        </p>
                        {chk.fix && (
                          <pre className="mt-3 overflow-x-auto rounded-xl bg-[#0d0e12] p-3 font-mono text-xs text-zinc-100">
                            <code>{chk.fix}</code>
                          </pre>
                        )}
                      </article>
                    ))}
                  </div>
                </>
              ) : null}
            </section>
          )}

          {/* AUDIT LOGS TAB */}
          {tab === "audit" && (
            <section className="space-y-4">
              {loading && logs.length === 0 ? (
                <div className="space-y-2.5">
                  <div className="ea-skeleton h-14 w-full rounded-xl" />
                  <div className="ea-skeleton h-14 w-full rounded-xl" />
                  <div className="ea-skeleton h-14 w-full rounded-xl" />
                </div>
              ) : (
                <>
                  {/* Desktop Audit Table */}
                  <div className="ea-card hidden overflow-x-auto rounded-2xl md:block">
                    <table className="w-full text-left text-xs">
                      <thead
                        className="border-b text-[11px] font-semibold uppercase tracking-wider"
                        style={{
                          background: "var(--bg-muted)",
                          borderColor: "var(--border-subtle)",
                          color: "var(--text-secondary)",
                        }}
                      >
                        <tr>
                          <th className="px-4 py-3">Time</th>
                          <th className="px-4 py-3">Event</th>
                          <th className="px-4 py-3">Actor</th>
                          <th className="px-4 py-3">Edge</th>
                        </tr>
                      </thead>
                      <tbody>
                        {logs.map((entry) => (
                          <tr
                            key={entry.id}
                            className="border-b last:border-b-0"
                            style={{ borderColor: "var(--border-subtle)" }}
                          >
                            <td
                              className="whitespace-nowrap px-4 py-3 font-mono"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              {formatShortTime(entry.createdAt)}
                            </td>
                            <td className="px-4 py-3 font-mono font-semibold">{entry.event}</td>
                            <td className="px-4 py-3">
                              {entry.actorType}{" "}
                              {entry.userId ? (
                                <span
                                  className="font-mono"
                                  style={{ color: "var(--text-tertiary)" }}
                                >
                                  ({entry.userId.slice(0, 8)}…)
                                </span>
                              ) : null}
                            </td>
                            <td
                              className="whitespace-nowrap px-4 py-3 font-mono"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              {[entry.country, entry.colo].filter(Boolean).join(" / ") || "local"}
                            </td>
                          </tr>
                        ))}
                        {logs.length === 0 && (
                          <tr>
                            <td
                              colSpan={4}
                              className="px-4 py-10 text-center text-sm"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              No audit events recorded yet.
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>

                  {/* Mobile Audit Cards */}
                  <div className="space-y-2.5 md:hidden">
                    {logs.map((entry) => (
                      <article key={entry.id} className="ea-card rounded-xl p-3.5 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-semibold">{entry.event}</span>
                          <span
                            className="font-mono text-[11px]"
                            style={{ color: "var(--text-tertiary)" }}
                          >
                            {[entry.country, entry.colo].filter(Boolean).join(" / ") || "local"}
                          </span>
                        </div>
                        <div
                          className="mt-1.5 flex items-center justify-between gap-2 text-[11px]"
                          style={{ color: "var(--text-secondary)" }}
                        >
                          <span>
                            {entry.actorType}
                            {entry.userId ? ` · ${entry.userId.slice(0, 8)}…` : ""}
                          </span>
                          <span className="font-mono">{formatShortTime(entry.createdAt)}</span>
                        </div>
                      </article>
                    ))}
                    {logs.length === 0 && (
                      <div
                        className="ea-card rounded-2xl p-8 text-center text-sm"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        No audit events recorded yet.
                      </div>
                    )}
                  </div>
                </>
              )}
            </section>
          )}
        </main>
      </div>

      {/* Native <dialog> Confirmation Modal for Ban / Revoke / Role / Email actions */}
      <ConfirmDialog
        open={Boolean(pendingAction && dialogCopy)}
        title={dialogCopy?.title ?? ""}
        description={dialogCopy?.description ?? ""}
        confirmLabel={dialogCopy?.confirmLabel ?? "Confirm"}
        tone={dialogCopy?.tone ?? "danger"}
        busy={actionBusy}
        onConfirm={() => void executePendingAction()}
        onCancel={() => setPendingAction(null)}
      />

      {/* Native <dialog> Modal for Admin User Invitations */}
      <InviteUserDialog
        open={inviteOpen}
        onClose={() => setInviteOpen(false)}
        onInvited={() => loadTab()}
        onToast={onToast}
      />
    </div>
  );
}
