import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Ban,
  Bot,
  Building2,
  CheckCircle2,
  Code2,
  Download,
  Eye,
  Inbox,
  KeyRound,
  Layers,
  ListChecks,
  LogOut,
  Mail,
  RefreshCw,
  ScrollText,
  Search,
  Send,
  Shield,
  ShieldAlert,
  User,
  UserCheck,
  UserMinus,
  UserPlus,
  Users,
  Webhook,
  XCircle,
} from "lucide-react";
import { type FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import {
  AdminOAuthClientsTab,
  AdminOrganizationsTab,
  AdminWaitlistTab,
  AdminWebhooksTab,
} from "../components/AdminExtrasPanel.js";
import { ConfirmDialog } from "../components/ConfirmDialog.js";
import { ConnectAppPanel } from "../components/ConnectAppPanel.js";
import { InviteUserDialog } from "../components/InviteUserDialog.js";
import { type ProvidersCatalog, ProvidersPanel } from "../components/ProvidersPanel.js";
import { type RowActionItem, RowActions } from "../components/RowActions.js";
import { ThemeToggle } from "../components/ThemeToggle.js";
import { UserDetailDialog } from "../components/UserDetailDialog.js";
import type { PublicAuthConfig } from "../lib/api.js";

type AdminTab =
  | "users"
  | "organizations"
  | "waitlist"
  | "oauth-clients"
  | "webhooks"
  | "providers"
  | "connect"
  | "doctor"
  | "audit";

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
  onImpersonated?: () => Promise<void>;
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

function formatShortDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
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
    description: "Invite people, inspect accounts, manage roles and control access.",
    Icon: Users,
  },
  {
    id: "organizations",
    label: "Organizations",
    shortLabel: "Orgs",
    description: "Multi-tenant workspaces, member counts, and pending invitations.",
    Icon: Building2,
  },
  {
    id: "waitlist",
    label: "Waitlist",
    shortLabel: "Waitlist",
    description: "Approve early-access signups and issue single-use invite codes.",
    Icon: ListChecks,
  },
  {
    id: "oauth-clients",
    label: "OAuth / MCP",
    shortLabel: "OAuth",
    description: "Registered OAuth 2.1 and remote MCP clients.",
    Icon: KeyRound,
  },
  {
    id: "webhooks",
    label: "Webhooks",
    shortLabel: "Webhooks",
    description: "Inspect lifecycle webhook deliveries, test pings, and replay failures.",
    Icon: Webhook,
  },
  {
    id: "providers",
    label: "Providers & Setup",
    shortLabel: "Providers",
    description: "Sign-in methods, social logins and enterprise SSO.",
    Icon: Layers,
  },
  {
    id: "connect",
    label: "Connect Your App",
    shortLabel: "Connect",
    description: "Copy-paste setup for Workers, SPAs, APIs and agents.",
    Icon: Code2,
  },
  {
    id: "doctor",
    label: "Doctor Diagnostics",
    shortLabel: "Doctor",
    description: "Live checks for secrets, database, email and bindings.",
    Icon: Activity,
  },
  {
    id: "audit",
    label: "Audit Logs",
    shortLabel: "Audit",
    description: "Recent sign-ups, admin actions, key changes, and exports.",
    Icon: Shield,
  },
];

export function AdminView({
  config,
  currentUserId,
  onBackToAuth,
  onImpersonated,
  onToast,
}: AdminViewProps) {
  const [tab, setTab] = useState<AdminTab>("users");
  const [selectedUserId, setSelectedUserId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [userFilter, setUserFilter] = useState<"all" | "admin" | "unverified" | "banned">("all");
  const [usersNextOffset, setUsersNextOffset] = useState<number | null>(null);
  const [serverStats, setServerStats] = useState<{
    total: number;
    verified: number;
    admins: number;
  } | null>(null);
  const [logsNextOffset, setLogsNextOffset] = useState<number | null>(null);
  const [logFilter, setLogFilter] = useState<
    "" | "user" | "admin" | "apikey" | "session" | "email"
  >("");
  const [loadingMore, setLoadingMore] = useState(false);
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

  const visibleNavItems = useMemo(
    () =>
      NAV_ITEMS.filter((item) => {
        if (item.id === "organizations") return Boolean(config.organizationsEnabled);
        if (item.id === "waitlist") return Boolean(config.waitlistEnabled);
        if (item.id === "oauth-clients") return Boolean(config.oauthProviderEnabled);
        return true;
      }),
    [config.organizationsEnabled, config.waitlistEnabled, config.oauthProviderEnabled],
  );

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
          `/api/edge-auth/admin/users?q=${encodeURIComponent(search)}&status=${userFilter === "all" ? "" : userFilter}`,
          { credentials: "include" },
        );
        if (!res.ok) throw new Error("Admin access required.");
        const data = (await res.json()) as {
          users: AdminUser[];
          nextOffset: number | null;
          stats?: { total: number; verified: number; admins: number };
        };
        setUsers(data.users);
        setUsersNextOffset(data.nextOffset ?? null);
        if (data.stats) setServerStats(data.stats);
      } else if (tab === "providers") {
        const res = await fetch("/api/edge-auth/admin/providers", { credentials: "include" });
        if (!res.ok) throw new Error("Unable to load provider setup catalog.");
        setProvidersCatalog((await res.json()) as ProvidersCatalog);
      } else if (tab === "doctor") {
        await loadDoctor();
      } else if (tab === "audit") {
        const res = await fetch(
          `/api/edge-auth/admin/audit-logs?event=${encodeURIComponent(logFilter)}`,
          { credentials: "include" },
        );
        if (!res.ok) throw new Error("Unable to load audit logs.");
        const data = (await res.json()) as { logs: AuditLogEntry[]; nextOffset: number | null };
        setLogs(data.logs);
        setLogsNextOffset(data.nextOffset ?? null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load admin data.");
    } finally {
      setLoading(false);
    }
  }, [tab, search, userFilter, logFilter, loadDoctor]);

  const loadMoreUsers = async () => {
    if (usersNextOffset === null) return;
    setLoadingMore(true);
    try {
      const res = await fetch(
        `/api/edge-auth/admin/users?q=${encodeURIComponent(search)}&status=${userFilter === "all" ? "" : userFilter}&offset=${usersNextOffset}`,
        { credentials: "include" },
      );
      if (!res.ok) return;
      const data = (await res.json()) as { users: AdminUser[]; nextOffset: number | null };
      setUsers((prev) => [...prev, ...data.users.filter((u) => !prev.some((p) => p.id === u.id))]);
      setUsersNextOffset(data.nextOffset ?? null);
    } finally {
      setLoadingMore(false);
    }
  };

  const loadMoreLogs = async () => {
    if (logsNextOffset === null) return;
    setLoadingMore(true);
    try {
      const res = await fetch(
        `/api/edge-auth/admin/audit-logs?event=${encodeURIComponent(logFilter)}&offset=${logsNextOffset}`,
        { credentials: "include" },
      );
      if (!res.ok) return;
      const data = (await res.json()) as { logs: AuditLogEntry[]; nextOffset: number | null };
      setLogs((prev) => [...prev, ...data.logs.filter((l) => !prev.some((p) => p.id === l.id))]);
      setLogsNextOffset(data.nextOffset ?? null);
    } finally {
      setLoadingMore(false);
    }
  };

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
    return serverStats ?? { total: users.length, verified, admins };
  }, [users, serverStats]);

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
        const res = await fetch(`/api/edge-auth/admin/users/${encodeURIComponent(user.id)}/ban`, {
          method: "POST",
          credentials: "include",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ banned: willBan }),
        });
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
        const res = await fetch(`/api/edge-auth/admin/users/${encodeURIComponent(user.id)}/role`, {
          method: "POST",
          credentials: "include",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ role: nextRole }),
        });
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

  const userActions = (u: AdminUser): RowActionItem[] => {
    const isSelf = u.id === currentUserId;
    const nextRole = u.role === "admin" ? "user" : "admin";
    return [
      {
        id: "inspect",
        label: "Inspect details",
        icon: <Eye className="h-3.5 w-3.5" />,
        onSelect: () => setSelectedUserId(u.id),
      },
      ...(!u.emailVerified
        ? [
            {
              id: "verify",
              label: "Resend verification",
              icon: <Send className="h-3.5 w-3.5" />,
              onSelect: () => setPendingAction({ kind: "resend-verification", user: u }),
            },
          ]
        : []),
      {
        id: "reset",
        label: "Send password reset",
        icon: <Mail className="h-3.5 w-3.5" />,
        onSelect: () => setPendingAction({ kind: "send-reset", user: u }),
      },
      {
        id: "role",
        label: nextRole === "admin" ? "Make admin" : "Remove admin",
        icon:
          nextRole === "admin" ? (
            <UserCheck className="h-3.5 w-3.5" />
          ) : (
            <UserMinus className="h-3.5 w-3.5" />
          ),
        disabled: isSelf && u.role === "admin",
        title: isSelf && u.role === "admin" ? "You cannot remove your own admin role" : undefined,
        onSelect: () => setPendingAction({ kind: "role", user: u, nextRole }),
      },
      {
        id: "revoke",
        label: "Sign out everywhere",
        icon: <LogOut className="h-3.5 w-3.5" />,
        onSelect: () => setPendingAction({ kind: "revoke", user: u }),
      },
      {
        id: "ban",
        label: u.banned ? "Unban user" : "Ban user",
        icon: <Ban className="h-3.5 w-3.5" />,
        tone: u.banned ? "default" : "danger",
        separated: true,
        disabled: isSelf,
        title: isSelf ? "You cannot ban your own account" : undefined,
        onSelect: () => setPendingAction({ kind: "ban", user: u }),
      },
    ];
  };

  const statusBadge = (u: AdminUser) =>
    u.banned ? (
      <span className="ea-badge ea-badge-danger">Banned</span>
    ) : u.emailVerified ? (
      <span className="ea-badge ea-badge-success">Verified</span>
    ) : (
      <span className="ea-badge ea-badge-warning">Unverified</span>
    );

  const roleBadge = (u: AdminUser) =>
    u.role === "admin" ? (
      <span className="ea-badge ea-badge-accent">
        <Shield className="h-3 w-3" />
        Admin
      </span>
    ) : (
      <span className="ea-badge">User</span>
    );

  const docSummary = doctor
    ? {
        fails: doctor.checks.filter((c) => c.status === "fail").length,
        warns: doctor.checks.filter((c) => c.status === "warn").length,
      }
    : null;

  return (
    <div className="min-h-[100dvh] lg:flex">
      {/* Desktop Left Navigation Rail */}
      <aside
        className="hidden lg:sticky lg:top-0 lg:flex lg:h-[100dvh] lg:w-60 lg:shrink-0 lg:flex-col lg:border-r"
        style={{ background: "var(--bg-surface)", borderColor: "var(--border-subtle)" }}
      >
        <div className="flex items-center gap-2.5 px-5 pt-5 pb-6">
          <span className="ea-mark h-8 w-8">
            <Shield className="h-4 w-4" strokeWidth={2.25} />
          </span>
          <div className="min-w-0 leading-tight">
            <div className="truncate text-sm font-semibold tracking-tight">{config.brandName}</div>
            <div className="text-xs" style={{ color: "var(--text-tertiary)" }}>
              Admin
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-0.5 px-3" aria-label="Admin sections">
          {visibleNavItems.map(({ id, label, Icon }) => {
            const active = tab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                aria-current={active ? "page" : undefined}
                className="group relative flex min-h-9 w-full items-center justify-between gap-2.5 rounded-lg px-2.5 text-[13.5px] font-medium transition-colors cursor-pointer"
                style={{
                  background: active ? "var(--bg-muted)" : "transparent",
                  color: active ? "var(--text-primary)" : "var(--text-secondary)",
                }}
              >
                <span className="flex items-center gap-2.5">
                  <Icon
                    className="h-4 w-4"
                    style={{ color: active ? "var(--brand-accent-text)" : "var(--text-tertiary)" }}
                  />
                  {label}
                </span>
                {id === "doctor" && warningCount > 0 && (
                  <span className="ea-badge ea-badge-warning h-5 px-1.5 tabular-nums">
                    {warningCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div
          className="space-y-0.5 border-t px-3 py-3"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          {config.devInboxEnabled && (
            <a
              href="/__dev/emails"
              className="ea-btn-ghost min-h-9 w-full justify-start px-2.5 text-[13px]"
            >
              <Inbox className="h-4 w-4" />
              Dev inbox
            </a>
          )}
          <button
            type="button"
            onClick={onBackToAuth}
            className="ea-btn-ghost min-h-9 w-full justify-start px-2.5 text-[13px]"
          >
            <ArrowLeft className="h-4 w-4" />
            Back to account
          </button>
        </div>
      </aside>

      {/* Main Content Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Mobile & Tablet Sticky Header + Horizontal Nav */}
        <header
          className="sticky top-0 z-20 border-b backdrop-blur-xl lg:hidden"
          style={{
            background: "color-mix(in srgb, var(--bg-surface) 86%, transparent)",
            borderColor: "var(--border-subtle)",
          }}
        >
          <div className="flex items-center justify-between gap-3 px-4 py-3">
            <div className="flex min-w-0 items-center gap-2.5">
              <span className="ea-mark h-7 w-7">
                <Shield className="h-3.5 w-3.5" strokeWidth={2.25} />
              </span>
              <span className="truncate text-sm font-semibold tracking-tight">
                {config.brandName}
              </span>
            </div>
            <div className="flex items-center gap-0.5">
              {config.devInboxEnabled && (
                <a
                  href="/__dev/emails"
                  className="ea-icon-btn"
                  aria-label="Dev inbox"
                  title="Dev inbox"
                >
                  <Inbox className="h-4 w-4" />
                </a>
              )}
              <button
                type="button"
                onClick={onBackToAuth}
                className="ea-icon-btn"
                aria-label="Back to account"
                title="Back to account"
              >
                <ArrowLeft className="h-4 w-4" />
              </button>
              <ThemeToggle />
            </div>
          </div>

          <nav className="flex gap-1 overflow-x-auto px-3 pb-2.5" aria-label="Admin sections">
            {visibleNavItems.map(({ id, shortLabel, Icon }) => {
              const active = tab === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => setTab(id)}
                  aria-current={active ? "page" : undefined}
                  className="inline-flex min-h-9 shrink-0 items-center gap-1.5 rounded-lg px-3 text-[13px] font-medium transition-colors cursor-pointer"
                  style={{
                    background: active ? "var(--bg-muted)" : "transparent",
                    color: active ? "var(--text-primary)" : "var(--text-secondary)",
                    boxShadow: active ? "inset 0 0 0 1px var(--border-subtle)" : "none",
                  }}
                >
                  <Icon
                    className="h-3.5 w-3.5"
                    style={{ color: active ? "var(--brand-accent-text)" : "var(--text-tertiary)" }}
                  />
                  {shortLabel}
                  {id === "doctor" && warningCount > 0 && (
                    <span className="ea-badge ea-badge-warning h-[18px] px-1.5 tabular-nums">
                      {warningCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </header>

        {/* Page Body */}
        <main className="mx-auto w-full max-w-[1080px] flex-1 px-4 pt-6 pb-16 sm:px-6 lg:px-10 lg:pt-10">
          <div className="mb-7 flex items-start justify-between gap-4">
            <div className="min-w-0">
              <h1 className="text-[22px] font-semibold tracking-tight sm:text-2xl">
                {activeNav.label}
              </h1>
              <p className="mt-1 text-sm" style={{ color: "var(--text-secondary)" }}>
                {activeNav.description}
              </p>
            </div>
            <div className="hidden lg:block">
              <ThemeToggle />
            </div>
          </div>

          {/* First-Run Onboarding Callout */}
          {!dismissedBanner && doctor && warningCount > 0 && tab !== "doctor" && (
            <div className="ea-alert ea-alert-info ea-rise mb-6 flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-3">
                <ShieldAlert
                  className="mt-0.5 h-4 w-4 shrink-0"
                  style={{ color: "var(--brand-accent-text)" }}
                />
                <div>
                  <div className="font-medium">
                    {warningCount} setup {warningCount === 1 ? "item needs" : "items need"}{" "}
                    attention
                  </div>
                  <p className="mt-0.5 text-[13px]" style={{ color: "var(--text-secondary)" }}>
                    Check email delivery, providers and bot protection before you go live.
                  </p>
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setDismissedBanner(true)}
                  className="ea-btn-ghost min-h-8 px-3 text-[13px]"
                >
                  Dismiss
                </button>
                <button
                  type="button"
                  onClick={() => setTab("doctor")}
                  className="ea-btn-secondary min-h-8 px-3 text-[13px]"
                >
                  Review
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}

          {error && (
            <div role="alert" className="ea-alert ea-alert-error mb-5">
              <XCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {/* PROVIDERS TAB */}
          {tab === "providers" &&
            (loading && !providersCatalog ? (
              <div className="space-y-3">
                <div className="ea-skeleton h-28 w-full rounded-2xl" />
                <div className="ea-skeleton h-64 w-full rounded-2xl" />
              </div>
            ) : providersCatalog ? (
              <ProvidersPanel catalog={providersCatalog} onToast={onToast} />
            ) : null)}

          {/* CONNECT TAB */}
          {tab === "connect" && <ConnectAppPanel onToast={onToast} />}

          {/* USERS TAB */}
          {tab === "users" && (
            <section className="ea-rise space-y-4">
              {/* Metrics */}
              <div className="ea-card grid grid-cols-3">
                {[
                  { label: "Users", value: userStats.total },
                  { label: "Verified", value: userStats.verified },
                  { label: "Admins", value: userStats.admins },
                ].map((stat, idx) => (
                  <div
                    key={stat.label}
                    className={`px-4 py-4 sm:px-6 sm:py-5 ${idx > 0 ? "border-l" : ""}`}
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <div className="text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                      {stat.label}
                    </div>
                    <div className="mt-1.5 text-2xl font-semibold tracking-tight tabular-nums sm:text-[28px]">
                      {stat.value}
                    </div>
                  </div>
                ))}
              </div>

              {/* Toolbar */}
              <div className="flex items-center gap-2">
                <div className="relative flex-1">
                  <Search
                    className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2"
                    style={{ color: "var(--text-tertiary)" }}
                  />
                  <input
                    type="search"
                    enterKeyHint="search"
                    aria-label="Search users"
                    placeholder="Search users"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    className="ea-input min-h-10 pl-9 text-sm"
                  />
                </div>
                <button
                  type="button"
                  onClick={() => void loadTab()}
                  aria-label="Refresh users"
                  title="Refresh"
                  className="ea-btn-secondary min-h-10 w-10 shrink-0 px-0"
                >
                  <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
                </button>
                <button
                  type="button"
                  onClick={() => setInviteOpen(true)}
                  className="ea-btn-primary min-h-10 shrink-0 px-3.5"
                >
                  <UserPlus className="h-4 w-4" />
                  <span className="hidden sm:inline">Invite user</span>
                  <span className="sm:hidden">Invite</span>
                </button>
              </div>

              <div
                className="ea-segmented max-w-full overflow-x-auto"
                role="group"
                aria-label="Filter users"
              >
                {(
                  [
                    ["all", "All"],
                    ["admin", "Admins"],
                    ["unverified", "Unverified"],
                    ["banned", "Banned"],
                  ] as const
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    aria-pressed={userFilter === id}
                    onClick={() => setUserFilter(id)}
                  >
                    {label}
                  </button>
                ))}
              </div>

              {loading && users.length === 0 ? (
                <div className="ea-card space-y-px overflow-hidden">
                  {[0, 1, 2].map((i) => (
                    <div key={i} className="flex items-center gap-3 px-4 py-3.5">
                      <div className="ea-skeleton h-9 w-9 rounded-full" />
                      <div className="flex-1 space-y-1.5">
                        <div className="ea-skeleton h-3.5 w-40" />
                        <div className="ea-skeleton h-3 w-56" />
                      </div>
                    </div>
                  ))}
                </div>
              ) : users.length === 0 ? (
                <div className="ea-card flex flex-col items-center px-6 py-14 text-center">
                  <span
                    className="mb-3 inline-flex h-10 w-10 items-center justify-center rounded-full"
                    style={{ background: "var(--bg-muted)", color: "var(--text-tertiary)" }}
                  >
                    <Users className="h-5 w-5" />
                  </span>
                  <p className="text-sm font-medium">No users found</p>
                  <p className="mt-1 text-[13px]" style={{ color: "var(--text-secondary)" }}>
                    {search ? "Try another name or email." : "Invite someone to get started."}
                  </p>
                </div>
              ) : (
                <>
                  {/* Desktop Table */}
                  <div className="ea-card hidden overflow-x-auto md:block">
                    <table className="ea-table">
                      <thead>
                        <tr>
                          <th className="rounded-tl-[16px]">User</th>
                          <th>Role</th>
                          <th>Status</th>
                          <th>Joined</th>
                          <th className="w-12 rounded-tr-[16px]">
                            <span className="sr-only">Actions</span>
                          </th>
                        </tr>
                      </thead>
                      <tbody>
                        {users.map((u) => {
                          const isSelf = u.id === currentUserId;
                          return (
                            <tr key={u.id}>
                              <td>
                                <div className="flex items-center gap-3">
                                  <span className="ea-avatar h-9 w-9 text-xs">
                                    {getInitials(u.name, u.email)}
                                  </span>
                                  <div className="min-w-0">
                                    <div className="flex items-center gap-1.5 font-medium">
                                      <span className="truncate">{u.name || "Unnamed"}</span>
                                      {isSelf && (
                                        <span
                                          className="text-xs font-normal"
                                          style={{ color: "var(--text-tertiary)" }}
                                        >
                                          (you)
                                        </span>
                                      )}
                                    </div>
                                    <div
                                      className="truncate text-[13px]"
                                      style={{ color: "var(--text-secondary)" }}
                                    >
                                      {u.email}
                                    </div>
                                  </div>
                                </div>
                              </td>
                              <td>{roleBadge(u)}</td>
                              <td>{statusBadge(u)}</td>
                              <td
                                className="whitespace-nowrap text-[13px] tabular-nums"
                                style={{ color: "var(--text-secondary)" }}
                              >
                                {formatShortDate(u.createdAt)}
                              </td>
                              <td className="text-right">
                                <RowActions
                                  label={`Actions for ${u.email}`}
                                  items={userActions(u)}
                                />
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>

                  {/* Mobile List */}
                  <ul className="ea-card overflow-hidden md:hidden">
                    {users.map((u) => {
                      const isSelf = u.id === currentUserId;
                      return (
                        <li
                          key={u.id}
                          className="flex items-center gap-3 border-b px-4 py-3.5 last:border-b-0"
                          style={{ borderColor: "var(--border-subtle)" }}
                        >
                          <span className="ea-avatar h-9 w-9 text-xs">
                            {getInitials(u.name, u.email)}
                          </span>
                          <div className="min-w-0 flex-1">
                            <div className="truncate text-sm font-medium">
                              {u.name || "Unnamed"}
                              {isSelf && (
                                <span
                                  className="ml-1 text-xs font-normal"
                                  style={{ color: "var(--text-tertiary)" }}
                                >
                                  (you)
                                </span>
                              )}
                            </div>
                            <div
                              className="truncate text-[13px]"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              {u.email}
                            </div>
                            <div className="mt-2 flex flex-wrap gap-1.5">
                              {roleBadge(u)}
                              {statusBadge(u)}
                            </div>
                          </div>
                          <RowActions label={`Actions for ${u.email}`} items={userActions(u)} />
                        </li>
                      );
                    })}
                  </ul>

                  {usersNextOffset !== null && (
                    <div className="flex justify-center">
                      <button
                        type="button"
                        disabled={loadingMore}
                        onClick={() => void loadMoreUsers()}
                        className="ea-btn-secondary min-h-9 px-4 text-[13px]"
                      >
                        {loadingMore ? "Loading" : "Load more"}
                      </button>
                    </div>
                  )}
                </>
              )}
            </section>
          )}

          {/* DOCTOR TAB */}
          {tab === "doctor" && (
            <section className="ea-rise space-y-4">
              {loading && !doctor ? (
                <div className="space-y-3">
                  <div className="ea-skeleton h-32 w-full rounded-2xl" />
                  <div className="ea-skeleton h-64 w-full rounded-2xl" />
                </div>
              ) : doctor && docSummary ? (
                <>
                  {/* Health summary */}
                  <div className="ea-card overflow-hidden">
                    <div className="flex flex-wrap items-center justify-between gap-4 p-5 sm:p-6">
                      <div className="flex items-center gap-4">
                        <span
                          className="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-xl"
                          style={{
                            background:
                              docSummary.fails > 0
                                ? "rgb(239 68 68 / 0.1)"
                                : docSummary.warns > 0
                                  ? "rgb(245 158 11 / 0.12)"
                                  : "rgb(16 185 129 / 0.1)",
                          }}
                        >
                          {docSummary.fails > 0 ? (
                            <XCircle className="h-5 w-5 text-red-500" />
                          ) : docSummary.warns > 0 ? (
                            <AlertTriangle className="h-5 w-5 text-amber-500" />
                          ) : (
                            <CheckCircle2 className="h-5 w-5 text-emerald-500" />
                          )}
                        </span>
                        <div>
                          <div className="text-base font-semibold tracking-tight">
                            {docSummary.fails > 0
                              ? `${docSummary.fails} ${docSummary.fails === 1 ? "check failed" : "checks failed"}`
                              : docSummary.warns > 0
                                ? `${docSummary.warns} ${docSummary.warns === 1 ? "warning" : "warnings"}`
                                : "All checks passed"}
                          </div>
                          <div
                            className="mt-0.5 text-[13px]"
                            style={{ color: "var(--text-secondary)" }}
                          >
                            Last run {formatShortTime(doctor.checkedAt)}
                          </div>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => void loadTab()}
                        className="ea-btn-secondary min-h-9 px-3 text-[13px]"
                      >
                        <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
                        Run again
                      </button>
                    </div>
                    <dl
                      className="grid grid-cols-2 border-t sm:grid-cols-4"
                      style={{ borderColor: "var(--border-subtle)" }}
                    >
                      {[
                        { label: "Email", value: doctor.transport.email },
                        { label: "Password hashing", value: doctor.transport.passwordHasher },
                        {
                          label: "Rate limit",
                          value: doctor.transport.rateLimitBinding ? "On" : "Off",
                        },
                        { label: "Turnstile", value: doctor.transport.turnstile ? "On" : "Off" },
                      ].map((item, idx) => (
                        <div
                          key={item.label}
                          className={`px-5 py-3.5 sm:px-6 ${idx % 2 === 1 ? "border-l" : ""} ${idx >= 2 ? "border-t sm:border-t-0" : ""} ${idx === 2 ? "sm:border-l" : ""}`}
                          style={{ borderColor: "var(--border-subtle)" }}
                        >
                          <dt className="text-xs" style={{ color: "var(--text-tertiary)" }}>
                            {item.label}
                          </dt>
                          <dd className="mt-1 truncate font-mono text-[13px] font-medium">
                            {item.value}
                          </dd>
                        </div>
                      ))}
                    </dl>
                  </div>

                  {/* Checks */}
                  <ul className="ea-card overflow-hidden">
                    {doctor.checks.map((chk) => (
                      <li
                        key={chk.check}
                        className="flex gap-3.5 border-b px-5 py-4 last:border-b-0 sm:px-6"
                        style={{ borderColor: "var(--border-subtle)" }}
                      >
                        <span className="mt-0.5 shrink-0">
                          {chk.status === "pass" ? (
                            <CheckCircle2 className="h-4 w-4 text-emerald-500" />
                          ) : chk.status === "warn" ? (
                            <AlertTriangle className="h-4 w-4 text-amber-500" />
                          ) : (
                            <XCircle className="h-4 w-4 text-red-500" />
                          )}
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-1">
                            <p className="text-sm leading-relaxed">{chk.message}</p>
                            <span
                              className="font-mono text-[11px]"
                              style={{ color: "var(--text-tertiary)" }}
                            >
                              {chk.check}
                            </span>
                          </div>
                          {chk.fix && (
                            <pre className="ea-code mt-2.5 overflow-x-auto px-3 py-2.5">
                              <code>{chk.fix}</code>
                            </pre>
                          )}
                        </div>
                      </li>
                    ))}
                  </ul>

                  {/* Test email */}
                  <div className="ea-card p-5 sm:p-6">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h2 className="text-sm font-semibold">Send a test email</h2>
                        <p className="ea-hint mt-0.5">
                          Sent with <span className="font-mono">{doctor.transport.email}</span>.
                          Leave empty to send it to yourself.
                        </p>
                      </div>
                    </div>
                    <form
                      onSubmit={(e) => void handleSendTestEmail(e)}
                      className="mt-4 flex flex-col gap-2 sm:flex-row"
                    >
                      <input
                        type="email"
                        spellCheck={false}
                        aria-label="Test email recipient"
                        placeholder="name@company.com"
                        value={testEmailTo}
                        onChange={(e) => setTestEmailTo(e.target.value)}
                        className="ea-input min-h-10 flex-1 text-sm"
                      />
                      <button
                        type="submit"
                        disabled={testEmailBusy}
                        className="ea-btn-secondary min-h-10 shrink-0 px-4"
                      >
                        <Send className="h-4 w-4" />
                        {testEmailBusy ? "Sending..." : "Send test"}
                      </button>
                    </form>
                    {testEmailResult && (
                      <div
                        role="status"
                        className={`ea-alert mt-3 flex-col gap-1 ${testEmailResult.ok ? "ea-alert-success" : "ea-alert-error"}`}
                      >
                        <div className="font-medium">
                          {testEmailResult.code ? `${testEmailResult.code}: ` : ""}
                          {testEmailResult.message}
                        </div>
                        {testEmailResult.remediation && (
                          <div className="opacity-90">{testEmailResult.remediation}</div>
                        )}
                      </div>
                    )}
                  </div>
                </>
              ) : null}
            </section>
          )}

          {/* ORGANIZATIONS TAB */}
          {tab === "organizations" && (
            <section className="ea-rise">
              <AdminOrganizationsTab onToast={onToast} />
            </section>
          )}

          {/* WAITLIST TAB */}
          {tab === "waitlist" && (
            <section className="ea-rise">
              <AdminWaitlistTab onToast={onToast} />
            </section>
          )}

          {/* OAUTH / MCP CLIENTS TAB */}
          {tab === "oauth-clients" && (
            <section className="ea-rise">
              <AdminOAuthClientsTab onToast={onToast} />
            </section>
          )}

          {/* WEBHOOKS INSPECTOR TAB */}
          {tab === "webhooks" && (
            <section className="ea-rise">
              <AdminWebhooksTab onToast={onToast} />
            </section>
          )}

          {/* AUDIT LOGS TAB */}
          {tab === "audit" && (
            <section className="ea-rise space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div
                  className="ea-segmented max-w-full overflow-x-auto"
                  role="group"
                  aria-label="Filter events"
                >
                  {(
                    [
                      ["", "All"],
                      ["user", "Users"],
                      ["admin", "Admin"],
                      ["apikey", "API keys"],
                      ["session", "Sessions"],
                      ["email", "Email"],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id || "all"}
                      type="button"
                      aria-pressed={logFilter === id}
                      onClick={() => setLogFilter(id)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <div className="flex items-center gap-2">
                  <a
                    href={`/api/edge-auth/admin/audit-logs/export?format=csv${logFilter ? `&event=${encodeURIComponent(logFilter)}` : ""}`}
                    className="ea-btn-secondary min-h-9 px-3 text-xs"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Export CSV
                  </a>
                  <a
                    href={`/api/edge-auth/admin/audit-logs/export?format=json${logFilter ? `&event=${encodeURIComponent(logFilter)}` : ""}`}
                    className="ea-btn-secondary min-h-9 px-3 text-xs"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Export JSON
                  </a>
                </div>
              </div>
              {loading && logs.length === 0 ? (
                <div className="ea-skeleton h-64 w-full rounded-2xl" />
              ) : logs.length === 0 ? (
                <div className="ea-card flex flex-col items-center px-6 py-14 text-center">
                  <span
                    className="mb-3 inline-flex h-10 w-10 items-center justify-center rounded-full"
                    style={{ background: "var(--bg-muted)", color: "var(--text-tertiary)" }}
                  >
                    <ScrollText className="h-5 w-5" />
                  </span>
                  <p className="text-sm font-medium">No events yet</p>
                  <p className="mt-1 text-[13px]" style={{ color: "var(--text-secondary)" }}>
                    Sign-ups, bans and key changes will show up here.
                  </p>
                </div>
              ) : (
                <>
                  <div className="ea-card hidden overflow-x-auto md:block">
                    <table className="ea-table">
                      <thead>
                        <tr>
                          <th className="rounded-tl-[16px]">Event</th>
                          <th>Actor</th>
                          <th>Location</th>
                          <th className="rounded-tr-[16px] text-right">Time</th>
                        </tr>
                      </thead>
                      <tbody>
                        {logs.map((entry) => (
                          <tr key={entry.id}>
                            <td>
                              <span className="font-mono text-[13px] font-medium">
                                {entry.event}
                              </span>
                            </td>
                            <td>
                              <div className="flex items-center gap-2">
                                <span
                                  className={`ea-badge ${entry.actorType === "agent" ? "ea-badge-accent" : ""}`}
                                >
                                  {entry.actorType === "agent" ? (
                                    <Bot className="h-3 w-3" />
                                  ) : (
                                    <User className="h-3 w-3" />
                                  )}
                                  {entry.actorType}
                                </span>
                                {entry.userId && (
                                  <span
                                    className="font-mono text-xs"
                                    style={{ color: "var(--text-tertiary)" }}
                                    title={entry.userId}
                                  >
                                    {entry.userId.slice(0, 8)}
                                  </span>
                                )}
                              </div>
                            </td>
                            <td className="text-[13px]" style={{ color: "var(--text-secondary)" }}>
                              {[entry.country, entry.colo].filter(Boolean).join(" / ") || "Local"}
                            </td>
                            <td
                              className="whitespace-nowrap text-right text-[13px] tabular-nums"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              {formatShortTime(entry.createdAt)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  <ul className="ea-card overflow-hidden md:hidden">
                    {logs.map((entry) => (
                      <li
                        key={entry.id}
                        className="border-b px-4 py-3 last:border-b-0"
                        style={{ borderColor: "var(--border-subtle)" }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate font-mono text-[13px] font-medium">
                            {entry.event}
                          </span>
                          <span
                            className="shrink-0 text-xs tabular-nums"
                            style={{ color: "var(--text-tertiary)" }}
                          >
                            {formatShortTime(entry.createdAt)}
                          </span>
                        </div>
                        <div
                          className="mt-1.5 flex items-center gap-2 text-xs"
                          style={{ color: "var(--text-secondary)" }}
                        >
                          <span
                            className={`ea-badge ${entry.actorType === "agent" ? "ea-badge-accent" : ""}`}
                          >
                            {entry.actorType}
                          </span>
                          <span>
                            {[entry.country, entry.colo].filter(Boolean).join(" / ") || "Local"}
                          </span>
                        </div>
                      </li>
                    ))}
                  </ul>

                  {logsNextOffset !== null && (
                    <div className="flex justify-center">
                      <button
                        type="button"
                        disabled={loadingMore}
                        onClick={() => void loadMoreLogs()}
                        className="ea-btn-secondary min-h-9 px-4 text-[13px]"
                      >
                        {loadingMore ? "Loading" : "Load more"}
                      </button>
                    </div>
                  )}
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

      {/* Native <dialog> Side Drawer for Full User Inspection & Recovery Actions */}
      <UserDetailDialog
        userId={selectedUserId}
        currentUserId={currentUserId}
        impersonationEnabled={Boolean(config.adminImpersonation)}
        onClose={() => setSelectedUserId(null)}
        onMutated={loadTab}
        onImpersonated={async () => {
          await onImpersonated?.();
        }}
        onToast={onToast}
      />
    </div>
  );
}
