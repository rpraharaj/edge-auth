import {
  Activity,
  Ban,
  Code2,
  LogOut,
  RefreshCw,
  Shield,
  Users,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { ConnectAppPanel } from "../components/ConnectAppPanel.js";
import type { PublicAuthConfig } from "../lib/api.js";

type AdminTab = "users" | "connect" | "doctor" | "audit";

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

interface AdminViewProps {
  config: PublicAuthConfig;
  onBackToAuth: () => void;
}

export function AdminView({ config, onBackToAuth }: AdminViewProps) {
  const [tab, setTab] = useState<AdminTab>("users");
  const [search, setSearch] = useState("");
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [doctor, setDoctor] = useState<DoctorReport | null>(null);
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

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
      } else if (tab === "doctor") {
        const res = await fetch("/api/edge-auth/admin/doctor", { credentials: "include" });
        if (!res.ok) throw new Error("Unable to run doctor diagnostics.");
        setDoctor((await res.json()) as DoctorReport);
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
  }, [tab, search]);

  useEffect(() => {
    if (tab !== "connect") {
      void loadTab();
    }
  }, [tab, loadTab]);

  const toggleBan = async (user: AdminUser) => {
    await fetch(`/api/edge-auth/admin/users/${encodeURIComponent(user.id)}/ban`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ banned: !user.banned }),
    });
    await loadTab();
  };

  const revokeSessions = async (userId: string) => {
    await fetch(`/api/edge-auth/admin/users/${encodeURIComponent(userId)}/revoke`, {
      method: "POST",
      credentials: "include",
    });
    await loadTab();
  };

  return (
    <div className="mx-auto min-h-screen max-w-5xl px-4 py-8">
      <header
        className="mb-6 flex flex-wrap items-center justify-between gap-4 border-b pb-4"
        style={{ borderColor: "var(--border-subtle)" }}
      >
        <div className="flex items-center gap-3">
          <div
            className="flex h-9 w-9 items-center justify-center rounded-xl"
            style={{ background: "var(--brand-accent)", color: "#0f172a" }}
          >
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-lg font-bold">{config.brandName} Admin</h1>
            <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
              Cloudflare Workers + D1 Authentication Service
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {config.devInboxEnabled && (
            <a
              href="/__dev/emails"
              className="rounded-lg border px-3 py-1.5 text-xs font-medium"
              style={{ background: "var(--bg-muted)", borderColor: "var(--border-subtle)" }}
            >
              Dev Email Inbox
            </a>
          )}
          <button
            type="button"
            onClick={onBackToAuth}
            className="inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium cursor-pointer"
            style={{ background: "var(--bg-muted)", borderColor: "var(--border-subtle)" }}
          >
            <LogOut className="h-3.5 w-3.5" />
            Account View
          </button>
        </div>
      </header>

      <nav className="mb-6 flex flex-wrap gap-2">
        {(
          [
            ["users", "Users", Users],
            ["connect", "Connect Your App", Code2],
            ["doctor", "Doctor Diagnostics", Activity],
            ["audit", "Audit Logs", Shield],
          ] as const
        ).map(([id, label, Icon]) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className="inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-sm font-medium transition cursor-pointer"
            style={{
              background: tab === id ? "var(--brand-accent)" : "var(--bg-card)",
              color: tab === id ? "#0f172a" : "var(--text-primary)",
              borderColor: tab === id ? "var(--brand-accent)" : "var(--border-subtle)",
            }}
          >
            <Icon className="h-4 w-4" />
            {label}
          </button>
        ))}
      </nav>

      {error && (
        <div className="mb-4 rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-500">
          {error}
        </div>
      )}

      {tab === "connect" && <ConnectAppPanel />}

      {tab === "users" && (
        <section className="space-y-4">
          <div className="flex gap-2">
            <input
              type="search"
              enterKeyHint="search"
              placeholder="Search users by email or name..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="flex-1 rounded-xl border px-3.5 py-2 text-sm"
              style={{ background: "var(--bg-card)", borderColor: "var(--border-subtle)" }}
            />
            <button
              type="button"
              onClick={() => void loadTab()}
              className="inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-2 text-sm font-medium cursor-pointer"
              style={{ background: "var(--bg-card)", borderColor: "var(--border-subtle)" }}
            >
              <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </button>
          </div>

          <div
            className="overflow-x-auto rounded-xl border"
            style={{ background: "var(--bg-card)", borderColor: "var(--border-subtle)" }}
          >
            <table className="w-full text-left text-sm">
              <thead
                className="border-b text-xs uppercase"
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
                {users.map((u) => (
                  <tr
                    key={u.id}
                    className="border-b last:border-b-0"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <td className="px-4 py-3">
                      <div className="font-medium">{u.name}</div>
                      <div className="text-xs" style={{ color: "var(--text-secondary)" }}>
                        {u.email}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs">{u.role}</td>
                    <td className="px-4 py-3 text-xs">
                      {u.banned ? (
                        <span className="rounded-full bg-red-500/15 px-2 py-0.5 font-medium text-red-500">
                          Banned
                        </span>
                      ) : u.emailVerified ? (
                        <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 font-medium text-emerald-500">
                          Verified
                        </span>
                      ) : (
                        <span className="rounded-full bg-amber-500/15 px-2 py-0.5 font-medium text-amber-500">
                          Unverified
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex gap-2">
                        <button
                          type="button"
                          onClick={() => void revokeSessions(u.id)}
                          className="rounded-lg border px-2.5 py-1 text-xs font-medium cursor-pointer"
                          style={{ background: "var(--bg-muted)", borderColor: "var(--border-subtle)" }}
                        >
                          Revoke sessions
                        </button>
                        <button
                          type="button"
                          onClick={() => void toggleBan(u)}
                          className="inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-xs font-medium text-red-500 cursor-pointer"
                          style={{ borderColor: "var(--border-subtle)" }}
                        >
                          <Ban className="h-3 w-3" />
                          {u.banned ? "Unban" : "Ban"}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
                {users.length === 0 && (
                  <tr>
                    <td
                      colSpan={4}
                      className="px-4 py-8 text-center text-sm"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      No users found.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {tab === "doctor" && doctor && (
        <section className="space-y-3">
          {doctor.checks.map((chk) => (
            <div
              key={chk.check}
              className="rounded-xl border p-4"
              style={{ background: "var(--bg-card)", borderColor: "var(--border-subtle)" }}
            >
              <div className="flex items-center justify-between">
                <span className="font-mono text-sm font-semibold">{chk.check}</span>
                <span
                  className={`rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase ${
                    chk.status === "pass"
                      ? "bg-emerald-500/15 text-emerald-500"
                      : chk.status === "warn"
                        ? "bg-amber-500/15 text-amber-500"
                        : "bg-red-500/15 text-red-500"
                  }`}
                >
                  {chk.status}
                </span>
              </div>
              <p className="mt-1 text-sm" style={{ color: "var(--text-secondary)" }}>
                {chk.message}
              </p>
              {chk.fix && (
                <pre className="mt-2 overflow-x-auto rounded-lg bg-zinc-950 p-2.5 text-xs text-zinc-100">
                  <code>{chk.fix}</code>
                </pre>
              )}
            </div>
          ))}
        </section>
      )}

      {tab === "audit" && (
        <div
          className="overflow-x-auto rounded-xl border"
          style={{ background: "var(--bg-card)", borderColor: "var(--border-subtle)" }}
        >
          <table className="w-full text-left text-xs">
            <thead
              className="border-b uppercase"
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
                  <td className="px-4 py-2.5 font-mono">{entry.createdAt}</td>
                  <td className="px-4 py-2.5 font-mono font-medium">{entry.event}</td>
                  <td className="px-4 py-2.5">
                    {entry.actorType} {entry.userId ? `(${entry.userId.slice(0, 8)}…)` : ""}
                  </td>
                  <td className="px-4 py-2.5 font-mono">
                    {[entry.country, entry.colo].filter(Boolean).join(" / ") || "local"}
                  </td>
                </tr>
              ))}
              {logs.length === 0 && (
                <tr>
                  <td colSpan={4} className="px-4 py-8 text-center" style={{ color: "var(--text-secondary)" }}>
                    No audit events recorded yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
