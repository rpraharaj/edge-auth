import { Laptop, LogOut, Smartphone } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { postAuthJson } from "../lib/api.js";
import { ConfirmDialog } from "./ConfirmDialog.js";

interface SessionItem {
  id: string;
  token: string;
  createdAt: string;
  updatedAt?: string;
  expiresAt: string;
  ipAddress?: string | null;
  userAgent?: string | null;
}

interface SessionsPanelProps {
  currentSessionId: string;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

function describeAgent(ua: string | null | undefined): { label: string; mobile: boolean } {
  if (!ua) return { label: "Unknown device", mobile: false };
  const mobile = /iphone|ipad|android|mobile/i.test(ua);
  const browser = /edg\//i.test(ua)
    ? "Edge"
    : /chrome\//i.test(ua)
      ? "Chrome"
      : /firefox\//i.test(ua)
        ? "Firefox"
        : /safari\//i.test(ua)
          ? "Safari"
          : "Browser";
  const os = /iphone|ipad/i.test(ua)
    ? "iOS"
    : /android/i.test(ua)
      ? "Android"
      : /mac os x/i.test(ua)
        ? "macOS"
        : /windows/i.test(ua)
          ? "Windows"
          : /linux/i.test(ua)
            ? "Linux"
            : "";
  return { label: os ? `${browser} on ${os}` : browser, mobile };
}

function formatWhen(iso: string | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/** Lists the signed-in user's active sessions and lets them sign out other devices. */
export function SessionsPanel({ currentSessionId, onToast }: SessionsPanelProps) {
  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [pending, setPending] = useState<SessionItem | "others" | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/auth/list-sessions", { credentials: "include" });
      if (!res.ok) return;
      const data = (await res.json()) as SessionItem[];
      setSessions(
        [...data].sort((a, b) =>
          a.id === currentSessionId
            ? -1
            : b.id === currentSessionId
              ? 1
              : b.createdAt.localeCompare(a.createdAt),
        ),
      );
    } finally {
      setLoading(false);
    }
  }, [currentSessionId]);

  useEffect(() => {
    void load();
  }, [load]);

  const confirm = async () => {
    if (!pending) return;
    setBusy(true);
    try {
      const res =
        pending === "others"
          ? await postAuthJson("/api/auth/revoke-other-sessions", {})
          : await postAuthJson("/api/auth/revoke-session", { token: pending.token });
      if (res.ok) {
        onToast(
          "success",
          pending === "others" ? "Signed out other devices." : "Device signed out.",
        );
        await load();
      } else {
        onToast("error", "Unable to sign out that device.");
      }
    } finally {
      setBusy(false);
      setPending(null);
    }
  };

  const others = sessions.filter((s) => s.id !== currentSessionId);

  return (
    <section className="ea-card overflow-hidden">
      <div className="flex items-center justify-between gap-3 px-5 pt-5 sm:px-6">
        <h2 className="text-sm font-semibold">Devices</h2>
        {others.length > 0 && (
          <button
            type="button"
            onClick={() => setPending("others")}
            className="ea-btn-ghost min-h-8 px-2.5 text-[13px]"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign out others
          </button>
        )}
      </div>
      {loading ? (
        <div className="px-5 py-4 sm:px-6">
          <div className="ea-skeleton h-10 w-full" />
        </div>
      ) : (
        <ul className="mt-3">
          {sessions.map((s) => {
            const agent = describeAgent(s.userAgent);
            const current = s.id === currentSessionId;
            const Icon = agent.mobile ? Smartphone : Laptop;
            return (
              <li
                key={s.id}
                className="flex items-center justify-between gap-3 border-t px-5 py-3 sm:px-6"
                style={{ borderColor: "var(--border-subtle)" }}
              >
                <div className="flex min-w-0 items-center gap-3">
                  <Icon className="h-4 w-4 shrink-0" style={{ color: "var(--text-tertiary)" }} />
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-sm">
                      <span className="truncate">{agent.label}</span>
                      {current && <span className="ea-badge ea-badge-accent">This device</span>}
                    </div>
                    <div className="truncate text-xs" style={{ color: "var(--text-tertiary)" }}>
                      {[s.ipAddress, `Signed in ${formatWhen(s.createdAt)}`]
                        .filter(Boolean)
                        .join(" · ")}
                    </div>
                  </div>
                </div>
                {!current && (
                  <button
                    type="button"
                    onClick={() => setPending(s)}
                    className="ea-btn-secondary min-h-8 shrink-0 px-3 text-[13px]"
                  >
                    Sign out
                  </button>
                )}
              </li>
            );
          })}
        </ul>
      )}

      <ConfirmDialog
        open={pending !== null}
        title={pending === "others" ? "Sign out all other devices?" : "Sign out this device?"}
        description={
          pending === "others"
            ? "Every other browser and device will need to sign in again."
            : "That browser or device will need to sign in again."
        }
        confirmLabel="Sign out"
        tone="danger"
        busy={busy}
        onConfirm={() => void confirm()}
        onCancel={() => setPending(null)}
      />
    </section>
  );
}
