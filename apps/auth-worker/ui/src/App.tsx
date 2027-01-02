import { ShieldAlert } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { type ToastItem, ToastStack } from "./components/ToastStack.js";
import {
  fetchCurrentSession,
  fetchPublicConfig,
  postAuthJson,
  type PublicAuthConfig,
  type SessionData,
} from "./lib/api.js";
import { AdminView } from "./pages/AdminView.js";
import { AuthView } from "./pages/AuthView.js";
import { DeviceAuthView } from "./pages/DeviceAuthView.js";
import { OAuthConsentView } from "./pages/OAuthConsentView.js";

type AppRoute = "auth" | "admin" | "device" | "consent";

function resolveRoute(pathname: string): AppRoute {
  if (pathname.startsWith("/admin")) return "admin";
  if (pathname.startsWith("/auth/device")) return "device";
  if (pathname.startsWith("/auth/consent")) return "consent";
  return "auth";
}

export function App() {
  const [config, setConfig] = useState<PublicAuthConfig | null>(null);
  const [session, setSession] = useState<SessionData | null>(null);
  const [view, setView] = useState<AppRoute>(() => resolveRoute(window.location.pathname));
  const [error, setError] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [stoppingImpersonation, setStoppingImpersonation] = useState(false);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const pushToast = useCallback(
    (kind: ToastItem["kind"], text: string) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [...prev.slice(-3), { id, kind, text }]);
      window.setTimeout(() => {
        dismissToast(id);
      }, 4200);
    },
    [dismissToast],
  );

  const refreshSession = useCallback(async () => {
    const current = await fetchCurrentSession();
    setSession(current);
  }, []);

  const handleStopImpersonating = async () => {
    setStoppingImpersonation(true);
    try {
      const res = await postAuthJson("/api/auth/admin/stop-impersonating", {});
      if (res.ok) {
        pushToast("info", "Returned to your administrator session.");
        await refreshSession();
        window.history.pushState({}, "", "/admin");
        setView("admin");
      } else {
        pushToast("error", "Unable to stop impersonation.");
      }
    } finally {
      setStoppingImpersonation(false);
    }
  };

  useEffect(() => {
    const onPopState = () => {
      setView(resolveRoute(window.location.pathname));
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    void Promise.all([fetchPublicConfig(), fetchCurrentSession()])
      .then(([cfg, sess]) => {
        setConfig(cfg);
        setSession(sess);
        document.title = cfg.brandName;
        document.documentElement.style.setProperty("--brand-accent", cfg.brandAccentColor);
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "Failed to initialize edge-auth UI.");
      });
  }, []);

  if (error) {
    return (
      <main className="ea-ambient-bg mx-auto flex min-h-screen max-w-md items-center justify-center p-6">
        <div
          role="alert"
          className="ea-card w-full rounded-2xl border-red-500/30 p-5 text-sm text-red-600 dark:text-red-400"
        >
          {error}
        </div>
      </main>
    );
  }

  if (!config) {
    return (
      <main
        className="ea-ambient-bg flex min-h-screen items-center justify-center px-4 py-10"
        aria-busy="true"
        aria-label="Loading authentication interface"
      >
        <div className="ea-card w-full max-w-[428px] space-y-5 rounded-2xl p-8">
          <div className="space-y-2">
            <div className="ea-skeleton h-6 w-44" />
            <div className="ea-skeleton h-4 w-64" />
          </div>
          <div className="ea-skeleton h-11 w-full rounded-xl" />
          <div className="space-y-3">
            <div className="ea-skeleton h-11 w-full rounded-xl" />
            <div className="ea-skeleton h-11 w-full rounded-xl" />
            <div className="ea-skeleton h-11 w-full rounded-xl" />
          </div>
        </div>
      </main>
    );
  }

  // Headless mode: Static Assets may still serve this bundle (they run before the Worker),
  // so the UI itself honors HOSTED_UI_ENABLED="false" and renders nothing interactive.
  if (!config.hostedUiEnabled) {
    return (
      <main className="ea-ambient-bg mx-auto flex min-h-screen max-w-md items-center justify-center p-6">
        <div role="status" className="ea-card w-full rounded-2xl p-5 text-sm">
          The hosted sign-in interface is disabled for this deployment.
        </div>
      </main>
    );
  }

  const impersonating = Boolean(session?.session.impersonatedBy);

  return (
    <>
      {impersonating && session && (
        <div
          role="status"
          className="sticky top-0 z-50 flex flex-wrap items-center justify-between gap-2 border-b bg-amber-500 px-4 py-2 text-xs font-medium text-zinc-950"
        >
          <span className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 shrink-0" />
            Impersonating <strong>{session.user.email}</strong> (audited support session)
          </span>
          <button
            type="button"
            disabled={stoppingImpersonation}
            onClick={() => void handleStopImpersonating()}
            className="rounded-lg bg-zinc-950 px-3 py-1 text-xs font-semibold text-white hover:bg-zinc-800 cursor-pointer"
          >
            {stoppingImpersonation ? "Stopping..." : "Stop impersonating"}
          </button>
        </div>
      )}

      {view === "device" ? (
        <DeviceAuthView config={config} session={session} onToast={pushToast} />
      ) : view === "consent" ? (
        <OAuthConsentView config={config} session={session} />
      ) : view === "admin" && session?.user.role === "admin" ? (
        <AdminView
          config={config}
          currentUserId={session.user.id}
          onBackToAuth={() => {
            window.history.pushState({}, "", "/auth/sign-in");
            setView("auth");
          }}
          onImpersonated={async () => {
            await refreshSession();
            window.history.pushState({}, "", "/auth/sign-in");
            setView("auth");
          }}
          onToast={pushToast}
        />
      ) : (
        <AuthView
          config={config}
          session={session}
          onSessionChange={refreshSession}
          onOpenAdmin={() => {
            window.history.pushState({}, "", "/admin");
            setView("admin");
          }}
          onToast={pushToast}
        />
      )}
      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </>
  );
}
