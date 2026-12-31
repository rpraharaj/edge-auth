import { useCallback, useEffect, useState } from "react";
import { type ToastItem, ToastStack } from "./components/ToastStack.js";
import {
  fetchCurrentSession,
  fetchPublicConfig,
  type PublicAuthConfig,
  type SessionData,
} from "./lib/api.js";
import { AdminView } from "./pages/AdminView.js";
import { AuthView } from "./pages/AuthView.js";

export function App() {
  const [config, setConfig] = useState<PublicAuthConfig | null>(null);
  const [session, setSession] = useState<SessionData | null>(null);
  const [view, setView] = useState<"auth" | "admin">(() =>
    window.location.pathname.startsWith("/admin") ? "admin" : "auth",
  );
  const [error, setError] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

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

  useEffect(() => {
    const onPopState = () => {
      setView(window.location.pathname.startsWith("/admin") ? "admin" : "auth");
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

  return (
    <>
      {view === "admin" && session?.user.role === "admin" ? (
        <AdminView
          config={config}
          currentUserId={session.user.id}
          onBackToAuth={() => {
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
