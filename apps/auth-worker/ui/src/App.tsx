import { useCallback, useEffect, useState } from "react";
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

  const refreshSession = useCallback(async () => {
    const current = await fetchCurrentSession();
    setSession(current);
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
      <main className="mx-auto flex min-h-screen max-w-md items-center justify-center p-6">
        <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-500">
          {error}
        </div>
      </main>
    );
  }

  if (!config) {
    return (
      <main className="flex min-h-screen items-center justify-center text-sm opacity-70">
        Loading...
      </main>
    );
  }

  if (view === "admin" && session?.user.role === "admin") {
    return (
      <AdminView
        config={config}
        onBackToAuth={() => {
          window.history.pushState({}, "", "/auth/sign-in");
          setView("auth");
        }}
      />
    );
  }

  return (
    <AuthView
      config={config}
      session={session}
      onSessionChange={refreshSession}
      onOpenAdmin={() => {
        window.history.pushState({}, "", "/admin");
        setView("admin");
      }}
    />
  );
}
