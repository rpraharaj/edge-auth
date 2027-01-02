import { AlertCircle, Check, KeyRound, Loader2, Shield } from "lucide-react";
import { useEffect, useState } from "react";
import { ThemeToggle } from "../components/ThemeToggle.js";
import {
  extractApiError,
  postAuthJson,
  type PublicAuthConfig,
  type SessionData,
} from "../lib/api.js";

interface ConsentInfo {
  clientId: string;
  clientName: string;
  redirectHost: string;
  scopes: string[];
  resource: string | null;
}

interface OAuthConsentViewProps {
  config: PublicAuthConfig;
  session: SessionData | null;
}

/**
 * OAuth 2.1 / MCP Authorization Consent Screen (`/auth/consent`).
 * Shows client name, destination origin, and requested scopes before minting a PKCE auth code.
 */
export function OAuthConsentView({ config, session }: OAuthConsentViewProps) {
  const params = new URLSearchParams(window.location.search);
  const clientId = params.get("client_id")?.trim() ?? "";
  const redirectUri = params.get("redirect_uri")?.trim() ?? "";
  const scope = params.get("scope")?.trim() ?? "openid";
  const state = params.get("state")?.trim() ?? "";
  const codeChallenge = params.get("code_challenge")?.trim() ?? "";
  const codeChallengeMethod = params.get("code_challenge_method")?.trim() ?? "S256";
  const resource = params.get("resource")?.trim() ?? "";

  const [info, setInfo] = useState<ConsentInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!config.oauthProviderEnabled) {
      setLoading(false);
      return;
    }
    if (!session) {
      const signInUrl = `/auth/sign-in?redirect=${encodeURIComponent(window.location.pathname + window.location.search)}`;
      window.location.assign(signInUrl);
      return;
    }
    const query = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      scope,
      ...(resource ? { resource } : {}),
    });
    void fetch(`/api/oauth/consent-info?${query.toString()}`, { credentials: "include" })
      .then(async (res) => {
        const data = (await res.json().catch(() => ({}))) as ConsentInfo & { error?: string };
        if (!res.ok) {
          throw new Error(data.error || "Invalid OAuth authorization request.");
        }
        setInfo(data);
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "Unable to load authorization details.");
      })
      .finally(() => setLoading(false));
  }, [config.oauthProviderEnabled, session, clientId, redirectUri, scope, resource]);

  const handleDecision = async (approve: boolean) => {
    setBusy(true);
    setError(null);
    try {
      const res = await postAuthJson<{ redirectTo?: string }>("/api/oauth/consent", {
        approve,
        clientId,
        redirectUri,
        scope,
        state,
        codeChallenge,
        codeChallengeMethod,
        ...(resource ? { resource } : {}),
      });
      if (!res.ok || !res.data.redirectTo) {
        setError(extractApiError(res.data, "Unable to complete consent."));
        return;
      }
      window.location.assign(res.data.redirectTo);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="ea-ambient-bg flex min-h-[100dvh] flex-col">
      <header className="mx-auto flex w-full max-w-6xl items-center justify-between px-5 py-4 sm:px-8 sm:py-5">
        <a href="/auth/sign-in" className="flex items-center gap-2.5">
          <span className="ea-mark h-7 w-7">
            <KeyRound className="h-3.5 w-3.5" strokeWidth={2.25} />
          </span>
          <span className="text-[15px] font-semibold tracking-tight">{config.brandName}</span>
        </a>
        <ThemeToggle />
      </header>

      <main className="mx-auto flex w-full max-w-[440px] flex-1 flex-col justify-center px-4 pb-16">
        <section className="ea-card ea-rise p-6 sm:p-8">
          <div className="mb-5 flex items-center gap-3">
            <span className="ea-mark h-10 w-10">
              <Shield className="h-5 w-5" />
            </span>
            <div>
              <h1 className="text-xl font-semibold tracking-tight">Authorize access</h1>
              <p className="ea-hint mt-0.5">OAuth 2.1 / MCP client permission request.</p>
            </div>
          </div>

          {!config.oauthProviderEnabled ? (
            <div role="alert" className="ea-alert ea-alert-error">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>OAuth 2.1 / MCP provider mode is not enabled on this server.</span>
            </div>
          ) : loading ? (
            <div className="space-y-3">
              <div className="ea-skeleton h-5 w-3/4" />
              <div className="ea-skeleton h-20 w-full rounded-xl" />
            </div>
          ) : error || !info ? (
            <div role="alert" className="ea-alert ea-alert-error">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{error || "Invalid authorization request."}</span>
            </div>
          ) : (
            <div className="space-y-5">
              <div
                className="rounded-xl border p-4"
                style={{ borderColor: "var(--border-subtle)", background: "var(--bg-muted)" }}
              >
                <div className="text-sm font-semibold">{info.clientName}</div>
                <div className="ea-hint mt-0.5 font-mono">{info.redirectHost}</div>
                {info.resource && (
                  <div className="ea-hint mt-1">
                    Resource: <span className="font-mono">{info.resource}</span>
                  </div>
                )}
              </div>

              <div>
                <div className="ea-label text-xs">Requested permissions</div>
                <ul className="mt-2 space-y-1.5">
                  {(info.scopes.length > 0 ? info.scopes : ["openid"]).map((s) => (
                    <li key={s} className="flex items-center gap-2 text-sm">
                      <Check
                        className="h-4 w-4 shrink-0"
                        style={{ color: "var(--brand-accent-text)" }}
                      />
                      <span className="font-mono text-xs">{s}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {session && (
                <p className="ea-hint">
                  Authorizing as <strong>{session.user.email}</strong>
                </p>
              )}

              <div className="grid grid-cols-2 gap-2.5">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleDecision(false)}
                  className="ea-btn-secondary min-h-11"
                >
                  Deny
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleDecision(true)}
                  className="ea-btn-primary min-h-11"
                >
                  {busy && <Loader2 className="h-4 w-4 animate-spin" />}
                  Allow access
                </button>
              </div>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
