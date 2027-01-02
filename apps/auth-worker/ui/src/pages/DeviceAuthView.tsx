import { AlertCircle, CheckCircle2, KeyRound, Loader2, ShieldCheck, Terminal } from "lucide-react";
import { type FormEvent, useState } from "react";
import { ThemeToggle } from "../components/ThemeToggle.js";
import {
  extractApiError,
  postAuthJson,
  type PublicAuthConfig,
  type SessionData,
} from "../lib/api.js";

interface DeviceAuthViewProps {
  config: PublicAuthConfig;
  session: SessionData | null;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

/**
 * RFC 8628 Device Authorization Verification Page (`/auth/device`).
 * Lets users approve or deny CLI / headless AI agent login codes.
 */
export function DeviceAuthView({ config, session, onToast }: DeviceAuthViewProps) {
  const initialCode = new URLSearchParams(window.location.search).get("user_code")?.trim() ?? "";
  const [userCode, setUserCode] = useState(initialCode.toUpperCase());
  const [step, setStep] = useState<"enter" | "confirm" | "done">("enter");
  const [deviceMeta, setDeviceMeta] = useState<{ clientId?: string; scope?: string }>({});
  const [outcome, setOutcome] = useState<"approved" | "denied" | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const normalizedCode = userCode
    .trim()
    .replace(/[\s-]+/g, "")
    .toUpperCase();

  const handleLookup = async (e: FormEvent) => {
    e.preventDefault();
    if (!normalizedCode) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`/api/auth/device?user_code=${encodeURIComponent(normalizedCode)}`, {
        credentials: "include",
      });
      const data = (await res.json().catch(() => ({}))) as {
        user_code?: string;
        status?: string;
        client_id?: string;
        scope?: string;
        error?: string;
        error_description?: string;
        message?: string;
      };
      if (!res.ok) {
        setError(
          data.error_description || extractApiError(data, "Invalid or expired device code."),
        );
        return;
      }
      setDeviceMeta({ clientId: data.client_id, scope: data.scope });
      setStep("confirm");
    } finally {
      setBusy(false);
    }
  };

  const handleDecision = async (approve: boolean) => {
    setBusy(true);
    setError(null);
    try {
      const res = await postAuthJson(
        approve ? "/api/auth/device/approve" : "/api/auth/device/deny",
        {
          userCode: normalizedCode,
        },
      );
      if (!res.ok) {
        setError(extractApiError(res.data, "Unable to complete device authorization."));
        return;
      }
      setOutcome(approve ? "approved" : "denied");
      setStep("done");
      onToast(
        approve ? "success" : "info",
        approve ? "Device authorized." : "Device request denied.",
      );
    } finally {
      setBusy(false);
    }
  };

  const signInRedirect = `/auth/sign-in?redirect=${encodeURIComponent(window.location.pathname + window.location.search)}`;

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
              <Terminal className="h-5 w-5" />
            </span>
            <div>
              <h1 className="text-xl font-semibold tracking-tight">Authorize device</h1>
              <p className="ea-hint mt-0.5">Sign in a CLI tool or headless AI agent.</p>
            </div>
          </div>

          {!config.deviceAuthEnabled ? (
            <div role="alert" className="ea-alert ea-alert-error">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>Device authorization is not enabled on this server.</span>
            </div>
          ) : !session ? (
            <div className="space-y-4">
              <p className="text-sm" style={{ color: "var(--text-secondary)" }}>
                Sign in to your {config.brandName} account first to verify the code shown in your
                terminal.
              </p>
              <a href={signInRedirect} className="ea-btn-primary min-h-11 w-full">
                Sign in to continue
              </a>
            </div>
          ) : step === "done" ? (
            <div className="space-y-4">
              <div
                className={`ea-alert ${outcome === "approved" ? "ea-alert-success" : "ea-alert-info"}`}
              >
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span>
                  {outcome === "approved"
                    ? "Device approved! You can close this tab and return to your terminal."
                    : "Authorization denied. No token was issued."}
                </span>
              </div>
              <a href="/auth/sign-in" className="ea-btn-secondary min-h-10 w-full">
                Back to account
              </a>
            </div>
          ) : step === "confirm" ? (
            <div className="space-y-4">
              <div className="ea-alert ea-alert-info flex-col gap-1.5">
                <div className="flex items-center gap-2 font-medium">
                  <ShieldCheck className="h-4 w-4 shrink-0" />
                  Confirm code matches your terminal
                </div>
                <div className="font-mono text-lg font-semibold tracking-widest">
                  {userCode.trim().toUpperCase()}
                </div>
                {deviceMeta.clientId && (
                  <div className="ea-hint">
                    Client: <code className="font-mono">{deviceMeta.clientId}</code>
                    {deviceMeta.scope ? ` · Scope: ${deviceMeta.scope}` : ""}
                  </div>
                )}
                <div className="ea-hint">
                  Signed in as <strong>{session.user.email}</strong>
                </div>
              </div>
              {error && (
                <p role="alert" className="ea-alert ea-alert-error">
                  {error}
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
                  Approve device
                </button>
              </div>
            </div>
          ) : (
            <form onSubmit={(e) => void handleLookup(e)} className="space-y-4">
              <div>
                <label htmlFor="device-user-code" className="ea-label">
                  Device code
                </label>
                <input
                  id="device-user-code"
                  name="user_code"
                  type="text"
                  autoComplete="one-time-code"
                  spellCheck={false}
                  autoCapitalize="characters"
                  required
                  placeholder="ABCD-1234"
                  value={userCode}
                  onChange={(e) => setUserCode(e.target.value.toUpperCase())}
                  className="ea-input text-center font-mono text-lg tracking-widest uppercase"
                />
                <p className="ea-hint mt-1.5">
                  Signed in as <strong>{session.user.email}</strong>. Enter the code printed by your
                  CLI.
                </p>
              </div>
              {error && (
                <p role="alert" className="ea-alert ea-alert-error">
                  {error}
                </p>
              )}
              <button type="submit" disabled={busy} className="ea-btn-primary min-h-11 w-full">
                {busy && <Loader2 className="h-4 w-4 animate-spin" />}
                Continue
              </button>
            </form>
          )}
        </section>
      </main>
    </div>
  );
}
