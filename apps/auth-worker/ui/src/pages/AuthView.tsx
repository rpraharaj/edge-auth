import { Eye, EyeOff, Hash, KeyRound, Mail, ShieldCheck } from "lucide-react";
import { type FormEvent, useState } from "react";
import { ApiKeysPanel } from "../components/ApiKeysPanel.js";
import { TurnstileWidget } from "../components/TurnstileWidget.js";
import { postAuthJson, type PublicAuthConfig, type SessionData } from "../lib/api.js";

type AuthMode = "sign-in" | "sign-up" | "magic-link" | "email-otp" | "forgot" | "reset-password";

interface AuthViewProps {
  config: PublicAuthConfig;
  session: SessionData | null;
  onSessionChange: () => Promise<void>;
  onOpenAdmin: () => void;
}

function getInitialResetToken(): string | null {
  const params = new URLSearchParams(window.location.search);
  const token = params.get("token");
  if (token && window.location.pathname.includes("reset-password")) {
    return token;
  }
  return null;
}

export function AuthView({ config, session, onSessionChange, onOpenAdmin }: AuthViewProps) {
  const initialResetToken = getInitialResetToken();
  const [resetToken, setResetToken] = useState<string | null>(initialResetToken);
  const [mode, setMode] = useState<AuthMode>(() => {
    if (initialResetToken) return "reset-password";
    if (window.location.pathname.includes("sign-up") && config.allowSignup) return "sign-up";
    return config.passwordLogin ? "sign-in" : "magic-link";
  });

  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [otpSent, setOtpSent] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ kind: "error" | "success"; text: string } | null>(null);

  const actionName =
    mode === "sign-up"
      ? "signup"
      : mode === "sign-in"
        ? "login"
        : mode === "forgot"
          ? "reset-password"
          : mode === "email-otp"
            ? "email-otp"
            : "magic-link";

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setMessage(null);
    setBusy(true);

    try {
      if (mode === "sign-in") {
        const res = await postAuthJson(
          "/api/auth/sign-in/email",
          { email, password },
          turnstileToken,
        );
        if (!res.ok) {
          setMessage({
            kind: "error",
            text: res.data.message || res.data.error || "Invalid email or password.",
          });
          return;
        }
        await onSessionChange();
      } else if (mode === "sign-up") {
        const res = await postAuthJson(
          "/api/auth/sign-up/email",
          { name, email, password },
          turnstileToken,
        );
        if (!res.ok) {
          setMessage({
            kind: "error",
            text: res.data.message || res.data.error || "Unable to create account.",
          });
          return;
        }
        setMessage({
          kind: "success",
          text: config.devInboxEnabled
            ? "Account created! Check /__dev/emails if verification is required."
            : "Account created! Check your email to verify your account if required.",
        });
        await onSessionChange();
      } else if (mode === "magic-link") {
        const res = await postAuthJson(
          "/api/auth/magic-link/send",
          { email, callbackURL: window.location.origin },
          turnstileToken,
        );
        if (!res.ok) {
          setMessage({
            kind: "error",
            text: res.data.message || res.data.error || "Unable to send magic link.",
          });
          return;
        }
        setMessage({
          kind: "success",
          text: config.devInboxEnabled
            ? "Magic link sent! Open /__dev/emails to click it locally."
            : "Magic sign-in link sent! Check your inbox.",
        });
      } else if (mode === "email-otp") {
        if (!otpSent) {
          const res = await postAuthJson(
            "/api/auth/email-otp/send-verification-otp",
            { email, type: "sign-in" },
            turnstileToken,
          );
          if (!res.ok) {
            setMessage({
              kind: "error",
              text: res.data.message || res.data.error || "Unable to send verification code.",
            });
            return;
          }
          setOtpSent(true);
          setMessage({
            kind: "success",
            text: config.devInboxEnabled
              ? "6-digit code sent! Check /__dev/emails to read it locally."
              : "6-digit verification code sent to your email.",
          });
        } else {
          const res = await postAuthJson("/api/auth/sign-in/email-otp", {
            email,
            otp: otpCode.trim(),
          });
          if (!res.ok) {
            setMessage({
              kind: "error",
              text: res.data.message || res.data.error || "Invalid or expired verification code.",
            });
            return;
          }
          await onSessionChange();
        }
      } else if (mode === "reset-password") {
        if (!resetToken) {
          setMessage({ kind: "error", text: "Missing password reset token." });
          return;
        }
        const res = await postAuthJson("/api/auth/reset-password", {
          newPassword: password,
          token: resetToken,
        });
        if (!res.ok) {
          setMessage({
            kind: "error",
            text: res.data.message || res.data.error || "Reset link is invalid or expired.",
          });
          return;
        }
        setResetToken(null);
        setPassword("");
        window.history.replaceState({}, "", "/auth/sign-in");
        setMode("sign-in");
        setMessage({
          kind: "success",
          text: "Password updated! Sign in with your new password.",
        });
      } else {
        const res = await postAuthJson(
          "/api/auth/request-password-reset",
          { email, redirectTo: `${window.location.origin}/auth/reset-password` },
          turnstileToken,
        );
        if (!res.ok) {
          setMessage({
            kind: "error",
            text: res.data.message || res.data.error || "Unable to send reset email.",
          });
          return;
        }
        setMessage({
          kind: "success",
          text: "If an account exists for that email, a reset link has been sent.",
        });
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSocialSignIn = async (provider: string) => {
    setBusy(true);
    setMessage(null);
    try {
      const res = await postAuthJson<{ url?: string }>("/api/auth/sign-in/social", {
        provider,
        callbackURL: window.location.origin,
      });
      if (res.ok && res.data.url) {
        window.location.href = res.data.url;
        return;
      }
      setMessage({
        kind: "error",
        text: res.data.message || `Unable to start ${provider} sign-in.`,
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSignOut = async () => {
    setBusy(true);
    try {
      await postAuthJson("/api/auth/sign-out", {});
      await onSessionChange();
    } finally {
      setBusy(false);
    }
  };

  if (session) {
    return (
      <main className="mx-auto flex min-h-screen max-w-lg flex-col justify-center px-4 py-12">
        <section
          className="rounded-2xl border p-6 shadow-sm"
          style={{ background: "var(--bg-card)", borderColor: "var(--border-subtle)" }}
        >
          <div className="mb-4 flex items-center gap-3">
            <div
              className="flex h-10 w-10 items-center justify-center rounded-xl"
              style={{ background: "var(--brand-accent)", color: "#0f172a" }}
            >
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-semibold">{config.brandName}</h1>
              <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
                Signed in securely
              </p>
            </div>
          </div>

          <dl
            className="mb-5 space-y-2 rounded-xl border p-4 text-sm"
            style={{ background: "var(--bg-muted)", borderColor: "var(--border-subtle)" }}
          >
            <div className="flex justify-between gap-2">
              <dt style={{ color: "var(--text-secondary)" }}>Name</dt>
              <dd className="font-medium">{session.user.name}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt style={{ color: "var(--text-secondary)" }}>Email</dt>
              <dd className="font-medium">{session.user.email}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt style={{ color: "var(--text-secondary)" }}>Role</dt>
              <dd className="font-mono text-xs uppercase">{session.user.role ?? "user"}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt style={{ color: "var(--text-secondary)" }}>Verified</dt>
              <dd>{session.user.emailVerified ? "Yes" : "Pending"}</dd>
            </div>
          </dl>

          <div className="flex flex-col gap-2.5">
            {session.user.role === "admin" && (
              <button
                type="button"
                onClick={onOpenAdmin}
                className="w-full rounded-xl px-4 py-2.5 text-sm font-semibold transition cursor-pointer"
                style={{ background: "var(--brand-accent)", color: "#0f172a" }}
              >
                Open Admin Dashboard
              </button>
            )}
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleSignOut()}
              className="w-full rounded-xl border px-4 py-2.5 text-sm font-medium transition cursor-pointer"
              style={{ background: "var(--bg-muted)", borderColor: "var(--border-subtle)" }}
            >
              Sign out
            </button>
          </div>

          <ApiKeysPanel />
        </section>
      </main>
    );
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center px-4 py-10">
      <section
        className="rounded-2xl border p-6 shadow-sm"
        style={{ background: "var(--bg-card)", borderColor: "var(--border-subtle)" }}
      >
        <header className="mb-6 text-center">
          {config.brandLogoUrl ? (
            <img
              src={config.brandLogoUrl}
              alt={config.brandName}
              className="mx-auto mb-3 h-10 w-auto"
            />
          ) : (
            <div
              className="mx-auto mb-3 flex h-11 w-11 items-center justify-center rounded-xl"
              style={{ background: "var(--brand-accent)", color: "#0f172a" }}
            >
              <KeyRound className="h-5 w-5" />
            </div>
          )}
          <h1 className="text-xl font-bold tracking-tight">
            {mode === "sign-in"
              ? `Sign in to ${config.brandName}`
              : mode === "sign-up"
                ? `Create your ${config.brandName} account`
                : mode === "magic-link"
                  ? "Sign in with a magic link"
                  : mode === "email-otp"
                    ? "Sign in with a 6-digit code"
                    : mode === "reset-password"
                      ? "Set a new password"
                      : "Reset your password"}
          </h1>
        </header>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
          {mode === "sign-up" && (
            <div>
              <label htmlFor="full-name" className="mb-1.5 block text-sm font-medium">
                Full name
              </label>
              <input
                id="full-name"
                name="name"
                type="text"
                autoComplete="name"
                enterKeyHint="next"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full rounded-xl border px-3.5 py-2.5 text-sm outline-none focus:ring-2"
                style={{
                  background: "var(--bg-page)",
                  borderColor: "var(--border-subtle)",
                }}
              />
            </div>
          )}

          {mode !== "reset-password" && (
            <div>
              <label htmlFor="email" className="mb-1.5 block text-sm font-medium">
                Email address
              </label>
              <input
                id="email"
                name="email"
                type="email"
                autoComplete="username"
                spellCheck={false}
                enterKeyHint={
                  mode === "sign-in" || mode === "sign-up" || (mode === "email-otp" && otpSent)
                    ? "next"
                    : "done"
                }
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full rounded-xl border px-3.5 py-2.5 text-sm outline-none focus:ring-2"
                style={{
                  background: "var(--bg-page)",
                  borderColor: "var(--border-subtle)",
                }}
              />
            </div>
          )}

          {mode === "email-otp" && otpSent && (
            <div>
              <label htmlFor="otp-code" className="mb-1.5 block text-sm font-medium">
                6-digit verification code
              </label>
              <input
                id="otp-code"
                name="otp"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                pattern="[0-9]{6}"
                maxLength={6}
                enterKeyHint="done"
                required
                value={otpCode}
                onChange={(e) => setOtpCode(e.target.value)}
                className="w-full rounded-xl border px-3.5 py-2.5 text-center font-mono text-lg tracking-widest outline-none focus:ring-2"
                style={{
                  background: "var(--bg-page)",
                  borderColor: "var(--border-subtle)",
                }}
              />
            </div>
          )}

          {((mode === "sign-in" || mode === "sign-up") && config.passwordLogin) ||
          mode === "reset-password" ? (
            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <label htmlFor="password" className="text-sm font-medium">
                  {mode === "reset-password" ? "New password" : "Password"}
                </label>
                {mode === "sign-in" && (
                  <button
                    type="button"
                    onClick={() => {
                      setMode("forgot");
                      setMessage(null);
                    }}
                    className="text-xs font-medium hover:underline cursor-pointer"
                    style={{ color: "var(--brand-accent)" }}
                  >
                    Forgot password?
                  </button>
                )}
              </div>
              <div className="relative">
                <input
                  id="password"
                  name="password"
                  type={showPassword ? "text" : "password"}
                  autoComplete={mode === "sign-in" ? "current-password" : "new-password"}
                  minLength={8}
                  enterKeyHint="done"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full rounded-xl border px-3.5 py-2.5 pr-11 text-sm outline-none focus:ring-2"
                  style={{
                    background: "var(--bg-page)",
                    borderColor: "var(--border-subtle)",
                  }}
                />
                <button
                  type="button"
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  onClick={() => setShowPassword((prev) => !prev)}
                  className="absolute inset-y-0 right-2 flex items-center px-2 cursor-pointer"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
          ) : null}

          {config.turnstileSiteKey && mode !== "reset-password" && !(mode === "email-otp" && otpSent) && (
            <TurnstileWidget
              siteKey={config.turnstileSiteKey}
              action={actionName}
              onToken={setTurnstileToken}
            />
          )}

          {message && (
            <div
              role="alert"
              className={`rounded-xl border px-3.5 py-2.5 text-sm ${
                message.kind === "error"
                  ? "border-red-500/30 bg-red-500/10 text-red-500"
                  : "border-emerald-500/30 bg-emerald-500/10 text-emerald-500"
              }`}
            >
              {message.text}
            </div>
          )}

          <button
            type="submit"
            disabled={busy}
            className="w-full rounded-xl px-4 py-2.5 text-sm font-semibold transition disabled:opacity-60 cursor-pointer"
            style={{ background: "var(--brand-accent)", color: "#0f172a" }}
          >
            {busy
              ? "Please wait..."
              : mode === "sign-in"
                ? "Sign in"
                : mode === "sign-up"
                  ? "Create account"
                  : mode === "magic-link"
                    ? "Send magic link"
                    : mode === "email-otp"
                      ? otpSent
                        ? "Verify code & sign in"
                        : "Send 6-digit code"
                      : mode === "reset-password"
                        ? "Update password"
                        : "Send reset link"}
          </button>
        </form>

        {config.socialProviders.length > 0 && mode !== "reset-password" && (
          <div className="mt-5 space-y-2.5">
            <div className="flex items-center gap-3 text-xs" style={{ color: "var(--text-secondary)" }}>
              <span className="h-px flex-1" style={{ background: "var(--border-subtle)" }} />
              <span>Or continue with</span>
              <span className="h-px flex-1" style={{ background: "var(--border-subtle)" }} />
            </div>
            <div className="grid grid-cols-2 gap-2">
              {config.socialProviders.map((provider) => (
                <button
                  key={provider}
                  type="button"
                  disabled={busy}
                  onClick={() => void handleSocialSignIn(provider)}
                  className="rounded-xl border px-3 py-2 text-sm font-medium capitalize transition cursor-pointer"
                  style={{ background: "var(--bg-muted)", borderColor: "var(--border-subtle)" }}
                >
                  {provider}
                </button>
              ))}
            </div>
          </div>
        )}

        <footer
          className="mt-6 flex flex-wrap items-center justify-between gap-2 border-t pt-4 text-xs"
          style={{ borderColor: "var(--border-subtle)", color: "var(--text-secondary)" }}
        >
          {config.passwordLogin && config.allowSignup && mode !== "sign-up" && (
            <button
              type="button"
              onClick={() => {
                setMode("sign-up");
                setOtpSent(false);
                setMessage(null);
              }}
              className="font-medium hover:underline cursor-pointer"
              style={{ color: "var(--text-primary)" }}
            >
              Create account
            </button>
          )}
          {mode !== "sign-in" && config.passwordLogin && (
            <button
              type="button"
              onClick={() => {
                setMode("sign-in");
                setOtpSent(false);
                setMessage(null);
              }}
              className="font-medium hover:underline cursor-pointer"
              style={{ color: "var(--text-primary)" }}
            >
              Back to sign in
            </button>
          )}
          {config.emailOtp && mode !== "email-otp" && (
            <button
              type="button"
              onClick={() => {
                setMode("email-otp");
                setOtpSent(false);
                setOtpCode("");
                setMessage(null);
              }}
              className="inline-flex items-center gap-1 font-medium hover:underline cursor-pointer"
              style={{ color: "var(--text-primary)" }}
            >
              <Hash className="h-3.5 w-3.5" />
              Email code
            </button>
          )}
          {config.magicLink && mode !== "magic-link" && (
            <button
              type="button"
              onClick={() => {
                setMode("magic-link");
                setOtpSent(false);
                setMessage(null);
              }}
              className="inline-flex items-center gap-1 font-medium hover:underline cursor-pointer"
              style={{ color: "var(--text-primary)" }}
            >
              <Mail className="h-3.5 w-3.5" />
              Magic link
            </button>
          )}
          {config.devInboxEnabled && (
            <a
              href="/__dev/emails"
              className="font-mono hover:underline"
              style={{ color: "var(--brand-accent)" }}
            >
              Dev Inbox →
            </a>
          )}
        </footer>
      </section>
    </main>
  );
}
