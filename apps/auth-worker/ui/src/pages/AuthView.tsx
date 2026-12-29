import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Eye,
  EyeOff,
  Fingerprint,
  Hash,
  KeyRound,
  LogOut,
  Mail,
  Shield,
  ShieldCheck,
} from "lucide-react";
import { type FormEvent, useEffect, useMemo, useState } from "react";
import { ApiKeysPanel } from "../components/ApiKeysPanel.js";
import { OtpInput } from "../components/OtpInput.js";
import { SocialProviderIcon } from "../components/SocialIcons.js";
import { ThemeToggle } from "../components/ThemeToggle.js";
import { TurnstileWidget } from "../components/TurnstileWidget.js";
import {
  discoverSsoProvider,
  extractApiError,
  isPasskeySupported,
  postAuthJson,
  type PublicAuthConfig,
  registerPasskey,
  type SessionData,
  signInWithPasskey,
} from "../lib/api.js";

type AuthMode = "sign-in" | "sign-up" | "magic-link" | "email-otp" | "forgot" | "reset-password";

interface AuthViewProps {
  config: PublicAuthConfig;
  session: SessionData | null;
  onSessionChange: () => Promise<void>;
  onOpenAdmin: () => void;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

function getInitialResetToken(): string | null {
  const params = new URLSearchParams(window.location.search);
  const token = params.get("token");
  if (token && window.location.pathname.includes("reset-password")) {
    return token;
  }
  return null;
}

function getInitials(name: string, email: string): string {
  const source = (name || email).trim();
  const parts = source.split(/\s+/).filter(Boolean);
  const first = parts[0];
  const second = parts[1];
  if (first && second) {
    return `${first.charAt(0)}${second.charAt(0)}`.toUpperCase();
  }
  return source.slice(0, 2).toUpperCase() || "EA";
}

function evaluatePasswordStrength(pw: string): { score: number; label: string; color: string } {
  if (!pw) return { score: 0, label: "", color: "transparent" };
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12) score++;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
  if (/\d/.test(pw) || /[^A-Za-z0-9]/.test(pw)) score++;

  if (score <= 1) return { score: 1, label: "Weak", color: "#ef4444" };
  if (score === 2) return { score: 2, label: "Fair", color: "#f59e0b" };
  if (score === 3) return { score: 3, label: "Good", color: "#10b981" };
  return { score: 4, label: "Strong", color: "#10b981" };
}

function formatProviderName(provider: string): string {
  const map: Record<string, string> = {
    github: "GitHub",
    google: "Google",
    apple: "Apple",
    microsoft: "Microsoft",
    discord: "Discord",
  };
  return map[provider.toLowerCase()] ?? provider.charAt(0).toUpperCase() + provider.slice(1);
}

export function AuthView({
  config,
  session,
  onSessionChange,
  onOpenAdmin,
  onToast,
}: AuthViewProps) {
  const initialResetToken = getInitialResetToken();
  const [resetToken, setResetToken] = useState<string | null>(initialResetToken);
  const [mode, setMode] = useState<AuthMode>(() => {
    if (initialResetToken) return "reset-password";
    if (window.location.pathname.includes("sign-up") && config.allowSignup) return "sign-up";
    if (config.passwordLogin) return "sign-in";
    if (config.emailOtp) return "email-otp";
    return "magic-link";
  });

  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [otpSent, setOtpSent] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [discoveredSso, setDiscoveredSso] = useState<{ id: string; name: string } | null>(null);
  const [message, setMessage] = useState<{ kind: "error" | "success"; text: string } | null>(null);

  useEffect(() => {
    if (!config.ssoDiscoveryEnabled || (mode !== "sign-in" && mode !== "sign-up")) {
      setDiscoveredSso(null);
      return;
    }
    const trimmed = email.trim();
    const at = trimmed.lastIndexOf("@");
    if (at <= 0 || !trimmed.slice(at + 1).includes(".")) {
      setDiscoveredSso(null);
      return;
    }

    let cancelled = false;
    const timer = window.setTimeout(() => {
      void discoverSsoProvider(trimmed).then((match) => {
        if (!cancelled) setDiscoveredSso(match);
      });
    }, 300);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [config.ssoDiscoveryEnabled, email, mode]);

  const passkeysAvailable = useMemo(
    () => config.passkeys && isPasskeySupported(),
    [config.passkeys],
  );

  const strength = useMemo(() => evaluatePasswordStrength(password), [password]);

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

  const switchMode = (next: AuthMode) => {
    setMode(next);
    setOtpSent(false);
    setOtpCode("");
    setMessage(null);
  };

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
            text: extractApiError(res.data, "Invalid email or password."),
          });
          return;
        }
        onToast("success", "Signed in successfully.");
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
            text: extractApiError(res.data, "Unable to create account."),
          });
          return;
        }
        const successText = config.devInboxEnabled
          ? "Account created! Check Dev Inbox if email verification is required."
          : "Account created! Check your inbox to verify your email if required.";
        setMessage({ kind: "success", text: successText });
        onToast("success", "Account created.");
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
            text: extractApiError(res.data, "Unable to send magic link."),
          });
          return;
        }
        setMessage({
          kind: "success",
          text: config.devInboxEnabled
            ? "Magic link sent! Open Dev Inbox to click it locally."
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
              text: extractApiError(res.data, "Unable to send verification code."),
            });
            return;
          }
          setOtpSent(true);
          setMessage({
            kind: "success",
            text: config.devInboxEnabled
              ? "6-digit code sent! Open Dev Inbox to view it locally."
              : "6-digit verification code sent to your email.",
          });
        } else {
          if (otpCode.trim().length < 6) {
            setMessage({ kind: "error", text: "Enter all 6 digits of your verification code." });
            return;
          }
          const res = await postAuthJson("/api/auth/sign-in/email-otp", {
            email,
            otp: otpCode.trim(),
          });
          if (!res.ok) {
            setMessage({
              kind: "error",
              text: extractApiError(res.data, "Invalid or expired verification code."),
            });
            return;
          }
          onToast("success", "Signed in with email code.");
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
            text: extractApiError(res.data, "Reset link is invalid or expired."),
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
        onToast("success", "Password updated.");
      } else {
        const res = await postAuthJson(
          "/api/auth/request-password-reset",
          { email, redirectTo: `${window.location.origin}/auth/reset-password` },
          turnstileToken,
        );
        if (!res.ok) {
          setMessage({
            kind: "error",
            text: extractApiError(res.data, "Unable to send reset email."),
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
        text: extractApiError(res.data, `Unable to start ${formatProviderName(provider)} sign-in.`),
      });
    } finally {
      setBusy(false);
    }
  };

  const handlePasskeySignIn = async () => {
    setPasskeyBusy(true);
    setMessage(null);
    try {
      const result = await signInWithPasskey();
      if (!result.ok) {
        setMessage({ kind: "error", text: result.error || "Passkey sign-in failed." });
        return;
      }
      onToast("success", "Signed in with passkey.");
      await onSessionChange();
    } finally {
      setPasskeyBusy(false);
    }
  };

  const handleAddPasskey = async () => {
    setPasskeyBusy(true);
    try {
      const deviceLabel = `${config.brandName} Passkey`;
      const result = await registerPasskey(deviceLabel);
      if (!result.ok) {
        onToast("error", result.error || "Unable to register passkey.");
        return;
      }
      onToast("success", "Passkey registered on this device.");
    } finally {
      setPasskeyBusy(false);
    }
  };

  const handleSignOut = async () => {
    setBusy(true);
    try {
      await postAuthJson("/api/auth/sign-out", {});
      onToast("info", "Signed out.");
      await onSessionChange();
    } finally {
      setBusy(false);
    }
  };

  // Top utility bar shared by both Signed-In and Signed-Out views
  const topBar = (
    <header className="mx-auto flex w-full max-w-5xl items-center justify-between px-4 py-4 sm:px-6">
      <div className="flex items-center gap-2.5">
        {config.brandLogoUrl ? (
          <img src={config.brandLogoUrl} alt={config.brandName} className="h-7 w-auto" />
        ) : (
          <div
            className="flex h-7 w-7 items-center justify-center rounded-lg"
            style={{ background: "var(--brand-accent)", color: "var(--brand-ink)" }}
          >
            <KeyRound className="h-3.5 w-3.5" />
          </div>
        )}
        <span className="text-sm font-semibold tracking-tight">{config.brandName}</span>
      </div>
      <div className="flex items-center gap-2">
        {config.devInboxEnabled && (
          <a
            href="/__dev/emails"
            className="ea-btn-secondary h-10 !min-h-0 px-3 font-mono text-xs"
          >
            Dev Inbox
          </a>
        )}
        <ThemeToggle />
      </div>
    </header>
  );

  // -------------------------------------------------------------------------
  // Signed-In Account Portal
  // -------------------------------------------------------------------------
  if (session) {
    const initials = getInitials(session.user.name, session.user.email);
    const isAdmin = session.user.role === "admin";

    return (
      <div className="ea-ambient-bg flex min-h-screen flex-col">
        {topBar}
        <main className="mx-auto flex w-full max-w-[540px] flex-1 flex-col justify-center px-4 pb-12 pt-4">
          <section className="ea-card rounded-2xl p-6 sm:p-8">
            <div className="flex flex-wrap items-center gap-4">
              <div
                className="flex h-12 w-12 shrink-0 items-center justify-center rounded-full text-sm font-bold tracking-tight"
                style={{
                  background: "color-mix(in srgb, var(--brand-accent) 18%, var(--bg-muted))",
                  color: "var(--text-primary)",
                  border: "1px solid color-mix(in srgb, var(--brand-accent) 35%, var(--border-subtle))",
                }}
              >
                {initials}
              </div>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <h1 className="truncate text-lg font-semibold tracking-tight">
                    {session.user.name || "Account"}
                  </h1>
                  <span
                    className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-mono text-[11px] font-semibold uppercase"
                    style={{
                      background: isAdmin
                        ? "color-mix(in srgb, var(--brand-accent) 16%, transparent)"
                        : "var(--bg-muted)",
                      color: isAdmin ? "var(--brand-accent-text)" : "var(--text-secondary)",
                    }}
                  >
                    {isAdmin && <Shield className="h-3 w-3" />}
                    {session.user.role ?? "user"}
                  </span>
                </div>
                <p className="mt-0.5 truncate text-sm" style={{ color: "var(--text-secondary)" }}>
                  {session.user.email}
                </p>
              </div>
            </div>

            <div
              className="mt-5 flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3.5 py-2.5 text-xs"
              style={{
                background: "var(--bg-muted)",
                borderColor: "var(--border-subtle)",
              }}
            >
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-emerald-500" />
                <span style={{ color: "var(--text-secondary)" }}>Email status</span>
              </div>
              {session.user.emailVerified ? (
                <span className="inline-flex items-center gap-1 font-medium text-emerald-600 dark:text-emerald-400">
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  Verified
                </span>
              ) : (
                <span className="font-medium text-amber-600 dark:text-amber-400">
                  Verification pending
                </span>
              )}
            </div>

            <div className="mt-5 flex flex-col gap-2.5">
              {isAdmin && (
                <button
                  type="button"
                  onClick={onOpenAdmin}
                  className="ea-btn-primary w-full px-4"
                >
                  Open Admin Dashboard
                  <ArrowRight className="h-4 w-4" />
                </button>
              )}

              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                {passkeysAvailable && (
                  <button
                    type="button"
                    disabled={passkeyBusy || busy}
                    onClick={() => void handleAddPasskey()}
                    className="ea-btn-secondary w-full px-4"
                  >
                    <Fingerprint className="h-4 w-4" />
                    {passkeyBusy ? "Registering..." : "Add Passkey"}
                  </button>
                )}
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleSignOut()}
                  className={`ea-btn-secondary w-full px-4 ${!passkeysAvailable ? "sm:col-span-2" : ""}`}
                >
                  <LogOut className="h-4 w-4" />
                  Sign out
                </button>
              </div>
            </div>

            <ApiKeysPanel onToast={onToast} />
          </section>
        </main>
      </div>
    );
  }

  // -------------------------------------------------------------------------
  // Signed-Out Hosted Auth Experience
  // -------------------------------------------------------------------------
  const showSegmentedTabs =
    config.passwordLogin && config.allowSignup && (mode === "sign-in" || mode === "sign-up");

  const heading =
    mode === "sign-in"
      ? `Sign in to ${config.brandName}`
      : mode === "sign-up"
        ? `Create your account`
        : mode === "magic-link"
          ? "Sign in with a magic link"
          : mode === "email-otp"
            ? otpSent
              ? "Check your inbox"
              : "Sign in with email code"
            : mode === "reset-password"
              ? "Set a new password"
              : "Reset your password";

  const subheading =
    mode === "sign-in"
      ? "Enter your credentials or continue with a passkey."
      : mode === "sign-up"
        ? `Get started with ${config.brandName} in seconds.`
        : mode === "magic-link"
          ? "We'll email you a one-click sign-in link."
          : mode === "email-otp"
            ? otpSent
              ? `Enter the 6-digit code sent to ${email}`
              : "We'll send a one-time 6-digit code to your email."
            : mode === "reset-password"
              ? "Choose a strong password for your account."
              : "Enter your email and we'll send a password reset link.";

  const hasSocialOrPasskey =
    mode !== "reset-password" &&
    mode !== "forgot" &&
    !(mode === "email-otp" && otpSent) &&
    (config.socialProviders.length > 0 || (passkeysAvailable && mode === "sign-in"));

  return (
    <div className="ea-ambient-bg flex min-h-screen flex-col">
      {topBar}

      <main className="mx-auto flex w-full max-w-[428px] flex-1 flex-col justify-center px-4 pb-10 pt-2">
        <section className="ea-card rounded-2xl p-6 sm:p-8">
          <div className="mb-6">
            <h1 className="text-xl font-semibold tracking-tight">{heading}</h1>
            <p className="mt-1 text-sm leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              {subheading}
            </p>
          </div>

          {showSegmentedTabs && (
            <div
              className="mb-6 grid grid-cols-2 gap-1 rounded-xl p-1"
              style={{ background: "var(--bg-muted)" }}
              role="tablist"
              aria-label="Authentication mode"
            >
              {(
                [
                  ["sign-in", "Sign in"],
                  ["sign-up", "Create account"],
                ] as const
              ).map(([tabMode, label]) => {
                const active = mode === tabMode;
                return (
                  <button
                    key={tabMode}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => switchMode(tabMode)}
                    className="min-h-[42px] rounded-lg text-sm font-medium transition cursor-pointer"
                    style={{
                      background: active ? "var(--bg-surface)" : "transparent",
                      color: active ? "var(--text-primary)" : "var(--text-secondary)",
                      boxShadow: active ? "0 1px 2px rgba(0,0,0,0.08)" : "none",
                    }}
                  >
                    {label}
                  </button>
                );
              })}
            </div>
          )}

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
                  placeholder="Alex Rivera"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="ea-input"
                />
              </div>
            )}

            {mode !== "reset-password" && !(mode === "email-otp" && otpSent) && (
              <div>
                <label htmlFor="email" className="mb-1.5 block text-sm font-medium">
                  Email address
                </label>
                <input
                  id="email"
                  name="email"
                  type="email"
                  autoComplete={
                    mode === "sign-in" && passkeysAvailable
                      ? "username webauthn"
                      : mode === "sign-up"
                        ? "email"
                        : "username"
                  }
                  spellCheck={false}
                  placeholder="you@company.com"
                  enterKeyHint={mode === "sign-in" || mode === "sign-up" ? "next" : "done"}
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="ea-input"
                />
                {discoveredSso && (
                  <div
                    className="mt-2.5 flex items-center justify-between gap-2 rounded-xl border px-3 py-2.5"
                    style={{
                      background: "color-mix(in srgb, var(--brand-accent) 10%, var(--bg-surface))",
                      borderColor: "color-mix(in srgb, var(--brand-accent) 35%, var(--border-subtle))",
                    }}
                  >
                    <div className="min-w-0 text-xs">
                      <p className="font-semibold" style={{ color: "var(--text-primary)" }}>
                        Enterprise SSO available
                      </p>
                      <p className="truncate" style={{ color: "var(--text-secondary)" }}>
                        Sign in with {discoveredSso.name}
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={busy || passkeyBusy}
                      onClick={() => void handleSocialSignIn(discoveredSso.id)}
                      className="ea-btn-primary !min-h-[36px] shrink-0 px-3 text-xs"
                    >
                      Continue
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                )}
              </div>
            )}

            {mode === "email-otp" && otpSent && (
              <div>
                <div className="mb-2 flex items-center justify-between">
                  <label htmlFor="otp-code" className="text-sm font-medium">
                    Verification code
                  </label>
                  <button
                    type="button"
                    onClick={() => {
                      setOtpSent(false);
                      setOtpCode("");
                      setMessage(null);
                    }}
                    className="-my-1.5 inline-flex min-h-[38px] items-center px-1 text-xs font-medium hover:underline cursor-pointer"
                    style={{ color: "var(--brand-accent-text)" }}
                  >
                    Change email
                  </button>
                </div>
                <OtpInput value={otpCode} onChange={setOtpCode} disabled={busy} />
              </div>
            )}

            {((mode === "sign-in" || mode === "sign-up") && config.passwordLogin) ||
            mode === "reset-password" ? (
              <div>
                <div className="mb-1.5 flex items-center justify-between gap-2">
                  <label htmlFor="password" className="text-sm font-medium">
                    {mode === "reset-password" ? "New password" : "Password"}
                  </label>
                  {mode === "sign-in" && (
                    <button
                      type="button"
                      onClick={() => switchMode("forgot")}
                      className="-my-2 inline-flex min-h-[38px] items-center px-1 text-xs font-medium hover:underline cursor-pointer"
                      style={{ color: "var(--brand-accent-text)" }}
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
                    placeholder="••••••••"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="ea-input pr-12"
                  />
                  <button
                    type="button"
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    onClick={() => setShowPassword((prev) => !prev)}
                    className="absolute inset-y-0 right-1 flex w-10 items-center justify-center rounded-lg opacity-70 transition hover:opacity-100 cursor-pointer"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>

                {(mode === "sign-up" || mode === "reset-password") && password.length > 0 && (
                  <div className="mt-2 space-y-1">
                    <div className="grid grid-cols-4 gap-1.5" aria-hidden="true">
                      {[1, 2, 3, 4].map((step) => (
                        <span
                          key={step}
                          className="h-1 rounded-full transition-colors"
                          style={{
                            background:
                              strength.score >= step ? strength.color : "var(--border-subtle)",
                          }}
                        />
                      ))}
                    </div>
                    <div
                      className="flex items-center justify-between text-[11px]"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      <span>Use 8+ characters with mixed case or numbers</span>
                      <span className="font-medium" style={{ color: strength.color }}>
                        {strength.label}
                      </span>
                    </div>
                  </div>
                )}
              </div>
            ) : null}

            {config.turnstileSiteKey &&
              mode !== "reset-password" &&
              !(mode === "email-otp" && otpSent) && (
                <TurnstileWidget
                  siteKey={config.turnstileSiteKey}
                  action={actionName}
                  onToken={setTurnstileToken}
                />
              )}

            {message && (
              <div
                role="alert"
                className={`rounded-xl border px-3.5 py-2.5 text-sm leading-relaxed ${
                  message.kind === "error"
                    ? "border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400"
                    : "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                }`}
              >
                {message.text}
              </div>
            )}

            <button type="submit" disabled={busy || passkeyBusy} className="ea-btn-primary w-full">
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

          {hasSocialOrPasskey && (
            <div className="mt-6 space-y-3">
              <div
                className="flex items-center gap-3 text-xs"
                style={{ color: "var(--text-tertiary)" }}
              >
                <span className="h-px flex-1" style={{ background: "var(--border-subtle)" }} />
                <span>or continue with</span>
                <span className="h-px flex-1" style={{ background: "var(--border-subtle)" }} />
              </div>

              {passkeysAvailable && mode === "sign-in" && (
                <button
                  type="button"
                  disabled={busy || passkeyBusy}
                  onClick={() => void handlePasskeySignIn()}
                  className="ea-btn-secondary min-h-[44px] w-full px-4"
                >
                  <Fingerprint className="h-4 w-4" style={{ color: "var(--brand-accent-text)" }} />
                  {passkeyBusy ? "Waiting for passkey..." : "Sign in with Passkey"}
                </button>
              )}

              {(config.oauthProviders?.length || config.socialProviders.length) > 0 && (
                <div
                  className={`grid gap-2.5 ${
                    (config.oauthProviders?.length ?? config.socialProviders.length) === 1
                      ? "grid-cols-1"
                      : "grid-cols-2"
                  }`}
                >
                  {(
                    config.oauthProviders ??
                    config.socialProviders.map((id) => ({
                      id,
                      name: formatProviderName(id),
                      kind: "builtin" as const,
                    }))
                  ).map((provider) => (
                    <button
                      key={provider.id}
                      type="button"
                      disabled={busy || passkeyBusy}
                      onClick={() => void handleSocialSignIn(provider.id)}
                      className="ea-btn-secondary min-h-[44px] px-3"
                    >
                      <SocialProviderIcon provider={provider.id} />
                      <span className="truncate">{provider.name}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Alternative sign-in methods */}
          <div
            className="mt-6 flex flex-wrap items-center justify-center gap-x-2 gap-y-1 border-t pt-4 text-xs"
            style={{ borderColor: "var(--border-subtle)", color: "var(--text-secondary)" }}
          >
            {mode !== "sign-in" && config.passwordLogin && (
              <button
                type="button"
                onClick={() => switchMode("sign-in")}
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-lg px-2.5 font-medium transition hover:underline cursor-pointer"
                style={{ color: "var(--text-primary)" }}
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                Password sign in
              </button>
            )}
            {config.emailOtp && mode !== "email-otp" && mode !== "reset-password" && (
              <button
                type="button"
                onClick={() => switchMode("email-otp")}
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-lg px-2.5 font-medium transition hover:underline cursor-pointer"
                style={{ color: "var(--text-primary)" }}
              >
                <Hash className="h-3.5 w-3.5" />
                Email code
              </button>
            )}
            {config.magicLink && mode !== "magic-link" && mode !== "reset-password" && (
              <button
                type="button"
                onClick={() => switchMode("magic-link")}
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-lg px-2.5 font-medium transition hover:underline cursor-pointer"
                style={{ color: "var(--text-primary)" }}
              >
                <Mail className="h-3.5 w-3.5" />
                Magic link
              </button>
            )}
          </div>
        </section>

        <p
          className="mt-5 text-center text-xs"
          style={{ color: "var(--text-tertiary)" }}
        >
          Secured by <span className="font-medium">edge-auth</span> on Cloudflare Workers
        </p>
      </main>
    </div>
  );
}
