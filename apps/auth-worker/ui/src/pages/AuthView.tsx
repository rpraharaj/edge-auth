import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Building2,
  CheckCircle2,
  Eye,
  EyeOff,
  Fingerprint,
  Hash,
  Inbox,
  KeyRound,
  LayoutDashboard,
  Loader2,
  Lock,
  LogOut,
  Mail,
  Shield,
  Sparkles,
} from "lucide-react";
import { type FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { ApiKeysPanel } from "../components/ApiKeysPanel.js";
import { OrganizationsPanel, type OrganizationSummary } from "../components/OrganizationsPanel.js";
import { OtpInput } from "../components/OtpInput.js";
import { PasskeysPanel } from "../components/PasskeysPanel.js";
import { type LinkedAccount, ProfileSettingsPanel } from "../components/ProfileSettingsPanel.js";
import { SessionsPanel } from "../components/SessionsPanel.js";
import { SocialProviderIcon } from "../components/SocialIcons.js";
import { ThemeToggle } from "../components/ThemeToggle.js";
import { TurnstileWidget } from "../components/TurnstileWidget.js";
import { TwoFactorPanel } from "../components/TwoFactorPanel.js";
import {
  checkRedirectUrl,
  discoverSsoProvider,
  extractApiError,
  isPasskeySupported,
  postAuthJson,
  type PublicAuthConfig,
  registerPasskey,
  type SessionData,
  signInWithPasskey,
} from "../lib/api.js";

type AuthMode =
  | "sign-in"
  | "sign-up"
  | "waitlist"
  | "magic-link"
  | "email-otp"
  | "forgot"
  | "reset-password"
  | "two-factor";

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
  const initialParams = useMemo(() => new URLSearchParams(window.location.search), []);
  const initialResetToken = getInitialResetToken();
  const initialInvite = initialParams.get("invite")?.trim() ?? "";
  const initialEmailParam = initialParams.get("email")?.trim() ?? "";
  const rawRedirectParam =
    initialParams.get("redirect")?.trim() || initialParams.get("returnTo")?.trim() || "";

  const [validatedRedirect, setValidatedRedirect] = useState<string | null>(null);
  const [resetToken, setResetToken] = useState<string | null>(initialResetToken);
  const [mode, setMode] = useState<AuthMode>(() => {
    if (initialResetToken) return "reset-password";
    if (
      (window.location.pathname.includes("sign-up") || Boolean(initialInvite)) &&
      (config.allowSignup || config.waitlistEnabled)
    ) {
      return "sign-up";
    }
    if (config.passwordLogin) return "sign-in";
    if (config.emailOtp) return "email-otp";
    return "magic-link";
  });

  const [name, setName] = useState("");
  const [email, setEmail] = useState(initialEmailParam);
  const [password, setPassword] = useState("");
  const [inviteCode, setInviteCode] = useState(initialInvite);
  const [waitlistNote, setWaitlistNote] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [otpSent, setOtpSent] = useState(false);
  const [useBackupCode, setUseBackupCode] = useState(false);
  const [backupCode, setBackupCode] = useState("");
  const [trustDevice, setTrustDevice] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [discoveredSso, setDiscoveredSso] = useState<{ id: string; name: string } | null>(null);
  const [message, setMessage] = useState<{ kind: "error" | "success"; text: string } | null>(null);
  const [organizations, setOrganizations] = useState<OrganizationSummary[]>([]);

  // Validate `?redirect=` / `?returnTo=` against server TRUSTED_ORIGINS & PROXY_ORIGINS
  useEffect(() => {
    if (!rawRedirectParam) {
      setValidatedRedirect(null);
      return;
    }
    let cancelled = false;
    void checkRedirectUrl(rawRedirectParam).then((safe) => {
      if (!cancelled) setValidatedRedirect(safe);
    });
    return () => {
      cancelled = true;
    };
  }, [rawRedirectParam]);

  // If already signed in and a validated redirect target exists, redirect cleanly
  useEffect(() => {
    if (session && validatedRedirect) {
      window.location.assign(validatedRedirect);
    }
  }, [session, validatedRedirect]);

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

  // Signed-in account facts: password presence, passkey metadata, linked OAuth accounts
  const [accountInfo, setAccountInfo] = useState<{
    hasPassword: boolean;
    passkeyCount: number;
    passkeyUserIdBase64Url: string | null;
    linkedAccounts: LinkedAccount[];
  } | null>(null);
  const [passkeyPromptDismissed, setPasskeyPromptDismissed] = useState(() => {
    try {
      return localStorage.getItem("edge-auth-passkey-prompt") === "dismissed";
    } catch {
      return false;
    }
  });
  const sessionUserId = session?.user.id;
  const refreshAccountInfo = useCallback(async () => {
    if (!sessionUserId) {
      setAccountInfo(null);
      return;
    }
    const [accountsRes, passkeysRes] = await Promise.all([
      fetch("/api/auth/list-accounts", { credentials: "include" }).catch(() => null),
      fetch("/api/edge-auth/account/passkeys", { credentials: "include" }).catch(() => null),
    ]);
    const accounts = accountsRes?.ok
      ? ((await accountsRes.json().catch(() => [])) as LinkedAccount[])
      : [];
    const passkeyPayload = passkeysRes?.ok
      ? ((await passkeysRes.json().catch(() => null)) as {
          userId?: string;
          passkeys?: unknown[];
        } | null)
      : null;
    setAccountInfo({
      hasPassword: accounts.some((a) => a.providerId === "credential"),
      passkeyCount: Array.isArray(passkeyPayload?.passkeys) ? passkeyPayload.passkeys.length : 0,
      passkeyUserIdBase64Url: passkeyPayload?.userId ?? null,
      linkedAccounts: Array.isArray(accounts) ? accounts : [],
    });
  }, [sessionUserId]);
  useEffect(() => {
    void refreshAccountInfo();
  }, [refreshAccountInfo]);

  const dismissPasskeyPrompt = () => {
    setPasskeyPromptDismissed(true);
    try {
      localStorage.setItem("edge-auth-passkey-prompt", "dismissed");
    } catch {
      // Ignore storage errors
    }
  };

  const strength = useMemo(() => evaluatePasswordStrength(password), [password]);

  const actionName =
    mode === "sign-up"
      ? "signup"
      : mode === "waitlist"
        ? "waitlist"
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
        if ((res.data as { twoFactorRedirect?: boolean }).twoFactorRedirect) {
          setPassword("");
          setOtpCode("");
          setBackupCode("");
          setUseBackupCode(false);
          setMode("two-factor");
          return;
        }
        setPassword("");
        setShowPassword(false);
        onToast("success", "Signed in successfully.");
        await onSessionChange();
      } else if (mode === "two-factor") {
        const res = useBackupCode
          ? await postAuthJson("/api/auth/two-factor/verify-backup-code", {
              code: backupCode.trim(),
              trustDevice,
            })
          : await postAuthJson("/api/auth/two-factor/verify-totp", {
              code: otpCode,
              trustDevice,
            });
        if (!res.ok) {
          setMessage({
            kind: "error",
            text: extractApiError(res.data, "That code did not work. Try again."),
          });
          return;
        }
        setOtpCode("");
        setBackupCode("");
        onToast("success", "Signed in successfully.");
        await onSessionChange();
      } else if (mode === "sign-up") {
        const res = await postAuthJson(
          "/api/auth/sign-up/email",
          { name, email, password },
          turnstileToken,
          inviteCode.trim() ? { "X-Edge-Auth-Invite-Code": inviteCode.trim() } : undefined,
        );
        if (!res.ok) {
          setMessage({
            kind: "error",
            text: extractApiError(res.data, "Unable to create account."),
          });
          return;
        }
        setPassword("");
        setShowPassword(false);
        const successText = config.devInboxEnabled
          ? "Account created! Check Dev Inbox if email verification is required."
          : "Account created! Check your inbox to verify your email if required.";
        setMessage({ kind: "success", text: successText });
        onToast("success", "Account created.");
        await onSessionChange();
      } else if (mode === "waitlist") {
        const res = await postAuthJson(
          "/api/edge-auth/waitlist",
          {
            email,
            ...(name.trim() ? { name: name.trim() } : {}),
            ...(waitlistNote.trim() ? { note: waitlistNote.trim() } : {}),
          },
          turnstileToken,
        );
        if (!res.ok) {
          setMessage({
            kind: "error",
            text: extractApiError(res.data, "Unable to join waitlist."),
          });
          return;
        }
        setWaitlistNote("");
        setMessage({
          kind: "success",
          text:
            (res.data as { message?: string }).message ||
            "You're on the waitlist! We'll email you once approved.",
        });
        onToast("success", "Added to waitlist.");
      } else if (mode === "magic-link") {
        const res = await postAuthJson(
          "/api/auth/sign-in/magic-link",
          { email, callbackURL: validatedRedirect || window.location.origin },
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
        callbackURL: validatedRedirect || window.location.origin,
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
      await refreshAccountInfo();
    } finally {
      setPasskeyBusy(false);
    }
  };

  const handleSignOut = async () => {
    setBusy(true);
    try {
      await postAuthJson("/api/auth/sign-out", {});
      setName("");
      setEmail("");
      setPassword("");
      setShowPassword(false);
      setOtpCode("");
      setOtpSent(false);
      setBackupCode("");
      setUseBackupCode(false);
      setTrustDevice(false);
      setDiscoveredSso(null);
      setMessage(null);
      setMode(config.passwordLogin ? "sign-in" : config.emailOtp ? "email-otp" : "magic-link");
      onToast("info", "Signed out.");
      await onSessionChange();
    } finally {
      setBusy(false);
    }
  };

  // Top utility bar shared by both Signed-In and Signed-Out views
  const topBar = (
    <header className="mx-auto flex w-full max-w-6xl items-center justify-between px-5 py-4 sm:px-8 sm:py-5">
      <div className="flex min-w-0 items-center gap-2.5">
        {config.brandLogoUrl ? (
          <img src={config.brandLogoUrl} alt={config.brandName} className="h-7 w-auto" />
        ) : (
          <span className="ea-mark h-7 w-7">
            <KeyRound className="h-3.5 w-3.5" strokeWidth={2.25} />
          </span>
        )}
        <span className="truncate text-[15px] font-semibold tracking-tight">
          {config.brandName}
        </span>
      </div>
      <div className="flex items-center gap-1">
        {config.devInboxEnabled && (
          <a href="/__dev/emails" className="ea-btn-ghost min-h-9 px-3 text-[13px]">
            <Inbox className="h-4 w-4" />
            Dev inbox
          </a>
        )}
        <ThemeToggle />
      </div>
    </header>
  );

  const poweredBy = (
    <p
      className="mt-6 flex items-center justify-center gap-1.5 text-xs"
      style={{ color: "var(--text-tertiary)" }}
    >
      <Lock className="h-3 w-3" />
      Secured by edge-auth
    </p>
  );

  // -------------------------------------------------------------------------
  // Signed-In Account Portal
  // -------------------------------------------------------------------------
  if (session) {
    const initials = getInitials(session.user.name, session.user.email);
    const isAdmin = session.user.role === "admin";

    return (
      <div className="ea-ambient-bg flex min-h-[100dvh] flex-col">
        {topBar}
        <main className="mx-auto w-full max-w-[640px] flex-1 px-4 pb-16 pt-6 sm:pt-10">
          <div className="ea-rise space-y-4">
            {/* Identity */}
            <section className="ea-card p-5 sm:p-6">
              <div className="flex items-center gap-4">
                <span className="ea-avatar h-14 w-14 text-base">{initials}</span>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h1 className="truncate text-xl font-semibold tracking-tight">
                      {session.user.name || "Your account"}
                    </h1>
                    {isAdmin ? (
                      <span className="ea-badge ea-badge-accent">
                        <Shield className="h-3 w-3" />
                        Admin
                      </span>
                    ) : null}
                  </div>
                  <p className="mt-0.5 truncate text-sm" style={{ color: "var(--text-secondary)" }}>
                    {session.user.email}
                  </p>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleSignOut()}
                  className="ea-btn-secondary hidden min-h-9 px-3 text-[13px] sm:inline-flex"
                >
                  <LogOut className="h-4 w-4" />
                  Sign out
                </button>
              </div>

              {isAdmin && (
                <div className="ea-alert ea-alert-info mt-5 items-center justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-3">
                    <LayoutDashboard
                      className="h-4 w-4 shrink-0"
                      style={{ color: "var(--brand-accent-text)" }}
                    />
                    <span className="truncate font-medium">Admin dashboard</span>
                  </div>
                  <button
                    type="button"
                    onClick={onOpenAdmin}
                    className="ea-btn-primary min-h-9 shrink-0 px-3.5 text-[13px]"
                  >
                    Open admin
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              )}
            </section>

            {passkeysAvailable &&
              accountInfo !== null &&
              accountInfo.passkeyCount === 0 &&
              !passkeyPromptDismissed && (
                <section className="ea-alert ea-alert-info ea-rise items-center justify-between gap-3 p-4">
                  <div className="flex min-w-0 items-start gap-3">
                    <Fingerprint
                      className="mt-0.5 h-4 w-4 shrink-0"
                      style={{ color: "var(--brand-accent-text)" }}
                    />
                    <div className="min-w-0">
                      <div className="font-medium">Sign in faster with a passkey</div>
                      <p className="text-[13px]" style={{ color: "var(--text-secondary)" }}>
                        Use your fingerprint, face or device PIN next time.
                      </p>
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <button
                      type="button"
                      onClick={dismissPasskeyPrompt}
                      className="ea-btn-ghost min-h-8 px-2.5 text-[13px]"
                    >
                      Not now
                    </button>
                    <button
                      type="button"
                      disabled={passkeyBusy}
                      onClick={() => void handleAddPasskey()}
                      className="ea-btn-primary min-h-8 px-3 text-[13px]"
                    >
                      Add passkey
                    </button>
                  </div>
                </section>
              )}

            {/* Security */}
            <section className="ea-card overflow-hidden">
              <h2 className="px-5 pt-5 text-sm font-semibold sm:px-6">Security</h2>
              <ul className="mt-3">
                <li
                  className="flex items-center justify-between gap-3 border-t px-5 py-3.5 sm:px-6"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <Mail className="h-4 w-4 shrink-0" style={{ color: "var(--text-tertiary)" }} />
                    <span className="text-sm">Email address</span>
                  </div>
                  {session.user.emailVerified ? (
                    <span className="ea-badge ea-badge-success">
                      <CheckCircle2 className="h-3 w-3" />
                      Verified
                    </span>
                  ) : (
                    <span className="ea-badge ea-badge-warning">Not verified</span>
                  )}
                </li>
                {passkeysAvailable && (
                  <PasskeysPanel
                    brandName={config.brandName}
                    onChanged={refreshAccountInfo}
                    onToast={onToast}
                  />
                )}
                <TwoFactorPanel
                  enabled={Boolean(session.user.twoFactorEnabled)}
                  hasPassword={accountInfo ? accountInfo.hasPassword : null}
                  onChanged={async () => {
                    await onSessionChange();
                    await refreshAccountInfo();
                  }}
                  onToast={onToast}
                />
                <li
                  className="flex items-center justify-between gap-3 border-t px-5 py-3 sm:hidden"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <LogOut
                      className="h-4 w-4 shrink-0"
                      style={{ color: "var(--text-tertiary)" }}
                    />
                    <span className="text-sm">Current session</span>
                  </div>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleSignOut()}
                    className="ea-btn-secondary min-h-8 px-3 text-[13px]"
                  >
                    Sign out
                  </button>
                </li>
              </ul>
            </section>

            <ProfileSettingsPanel
              config={config}
              session={session}
              hasPassword={accountInfo ? accountInfo.hasPassword : null}
              linkedAccounts={accountInfo?.linkedAccounts ?? []}
              passkeyUserIdBase64Url={accountInfo?.passkeyUserIdBase64Url ?? null}
              onChanged={async () => {
                await onSessionChange();
                await refreshAccountInfo();
              }}
              onToast={onToast}
            />

            {config.organizationsEnabled && (
              <OrganizationsPanel
                activeOrganizationId={session.session.activeOrganizationId ?? null}
                currentUserId={session.user.id}
                onSessionChange={onSessionChange}
                onOrgsLoaded={setOrganizations}
                onToast={onToast}
              />
            )}

            <SessionsPanel currentSessionId={session.session.id} onToast={onToast} />

            <ApiKeysPanel organizations={organizations} onToast={onToast} />
          </div>
          {poweredBy}
        </main>
      </div>
    );
  }

  // -------------------------------------------------------------------------
  // Signed-Out Hosted Auth Experience
  // -------------------------------------------------------------------------
  const showSegmentedTabs =
    config.passwordLogin &&
    (config.allowSignup || config.waitlistEnabled) &&
    (mode === "sign-in" || mode === "sign-up" || mode === "waitlist");

  const heading =
    mode === "two-factor"
      ? "Two-step check"
      : mode === "sign-in"
        ? "Welcome back"
        : mode === "sign-up"
          ? "Create your account"
          : mode === "waitlist"
            ? "Join the waitlist"
            : mode === "magic-link"
              ? "Sign in with a magic link"
              : mode === "email-otp"
                ? otpSent
                  ? "Check your inbox"
                  : "Sign in with a code"
                : mode === "reset-password"
                  ? "Set a new password"
                  : "Reset your password";

  const subheading =
    mode === "two-factor"
      ? useBackupCode
        ? "Enter one of your saved backup codes."
        : "Enter the 6-digit code from your authenticator app."
      : mode === "sign-in"
        ? `Sign in to continue to ${config.brandName}.`
        : mode === "sign-up"
          ? !config.allowSignup && config.waitlistEnabled
            ? "Enter your approved invite code to create an account."
            : `Get started with ${config.brandName}.`
          : mode === "waitlist"
            ? `Request early access to ${config.brandName}.`
            : mode === "magic-link"
              ? "We'll email you a one-click sign-in link."
              : mode === "email-otp"
                ? otpSent
                  ? `Enter the 6-digit code we sent to ${email}.`
                  : "We'll email you a 6-digit code."
                : mode === "reset-password"
                  ? "Choose a strong password for your account."
                  : "We'll email you a link to reset it.";

  const hasSocialOrPasskey =
    mode !== "reset-password" &&
    mode !== "forgot" &&
    mode !== "two-factor" &&
    mode !== "waitlist" &&
    !(mode === "email-otp" && otpSent) &&
    (config.socialProviders.length > 0 || (passkeysAvailable && mode === "sign-in"));

  const providerList =
    config.oauthProviders ??
    config.socialProviders.map((id) => ({
      id,
      name: formatProviderName(id),
      kind: "builtin" as const,
    }));

  const altMethods = [
    (mode !== "sign-in" && config.passwordLogin && !showSegmentedTabs) || mode === "two-factor"
      ? { id: "sign-in" as const, label: "Back to sign in", Icon: ArrowLeft }
      : null,
    config.waitlistEnabled && !config.allowSignup && mode === "waitlist"
      ? { id: "sign-up" as const, label: "Have an invite code?", Icon: Sparkles }
      : null,
    config.emailOtp &&
    mode !== "email-otp" &&
    mode !== "reset-password" &&
    mode !== "two-factor" &&
    mode !== "waitlist"
      ? { id: "email-otp" as const, label: "Email code", Icon: Hash }
      : null,
    config.magicLink &&
    mode !== "magic-link" &&
    mode !== "reset-password" &&
    mode !== "two-factor" &&
    mode !== "waitlist"
      ? { id: "magic-link" as const, label: "Magic link", Icon: Mail }
      : null,
  ].filter((m): m is NonNullable<typeof m> => m !== null);

  let redirectHost: string | null = null;
  if (validatedRedirect) {
    try {
      redirectHost = new URL(validatedRedirect).host;
    } catch {
      redirectHost = null;
    }
  }

  return (
    <div className="ea-ambient-bg flex min-h-[100dvh] flex-col">
      {topBar}

      <main className="mx-auto flex w-full max-w-[420px] flex-1 flex-col justify-center px-4 pb-16 pt-2">
        <section className="ea-card ea-rise p-6 sm:p-8">
          <div className="mb-6">
            <h1 className="text-[22px] font-semibold leading-tight tracking-tight">{heading}</h1>
            <p
              className="mt-1.5 text-sm leading-relaxed"
              style={{ color: "var(--text-secondary)" }}
            >
              {subheading}
            </p>
            {redirectHost && (
              <p className="ea-alert ea-alert-info mt-3 text-xs">
                You'll return to <strong>{redirectHost}</strong> after signing in.
              </p>
            )}
          </div>

          {showSegmentedTabs && (
            <div
              className="ea-segmented mb-6 grid w-full grid-cols-2"
              role="tablist"
              aria-label="Authentication mode"
            >
              {(config.allowSignup
                ? ([
                    ["sign-in", "Sign in"],
                    ["sign-up", "Create account"],
                  ] as const)
                : ([
                    ["sign-in", "Sign in"],
                    ["waitlist", "Join waitlist"],
                  ] as const)
              ).map(([tabMode, label]) => (
                <button
                  key={tabMode}
                  type="button"
                  role="tab"
                  aria-selected={mode === tabMode}
                  onClick={() => switchMode(tabMode)}
                >
                  {label}
                </button>
              ))}
            </div>
          )}

          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            {(mode === "sign-up" || mode === "waitlist") && (
              <div>
                <label htmlFor="full-name" className="ea-label">
                  Full name{mode === "waitlist" ? " (optional)" : ""}
                </label>
                <input
                  id="full-name"
                  name="name"
                  type="text"
                  autoComplete="name"
                  enterKeyHint="next"
                  placeholder="Alex Rivera"
                  required={mode === "sign-up"}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="ea-input"
                />
              </div>
            )}

            {mode === "sign-up" && !config.allowSignup && config.waitlistEnabled && (
              <div>
                <label htmlFor="invite-code" className="ea-label">
                  Invite code
                </label>
                <input
                  id="invite-code"
                  name="inviteCode"
                  type="text"
                  spellCheck={false}
                  placeholder="EA-XXXX-XXXX"
                  required
                  value={inviteCode}
                  onChange={(e) => setInviteCode(e.target.value.toUpperCase())}
                  className="ea-input font-mono uppercase"
                />
              </div>
            )}

            {mode === "two-factor" && (
              <div className="space-y-3">
                {useBackupCode ? (
                  <div>
                    <label htmlFor="backup-code" className="ea-label">
                      Backup code
                    </label>
                    <input
                      id="backup-code"
                      type="text"
                      autoComplete="one-time-code"
                      spellCheck={false}
                      required
                      value={backupCode}
                      onChange={(e) => setBackupCode(e.target.value)}
                      className="ea-input font-mono"
                    />
                  </div>
                ) : (
                  <div>
                    <label htmlFor="otp-code" className="ea-label">
                      Authenticator code
                    </label>
                    <OtpInput value={otpCode} onChange={setOtpCode} disabled={busy} />
                  </div>
                )}
                <div className="flex items-center justify-between gap-2">
                  <label
                    className="flex items-center gap-2 text-[13px]"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    <input
                      type="checkbox"
                      checked={trustDevice}
                      onChange={(e) => setTrustDevice(e.target.checked)}
                      className="h-4 w-4 accent-[var(--brand-accent)]"
                    />
                    Trust this device for 30 days
                  </label>
                  <button
                    type="button"
                    onClick={() => {
                      setUseBackupCode((prev) => !prev);
                      setMessage(null);
                    }}
                    className="ea-link inline-flex min-h-9 items-center px-1 text-xs"
                  >
                    {useBackupCode ? "Use app code" : "Use a backup code"}
                  </button>
                </div>
              </div>
            )}

            {mode !== "reset-password" &&
              mode !== "two-factor" &&
              !(mode === "email-otp" && otpSent) && (
                <div>
                  <label htmlFor="email" className="ea-label">
                    Email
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
                    <div className="ea-alert ea-alert-info ea-rise mt-2.5 items-center justify-between">
                      <div className="flex min-w-0 items-center gap-2.5">
                        <Building2
                          className="h-4 w-4 shrink-0"
                          style={{ color: "var(--brand-accent-text)" }}
                        />
                        <span className="truncate text-[13px]">
                          Your organization uses <strong>{discoveredSso.name}</strong>
                        </span>
                      </div>
                      <button
                        type="button"
                        disabled={busy || passkeyBusy}
                        onClick={() => void handleSocialSignIn(discoveredSso.id)}
                        className="ea-btn-primary min-h-8 shrink-0 px-3 text-xs"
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
                  <label htmlFor="otp-code" className="ea-label mb-0">
                    Verification code
                  </label>
                  <button
                    type="button"
                    onClick={() => {
                      setOtpSent(false);
                      setOtpCode("");
                      setMessage(null);
                    }}
                    className="ea-link -my-1.5 inline-flex min-h-9 items-center px-1 text-xs"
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
                  <label htmlFor="password" className="ea-label mb-0">
                    {mode === "reset-password" ? "New password" : "Password"}
                  </label>
                  {mode === "sign-in" && (
                    <button
                      type="button"
                      onClick={() => switchMode("forgot")}
                      className="ea-link -my-2 inline-flex min-h-9 items-center px-1 text-xs"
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
                    placeholder={mode === "sign-in" ? "Your password" : "At least 8 characters"}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="ea-input pr-11"
                  />
                  <button
                    type="button"
                    aria-pressed={showPassword}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    onClick={() => setShowPassword((prev) => !prev)}
                    className="ea-icon-btn absolute top-1/2 right-1 h-8 w-8 -translate-y-1/2"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>

                {(mode === "sign-up" || mode === "reset-password") && password.length > 0 && (
                  <div className="mt-2.5 flex items-center gap-3">
                    <div className="grid flex-1 grid-cols-4 gap-1" aria-hidden="true">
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
                    <span
                      className="w-12 text-right text-xs font-medium"
                      style={{ color: strength.color }}
                    >
                      {strength.label}
                    </span>
                  </div>
                )}
              </div>
            ) : null}

            {mode === "waitlist" && (
              <div>
                <label htmlFor="waitlist-note" className="ea-label">
                  What are you building? (optional)
                </label>
                <textarea
                  id="waitlist-note"
                  name="note"
                  rows={2}
                  maxLength={400}
                  placeholder="Tell us how you plan to use it..."
                  value={waitlistNote}
                  onChange={(e) => setWaitlistNote(e.target.value)}
                  className="ea-input py-2.5 text-sm"
                />
              </div>
            )}

            {config.turnstileSiteKey &&
              mode !== "reset-password" &&
              mode !== "two-factor" &&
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
                className={`ea-alert ${message.kind === "error" ? "ea-alert-error" : "ea-alert-success"}`}
              >
                {message.kind === "error" ? (
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                ) : (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                )}
                <span>{message.text}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={busy || passkeyBusy}
              className="ea-btn-primary min-h-11 w-full"
            >
              {busy && <Loader2 className="h-4 w-4 animate-spin" />}
              {busy
                ? "Please wait"
                : mode === "two-factor"
                  ? "Verify"
                  : mode === "sign-in"
                    ? "Sign in"
                    : mode === "sign-up"
                      ? "Create account"
                      : mode === "waitlist"
                        ? "Join waitlist"
                        : mode === "magic-link"
                          ? "Send magic link"
                          : mode === "email-otp"
                            ? otpSent
                              ? "Verify and sign in"
                              : "Send code"
                            : mode === "reset-password"
                              ? "Update password"
                              : "Send reset link"}
            </button>
          </form>

          {hasSocialOrPasskey && (
            <div className="mt-6 space-y-2.5">
              <div className="ea-divider">or</div>

              {passkeysAvailable && mode === "sign-in" && (
                <button
                  type="button"
                  disabled={busy || passkeyBusy}
                  onClick={() => void handlePasskeySignIn()}
                  className="ea-btn-secondary min-h-11 w-full px-4"
                >
                  <Fingerprint className="h-4 w-4" style={{ color: "var(--brand-accent-text)" }} />
                  {passkeyBusy ? "Waiting for passkey..." : "Sign in with a passkey"}
                </button>
              )}

              {providerList.length > 0 && (
                <div
                  className={`grid gap-2.5 ${providerList.length === 1 ? "grid-cols-1" : "grid-cols-2"}`}
                >
                  {providerList.map((provider) => (
                    <button
                      key={provider.id}
                      type="button"
                      disabled={busy || passkeyBusy}
                      onClick={() => void handleSocialSignIn(provider.id)}
                      className="ea-btn-secondary min-h-11 px-3"
                    >
                      <SocialProviderIcon provider={provider.id} />
                      <span className="truncate">{provider.name}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {altMethods.length > 0 && (
            <div
              className="mt-6 flex flex-wrap items-center justify-center gap-1 border-t pt-4"
              style={{ borderColor: "var(--border-subtle)" }}
            >
              {altMethods.map(({ id, label, Icon }) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => switchMode(id)}
                  className="ea-btn-ghost min-h-9 px-3 text-[13px]"
                >
                  <Icon className="h-3.5 w-3.5" />
                  {label}
                </button>
              ))}
            </div>
          )}
        </section>

        {poweredBy}
      </main>
    </div>
  );
}
