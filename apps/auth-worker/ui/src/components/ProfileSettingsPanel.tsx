import { KeyRound, Link2, Mail, Trash2, Unlink, User } from "lucide-react";
import { type FormEvent, useState } from "react";
import {
  extractApiError,
  postAuthJson,
  type PublicAuthConfig,
  type SessionData,
  signalCurrentUserDetails,
} from "../lib/api.js";
import { ConfirmDialog } from "./ConfirmDialog.js";

export interface LinkedAccount {
  id: string;
  providerId: string;
  accountId: string;
}

interface ProfileSettingsPanelProps {
  config: PublicAuthConfig;
  session: SessionData;
  hasPassword: boolean | null;
  linkedAccounts: LinkedAccount[];
  passkeyUserIdBase64Url: string | null;
  onChanged: () => Promise<void>;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

function formatProvider(id: string): string {
  const map: Record<string, string> = {
    google: "Google",
    github: "GitHub",
    apple: "Apple",
    microsoft: "Microsoft",
    discord: "Discord",
    linkedin: "LinkedIn",
    twitter: "X (Twitter)",
    slack: "Slack",
    gitlab: "GitLab",
    cloudflare: "Cloudflare",
  };
  return map[id.toLowerCase()] ?? id.charAt(0).toUpperCase() + id.slice(1);
}

/**
 * Self-service account management panel:
 * - Update display name (syncs with WebAuthn Signal API when supported)
 * - Change email address (triggers verification email)
 * - Change password (or set an initial password for OAuth/passkey accounts)
 * - View, link, and unlink connected OAuth accounts
 * - Permanently delete own account (confirmation modal)
 */
export function ProfileSettingsPanel({
  config,
  session,
  hasPassword,
  linkedAccounts,
  passkeyUserIdBase64Url,
  onChanged,
  onToast,
}: ProfileSettingsPanelProps) {
  const [section, setSection] = useState<"none" | "profile" | "email" | "password" | "accounts">(
    "none",
  );
  const [displayName, setDisplayName] = useState(session.user.name || "");
  const [newEmail, setNewEmail] = useState("");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [revokeOtherSessions, setRevokeOtherSessions] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);
  const [deletePassword, setDeletePassword] = useState("");

  const toggle = (target: typeof section) => {
    setError(null);
    setSection((prev) => (prev === target ? "none" : target));
  };

  const handleUpdateName = async (e: FormEvent) => {
    e.preventDefault();
    const trimmed = displayName.trim();
    if (!trimmed) return;
    setBusy(true);
    setError(null);
    try {
      const res = await postAuthJson("/api/auth/update-user", { name: trimmed });
      if (!res.ok) {
        setError(extractApiError(res.data, "Unable to update display name."));
        return;
      }
      if (config.passkeyRpId && passkeyUserIdBase64Url) {
        void signalCurrentUserDetails(
          config.passkeyRpId,
          passkeyUserIdBase64Url,
          session.user.email,
          trimmed,
        );
      }
      onToast("success", "Profile updated.");
      setSection("none");
      await onChanged();
    } finally {
      setBusy(false);
    }
  };

  const handleChangeEmail = async (e: FormEvent) => {
    e.preventDefault();
    const trimmed = newEmail.trim();
    if (!trimmed) return;
    setBusy(true);
    setError(null);
    try {
      const res = await postAuthJson("/api/auth/change-email", {
        newEmail: trimmed,
        callbackURL: window.location.origin,
      });
      if (!res.ok) {
        setError(extractApiError(res.data, "Unable to start email change."));
        return;
      }
      setNewEmail("");
      setSection("none");
      onToast("success", "Email change requested. Check your inbox to confirm.");
      await onChanged();
    } finally {
      setBusy(false);
    }
  };

  const handlePasswordSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = hasPassword
        ? await postAuthJson("/api/auth/change-password", {
            currentPassword,
            newPassword,
            revokeOtherSessions,
          })
        : await postAuthJson("/api/edge-auth/account/set-password", {
            newPassword,
          });
      if (!res.ok) {
        setError(extractApiError(res.data, "Unable to update password."));
        return;
      }
      setCurrentPassword("");
      setNewPassword("");
      setSection("none");
      onToast("success", hasPassword ? "Password updated." : "Password set on your account.");
      await onChanged();
    } finally {
      setBusy(false);
    }
  };

  const handleLinkProvider = async (providerId: string) => {
    setBusy(true);
    try {
      const res = await postAuthJson<{ url?: string }>("/api/auth/link-social", {
        provider: providerId,
        callbackURL: window.location.origin,
      });
      if (res.ok && res.data.url) {
        window.location.href = res.data.url;
        return;
      }
      onToast("error", extractApiError(res.data, `Unable to link ${formatProvider(providerId)}.`));
    } finally {
      setBusy(false);
    }
  };

  const handleUnlinkProvider = async (providerId: string, accountId: string) => {
    setBusy(true);
    try {
      const res = await postAuthJson("/api/auth/unlink-account", {
        providerId,
        accountId,
      });
      if (!res.ok) {
        onToast("error", extractApiError(res.data, "Unable to unlink account."));
        return;
      }
      onToast("info", `Unlinked ${formatProvider(providerId)}.`);
      await onChanged();
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteAccount = async () => {
    setBusy(true);
    try {
      const res = await postAuthJson("/api/auth/delete-user", {
        ...(hasPassword && deletePassword ? { password: deletePassword } : {}),
        callbackURL: window.location.origin,
      });
      if (!res.ok) {
        onToast("error", extractApiError(res.data, "Unable to delete account."));
        return;
      }
      setDeletePassword("");
      setConfirmDeleteOpen(false);
      onToast("info", "Account deletion initiated. Check your email if verification is required.");
      await onChanged();
    } finally {
      setBusy(false);
    }
  };

  const oauthLinked = linkedAccounts.filter((a) => a.providerId !== "credential");
  const linkedProviderIds = new Set(oauthLinked.map((a) => a.providerId));
  const availableToLink = (config.oauthProviders ?? []).filter((p) => !linkedProviderIds.has(p.id));
  const canUnlink = oauthLinked.length + (hasPassword ? 1 : 0) > 1;

  return (
    <section className="ea-card overflow-hidden">
      <div className="px-5 pt-5 sm:px-6">
        <h2 className="text-sm font-semibold">Account settings</h2>
        <p className="ea-hint mt-0.5">
          Manage your profile, password, connected accounts, and data.
        </p>
      </div>

      <ul className="mt-3">
        {/* Display Name */}
        <li className="border-t" style={{ borderColor: "var(--border-subtle)" }}>
          <div className="flex items-center justify-between gap-3 px-5 py-3 sm:px-6">
            <div className="flex min-w-0 items-center gap-3">
              <User className="h-4 w-4 shrink-0" style={{ color: "var(--text-tertiary)" }} />
              <div className="min-w-0">
                <div className="text-sm">Display name</div>
                <div className="ea-hint truncate">{session.user.name || "Not set"}</div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                setDisplayName(session.user.name || "");
                toggle("profile");
              }}
              aria-expanded={section === "profile"}
              className="ea-btn-secondary min-h-8 px-3 text-[13px]"
            >
              {section === "profile" ? "Close" : "Edit"}
            </button>
          </div>
          {section === "profile" && (
            <form
              onSubmit={(e) => void handleUpdateName(e)}
              className="ea-rise space-y-3 px-5 pb-4 sm:px-6"
            >
              <div>
                <label htmlFor="profile-display-name" className="ea-label text-xs">
                  Full name
                </label>
                <input
                  id="profile-display-name"
                  type="text"
                  autoComplete="name"
                  required
                  maxLength={100}
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  className="ea-input min-h-10 text-sm"
                />
              </div>
              {error && (
                <p role="alert" className="ea-alert ea-alert-error">
                  {error}
                </p>
              )}
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setSection("none")}
                  className="ea-btn-ghost min-h-9 px-3 text-[13px]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="ea-btn-primary min-h-9 px-3.5 text-[13px]"
                >
                  {busy ? "Saving..." : "Save changes"}
                </button>
              </div>
            </form>
          )}
        </li>

        {/* Change Email */}
        <li className="border-t" style={{ borderColor: "var(--border-subtle)" }}>
          <div className="flex items-center justify-between gap-3 px-5 py-3 sm:px-6">
            <div className="flex min-w-0 items-center gap-3">
              <Mail className="h-4 w-4 shrink-0" style={{ color: "var(--text-tertiary)" }} />
              <div className="min-w-0">
                <div className="text-sm">Change email</div>
                <div className="ea-hint truncate">{session.user.email}</div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => toggle("email")}
              aria-expanded={section === "email"}
              className="ea-btn-secondary min-h-8 px-3 text-[13px]"
            >
              {section === "email" ? "Close" : "Change"}
            </button>
          </div>
          {section === "email" && (
            <form
              onSubmit={(e) => void handleChangeEmail(e)}
              className="ea-rise space-y-3 px-5 pb-4 sm:px-6"
            >
              <div>
                <label htmlFor="profile-new-email" className="ea-label text-xs">
                  New email address
                </label>
                <input
                  id="profile-new-email"
                  type="email"
                  autoComplete="email"
                  spellCheck={false}
                  required
                  placeholder="new@company.com"
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  className="ea-input min-h-10 text-sm"
                />
              </div>
              {error && (
                <p role="alert" className="ea-alert ea-alert-error">
                  {error}
                </p>
              )}
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setSection("none")}
                  className="ea-btn-ghost min-h-9 px-3 text-[13px]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="ea-btn-primary min-h-9 px-3.5 text-[13px]"
                >
                  {busy ? "Sending..." : "Update email"}
                </button>
              </div>
            </form>
          )}
        </li>

        {/* Change or Set Password */}
        {config.passwordLogin && hasPassword !== null && (
          <li className="border-t" style={{ borderColor: "var(--border-subtle)" }}>
            <div className="flex items-center justify-between gap-3 px-5 py-3 sm:px-6">
              <div className="flex min-w-0 items-center gap-3">
                <KeyRound className="h-4 w-4 shrink-0" style={{ color: "var(--text-tertiary)" }} />
                <div className="min-w-0">
                  <div className="text-sm">Password</div>
                  <div className="ea-hint">
                    {hasPassword
                      ? "Update your password"
                      : "Set a password to enable two-step sign-in"}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => toggle("password")}
                aria-expanded={section === "password"}
                className="ea-btn-secondary min-h-8 px-3 text-[13px]"
              >
                {section === "password" ? "Close" : hasPassword ? "Change" : "Set password"}
              </button>
            </div>
            {section === "password" && (
              <form
                onSubmit={(e) => void handlePasswordSubmit(e)}
                className="ea-rise space-y-3 px-5 pb-4 sm:px-6"
              >
                {hasPassword && (
                  <div>
                    <label htmlFor="profile-current-pw" className="ea-label text-xs">
                      Current password
                    </label>
                    <input
                      id="profile-current-pw"
                      type="password"
                      autoComplete="current-password"
                      required
                      value={currentPassword}
                      onChange={(e) => setCurrentPassword(e.target.value)}
                      className="ea-input min-h-10 text-sm"
                    />
                  </div>
                )}
                <div>
                  <label htmlFor="profile-new-pw" className="ea-label text-xs">
                    New password (at least 8 characters)
                  </label>
                  <input
                    id="profile-new-pw"
                    type="password"
                    autoComplete="new-password"
                    minLength={8}
                    maxLength={128}
                    required
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    className="ea-input min-h-10 text-sm"
                  />
                </div>
                {hasPassword && (
                  <label
                    className="flex items-center gap-2 text-xs"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    <input
                      type="checkbox"
                      checked={revokeOtherSessions}
                      onChange={(e) => setRevokeOtherSessions(e.target.checked)}
                      className="h-4 w-4 accent-[var(--brand-accent)]"
                    />
                    Sign out other devices after changing password
                  </label>
                )}
                {error && (
                  <p role="alert" className="ea-alert ea-alert-error">
                    {error}
                  </p>
                )}
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setSection("none")}
                    className="ea-btn-ghost min-h-9 px-3 text-[13px]"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={busy}
                    className="ea-btn-primary min-h-9 px-3.5 text-[13px]"
                  >
                    {busy ? "Saving..." : hasPassword ? "Change password" : "Set password"}
                  </button>
                </div>
              </form>
            )}
          </li>
        )}

        {/* Connected OAuth Accounts */}
        {(oauthLinked.length > 0 || availableToLink.length > 0) && (
          <li className="border-t" style={{ borderColor: "var(--border-subtle)" }}>
            <div className="flex items-center justify-between gap-3 px-5 py-3 sm:px-6">
              <div className="flex min-w-0 items-center gap-3">
                <Link2 className="h-4 w-4 shrink-0" style={{ color: "var(--text-tertiary)" }} />
                <div className="min-w-0">
                  <div className="text-sm">Connected accounts</div>
                  <div className="ea-hint">
                    {oauthLinked.length > 0
                      ? oauthLinked.map((a) => formatProvider(a.providerId)).join(", ")
                      : "None connected"}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => toggle("accounts")}
                aria-expanded={section === "accounts"}
                className="ea-btn-secondary min-h-8 px-3 text-[13px]"
              >
                {section === "accounts" ? "Close" : "Manage"}
              </button>
            </div>
            {section === "accounts" && (
              <div className="ea-rise space-y-2 px-5 pb-4 sm:px-6">
                {oauthLinked.map((acc) => (
                  <div
                    key={acc.id}
                    className="flex items-center justify-between gap-2 rounded-xl border px-3 py-2"
                    style={{ borderColor: "var(--border-subtle)", background: "var(--bg-muted)" }}
                  >
                    <span className="text-sm font-medium">{formatProvider(acc.providerId)}</span>
                    <button
                      type="button"
                      disabled={busy || !canUnlink}
                      title={
                        canUnlink
                          ? "Unlink account"
                          : "Add a password or another sign-in method before unlinking"
                      }
                      onClick={() => void handleUnlinkProvider(acc.providerId, acc.accountId)}
                      className="ea-btn-ghost min-h-8 px-2.5 text-xs"
                    >
                      <Unlink className="h-3.5 w-3.5" />
                      Unlink
                    </button>
                  </div>
                ))}
                {availableToLink.map((prov) => (
                  <div
                    key={prov.id}
                    className="flex items-center justify-between gap-2 rounded-xl border px-3 py-2"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <span className="text-sm">{prov.name}</span>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleLinkProvider(prov.id)}
                      className="ea-btn-secondary min-h-8 px-3 text-xs"
                    >
                      Connect
                    </button>
                  </div>
                ))}
              </div>
            )}
          </li>
        )}

        {/* Delete Account */}
        <li className="border-t" style={{ borderColor: "var(--border-subtle)" }}>
          <div className="flex items-center justify-between gap-3 px-5 py-3 sm:px-6">
            <div className="flex min-w-0 items-center gap-3">
              <Trash2 className="h-4 w-4 shrink-0 text-red-500" />
              <div className="min-w-0">
                <div className="text-sm">Delete account</div>
                <div className="ea-hint">Permanently remove your account and sessions.</div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setConfirmDeleteOpen(true)}
              className="ea-btn-danger min-h-8 px-3 text-[13px]"
            >
              Delete
            </button>
          </div>
          {confirmDeleteOpen && hasPassword && (
            <div className="px-5 pb-3 sm:px-6">
              <label htmlFor="delete-account-pw" className="ea-label text-xs">
                Enter your password before confirming deletion (if required)
              </label>
              <input
                id="delete-account-pw"
                type="password"
                autoComplete="current-password"
                value={deletePassword}
                onChange={(e) => setDeletePassword(e.target.value)}
                className="ea-input min-h-9 text-sm"
              />
            </div>
          )}
        </li>
      </ul>

      <ConfirmDialog
        open={confirmDeleteOpen}
        title="Delete your account?"
        description="This permanently deletes your profile, active sessions, API keys, and passkeys. This action cannot be undone."
        confirmLabel="Delete account"
        tone="danger"
        busy={busy}
        onConfirm={() => void handleDeleteAccount()}
        onCancel={() => {
          setConfirmDeleteOpen(false);
          setDeletePassword("");
        }}
      />
    </section>
  );
}
