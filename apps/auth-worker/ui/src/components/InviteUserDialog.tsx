import { UserPlus } from "lucide-react";
import { type FormEvent, useEffect, useId, useRef, useState } from "react";

interface InviteUserDialogProps {
  open: boolean;
  onClose: () => void;
  onInvited: (email: string) => void | Promise<void>;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

/**
 * Native `<dialog>` modal for admin-initiated user invitations.
 * Works even when public sign-up (`ALLOW_SIGNUP="false"`) is disabled.
 */
export function InviteUserDialog({ open, onClose, onInvited, onToast }: InviteUserDialogProps) {
  const ref = useRef<HTMLDialogElement | null>(null);
  const titleId = useId();
  const descId = useId();

  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<"user" | "admin">("user");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ message: string; remediation?: string } | null>(null);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      setError(null);
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/edge-auth/admin/users/invite", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: name.trim(),
          email: email.trim(),
          role,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        error?: string;
        remediation?: string;
        transport?: string;
      };
      if (!res.ok || !data.ok) {
        const msg = data.error || "Unable to invite user.";
        setError({ message: msg, remediation: data.remediation });
        onToast("error", msg);
        return;
      }

      const invitedEmail = email.trim();
      setName("");
      setEmail("");
      setRole("user");
      onToast(
        "success",
        `Invite sent to ${invitedEmail}${data.transport ? ` via ${data.transport}` : ""}.`,
      );
      onClose();
      await onInvited(invitedEmail);
    } finally {
      setBusy(false);
    }
  };

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      aria-describedby={descId}
      {...({ closedby: "any" } as Record<string, string>)}
      onClose={() => {
        if (ref.current) ref.current.returnValue = "";
        if (open) onClose();
      }}
      className="ea-dialog"
    >
      <form onSubmit={(e) => void handleSubmit(e)} className="p-6">
        <div className="flex items-center gap-2.5">
          <div
            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl"
            style={{ background: "var(--brand-accent)", color: "var(--brand-ink)" }}
          >
            <UserPlus className="h-4 w-4" />
          </div>
          <div>
            <h1 id={titleId} className="text-base font-semibold tracking-tight">
              Invite user
            </h1>
            <p id={descId} className="text-xs" style={{ color: "var(--text-secondary)" }}>
              Creates an account and emails a 48-hour password setup link.
            </p>
          </div>
        </div>

        <div className="mt-5 space-y-3.5">
          <div>
            <label htmlFor="invite-email" className="mb-1.5 block text-xs font-medium">
              Email address
            </label>
            <input
              id="invite-email"
              type="email"
              required
              spellCheck={false}
              placeholder="teammate@company.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="ea-input"
            />
          </div>

          <div>
            <label htmlFor="invite-name" className="mb-1.5 block text-xs font-medium">
              Full name
            </label>
            <input
              id="invite-name"
              type="text"
              placeholder="Jordan Patel"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="ea-input"
            />
          </div>

          <div>
            <label htmlFor="invite-role" className="mb-1.5 block text-xs font-medium">
              Role
            </label>
            <select
              id="invite-role"
              value={role}
              onChange={(e) => setRole(e.target.value === "admin" ? "admin" : "user")}
              className="ea-input"
            >
              <option value="user">User (standard access)</option>
              <option value="admin">Admin (full dashboard access)</option>
            </select>
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-xl border border-red-500/30 bg-red-500/10 p-3 text-xs leading-relaxed text-red-600 dark:text-red-400"
            >
              <div className="font-medium">{error.message}</div>
              {error.remediation && <div className="mt-1 opacity-90">{error.remediation}</div>}
            </div>
          )}
        </div>

        <div className="mt-6 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            className="ea-btn-secondary px-4"
          >
            Cancel
          </button>
          <button type="submit" disabled={busy} className="ea-btn-primary px-4 text-sm">
            {busy ? "Sending invite..." : "Send invite email"}
          </button>
        </div>
      </form>
    </dialog>
  );
}
