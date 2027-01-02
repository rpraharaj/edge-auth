import { Check, Fingerprint, Pencil, Plus, Trash2, X } from "lucide-react";
import { type FormEvent, useCallback, useEffect, useState } from "react";
import {
  extractApiError,
  postAuthJson,
  registerPasskey,
  signalAcceptedPasskeys,
} from "../lib/api.js";
import { ConfirmDialog } from "./ConfirmDialog.js";

export interface PasskeyItem {
  id: string;
  name: string | null;
  credentialID: string;
  deviceType: string;
  backedUp: boolean;
  aaguid: string | null;
  createdAt: string | null;
}

interface PasskeysPanelProps {
  brandName: string;
  onChanged?: () => Promise<void>;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

function formatDate(iso: string | null): string {
  if (!iso) return "Unknown date";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
}

/**
 * Self-service passkey management row & list:
 * - Lists registered passkeys with device type & creation date
 * - Supports registering, inline renaming, and deleting passkeys
 * - Synchronizes accepted credential IDs via WebAuthn Signal API using server-provided rpId
 */
export function PasskeysPanel({ brandName, onChanged, onToast }: PasskeysPanelProps) {
  const [passkeys, setPasskeys] = useState<PasskeyItem[]>([]);
  const [meta, setMeta] = useState<{ rpId: string; userId: string } | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editName, setEditName] = useState("");
  const [pendingDelete, setPendingDelete] = useState<PasskeyItem | null>(null);

  const loadPasskeys = useCallback(async () => {
    try {
      const res = await fetch("/api/edge-auth/account/passkeys", { credentials: "include" });
      if (!res.ok) return;
      const data = (await res.json()) as {
        rpId: string;
        userId: string;
        passkeys: PasskeyItem[];
      };
      setPasskeys(data.passkeys);
      setMeta({ rpId: data.rpId, userId: data.userId });
      void signalAcceptedPasskeys(
        data.rpId,
        data.userId,
        data.passkeys.map((p) => p.credentialID),
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadPasskeys();
  }, [loadPasskeys]);

  const handleAdd = async () => {
    setBusy(true);
    try {
      const result = await registerPasskey(`${brandName} Passkey`);
      if (!result.ok) {
        onToast("error", result.error || "Unable to register passkey.");
        return;
      }
      onToast("success", "Passkey registered on this device.");
      await loadPasskeys();
      await onChanged?.();
    } finally {
      setBusy(false);
    }
  };

  const handleRename = async (e: FormEvent, id: string) => {
    e.preventDefault();
    const trimmed = editName.trim();
    if (!trimmed) return;
    setBusy(true);
    try {
      const res = await postAuthJson("/api/auth/passkey/update-passkey", {
        id,
        name: trimmed.slice(0, 80),
      });
      if (!res.ok) {
        onToast("error", extractApiError(res.data, "Unable to rename passkey."));
        return;
      }
      setEditingId(null);
      setEditName("");
      onToast("success", "Passkey renamed.");
      await loadPasskeys();
    } finally {
      setBusy(false);
    }
  };

  const confirmDelete = async () => {
    if (!pendingDelete) return;
    setBusy(true);
    try {
      const res = await postAuthJson("/api/auth/passkey/delete-passkey", {
        id: pendingDelete.id,
      });
      if (!res.ok) {
        onToast("error", extractApiError(res.data, "Unable to delete passkey."));
        return;
      }
      const remaining = passkeys.filter((p) => p.id !== pendingDelete.id);
      setPasskeys(remaining);
      if (meta) {
        void signalAcceptedPasskeys(
          meta.rpId,
          meta.userId,
          remaining.map((p) => p.credentialID),
        );
      }
      onToast("success", `Removed "${pendingDelete.name || "Passkey"}".`);
      await onChanged?.();
    } finally {
      setBusy(false);
      setPendingDelete(null);
    }
  };

  return (
    <li className="border-t" style={{ borderColor: "var(--border-subtle)" }}>
      <div className="flex items-center justify-between gap-3 px-5 py-3 sm:px-6">
        <div className="flex min-w-0 items-center gap-3">
          <Fingerprint className="h-4 w-4 shrink-0" style={{ color: "var(--text-tertiary)" }} />
          <span className="text-sm">Passkeys</span>
          {!loading && passkeys.length > 0 && (
            <span className="ea-badge ea-badge-success tabular-nums">{passkeys.length} saved</span>
          )}
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={() => void handleAdd()}
          className="ea-btn-secondary min-h-8 px-3 text-[13px]"
        >
          <Plus className="h-3.5 w-3.5" />
          {busy ? "Waiting..." : "Add passkey"}
        </button>
      </div>

      {!loading && passkeys.length > 0 && (
        <ul className="space-y-2 px-5 pb-4 sm:px-6">
          {passkeys.map((pk) => (
            <li
              key={pk.id}
              className="flex items-center justify-between gap-2 rounded-xl border px-3 py-2.5"
              style={{ borderColor: "var(--border-subtle)", background: "var(--bg-muted)" }}
            >
              {editingId === pk.id ? (
                <form
                  onSubmit={(e) => void handleRename(e, pk.id)}
                  className="flex flex-1 items-center gap-2"
                >
                  <label htmlFor={`pk-name-${pk.id}`} className="sr-only">
                    Passkey name
                  </label>
                  <input
                    id={`pk-name-${pk.id}`}
                    type="text"
                    required
                    maxLength={80}
                    value={editName}
                    onChange={(e) => setEditName(e.target.value)}
                    className="ea-input min-h-8 text-sm"
                  />
                  <button
                    type="submit"
                    disabled={busy}
                    aria-label="Save passkey name"
                    className="ea-icon-btn h-8 w-8 shrink-0"
                  >
                    <Check className="h-4 w-4" />
                  </button>
                  <button
                    type="button"
                    aria-label="Cancel rename"
                    onClick={() => {
                      setEditingId(null);
                      setEditName("");
                    }}
                    className="ea-icon-btn h-8 w-8 shrink-0"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </form>
              ) : (
                <>
                  <div className="min-w-0">
                    <div className="truncate text-sm font-medium">{pk.name || "Saved passkey"}</div>
                    <div className="ea-hint mt-0.5 flex flex-wrap items-center gap-1.5">
                      <span>{pk.backedUp ? "Synced" : pk.deviceType}</span>
                      <span>·</span>
                      <span>Added {formatDate(pk.createdAt)}</span>
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <button
                      type="button"
                      aria-label={`Rename ${pk.name || "passkey"}`}
                      title="Rename passkey"
                      onClick={() => {
                        setEditingId(pk.id);
                        setEditName(pk.name || "Saved passkey");
                      }}
                      className="ea-icon-btn h-8 w-8"
                    >
                      <Pencil className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      aria-label={`Delete ${pk.name || "passkey"}`}
                      title="Delete passkey"
                      onClick={() => setPendingDelete(pk)}
                      className="ea-icon-btn h-8 w-8 hover:!text-red-500"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </>
              )}
            </li>
          ))}
        </ul>
      )}

      <ConfirmDialog
        open={Boolean(pendingDelete)}
        title="Delete passkey?"
        description={`"${pendingDelete?.name || "Saved passkey"}" will no longer be able to sign in to your account.`}
        confirmLabel="Delete passkey"
        tone="danger"
        busy={busy}
        onConfirm={() => void confirmDelete()}
        onCancel={() => setPendingDelete(null)}
      />
    </li>
  );
}
