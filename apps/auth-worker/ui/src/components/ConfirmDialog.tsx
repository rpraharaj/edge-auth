import { useEffect, useId, useRef } from "react";

export interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  tone?: "danger" | "default";
  busy?: boolean;
  onConfirm: () => void | Promise<void>;
  onCancel: () => void;
}

/**
 * Native `<dialog>` confirmation modal following Modern Web Guidance:
 * - Uses `showModal()` for browser-native focus containment, inert backdrop, and `Esc` dismissal
 * - Places `autoFocus` on the safe Cancel button for destructive actions
 * - Resets `returnValue` on close to prevent stale state leaks
 */
export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel,
  tone = "danger",
  busy = false,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  const ref = useRef<HTMLDialogElement | null>(null);
  const titleId = useId();
  const descId = useId();

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;

    if (open && !dialog.open) {
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      aria-describedby={descId}
      {...({ closedby: "any" } as Record<string, string>)}
      onClose={() => {
        if (ref.current) ref.current.returnValue = "";
        if (open) onCancel();
      }}
      className="ea-dialog"
    >
      <div className="p-6">
        <h1 id={titleId} className="text-base font-semibold tracking-tight">
          {title}
        </h1>
        <p id={descId} className="mt-2 text-sm leading-relaxed" style={{ color: "var(--text-secondary)" }}>
          {description}
        </p>

        <div className="mt-6 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <button
            type="button"
            autoFocus
            disabled={busy}
            onClick={onCancel}
            className="ea-btn-secondary px-4"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void onConfirm()}
            className={
              tone === "danger"
                ? "inline-flex min-h-[42px] items-center justify-center rounded-[10px] bg-red-600 px-4 text-sm font-semibold text-white transition hover:bg-red-500 disabled:opacity-55 cursor-pointer"
                : "ea-btn-primary px-4 text-sm"
            }
          >
            {busy ? "Working..." : confirmLabel}
          </button>
        </div>
      </div>
    </dialog>
  );
}
