import { CheckCircle2, Info, X, XCircle } from "lucide-react";

export interface ToastItem {
  id: string;
  kind: "success" | "error" | "info";
  text: string;
}

export function ToastStack({
  toasts,
  onDismiss,
}: {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}) {
  if (toasts.length === 0) return null;

  return (
    <div
      aria-live="polite"
      className="pointer-events-none fixed right-4 bottom-4 left-4 z-50 flex flex-col items-end gap-2 sm:left-auto"
    >
      {toasts.map((t) => (
        <div
          key={t.id}
          role="status"
          className="ea-rise pointer-events-auto flex w-full max-w-sm items-center gap-2.5 rounded-xl border px-3.5 py-3 text-sm"
          style={{
            background: "var(--bg-surface-elevated)",
            borderColor: "var(--border-subtle)",
            boxShadow: "var(--shadow-pop)",
          }}
        >
          {t.kind === "success" ? (
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-500" />
          ) : t.kind === "error" ? (
            <XCircle className="h-4 w-4 shrink-0 text-red-500" />
          ) : (
            <Info className="h-4 w-4 shrink-0" style={{ color: "var(--brand-accent)" }} />
          )}
          <span className="flex-1 text-xs font-medium">{t.text}</span>
          <button
            type="button"
            onClick={() => onDismiss(t.id)}
            aria-label="Dismiss notification"
            className="ea-icon-btn -my-1 -mr-1.5 h-7 w-7"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ))}
    </div>
  );
}
