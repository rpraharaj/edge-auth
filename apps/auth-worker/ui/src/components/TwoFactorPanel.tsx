import { Check, Copy, ShieldCheck } from "lucide-react";
import { type FormEvent, useMemo, useState } from "react";
import { renderSVG } from "uqr";
import { extractApiError, postAuthJson } from "../lib/api.js";
import { OtpInput } from "./OtpInput.js";

interface TwoFactorPanelProps {
  enabled: boolean;
  hasPassword: boolean | null;
  onChanged: () => Promise<void>;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

type Step = "idle" | "password" | "scan" | "codes" | "disable";

function secretFromUri(uri: string): string {
  try {
    return new URL(uri).searchParams.get("secret") ?? "";
  } catch {
    return "";
  }
}

/**
 * TOTP two-factor setup for the signed-in user (Better Auth `twoFactor` plugin):
 * password -> scan QR -> confirm a code -> save backup codes. Disabling needs the password.
 */
export function TwoFactorPanel({ enabled, hasPassword, onChanged, onToast }: TwoFactorPanelProps) {
  const [step, setStep] = useState<Step>("idle");
  const [password, setPassword] = useState("");
  const [totpUri, setTotpUri] = useState("");
  const [backupCodes, setBackupCodes] = useState<string[]>([]);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  // renderSVG output is generated locally from the otpauth URI (no network, no user HTML)
  const qrSvg = useMemo(
    () =>
      totpUri
        ? renderSVG(totpUri, { border: 1, whiteColor: "#ffffff", blackColor: "#0f0f12" })
        : "",
    [totpUri],
  );

  const reset = () => {
    setStep("idle");
    setPassword("");
    setCode("");
    setError(null);
  };

  const startEnable = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await postAuthJson<{ totpURI?: string; backupCodes?: string[] }>(
        "/api/auth/two-factor/enable",
        { password },
      );
      if (!res.ok || !res.data.totpURI) {
        setError(extractApiError(res.data, "Wrong password."));
        return;
      }
      setTotpUri(res.data.totpURI);
      setBackupCodes(res.data.backupCodes ?? []);
      setPassword("");
      setStep("scan");
    } finally {
      setBusy(false);
    }
  };

  const confirmCode = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await postAuthJson("/api/auth/two-factor/verify-totp", { code });
      if (!res.ok) {
        setError(extractApiError(res.data, "That code did not work. Try again."));
        return;
      }
      setCode("");
      setStep("codes");
      onToast("success", "Two-step sign-in is on.");
      await onChanged();
    } finally {
      setBusy(false);
    }
  };

  const disable = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await postAuthJson("/api/auth/two-factor/disable", { password });
      if (!res.ok) {
        setError(extractApiError(res.data, "Wrong password."));
        return;
      }
      onToast("info", "Two-step sign-in is off.");
      reset();
      await onChanged();
    } finally {
      setBusy(false);
    }
  };

  const copyCodes = async () => {
    await navigator.clipboard.writeText(backupCodes.join("\n"));
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  const border = { borderColor: "var(--border-subtle)" };

  return (
    <li className="border-t" style={border}>
      <div className="flex items-center justify-between gap-3 px-5 py-3 sm:px-6">
        <div className="flex min-w-0 items-center gap-3">
          <ShieldCheck className="h-4 w-4 shrink-0" style={{ color: "var(--text-tertiary)" }} />
          <span className="text-sm">Two-step sign-in</span>
          {enabled && <span className="ea-badge ea-badge-success">On</span>}
        </div>
        {step === "idle" &&
          (hasPassword === null ? (
            <span className="ea-skeleton h-8 w-20 rounded-lg" aria-hidden="true" />
          ) : hasPassword ? (
            <button
              type="button"
              onClick={() => setStep(enabled ? "disable" : "password")}
              className="ea-btn-secondary min-h-8 px-3 text-[13px]"
            >
              {enabled ? "Turn off" : "Turn on"}
            </button>
          ) : (
            <span className="ea-hint">Needs a password</span>
          ))}
      </div>

      {(step === "password" || step === "disable") && (
        <form
          onSubmit={(e) => void (step === "password" ? startEnable(e) : disable(e))}
          className="ea-rise space-y-3 px-5 pb-4 sm:px-6"
        >
          <div>
            <label htmlFor="tfa-password" className="ea-label text-xs">
              Confirm your password
            </label>
            <input
              id="tfa-password"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="ea-input min-h-10 text-sm"
            />
          </div>
          {error && (
            <p role="alert" className="ea-alert ea-alert-error">
              {error}
            </p>
          )}
          <div className="flex justify-end gap-2">
            <button type="button" onClick={reset} className="ea-btn-ghost min-h-9 px-3 text-[13px]">
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy}
              className={`${step === "disable" ? "ea-btn-danger" : "ea-btn-primary"} min-h-9 px-3.5 text-[13px]`}
            >
              {busy ? "Please wait" : step === "disable" ? "Turn off" : "Continue"}
            </button>
          </div>
        </form>
      )}

      {step === "scan" && (
        <form onSubmit={(e) => void confirmCode(e)} className="ea-rise space-y-4 px-5 pb-5 sm:px-6">
          <p className="ea-hint">
            Scan this with your authenticator app, then enter the code it shows.
          </p>
          <div className="flex flex-col items-center gap-4 sm:flex-row sm:items-start">
            <div
              className="h-40 w-40 shrink-0 overflow-hidden rounded-xl bg-white p-1"
              style={{ boxShadow: "inset 0 0 0 1px var(--border-subtle)" }}
              role="img"
              aria-label="QR code for your authenticator app"
              // biome-ignore lint/security/noDangerouslySetInnerHtml: SVG generated locally by uqr
              dangerouslySetInnerHTML={{ __html: qrSvg }}
            />
            <div className="w-full min-w-0 space-y-3">
              <div>
                <span className="ea-label text-xs">Or enter this key</span>
                <code className="ea-chip h-auto w-full break-all whitespace-normal py-1.5">
                  {secretFromUri(totpUri)}
                </code>
              </div>
              <div>
                <label htmlFor="otp-code" className="ea-label text-xs">
                  Code from the app
                </label>
                <OtpInput value={code} onChange={setCode} disabled={busy} />
              </div>
            </div>
          </div>
          {error && (
            <p role="alert" className="ea-alert ea-alert-error">
              {error}
            </p>
          )}
          <div className="flex justify-end gap-2">
            <button type="button" onClick={reset} className="ea-btn-ghost min-h-9 px-3 text-[13px]">
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy || code.length !== 6}
              className="ea-btn-primary min-h-9 px-3.5 text-[13px]"
            >
              {busy ? "Checking" : "Turn on"}
            </button>
          </div>
        </form>
      )}

      {step === "codes" && (
        <div className="ea-rise space-y-3 px-5 pb-5 sm:px-6">
          <div className="ea-alert ea-alert-success flex-col gap-2">
            <div className="flex items-center justify-between gap-2 font-medium">
              <span>Save these backup codes. Each works once.</span>
              <button
                type="button"
                onClick={() => void copyCodes()}
                className="ea-btn-secondary min-h-8 shrink-0 px-2.5 text-xs"
              >
                {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? "Copied" : "Copy"}
              </button>
            </div>
            <pre className="ea-code grid grid-cols-2 gap-x-6 gap-y-1 px-3 py-2.5 sm:grid-cols-3">
              {backupCodes.map((c) => (
                <code key={c}>{c}</code>
              ))}
            </pre>
          </div>
          <div className="flex justify-end">
            <button
              type="button"
              onClick={reset}
              className="ea-btn-secondary min-h-9 px-3 text-[13px]"
            >
              Done
            </button>
          </div>
        </div>
      )}
    </li>
  );
}
