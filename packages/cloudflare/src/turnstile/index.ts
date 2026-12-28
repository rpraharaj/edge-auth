const SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const MAX_TOKEN_LENGTH = 2048;
const DEFAULT_TIMEOUT_MS = 10_000;
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);

export interface TurnstileVerifyParams {
  secret: string;
  token: string | null | undefined;
  expectedAction: string;
  expectedHostnames: readonly string[];
  remoteIp?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export interface TurnstileVerifyResult {
  ok: boolean;
  reason?:
    | "missing_config"
    | "invalid_token"
    | "network_error"
    | "verification_failed"
    | "action_mismatch"
    | "hostname_mismatch";
  errorCodes?: string[];
  hostname?: string;
  action?: string;
}

interface SiteverifyApiResponse {
  success?: boolean;
  hostname?: string;
  action?: string;
  "error-codes"?: string[];
}

/**
 * Parse comma-separated Turnstile hostnames.
 * Security invariant (cloudflare/skills/turnstile-spin):
 * Never allow localhost / loopback hostnames in production backends.
 */
export function parseTurnstileHostnames(
  csv: string | undefined,
  options: { isProduction: boolean },
): string[] {
  if (!csv) return [];
  const hosts = csv
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);

  if (options.isProduction) {
    return hosts.filter((h) => !LOOPBACK_HOSTS.has(h));
  }
  return hosts;
}

/**
 * Canonical Cloudflare Turnstile server-side verification following
 * `cloudflare/skills/turnstile-spin`:
 * - Enforces token presence and 1..2048 byte length
 * - Uses AbortSignal.timeout(10_000) and fails closed on network/HTTP/JSON errors
 * - Verifies `success === true`, `action === expectedAction`, and `hostname` in allowlist
 */
export async function verifyTurnstileToken(
  params: TurnstileVerifyParams,
): Promise<TurnstileVerifyResult> {
  const {
    secret,
    token,
    expectedAction,
    expectedHostnames,
    remoteIp,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    fetchImpl = fetch,
  } = params;

  const allowedHostnames = new Set(
    expectedHostnames.map((h) => h.trim().toLowerCase()).filter(Boolean),
  );

  if (!secret || !expectedAction || allowedHostnames.size === 0) {
    return { ok: false, reason: "missing_config" };
  }

  if (typeof token !== "string" || token.length === 0 || token.length > MAX_TOKEN_LENGTH) {
    return { ok: false, reason: "invalid_token" };
  }

  const form = new URLSearchParams({
    secret,
    response: token,
  });
  if (remoteIp) {
    form.set("remoteip", remoteIp);
  }

  let data: SiteverifyApiResponse;
  try {
    const response = await fetchImpl(SITEVERIFY_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form,
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) {
      return { ok: false, reason: "network_error" };
    }
    data = (await response.json()) as SiteverifyApiResponse;
  } catch {
    return { ok: false, reason: "network_error" };
  }

  if (data.success !== true) {
    return {
      ok: false,
      reason: "verification_failed",
      errorCodes: data["error-codes"],
    };
  }

  if (data.action !== expectedAction) {
    return {
      ok: false,
      reason: "action_mismatch",
      action: data.action,
    };
  }

  const hostname = typeof data.hostname === "string" ? data.hostname.toLowerCase() : "";
  if (!hostname || !allowedHostnames.has(hostname)) {
    return {
      ok: false,
      reason: "hostname_mismatch",
      hostname,
    };
  }

  return {
    ok: true,
    hostname,
    action: data.action,
  };
}
