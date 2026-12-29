export interface WorkersRateLimitBinding {
  limit: (options: { key: string }) => Promise<{ success: boolean }>;
}

export interface RateLimitCheckResult {
  allowed: boolean;
  skipped: boolean;
}

export const TRUSTED_PROXY_IP_HEADERS = [
  "cf-connecting-ip",
  "x-forwarded-for",
  "x-real-ip",
  "true-client-ip",
] as const;

export type TrustedProxyIpHeader = (typeof TRUSTED_PROXY_IP_HEADERS)[number];

const TRUSTED_PROXY_IP_HEADER_SET = new Set<string>(TRUSTED_PROXY_IP_HEADERS);

export function parseTrustedProxyIpHeader(raw?: string): TrustedProxyIpHeader | undefined {
  const normalized = raw?.trim().toLowerCase();
  if (!normalized || !TRUSTED_PROXY_IP_HEADER_SET.has(normalized)) {
    return undefined;
  }
  return normalized as TrustedProxyIpHeader;
}

export interface GetClientIpOptions {
  isDev?: boolean;
  /**
   * Opt-in header for self-hosted `workerd` behind a trusted reverse proxy
   * (Caddy, Nginx, Traefik, K8s Ingress). When unset (Cloudflare Workers default),
   * strictly reads `cf-connecting-ip` only.
   */
  trustedProxyIpHeader?: TrustedProxyIpHeader;
  /**
   * Number of trusted reverse-proxy hops when `trustedProxyIpHeader === "x-forwarded-for"`.
   * Defaults to 1 (picks the right-most proxy-appended IP so client-supplied left values cannot spoof).
   */
  trustedProxyHops?: number;
}

/**
 * Extracts client IP safely:
 * - On Cloudflare Workers (default): strictly reads edge-injected `cf-connecting-ip`.
 * - On self-hosted `workerd` with explicit `trustedProxyIpHeader`: reads ONLY that header
 *   (and uses the right-most trusted hop for `x-forwarded-for` to prevent client spoofing).
 */
export function getClientIp(request: Request, options: GetClientIpOptions = {}): string {
  const headerName = options.trustedProxyIpHeader ?? "cf-connecting-ip";
  const raw = request.headers.get(headerName)?.trim();
  if (raw) {
    if (headerName === "x-forwarded-for") {
      const parts = raw
        .split(",")
        .map((part) => part.trim())
        .filter((part) => part.length > 0);
      if (parts.length > 0) {
        const hops = Math.max(1, Math.min(Math.floor(options.trustedProxyHops ?? 1), 10));
        return parts[Math.max(0, parts.length - hops)]!;
      }
    } else {
      return raw;
    }
  }
  if (options.isDev) {
    return "127.0.0.1";
  }
  return "unknown";
}

/**
 * Layer-1 zero-D1-write flood shield backed by Cloudflare's Workers Rate Limiting binding.
 * Note: Cloudflare's `ratelimits` binding is approximate and per-PoP, so sensitive
 * credential endpoints should pair this with Better Auth's strict D1 rate limiter.
 */
export async function checkEdgeRateLimit(
  binding: WorkersRateLimitBinding | undefined,
  key: string,
  options: { failClosed?: boolean } = {},
): Promise<RateLimitCheckResult> {
  if (!binding) {
    return { allowed: true, skipped: true };
  }
  try {
    const result = await binding.limit({ key });
    return { allowed: result.success === true, skipped: false };
  } catch {
    return { allowed: options.failClosed ? false : true, skipped: true };
  }
}

/**
 * Reads a bounded request body so oversized payloads cannot exhaust Worker memory.
 * Returns null if Content-Length or actual byte count exceeds `maxBytes`.
 */
export async function readBoundedText(
  request: { headers: { get(name: string): string | null }; body: ReadableStream<Uint8Array> | null },
  maxBytes: number,
): Promise<{ ok: true; text: string } | { ok: false; status: 413 }> {
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null) {
    const parsed = Number(contentLength);
    if (Number.isFinite(parsed) && parsed > maxBytes) {
      return { ok: false, status: 413 };
    }
  }

  if (!request.body) {
    return { ok: true, text: "" };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return { ok: false, status: 413 };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return { ok: true, text: new TextDecoder().decode(merged) };
}
