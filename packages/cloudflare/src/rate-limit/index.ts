export interface WorkersRateLimitBinding {
  limit: (options: { key: string }) => Promise<{ success: boolean }>;
}

export interface RateLimitCheckResult {
  allowed: boolean;
  skipped: boolean;
}

/**
 * Extracts client IP strictly from Cloudflare's edge-injected `cf-connecting-ip` header.
 * Never trusts spoofable `x-forwarded-for` in production.
 */
export function getClientIp(request: Request, options: { isDev?: boolean } = {}): string {
  const cfIp = request.headers.get("cf-connecting-ip")?.trim();
  if (cfIp) return cfIp;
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
