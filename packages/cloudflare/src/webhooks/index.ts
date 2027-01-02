import { signHmacSha256 } from "../crypto/index.js";

export type LifecycleEventType =
  "user.created" | "user.updated" | "user.deleted" | "session.revoked" | "webhook.test";

export interface LifecycleWebhookEvent<T = Record<string, unknown>> {
  id: string;
  type: LifecycleEventType;
  timestamp: string;
  data: T;
}

export interface WebhookDeliveryResult {
  deliveryId: string;
  event: string;
  url: string;
  payload: string;
  attempt: number;
  statusCode: number | null;
  ok: boolean;
  latencyMs: number;
  error: string | null;
}

export interface WebhookQueueBinding {
  send: (body: unknown) => Promise<void>;
}

export interface DispatchWebhookOptions<T = Record<string, unknown>> {
  webhookUrl?: string;
  webhookSecret?: string;
  queue?: WebhookQueueBinding;
  event: LifecycleEventType;
  data: T;
  ctx?: Pick<ExecutionContext, "waitUntil">;
  isProduction?: boolean;
  timeoutMs?: number;
  /** Total delivery attempts for transient failures (network, 408, 429, 5xx). Default 3, max 5. */
  maxAttempts?: number;
  /** First retry delay in ms; doubles each attempt. Default 500. */
  retryBaseDelayMs?: number;
  fetchImpl?: typeof fetch;
  /** Optional observer invoked after each HTTP webhook attempt (e.g., to persist delivery logs). */
  onDeliveryResult?: (result: WebhookDeliveryResult) => void | Promise<void>;
}

const PRIVATE_IPV4_OR_HOST_RE =
  /^(localhost|127\.|10\.|192\.168\.|169\.254\.|0\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|172\.(1[6-9]|2\d|3[0-1])\.)/i;

const PRIVATE_HOST_SUFFIX_RE = /\.(localhost|local|internal|home\.arpa)$/i;

const PRIVATE_IPV6_RE =
  /^(::1$|::$|::ffff:|fc[0-9a-f]{2}:|fd[0-9a-f]{2}:|fe[89ab][0-9a-f]:|(?:0+:){7}0*[01]?$)/i;

/**
 * Validates outbound webhook URLs against SSRF:
 * - Requires HTTPS in production and forbids embedded URL credentials
 * - Blocks loopback, RFC1918, CGNAT (100.64.0.0/10), link-local/metadata (169.254/16, fe80::/10),
 *   IPv6 ULA (fc00::/7), IPv4-mapped IPv6 (::ffff:*), and internal DNS suffixes
 */
export function isSafeWebhookUrl(rawUrl: string, options: { isProduction: boolean }): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (parsed.username || parsed.password) {
    return false;
  }

  if (options.isProduction) {
    if (parsed.protocol !== "https:") return false;
    const host = parsed.hostname
      .toLowerCase()
      .replace(/^\[|\]$/g, "")
      .replace(/\.+$/, "");
    if (!host) return false;
    if (
      PRIVATE_IPV4_OR_HOST_RE.test(host) ||
      PRIVATE_HOST_SUFFIX_RE.test(host) ||
      PRIVATE_IPV6_RE.test(host)
    ) {
      return false;
    }
  } else if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return false;
  }

  return true;
}

/**
 * Performs a single signed HMAC-SHA256 webhook HTTP delivery with anti-SSRF checks.
 * Used for both lifecycle dispatches and admin test/replay actions.
 */
export async function deliverWebhookPayload(options: {
  webhookUrl: string;
  webhookSecret: string;
  deliveryId: string;
  event: string;
  payload: string;
  attempt?: number;
  isProduction?: boolean;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<WebhookDeliveryResult> {
  const attempt = options.attempt ?? 1;
  const isProd = options.isProduction ?? true;
  if (!isSafeWebhookUrl(options.webhookUrl, { isProduction: isProd })) {
    return {
      deliveryId: options.deliveryId,
      event: options.event,
      url: options.webhookUrl,
      payload: options.payload,
      attempt,
      statusCode: null,
      ok: false,
      latencyMs: 0,
      error: "Webhook URL blocked by SSRF policy.",
    };
  }

  const fetchImpl = options.fetchImpl ?? fetch;
  const tsSeconds = Math.floor(Date.now() / 1000).toString();
  const sig = await signHmacSha256(options.webhookSecret, `${tsSeconds}.${options.payload}`);
  const startedAt = Date.now();
  try {
    const res = await fetchImpl(options.webhookUrl, {
      method: "POST",
      redirect: "error",
      headers: {
        "Content-Type": "application/json",
        "X-Edge-Auth-Event": options.event,
        "X-Edge-Auth-Delivery-Id": options.deliveryId,
        "X-Edge-Auth-Attempt": String(attempt),
        "X-Edge-Auth-Timestamp": tsSeconds,
        "X-Edge-Auth-Signature": `v1=${sig}`,
      },
      body: options.payload,
      signal: AbortSignal.timeout(options.timeoutMs ?? 5_000),
    });
    const latencyMs = Math.max(0, Date.now() - startedAt);
    return {
      deliveryId: options.deliveryId,
      event: options.event,
      url: options.webhookUrl,
      payload: options.payload,
      attempt,
      statusCode: res.status,
      ok: res.ok,
      latencyMs,
      error: res.ok ? null : `HTTP ${res.status}`,
    };
  } catch (err: unknown) {
    const latencyMs = Math.max(0, Date.now() - startedAt);
    return {
      deliveryId: options.deliveryId,
      event: options.event,
      url: options.webhookUrl,
      payload: options.payload,
      attempt,
      statusCode: null,
      ok: false,
      latencyMs,
      error: err instanceof Error ? err.message : "Webhook delivery failed",
    };
  }
}

/**
 * Dispatches signed HMAC-SHA256 lifecycle events via Cloudflare Queue and/or HTTPS webhook.
 * Always attaches work to `ctx.waitUntil()` when provided (zero floating promises).
 */
export function dispatchLifecycleEvent<T = Record<string, unknown>>(
  options: DispatchWebhookOptions<T>,
): Promise<void> {
  const envelope: LifecycleWebhookEvent<T> = {
    id: crypto.randomUUID(),
    type: options.event,
    timestamp: new Date().toISOString(),
    data: options.data,
  };

  const work = async (): Promise<void> => {
    const tasks: Promise<unknown>[] = [];

    if (options.queue) {
      tasks.push(
        options.queue.send(envelope).catch((err: unknown) => {
          console.error(
            JSON.stringify({
              level: "error",
              event: "lifecycle.queue_failed",
              type: envelope.type,
              error: err instanceof Error ? err.message : "Queue send failed",
            }),
          );
        }),
      );
    }

    if (options.webhookUrl && options.webhookSecret) {
      const isProd = options.isProduction ?? true;
      if (!isSafeWebhookUrl(options.webhookUrl, { isProduction: isProd })) {
        console.error(
          JSON.stringify({
            level: "error",
            event: "lifecycle.webhook_blocked_ssrf",
            type: envelope.type,
          }),
        );
      } else {
        const body = JSON.stringify(envelope);
        const fetchImpl = options.fetchImpl ?? fetch;
        const webhookUrl = options.webhookUrl;
        const webhookSecret = options.webhookSecret;
        const maxAttempts = Math.max(1, Math.min(options.maxAttempts ?? 3, 5));
        const baseDelayMs = Math.max(0, options.retryBaseDelayMs ?? 500);

        const deliver = async (): Promise<void> => {
          for (let attempt = 1; attempt <= maxAttempts; attempt++) {
            const result = await deliverWebhookPayload({
              webhookUrl,
              webhookSecret,
              deliveryId: envelope.id,
              event: envelope.type,
              payload: body,
              attempt,
              isProduction: isProd,
              timeoutMs: options.timeoutMs,
              fetchImpl,
            });

            if (options.onDeliveryResult) {
              try {
                await options.onDeliveryResult(result);
              } catch {
                // Delivery logging must never abort delivery retries
              }
            }

            if (result.ok) return;

            // Retry only transient failures: network errors, 408, 429 and 5xx. Other 4xx mean the receiver rejected it.
            const retryable =
              result.statusCode === null ||
              result.statusCode === 408 ||
              result.statusCode === 429 ||
              result.statusCode >= 500;
            const giveUp = !retryable || attempt === maxAttempts;
            console.error(
              JSON.stringify({
                level: giveUp ? "error" : "warn",
                event: giveUp ? "lifecycle.webhook_failed" : "lifecycle.webhook_retry",
                type: envelope.type,
                deliveryId: envelope.id,
                attempt,
                ...(result.statusCode !== null ? { status: result.statusCode } : {}),
                ...(result.error ? { error: result.error } : {}),
              }),
            );
            if (giveUp) return;
            // Exponential backoff: 500ms, 1s, 2s ... (kept short to fit inside ctx.waitUntil)
            await new Promise((resolve) => setTimeout(resolve, baseDelayMs * 2 ** (attempt - 1)));
          }
        };

        tasks.push(deliver());
      }
    }

    await Promise.all(tasks);
  };

  const promise = work();
  if (options.ctx) {
    options.ctx.waitUntil(promise);
  }
  return promise;
}
