import { signHmacSha256 } from "../crypto/index.js";

export type LifecycleEventType =
  | "user.created"
  | "user.updated"
  | "user.deleted"
  | "session.revoked";

export interface LifecycleWebhookEvent<T = Record<string, unknown>> {
  id: string;
  type: LifecycleEventType;
  timestamp: string;
  data: T;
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
  fetchImpl?: typeof fetch;
}

const PRIVATE_HOST_RE =
  /^(localhost|127\.|10\.|192\.168\.|169\.254\.|0\.0\.0\.0|\[?::1\]?|172\.(1[6-9]|2\d|3[0-1])\.)/i;

/**
 * Validates outbound webhook URLs against SSRF (requires HTTPS and blocks loopback/private/metadata IPs in production).
 */
export function isSafeWebhookUrl(rawUrl: string, options: { isProduction: boolean }): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (options.isProduction) {
    if (parsed.protocol !== "https:") return false;
    if (PRIVATE_HOST_RE.test(parsed.hostname)) return false;
  } else if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return false;
  }

  return true;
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
        const tsSeconds = Math.floor(Date.now() / 1000).toString();
        const sig = await signHmacSha256(options.webhookSecret, `${tsSeconds}.${body}`);
        const fetchImpl = options.fetchImpl ?? fetch;

        tasks.push(
          fetchImpl(options.webhookUrl, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-Edge-Auth-Event": envelope.type,
              "X-Edge-Auth-Delivery-Id": envelope.id,
              "X-Edge-Auth-Timestamp": tsSeconds,
              "X-Edge-Auth-Signature": `v1=${sig}`,
            },
            body,
            signal: AbortSignal.timeout(options.timeoutMs ?? 5_000),
          })
            .then((res) => {
              if (!res.ok) {
                console.error(
                  JSON.stringify({
                    level: "error",
                    event: "lifecycle.webhook_non_2xx",
                    type: envelope.type,
                    status: res.status,
                  }),
                );
              }
            })
            .catch((err: unknown) => {
              console.error(
                JSON.stringify({
                  level: "error",
                  event: "lifecycle.webhook_failed",
                  type: envelope.type,
                  error: err instanceof Error ? err.message : "Webhook delivery failed",
                }),
              );
            }),
        );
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
