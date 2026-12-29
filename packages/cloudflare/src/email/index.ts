import { signHmacSha256 } from "../crypto/index.js";
import { isSafeWebhookUrl } from "../webhooks/index.js";

export interface CloudflareEmailAddress {
  email: string;
  name: string;
}

export interface CloudflareSendEmailMessage {
  to: string | CloudflareEmailAddress | Array<string | CloudflareEmailAddress>;
  cc?: string | CloudflareEmailAddress | Array<string | CloudflareEmailAddress>;
  bcc?: string | CloudflareEmailAddress | Array<string | CloudflareEmailAddress>;
  from: string | CloudflareEmailAddress;
  subject: string;
  html?: string;
  text?: string;
  replyTo?: string | CloudflareEmailAddress;
  headers?: Record<string, string>;
}

export interface CloudflareSendEmailResult {
  messageId?: string;
}

export interface CloudflareSendEmailBinding {
  send: (message: CloudflareSendEmailMessage) => Promise<CloudflareSendEmailResult | unknown>;
}

export type EmailKind =
  | "verify-email"
  | "reset-password"
  | "magic-link"
  | "otp"
  | "change-email"
  | "delete-account"
  | "invite"
  | "org-invite"
  | "welcome"
  | "security-alert"
  | "test";

export interface EmailPayload {
  to: string;
  subject: string;
  html: string;
  text: string;
  replyTo?: string;
  /** Optional structured dev metadata (OTP / verification URL) for Dev Inbox only */
  meta?: {
    kind: EmailKind;
    url?: string;
    otp?: string;
  };
}

export interface DevEmailRecord {
  id: string;
  to: string;
  subject: string;
  text: string;
  html: string;
  kind: string;
  url: string | null;
  otp: string | null;
  createdAt: string;
}

export type EmailTransportName =
  | "cloudflare-email-service"
  | "resend"
  | "webhook"
  | "dev-inbox"
  | "noop";

export interface EmailSendOutcome {
  transport: EmailTransportName;
  messageId?: string;
}

export interface EmailDeliveryFailureInfo {
  transport: EmailTransportName;
  code: string;
  message: string;
  remediation?: string;
  kind: string;
}

export interface EmailSender {
  transport: EmailTransportName;
  send: (payload: EmailPayload) => Promise<EmailSendOutcome>;
}

export interface CreateEmailSenderOptions {
  from?: string;
  replyTo?: string;
  cloudflareEmailBinding?: CloudflareSendEmailBinding;
  resendApiKey?: string;
  /** Optional vendor-neutral signed HTTP webhook URL (Postmark/Mailgun/SES/internal SMTP relay) */
  webhookUrl?: string;
  /** Optional HMAC-SHA256 signing secret for the email webhook transport */
  webhookSecret?: string;
  /** Explicitly allow private/loopback webhook relay URLs on self-hosted VPC/Docker networks */
  webhookAllowPrivate?: boolean;
  /** Only provided when triple-gated dev mode is active on loopback */
  devInboxWriter?: (record: DevEmailRecord) => Promise<void>;
  /** Optional sanitized delivery-failure observer (never receives OTPs, URLs, or bodies) */
  onDeliveryFailure?: (info: EmailDeliveryFailureInfo) => void | Promise<void>;
  fetchImpl?: typeof fetch;
}

export class EmailDeliveryError extends Error {
  readonly code: string;
  readonly transport: EmailTransportName;
  readonly remediation?: string;

  constructor(input: {
    code: string;
    transport: EmailTransportName;
    message: string;
    remediation?: string;
    cause?: unknown;
  }) {
    super(input.message, input.cause ? { cause: input.cause } : undefined);
    this.name = "EmailDeliveryError";
    this.code = input.code;
    this.transport = input.transport;
    this.remediation = input.remediation;
  }
}

const CLOUDFLARE_EMAIL_REMEDIATION: Record<string, string> = {
  E_SENDER_DOMAIN_NOT_AVAILABLE:
    "Onboard your sending domain in Cloudflare Dashboard -> Compute -> Email Service -> Email Sending.",
  E_SENDER_DOMAIN_NOT_CONFIGURED:
    "Complete SPF/DKIM/DMARC DNS onboarding for your sender domain in Cloudflare Email Service.",
  E_EMAIL_SENDING_NOT_READY:
    "Domain onboarding is still propagating in Cloudflare Email Service. Retry in a few minutes.",
  E_SENDER_NOT_VERIFIED:
    "Ensure EMAIL_FROM matches an address allowed by your send_email binding's allowed_sender_addresses.",
  E_RECIPIENT_PLAN_RESTRICTED:
    "Workers Free can only send to verified Email Routing destination addresses. Upgrade to Workers Paid (includes 3,000 emails/mo) or configure RESEND_API_KEY.",
  E_RECIPIENT_NOT_ALLOWED:
    "Recipient is restricted by your send_email binding configuration or unverified on a Free plan.",
  E_RECIPIENT_SUPPRESSED:
    "Recipient or sender is on the Cloudflare Email Service suppression list (previous hard bounce or complaint).",
  E_RATE_LIMIT_EXCEEDED: "Cloudflare Email Service per-second rate limit exceeded; retry shortly.",
  E_DAILY_LIMIT_EXCEEDED:
    "Cloudflare Email Service daily sending quota reached for this account.",
  E_ACCOUNT_SUSPENDED: "Cloudflare Email Sending is paused on this account; check Cloudflare Dashboard.",
  E_VALIDATION_ERROR: "Check EMAIL_FROM and recipient address syntax (must be valid email addresses).",
};

function sanitizeHeaderValue(value: string): string {
  return value.replace(/[\r\n]+/g, " ").trim();
}

/**
 * Parses `"Brand Name <noreply@example.com>"` into Cloudflare Email Service's
 * structured `{ name, email }` object (both fields required by `EmailMessageBuilder`),
 * or returns a plain email string when no display name is present.
 * Strips CR/LF to prevent email header injection.
 */
export function parseCloudflareEmailAddress(
  raw: string,
): string | CloudflareEmailAddress {
  const trimmed = sanitizeHeaderValue(raw);
  const match = trimmed.match(/^"?([^"<>]+?)"?\s*<\s*([^<>\s]+@[^<>\s]+)\s*>$/);
  if (match) {
    const name = match[1]?.trim();
    const email = match[2]?.trim();
    if (name && email) {
      return { name, email };
    }
    if (email) {
      return email;
    }
  }
  return trimmed;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function renderAuthEmail(input: {
  brandName: string;
  brandAccentColor?: string;
  heading: string;
  body: string;
  ctaLabel?: string;
  ctaUrl?: string;
  otp?: string;
  footer?: string;
}): { html: string; text: string } {
  const brand = escapeHtml(input.brandName);
  const accent =
    input.brandAccentColor && /^#[0-9a-fA-F]{6}$/.test(input.brandAccentColor)
      ? input.brandAccentColor
      : "#f6821f";
  const heading = escapeHtml(input.heading);
  const body = escapeHtml(input.body);
  const footer = escapeHtml(
    input.footer ?? "If you did not request this email, you can safely ignore it.",
  );

  const ctaHtml =
    input.ctaLabel && input.ctaUrl
      ? `<p style="margin:24px 0"><a href="${escapeHtml(input.ctaUrl)}" style="display:inline-block;background:${accent};color:#09090b;font-weight:600;text-decoration:none;padding:12px 20px;border-radius:10px">${escapeHtml(input.ctaLabel)}</a></p>`
      : "";

  const otpHtml = input.otp
    ? `<div style="margin:20px 0;padding:16px;background:#f3f4f6;border-radius:10px;font-family:monospace;font-size:28px;font-weight:700;letter-spacing:6px;text-align:center;color:#111827">${escapeHtml(input.otp)}</div>`
    : "";

  const html = `<!doctype html><html><body style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f7f7f8;padding:32px 16px;color:#111216"><div style="max-width:480px;margin:0 auto;background:#ffffff;border:1px solid #e4e5e9;border-radius:14px;padding:32px"><p style="margin:0 0 12px;font-size:12px;font-weight:700;color:${accent};letter-spacing:0.06em;text-transform:uppercase">${brand}</p><h1 style="margin:0 0 12px;font-size:21px;line-height:1.3;color:#111216">${heading}</h1><p style="margin:0;font-size:15px;line-height:1.6;color:#3f434d">${body}</p>${otpHtml}${ctaHtml}<hr style="border:none;border-top:1px solid #e4e5e9;margin:24px 0"/><p style="margin:0;font-size:12px;line-height:1.5;color:#6b7280">${footer}</p></div></body></html>`;

  const lines = [
    `${input.brandName} — ${input.heading}`,
    "",
    input.body,
    input.otp ? `\nCode: ${input.otp}` : "",
    input.ctaUrl ? `\nLink: ${input.ctaUrl}` : "",
    "",
    input.footer ?? "If you did not request this email, you can safely ignore it.",
  ].filter((line) => line !== "");

  return { html, text: lines.join("\n") };
}

/**
 * Pluggable email sender prioritizing Cloudflare-native Email Service binding
 * (`send_email`), then Resend HTTP API (Free-Tier friendly), then triple-gated Dev Inbox.
 */
export function createEmailSender(options: CreateEmailSenderOptions): EmailSender {
  const from = options.from ? sanitizeHeaderValue(options.from) : "";
  const defaultReplyTo = options.replyTo ? sanitizeHeaderValue(options.replyTo) : undefined;
  const fetchImpl = options.fetchImpl ?? fetch;

  if (options.cloudflareEmailBinding && from) {
    const binding = options.cloudflareEmailBinding;
    const parsedFrom = parseCloudflareEmailAddress(from);
    return {
      transport: "cloudflare-email-service",
      async send(payload) {
        const replyToRaw = payload.replyTo
          ? sanitizeHeaderValue(payload.replyTo)
          : defaultReplyTo;
        try {
          const result = (await binding.send({
            to: sanitizeHeaderValue(payload.to),
            from: parsedFrom,
            subject: sanitizeHeaderValue(payload.subject),
            html: payload.html,
            text: payload.text,
            ...(replyToRaw ? { replyTo: parseCloudflareEmailAddress(replyToRaw) } : {}),
          })) as CloudflareSendEmailResult | undefined;
          return {
            transport: "cloudflare-email-service",
            messageId: typeof result?.messageId === "string" ? result.messageId : undefined,
          };
        } catch (err) {
          const code =
            err instanceof Error && "code" in err && typeof err.code === "string"
              ? err.code
              : "E_DELIVERY_FAILED";
          const remediation = CLOUDFLARE_EMAIL_REMEDIATION[code];
          const message =
            err instanceof Error && err.message
              ? err.message
              : "Cloudflare Email Service delivery failed.";
          await options.onDeliveryFailure?.({
            transport: "cloudflare-email-service",
            code,
            message,
            remediation,
            kind: payload.meta?.kind ?? "generic",
          });
          throw new EmailDeliveryError({
            code,
            transport: "cloudflare-email-service",
            message,
            remediation,
            cause: err,
          });
        }
      },
    };
  }

  if (options.resendApiKey && from) {
    const apiKey = options.resendApiKey;
    return {
      transport: "resend",
      async send(payload) {
        const replyToRaw = payload.replyTo
          ? sanitizeHeaderValue(payload.replyTo)
          : defaultReplyTo;
        const res = await fetchImpl("https://api.resend.com/emails", {
          method: "POST",
          redirect: "error",
          headers: {
            Authorization: `Bearer ${apiKey}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            from,
            to: [sanitizeHeaderValue(payload.to)],
            subject: sanitizeHeaderValue(payload.subject),
            html: payload.html,
            text: payload.text,
            ...(replyToRaw ? { reply_to: replyToRaw } : {}),
          }),
          signal: AbortSignal.timeout(10_000),
        });
        const body = (await res.json().catch(() => ({}))) as {
          id?: string;
          message?: string;
          name?: string;
        };
        if (!res.ok) {
          const code = `RESEND_${res.status}`;
          const message = body.message || `Resend email delivery failed with status ${res.status}`;
          await options.onDeliveryFailure?.({
            transport: "resend",
            code,
            message,
            remediation: "Verify RESEND_API_KEY and that EMAIL_FROM uses a verified Resend domain.",
            kind: payload.meta?.kind ?? "generic",
          });
          throw new EmailDeliveryError({
            code,
            transport: "resend",
            message,
            remediation: "Verify RESEND_API_KEY and that EMAIL_FROM uses a verified Resend domain.",
          });
        }
        return {
          transport: "resend",
          messageId: typeof body.id === "string" ? body.id : undefined,
        };
      },
    };
  }

  if (options.webhookUrl && from) {
    const webhookUrl = options.webhookUrl.trim();
    const webhookSecret = options.webhookSecret?.trim() || undefined;
    const allowPrivate = options.webhookAllowPrivate === true;
    return {
      transport: "webhook",
      async send(payload) {
        if (!isSafeWebhookUrl(webhookUrl, { isProduction: !allowPrivate })) {
          const code = "E_WEBHOOK_BLOCKED_SSRF";
          const message =
            "EMAIL_WEBHOOK_URL blocked by anti-SSRF policy (requires public HTTPS unless EMAIL_WEBHOOK_ALLOW_PRIVATE=true).";
          const remediation =
            "Use a public HTTPS endpoint or set EMAIL_WEBHOOK_ALLOW_PRIVATE=true for a self-hosted VPC/Docker mail relay.";
          await options.onDeliveryFailure?.({
            transport: "webhook",
            code,
            message,
            remediation,
            kind: payload.meta?.kind ?? "generic",
          });
          throw new EmailDeliveryError({
            code,
            transport: "webhook",
            message,
            remediation,
          });
        }

        const replyToRaw = payload.replyTo
          ? sanitizeHeaderValue(payload.replyTo)
          : defaultReplyTo;
        const deliveryId = crypto.randomUUID();
        const tsSeconds = Math.floor(Date.now() / 1000).toString();
        const body = JSON.stringify({
          id: deliveryId,
          from,
          to: sanitizeHeaderValue(payload.to),
          subject: sanitizeHeaderValue(payload.subject),
          html: payload.html,
          text: payload.text,
          ...(replyToRaw ? { replyTo: replyToRaw } : {}),
          kind: payload.meta?.kind ?? "generic",
          timestamp: new Date().toISOString(),
        });

        const headers: Record<string, string> = {
          "Content-Type": "application/json",
          "X-Edge-Auth-Delivery-Id": deliveryId,
          "X-Edge-Auth-Timestamp": tsSeconds,
        };
        if (webhookSecret) {
          const sig = await signHmacSha256(webhookSecret, `${tsSeconds}.${body}`);
          headers["X-Edge-Auth-Signature"] = `v1=${sig}`;
        }

        const res = await fetchImpl(webhookUrl, {
          method: "POST",
          redirect: "error",
          headers,
          body,
          signal: AbortSignal.timeout(10_000),
        });
        const respBody = (await res.json().catch(() => ({}))) as {
          id?: string;
          messageId?: string;
          message?: string;
        };
        if (!res.ok) {
          const code = `EMAIL_WEBHOOK_${res.status}`;
          const message =
            respBody.message || `Email webhook delivery failed with status ${res.status}`;
          const remediation = "Verify EMAIL_WEBHOOK_URL, EMAIL_WEBHOOK_SECRET, and relay availability.";
          await options.onDeliveryFailure?.({
            transport: "webhook",
            code,
            message,
            remediation,
            kind: payload.meta?.kind ?? "generic",
          });
          throw new EmailDeliveryError({
            code,
            transport: "webhook",
            message,
            remediation,
          });
        }
        return {
          transport: "webhook",
          messageId:
            typeof respBody.messageId === "string"
              ? respBody.messageId
              : typeof respBody.id === "string"
                ? respBody.id
                : deliveryId,
        };
      },
    };
  }

  if (options.devInboxWriter) {
    const write = options.devInboxWriter;
    return {
      transport: "dev-inbox",
      async send(payload) {
        const id = crypto.randomUUID();
        await write({
          id,
          to: payload.to,
          subject: payload.subject,
          text: payload.text,
          html: payload.html,
          kind: payload.meta?.kind ?? "generic",
          url: payload.meta?.url ?? null,
          otp: payload.meta?.otp ?? null,
          createdAt: new Date().toISOString(),
        });
        return { transport: "dev-inbox", messageId: id };
      },
    };
  }

  return {
    transport: "noop",
    async send() {
      // No production email transport configured; never log secrets/OTPs/links.
      console.warn(
        JSON.stringify({
          level: "warn",
          event: "email.transport_unconfigured",
          message:
            "Configure EMAIL binding, RESEND_API_KEY, or EMAIL_WEBHOOK_URL + EMAIL_FROM to send auth emails.",
        }),
      );
      return { transport: "noop" };
    },
  };
}
