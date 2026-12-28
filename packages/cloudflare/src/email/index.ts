export interface CloudflareSendEmailBinding {
  send: (message: {
    to: string | string[] | Array<{ email: string; name?: string }>;
    from: string | { email: string; name?: string };
    subject: string;
    html?: string;
    text?: string;
  }) => Promise<unknown>;
}

export interface EmailPayload {
  to: string;
  subject: string;
  html: string;
  text: string;
  /** Optional structured dev metadata (OTP / verification URL) for Dev Inbox only */
  meta?: {
    kind: "verify-email" | "reset-password" | "magic-link" | "otp" | "change-email" | "delete-account";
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

export interface EmailSender {
  transport: "cloudflare-email-service" | "resend" | "dev-inbox" | "noop";
  send: (payload: EmailPayload) => Promise<void>;
}

export interface CreateEmailSenderOptions {
  from?: string;
  cloudflareEmailBinding?: CloudflareSendEmailBinding;
  resendApiKey?: string;
  /** Only provided when triple-gated dev mode is active on loopback */
  devInboxWriter?: (record: DevEmailRecord) => Promise<void>;
  fetchImpl?: typeof fetch;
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
  heading: string;
  body: string;
  ctaLabel?: string;
  ctaUrl?: string;
  otp?: string;
  footer?: string;
}): { html: string; text: string } {
  const brand = escapeHtml(input.brandName);
  const heading = escapeHtml(input.heading);
  const body = escapeHtml(input.body);
  const footer = escapeHtml(
    input.footer ?? "If you did not request this email, you can safely ignore it.",
  );

  const ctaHtml =
    input.ctaLabel && input.ctaUrl
      ? `<p style="margin:24px 0"><a href="${escapeHtml(input.ctaUrl)}" style="display:inline-block;background:#f6821f;color:#111827;font-weight:600;text-decoration:none;padding:12px 20px;border-radius:8px">${escapeHtml(input.ctaLabel)}</a></p>`
      : "";

  const otpHtml = input.otp
    ? `<div style="margin:20px 0;padding:16px;background:#f3f4f6;border-radius:8px;font-family:monospace;font-size:28px;font-weight:700;letter-spacing:6px;text-align:center;color:#111827">${escapeHtml(input.otp)}</div>`
    : "";

  const html = `<!doctype html><html><body style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f9fafb;padding:32px 16px;color:#111827"><div style="max-width:480px;margin:0 auto;background:#ffffff;border:1px solid #e5e7eb;border-radius:12px;padding:32px"><p style="margin:0 0 12px;font-size:13px;font-weight:600;color:#f6821f;letter-spacing:0.04em;text-transform:uppercase">${brand}</p><h1 style="margin:0 0 12px;font-size:22px;line-height:1.3">${heading}</h1><p style="margin:0;font-size:15px;line-height:1.6;color:#374151">${body}</p>${otpHtml}${ctaHtml}<hr style="border:none;border-top:1px solid #e5e7eb;margin:24px 0"/><p style="margin:0;font-size:12px;color:#6b7280">${footer}</p></div></body></html>`;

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
 * Pluggable email sender prioritizing Cloudflare-native Email Service binding,
 * then Resend HTTP API (Free-Tier friendly), then triple-gated Dev Inbox.
 */
export function createEmailSender(options: CreateEmailSenderOptions): EmailSender {
  const from = options.from?.trim();
  const fetchImpl = options.fetchImpl ?? fetch;

  if (options.cloudflareEmailBinding && from) {
    const binding = options.cloudflareEmailBinding;
    return {
      transport: "cloudflare-email-service",
      async send(payload) {
        await binding.send({
          to: payload.to,
          from,
          subject: payload.subject,
          html: payload.html,
          text: payload.text,
        });
      },
    };
  }

  if (options.resendApiKey && from) {
    const apiKey = options.resendApiKey;
    return {
      transport: "resend",
      async send(payload) {
        const res = await fetchImpl("https://api.resend.com/emails", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${apiKey}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            from,
            to: [payload.to],
            subject: payload.subject,
            html: payload.html,
            text: payload.text,
          }),
          signal: AbortSignal.timeout(10_000),
        });
        if (!res.ok) {
          throw new Error(`Resend email delivery failed with status ${res.status}`);
        }
      },
    };
  }

  if (options.devInboxWriter) {
    const write = options.devInboxWriter;
    return {
      transport: "dev-inbox",
      async send(payload) {
        await write({
          id: crypto.randomUUID(),
          to: payload.to,
          subject: payload.subject,
          text: payload.text,
          html: payload.html,
          kind: payload.meta?.kind ?? "generic",
          url: payload.meta?.url ?? null,
          otp: payload.meta?.otp ?? null,
          createdAt: new Date().toISOString(),
        });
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
          message: "Configure EMAIL binding or RESEND_API_KEY + EMAIL_FROM to send auth emails.",
        }),
      );
    },
  };
}
