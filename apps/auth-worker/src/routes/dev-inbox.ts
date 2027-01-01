import { Hono } from "hono";
import { isTripleGatedDevAllowed } from "../config.js";
import type { EdgeAuthEnv } from "../env.js";

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

/**
 * Triple-gated local dev email inbox routes:
 * - `GET /__dev/emails` — Visual HTML inbox for humans during `pnpm dev`
 * - `GET /__dev/emails/latest?to=...` — JSON API for coding agents running E2E signup/OTP tests
 * - `DELETE /__dev/emails` — Clear dev inbox between test runs
 *
 * SECURITY INVARIANT: Returns 404 unless EDGE_AUTH_DEV_MODE="true" AND loopback hostname.
 */
export function createDevInboxRoutes(): Hono<{ Bindings: EdgeAuthEnv }> {
  const app = new Hono<{ Bindings: EdgeAuthEnv }>();

  app.use("*", async (c, next) => {
    if (!isTripleGatedDevAllowed(c.env, c.req.raw)) {
      return c.json({ error: "Not found" }, 404);
    }
    await next();
  });

  app.get("/latest", async (c) => {
    const to = c.req.query("to")?.trim().toLowerCase();
    const stmt = to
      ? c.env.DB.prepare(
          `SELECT "id", "recipient" as "to", "subject", "textBody" as "text", "kind", "url", "otp", "createdAt"
           FROM "_edge_auth_dev_emails" WHERE "recipient" = ? ORDER BY "createdAt" DESC LIMIT 1`,
        ).bind(to)
      : c.env.DB.prepare(
          `SELECT "id", "recipient" as "to", "subject", "textBody" as "text", "kind", "url", "otp", "createdAt"
           FROM "_edge_auth_dev_emails" ORDER BY "createdAt" DESC LIMIT 1`,
        );

    const row = await stmt.first();
    if (!row) {
      return c.json({ email: null }, 404);
    }
    return c.json({ email: row });
  });

  app.delete("/", async (c) => {
    await c.env.DB.prepare(`DELETE FROM "_edge_auth_dev_emails"`).run();
    return c.json({ cleared: true });
  });

  app.get("/", async (c) => {
    const accept = c.req.header("accept") ?? "";
    const rows =
      (
        await c.env.DB.prepare(
          `SELECT "id", "recipient" as "to", "subject", "textBody" as "text", "kind", "url", "otp", "createdAt"
           FROM "_edge_auth_dev_emails" ORDER BY "createdAt" DESC LIMIT 50`,
        ).all<{
          id: string;
          to: string;
          subject: string;
          text: string;
          kind: string;
          url: string | null;
          otp: string | null;
          createdAt: string;
        }>()
      ).results ?? [];

    if (accept.includes("application/json")) {
      return c.json({ emails: rows });
    }

    const items = rows
      .map(
        (
          r,
        ) => `<article style="background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:16px;margin-bottom:12px">
          <div style="display:flex;justify-content:space-between;font-size:12px;color:#6b7280;margin-bottom:6px">
            <span><strong>To:</strong> ${escapeHtml(r.to)} · <code>${escapeHtml(r.kind)}</code></span>
            <span>${escapeHtml(r.createdAt)}</span>
          </div>
          <h3 style="margin:0 0 8px;font-size:16px">${escapeHtml(r.subject)}</h3>
          ${r.otp ? `<p style="margin:8px 0"><strong>OTP:</strong> <code style="font-size:18px;padding:4px 8px;background:#fef3c7;border-radius:6px">${escapeHtml(r.otp)}</code></p>` : ""}
          ${r.url && /^https?:\/\//i.test(r.url) ? `<p style="margin:8px 0"><a href="${escapeHtml(r.url)}" style="color:#ea580c;font-weight:600">Open action link →</a></p>` : ""}
          <pre style="white-space:pre-wrap;font-size:12px;background:#f9fafb;padding:10px;border-radius:6px;margin:8px 0 0">${escapeHtml(r.text)}</pre>
        </article>`,
      )
      .join("");

    return c.html(`<!doctype html>
<html>
  <head><meta charset="utf-8" /><title>edge-auth Dev Email Inbox</title></head>
  <body style="font-family:system-ui,sans-serif;background:#f3f4f6;margin:0;padding:24px;color:#111827">
    <main style="max-width:760px;margin:0 auto">
      <h1 style="margin:0 0 4px">edge-auth Dev Email Inbox</h1>
      <p style="margin:0 0 20px;color:#4b5563;font-size:14px">Local loopback only. Agents can query <code>GET /__dev/emails/latest?to=user@example.com</code>.</p>
      ${items || `<p style="color:#6b7280">No dev emails captured yet. Trigger sign-up, magic link, or OTP to see messages here.</p>`}
    </main>
  </body>
</html>`);
  });

  return app;
}
