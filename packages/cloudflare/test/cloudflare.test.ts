import { describe, expect, it } from "vitest";
import {
  createEmailSender,
  createPbkdf2PasswordHasher,
  dispatchLifecycleEvent,
  getClientIp,
  isOriginAllowed,
  isPublicSuffixCookieDomain,
  isSafeWebhookUrl,
  parseTurnstileHostnames,
  readBoundedText,
  signHmacSha256,
  timingSafeEqualStrings,
  verifyHmacSha256,
  verifyTurnstileToken,
} from "../src/index.js";
import { fnv1aShardIndex } from "../src/do/index.js";

describe("@edge-auth/cloudflare crypto", () => {
  it("hashes and verifies passwords using Web Crypto PBKDF2-SHA256", async () => {
    const hasher = createPbkdf2PasswordHasher();
    const hash = await hasher.hash("correct-horse-battery-staple!");
    expect(hash.startsWith("pbkdf2-sha256:100000:")).toBe(true);
    expect(await hasher.verify({ hash, password: "correct-horse-battery-staple!" })).toBe(true);
    expect(await hasher.verify({ hash, password: "wrong-password" })).toBe(false);
  });

  it("supports legacy verifier fallback when hash format differs", async () => {
    const hasher = createPbkdf2PasswordHasher({
      legacyVerify: async ({ hash, password }) => hash === `legacy:${password}`,
    });
    expect(await hasher.verify({ hash: "legacy:secret", password: "secret" })).toBe(true);
    expect(await hasher.verify({ hash: "legacy:secret", password: "nope" })).toBe(false);
  });

  it("compares strings in constant time via SHA-256 + timingSafeEqual", async () => {
    expect(await timingSafeEqualStrings("abc", "abc")).toBe(true);
    expect(await timingSafeEqualStrings("abc", "abd")).toBe(false);
    expect(await timingSafeEqualStrings("short", "a-much-longer-string")).toBe(false);
  });

  it("signs and verifies HMAC-SHA256 payloads", async () => {
    const sig = await signHmacSha256("super-secret", "1700000000.{\"ok\":true}");
    expect(await verifyHmacSha256("super-secret", "1700000000.{\"ok\":true}", sig)).toBe(true);
    expect(await verifyHmacSha256("super-secret", "1700000000.{\"ok\":false}", sig)).toBe(false);
  });
});

describe("@edge-auth/cloudflare Turnstile verification (turnstile-spin)", () => {
  it("strips localhost and 127.0.0.1 in production hostname allowlists", () => {
    expect(
      parseTurnstileHostnames("localhost, 127.0.0.1, auth.myapp.com", { isProduction: true }),
    ).toEqual(["auth.myapp.com"]);
    expect(
      parseTurnstileHostnames("localhost, auth.myapp.com", { isProduction: false }),
    ).toEqual(["localhost", "auth.myapp.com"]);
  });

  it("fails closed on missing/oversized tokens, wrong action, wrong hostname, or network errors", async () => {
    const mockFetch: typeof fetch = async () =>
      Response.json({ success: true, action: "signup", hostname: "auth.myapp.com" });

    expect(
      (
        await verifyTurnstileToken({
          secret: "sec",
          token: "ok-token",
          expectedAction: "signup",
          expectedHostnames: ["auth.myapp.com"],
          fetchImpl: mockFetch,
        })
      ).ok,
    ).toBe(true);

    // Oversized token rejected
    expect(
      (
        await verifyTurnstileToken({
          secret: "sec",
          token: "a".repeat(2049),
          expectedAction: "signup",
          expectedHostnames: ["auth.myapp.com"],
          fetchImpl: mockFetch,
        })
      ).reason,
    ).toBe("invalid_token");

    // Action mismatch rejected
    expect(
      (
        await verifyTurnstileToken({
          secret: "sec",
          token: "ok-token",
          expectedAction: "login",
          expectedHostnames: ["auth.myapp.com"],
          fetchImpl: mockFetch,
        })
      ).reason,
    ).toBe("action_mismatch");

    // Hostname mismatch rejected
    expect(
      (
        await verifyTurnstileToken({
          secret: "sec",
          token: "ok-token",
          expectedAction: "signup",
          expectedHostnames: ["other.myapp.com"],
          fetchImpl: mockFetch,
        })
      ).reason,
    ).toBe("hostname_mismatch");

    // Network error fails closed
    expect(
      (
        await verifyTurnstileToken({
          secret: "sec",
          token: "ok-token",
          expectedAction: "signup",
          expectedHostnames: ["auth.myapp.com"],
          fetchImpl: async () => {
            throw new Error("network down");
          },
        })
      ).reason,
    ).toBe("network_error");
  });
});

describe("@edge-auth/cloudflare strict wildcard origins", () => {
  it("matches exact and single-label wildcard origins while blocking spoofed domains", () => {
    const patterns = ["https://app.myapp.com", "https://*.pages.dev", "https://*-pr.myapp.com"];
    expect(isOriginAllowed("https://app.myapp.com", patterns)).toBe(true);
    expect(isOriginAllowed("https://branch-123.pages.dev", patterns)).toBe(true);
    expect(isOriginAllowed("https://feat-pr.myapp.com", patterns)).toBe(true);

    // Must block multi-label, wrong scheme, suffix spoofing, wrong port
    expect(isOriginAllowed("https://a.b.pages.dev", patterns)).toBe(false);
    expect(isOriginAllowed("http://branch-123.pages.dev", patterns)).toBe(false);
    expect(isOriginAllowed("https://evil.pages.dev.attacker.com", patterns)).toBe(false);
    expect(isOriginAllowed("https://branch-123.pages.dev:8443", patterns)).toBe(false);
  });

  it("identifies Public Suffix List domains where shared cookies fail", () => {
    expect(isPublicSuffixCookieDomain(".workers.dev")).toBe(true);
    expect(isPublicSuffixCookieDomain("pages.dev")).toBe(true);
    expect(isPublicSuffixCookieDomain(".myapp.com")).toBe(false);
  });
});

describe("@edge-auth/cloudflare rate limit, body bounds, email, webhooks, and DO sharding", () => {
  it("reads cf-connecting-ip and never trusts x-forwarded-for", () => {
    const req = new Request("https://auth.myapp.com", {
      headers: { "x-forwarded-for": "1.2.3.4", "cf-connecting-ip": "9.8.7.6" },
    });
    expect(getClientIp(req)).toBe("9.8.7.6");
  });

  it("enforces request body size limit", async () => {
    const bigReq = new Request("https://auth.myapp.com", {
      method: "POST",
      body: "x".repeat(200),
    });
    const res = await readBoundedText(bigReq, 100);
    expect(res.ok).toBe(false);
  });

  it("blocks private/non-HTTPS webhook URLs in production and signs valid ones", async () => {
    expect(isSafeWebhookUrl("http://api.myapp.com/hook", { isProduction: true })).toBe(false);
    expect(isSafeWebhookUrl("https://169.254.169.254/latest", { isProduction: true })).toBe(false);
    expect(isSafeWebhookUrl("https://127.0.0.1/hook", { isProduction: true })).toBe(false);
    expect(isSafeWebhookUrl("https://api.myapp.com/hook", { isProduction: true })).toBe(true);

    let capturedSig = "";
    let capturedTs = "";
    let capturedBody = "";
    await dispatchLifecycleEvent({
      webhookUrl: "https://api.myapp.com/hook",
      webhookSecret: "whsec_test",
      event: "user.created",
      data: { userId: "u_1" },
      isProduction: true,
      fetchImpl: async (_url, init) => {
        const headers = init?.headers as Record<string, string>;
        capturedSig = headers["X-Edge-Auth-Signature"] ?? "";
        capturedTs = headers["X-Edge-Auth-Timestamp"] ?? "";
        capturedBody = String(init?.body ?? "");
        return new Response("ok", { status: 200 });
      },
    });
    expect(capturedSig.startsWith("v1=")).toBe(true);
    expect(
      await verifyHmacSha256("whsec_test", `${capturedTs}.${capturedBody}`, capturedSig.slice(3)),
    ).toBe(true);
  });

  it("routes dev-inbox email when configured and hashes DO shards deterministically", async () => {
    const captured: string[] = [];
    const sender = createEmailSender({
      devInboxWriter: async (rec) => {
        captured.push(rec.to);
      },
    });
    expect(sender.transport).toBe("dev-inbox");
    const res = await sender.send({
      to: "dev@example.com",
      subject: "Hi",
      html: "<p>Hi</p>",
      text: "Hi",
    });
    expect(res.transport).toBe("dev-inbox");
    expect(captured).toEqual(["dev@example.com"]);
    expect(fnv1aShardIndex("user-1", 16)).toBe(fnv1aShardIndex("user-1", 16));
  });

  it("formats display names for Cloudflare Email Service send_email binding and surfaces error codes", async () => {
    const sent: unknown[] = [];
    const sender = createEmailSender({
      from: "Edge Auth <noreply@example.com>",
      replyTo: "Support <support@example.com>",
      cloudflareEmailBinding: {
        async send(msg) {
          sent.push(msg);
          return { messageId: "cf_msg_123" };
        },
      },
    });

    expect(sender.transport).toBe("cloudflare-email-service");
    const outcome = await sender.send({
      to: "user@example.com",
      subject: "Welcome",
      html: "<p>Hi</p>",
      text: "Hi",
      meta: { kind: "welcome" },
    });
    expect(outcome).toEqual({ transport: "cloudflare-email-service", messageId: "cf_msg_123" });
    expect(sent[0]).toMatchObject({
      to: "user@example.com",
      from: { name: "Edge Auth", email: "noreply@example.com" },
      replyTo: { name: "Support", email: "support@example.com" },
    });

    // Structured error mapping + sanitized onDeliveryFailure callback
    const failures: Array<{ code: string; remediation?: string }> = [];
    const failingSender = createEmailSender({
      from: "noreply@example.com",
      cloudflareEmailBinding: {
        async send() {
          const err = new Error("Plan restricted") as Error & { code: string };
          err.code = "E_RECIPIENT_PLAN_RESTRICTED";
          throw err;
        },
      },
      onDeliveryFailure(info) {
        failures.push({ code: info.code, remediation: info.remediation });
      },
    });

    await expect(
      failingSender.send({
        to: "external@example.com",
        subject: "Test",
        html: "<p>Test</p>",
        text: "Test",
        meta: { kind: "test" },
      }),
    ).rejects.toMatchObject({
      name: "EmailDeliveryError",
      code: "E_RECIPIENT_PLAN_RESTRICTED",
    });
    expect(failures[0]?.code).toBe("E_RECIPIENT_PLAN_RESTRICTED");
    expect(failures[0]?.remediation).toContain("Workers Paid");
  });

  it("enforces security bounds on PBKDF2 length, IPv6/CGNAT/redirect webhook SSRF, and email CRLF", async () => {
    const hasher = createPbkdf2PasswordHasher();
    const validHash = await hasher.hash("valid-password-123");
    await expect(hasher.hash("x".repeat(2000))).rejects.toThrow(RangeError);
    expect(await hasher.verify({ hash: validHash, password: "x".repeat(2000) })).toBe(false);

    // Extended SSRF protections (IPv6 ULA, link-local, mapped IPv4, CGNAT, internal domains, credentials)
    expect(isSafeWebhookUrl("https://[fd00::1]/hook", { isProduction: true })).toBe(false);
    expect(isSafeWebhookUrl("https://[fe80::1]/hook", { isProduction: true })).toBe(false);
    expect(isSafeWebhookUrl("https://[::ffff:127.0.0.1]/hook", { isProduction: true })).toBe(false);
    expect(isSafeWebhookUrl("https://100.64.0.1/hook", { isProduction: true })).toBe(false);
    expect(isSafeWebhookUrl("https://db.internal/hook", { isProduction: true })).toBe(false);
    expect(isSafeWebhookUrl("https://user:pass@api.myapp.com/hook", { isProduction: true })).toBe(
      false,
    );

    let capturedRedirect: RequestRedirect | undefined;
    await dispatchLifecycleEvent({
      webhookUrl: "https://api.myapp.com/hook",
      webhookSecret: "whsec_test",
      event: "user.created",
      data: { userId: "u_2" },
      isProduction: true,
      fetchImpl: async (_url, init) => {
        capturedRedirect = init?.redirect;
        return new Response("ok", { status: 200 });
      },
    });
    expect(capturedRedirect).toBe("error");

    // Email CR/LF header injection stripping
    const sent: Array<{ subject?: string }> = [];
    const crlfSender = createEmailSender({
      from: "App\r\nBcc: evil@example.com <noreply@example.com>",
      cloudflareEmailBinding: {
        async send(msg) {
          sent.push({ subject: msg.subject });
          return { messageId: "ok" };
        },
      },
    });
    await crlfSender.send({
      to: "user@example.com",
      subject: "Hello\r\nBcc: attacker@evil.com",
      html: "<p>Hi</p>",
      text: "Hi",
    });
    expect(sent[0]?.subject).not.toContain("\r");
    expect(sent[0]?.subject).not.toContain("\n");
  });
});
