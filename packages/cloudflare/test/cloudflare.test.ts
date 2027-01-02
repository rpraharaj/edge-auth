import { describe, expect, it } from "vitest";
import {
  createEmailSender,
  createPbkdf2PasswordHasher,
  deliverWebhookPayload,
  dispatchLifecycleEvent,
  EmailDeliveryError,
  type WebhookDeliveryResult,
  getClientIp,
  isOriginAllowed,
  isPublicSuffixCookieDomain,
  isSafeWebhookUrl,
  parseTrustedProxyIpHeader,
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
    const sig = await signHmacSha256("super-secret", '1700000000.{"ok":true}');
    expect(await verifyHmacSha256("super-secret", '1700000000.{"ok":true}', sig)).toBe(true);
    expect(await verifyHmacSha256("super-secret", '1700000000.{"ok":false}', sig)).toBe(false);
  });
});

describe("@edge-auth/cloudflare Turnstile verification (turnstile-spin)", () => {
  it("strips localhost and 127.0.0.1 in production hostname allowlists", () => {
    expect(
      parseTurnstileHostnames("localhost, 127.0.0.1, auth.myapp.com", { isProduction: true }),
    ).toEqual(["auth.myapp.com"]);
    expect(parseTurnstileHostnames("localhost, auth.myapp.com", { isProduction: false })).toEqual([
      "localhost",
      "auth.myapp.com",
    ]);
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

  it("extracts client IP safely with opt-in TRUSTED_PROXY_IP_HEADER and resists XFF spoofing", () => {
    expect(parseTrustedProxyIpHeader("x-forwarded-for")).toBe("x-forwarded-for");
    expect(parseTrustedProxyIpHeader("X-REAL-IP")).toBe("x-real-ip");
    expect(parseTrustedProxyIpHeader("x-custom-spoof")).toBeUndefined();

    const spoofedReq = new Request("https://auth.example.com/api/auth/sign-in/email", {
      headers: {
        "cf-connecting-ip": "1.1.1.1",
        "x-forwarded-for": "9.9.9.9, 203.0.113.42",
        "x-real-ip": "198.51.100.7",
      },
    });

    // Cloudflare default ignores x-forwarded-for and reads cf-connecting-ip strictly
    expect(getClientIp(spoofedReq)).toBe("1.1.1.1");

    // Self-hosted behind Caddy/Nginx with x-forwarded-for reads right-most proxy-appended IP (ignores spoofed left IP)
    expect(
      getClientIp(spoofedReq, { trustedProxyIpHeader: "x-forwarded-for", trustedProxyHops: 1 }),
    ).toBe("203.0.113.42");
    expect(
      getClientIp(spoofedReq, { trustedProxyIpHeader: "x-forwarded-for", trustedProxyHops: 2 }),
    ).toBe("9.9.9.9");

    // Self-hosted with x-real-ip reads ONLY x-real-ip (ignores forged cf-connecting-ip)
    expect(getClientIp(spoofedReq, { trustedProxyIpHeader: "x-real-ip" })).toBe("198.51.100.7");
  });

  it("delivers HMAC-signed emails via webhook transport and enforces anti-SSRF unless explicitly private", async () => {
    // Blocks metadata/private URLs by default
    const blockedSender = createEmailSender({
      from: "edge-auth <noreply@example.com>",
      webhookUrl: "http://169.254.169.254/latest/meta-data/",
      webhookSecret: "whsec_email_test",
    });
    expect(blockedSender.transport).toBe("webhook");
    await expect(
      blockedSender.send({
        to: "user@example.com",
        subject: "Test",
        html: "<p>Hi</p>",
        text: "Hi",
      }),
    ).rejects.toBeInstanceOf(EmailDeliveryError);

    // Signs public HTTPS webhook payloads with valid HMAC-SHA256 and redirect: error
    let capturedSig = "";
    let capturedTs = "";
    let capturedBody = "";
    let capturedRedirect: RequestRedirect | undefined;

    const okSender = createEmailSender({
      from: "edge-auth <noreply@example.com>",
      webhookUrl: "https://mail-relay.example.com/send",
      webhookSecret: "whsec_email_test_secret",
      fetchImpl: async (_url, init) => {
        const headers = init?.headers as Record<string, string>;
        capturedSig = headers["X-Edge-Auth-Signature"] ?? "";
        capturedTs = headers["X-Edge-Auth-Timestamp"] ?? "";
        capturedBody = String(init?.body ?? "");
        capturedRedirect = init?.redirect;
        return new Response(JSON.stringify({ messageId: "relay_msg_1" }), { status: 200 });
      },
    });

    const outcome = await okSender.send({
      to: "user@example.com",
      subject: "Verify",
      html: "<p>Verify</p>",
      text: "Verify",
      meta: { kind: "verify-email" },
    });
    expect(outcome).toEqual({ transport: "webhook", messageId: "relay_msg_1" });
    expect(capturedRedirect).toBe("error");
    expect(capturedSig.startsWith("v1=")).toBe(true);
    expect(
      await verifyHmacSha256(
        "whsec_email_test_secret",
        `${capturedTs}.${capturedBody}`,
        capturedSig.slice(3),
      ),
    ).toBe(true);

    // Explicitly allows internal Docker/VPC relay when webhookAllowPrivate: true
    const privateSender = createEmailSender({
      from: "edge-auth <noreply@example.com>",
      webhookUrl: "http://mail-relay:8025/send",
      webhookAllowPrivate: true,
      fetchImpl: async () => new Response(JSON.stringify({ id: "local_1" }), { status: 202 }),
    });
    const localOutcome = await privateSender.send({
      to: "user@example.com",
      subject: "Local relay",
      html: "<p>Ok</p>",
      text: "Ok",
    });
    expect(localOutcome).toEqual({ transport: "webhook", messageId: "local_1" });
  });

  it("retries transient webhook failures with the same delivery id and stops on 4xx", async () => {
    const attempts: Array<{ id: string; attempt: string }> = [];
    let calls = 0;
    await dispatchLifecycleEvent({
      webhookUrl: "https://api.myapp.com/hook",
      webhookSecret: "whsec_test",
      event: "user.created",
      data: { userId: "u_retry" },
      isProduction: true,
      retryBaseDelayMs: 1,
      fetchImpl: async (_url, init) => {
        const headers = init?.headers as Record<string, string>;
        attempts.push({
          id: headers["X-Edge-Auth-Delivery-Id"] ?? "",
          attempt: headers["X-Edge-Auth-Attempt"] ?? "",
        });
        calls++;
        if (calls === 1) throw new Error("network down");
        if (calls === 2) return new Response("busy", { status: 503 });
        return new Response("ok", { status: 200 });
      },
    });
    expect(attempts.map((a) => a.attempt)).toEqual(["1", "2", "3"]);
    expect(new Set(attempts.map((a) => a.id)).size).toBe(1);

    let rejectedCalls = 0;
    await dispatchLifecycleEvent({
      webhookUrl: "https://api.myapp.com/hook",
      webhookSecret: "whsec_test",
      event: "user.deleted",
      data: { userId: "u_rejected" },
      isProduction: true,
      retryBaseDelayMs: 1,
      fetchImpl: async () => {
        rejectedCalls++;
        return new Response("bad signature", { status: 401 });
      },
    });
    expect(rejectedCalls).toBe(1);
  });

  it("reports delivery metadata via onDeliveryResult and replays payloads with deliverWebhookPayload", async () => {
    const observed: WebhookDeliveryResult[] = [];
    await dispatchLifecycleEvent({
      webhookUrl: "https://api.myapp.com/hook",
      webhookSecret: "whsec_observe",
      event: "webhook.test",
      data: { ok: true },
      isProduction: true,
      retryBaseDelayMs: 1,
      fetchImpl: async () => new Response("accepted", { status: 202 }),
      onDeliveryResult(r) {
        observed.push(r);
      },
    });
    expect(observed).toHaveLength(1);
    const first = observed[0];
    expect(first?.ok).toBe(true);
    expect(first?.statusCode).toBe(202);
    expect(first?.attempt).toBe(1);

    // Replay existing payload body with a new delivery ID and valid signature
    let replayHeaders: Record<string, string> = {};
    let replayBody = "";
    const replay = await deliverWebhookPayload({
      webhookUrl: "https://api.myapp.com/hook",
      webhookSecret: "whsec_observe",
      deliveryId: "replay_delivery_1",
      event: "webhook.test",
      payload: first?.payload ?? "{}",
      isProduction: true,
      fetchImpl: async (_url, init) => {
        replayHeaders = (init?.headers ?? {}) as Record<string, string>;
        replayBody = String(init?.body ?? "");
        return new Response("ok", { status: 200 });
      },
    });
    expect(replay.ok).toBe(true);
    expect(replay.statusCode).toBe(200);
    expect(replay.deliveryId).toBe("replay_delivery_1");
    expect(replayBody).toBe(first?.payload);
    const sig = replayHeaders["X-Edge-Auth-Signature"] ?? "";
    const ts = replayHeaders["X-Edge-Auth-Timestamp"] ?? "";
    expect(await verifyHmacSha256("whsec_observe", `${ts}.${replayBody}`, sig.slice(3))).toBe(true);

    // Anti-SSRF still blocks private targets on replay
    const blocked = await deliverWebhookPayload({
      webhookUrl: "http://169.254.169.254/latest/meta-data",
      webhookSecret: "whsec_observe",
      deliveryId: "replay_blocked_1",
      event: "webhook.test",
      payload: first?.payload ?? "{}",
      isProduction: true,
    });
    expect(blocked.ok).toBe(false);
    expect(blocked.error).toContain("SSRF");
  });
});
