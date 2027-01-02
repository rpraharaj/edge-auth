import { betterAuth } from "better-auth";
import {
  hashPassword as hashScryptPassword,
  verifyPassword as verifyScryptPassword,
} from "better-auth/crypto";
import {
  admin,
  anonymous,
  bearer,
  deviceAuthorization,
  emailOTP,
  genericOAuth,
  haveIBeenPwned,
  jwt,
  magicLink,
  organization,
  twoFactor,
} from "better-auth/plugins";
import { apiKey } from "@better-auth/api-key";
import { passkey } from "@better-auth/passkey";
import {
  createEmailSender,
  createPbkdf2PasswordHasher,
  dispatchLifecycleEvent,
  getClientIp,
  type LifecycleEventType,
  parseTrustedProxyIpHeader,
  PBKDF2_PREFIX,
  renderAuthEmail,
  resolveTrustedOriginsForRequest,
  type DevEmailRecord,
  type WebhookDeliveryResult,
} from "@edge-auth/cloudflare";
import {
  applyEmailTemplate,
  GUEST_EMAIL_DOMAIN,
  isGuestEmail,
  isTripleGatedDevAllowed,
  resolveConfig,
  type ResolvedEdgeAuthConfig,
} from "./config.js";
import type { EmailTemplateKind } from "./config.js";
import type { EdgeAuthEnv } from "./env.js";
import { createCustomProviderProfileMapper } from "./providers.js";

/** Persists a webhook delivery attempt into D1 for Admin inspection & replay. */
export async function recordWebhookDelivery(
  env: EdgeAuthEnv,
  result: WebhookDeliveryResult,
): Promise<void> {
  try {
    await env.DB.prepare(
      `INSERT INTO "webhook_delivery"
       ("id", "deliveryId", "event", "url", "payload", "attempt", "statusCode", "ok", "latencyMs", "error", "createdAt")
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        crypto.randomUUID(),
        result.deliveryId,
        result.event,
        result.url,
        result.payload.slice(0, 16_384),
        result.attempt,
        result.statusCode,
        result.ok ? 1 : 0,
        result.latencyMs,
        result.error ? result.error.slice(0, 512) : null,
        new Date().toISOString(),
      )
      .run();
  } catch {
    // Delivery log writes must never fail primary auth or webhook dispatch
  }
}

export function emitLifecycleEvent<T = Record<string, unknown>>(
  env: EdgeAuthEnv,
  config: Pick<ResolvedEdgeAuthConfig, "isProduction">,
  ctx: Pick<ExecutionContext, "waitUntil"> | undefined,
  event: LifecycleEventType,
  data: T,
): Promise<void> {
  return dispatchLifecycleEvent({
    webhookUrl: env.WEBHOOK_URL,
    webhookSecret: env.WEBHOOK_SECRET,
    queue: env.AUTH_EVENTS_QUEUE,
    event,
    data,
    ctx,
    isProduction: config.isProduction,
    onDeliveryResult: (result) => recordWebhookDelivery(env, result),
  });
}

export async function recordAuditLog(
  env: EdgeAuthEnv,
  entry: {
    event: string;
    userId?: string | null;
    actorType?: "human" | "agent";
    request?: Request;
    metadata?: Record<string, unknown>;
  },
): Promise<void> {
  const cf = (entry.request as (Request & { cf?: { country?: string; colo?: string } }) | undefined)
    ?.cf;
  const trustedProxyIpHeader = parseTrustedProxyIpHeader(env.TRUSTED_PROXY_IP_HEADER);
  const trustedProxyHops = Number.parseInt(env.TRUSTED_PROXY_HOPS ?? "1", 10) || 1;
  const ip = entry.request
    ? getClientIp(entry.request, { trustedProxyIpHeader, trustedProxyHops })
    : null;
  const country = typeof cf?.country === "string" ? cf.country : null;
  const colo = typeof cf?.colo === "string" ? cf.colo : null;
  const now = new Date().toISOString();

  // Structured redacted JSON log for Workers Logs / Traces
  console.log(
    JSON.stringify({
      level: "info",
      source: "edge-auth",
      event: entry.event,
      userId: entry.userId ?? null,
      actorType: entry.actorType ?? "human",
      country,
      colo,
      timestamp: now,
    }),
  );

  try {
    await env.DB.prepare(
      `INSERT INTO "audit_log" ("id", "event", "userId", "actorType", "ipAddress", "country", "colo", "metadata", "createdAt")
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        crypto.randomUUID(),
        entry.event,
        entry.userId ?? null,
        entry.actorType ?? "human",
        ip,
        country,
        colo,
        entry.metadata ? JSON.stringify(entry.metadata) : null,
        now,
      )
      .run();
  } catch {
    // Audit write must never break primary auth flow
  }
}

async function writeDevEmailToD1(env: EdgeAuthEnv, record: DevEmailRecord): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO "_edge_auth_dev_emails"
     ("id", "recipient", "subject", "textBody", "htmlBody", "kind", "url", "otp", "createdAt")
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      record.id,
      record.to.toLowerCase(),
      record.subject,
      record.text,
      record.html,
      record.kind,
      record.url,
      record.otp,
      record.createdAt,
    )
    .run();
}

export function createWorkerEmailSender(
  env: EdgeAuthEnv,
  config: ReturnType<typeof resolveConfig>,
  request?: Request,
) {
  const devInboxAllowed = isTripleGatedDevAllowed(env, request);
  return createEmailSender({
    from: config.emailFrom,
    replyTo: config.emailReplyTo,
    cloudflareEmailBinding: env.EMAIL,
    resendApiKey: env.RESEND_API_KEY?.trim() || undefined,
    webhookUrl: config.emailWebhookUrl,
    webhookSecret: config.emailWebhookSecret,
    webhookAllowPrivate: config.emailWebhookAllowPrivate,
    devInboxWriter: devInboxAllowed ? (record) => writeDevEmailToD1(env, record) : undefined,
    onDeliveryFailure: async (info) => {
      await recordAuditLog(env, {
        event: "email.delivery_failed",
        request,
        metadata: {
          transport: info.transport,
          code: info.code,
          kind: info.kind,
        },
      });
    },
  });
}

const SENSITIVE_AUTH_PATH_PREFIXES = [
  "/sign-in",
  "/sign-up",
  "/change-password",
  "/change-email",
  "/reset-password",
  "/request-password-reset",
  "/forget-password",
  "/send-verification-email",
  "/verify-email",
  "/email-otp",
  "/magic-link",
  "/two-factor",
  "/passkey/verify",
  "/delete-user",
  "/organization/invite-member",
  "/device",
];

/** True for credential, verification and email-sending routes (kept in the strict D1 limiter). */
export function isSensitiveAuthPath(url: string): boolean {
  let pathname: string;
  try {
    pathname = new URL(url).pathname.replace(/\/+/g, "/").replace(/\/$/, "").toLowerCase();
  } catch {
    return true;
  }
  const authPath = pathname.startsWith("/api/auth/")
    ? pathname.slice("/api/auth".length)
    : pathname;
  return SENSITIVE_AUTH_PATH_PREFIXES.some(
    (prefix) =>
      authPath === prefix || authPath.startsWith(`${prefix}/`) || authPath.startsWith(`${prefix}-`),
  );
}

/**
 * Returns the request origin when it is an exact `PROXY_ORIGINS` entry, otherwise BETTER_AUTH_URL.
 */
export function resolveAuthBaseUrl(
  config: ReturnType<typeof resolveConfig>,
  request?: Request,
): string {
  if (!request || config.proxyOrigins.length === 0) return config.baseUrl;
  try {
    const origin = new URL(request.url).origin;
    return config.proxyOrigins.includes(origin) ? origin : config.baseUrl;
  } catch {
    return config.baseUrl;
  }
}

/**
 * Per-invocation Better Auth 1.7+ factory.
 * Enforces Cloudflare Workers best practice: zero module-level mutable request state.
 */
export function createAuth(
  env: EdgeAuthEnv,
  ctx?: Pick<ExecutionContext, "waitUntil">,
  request?: Request,
  preResolvedConfig?: ReturnType<typeof resolveConfig>,
) {
  const config = preResolvedConfig ?? resolveConfig(env, request);
  const devInboxAllowed = isTripleGatedDevAllowed(env, request);
  const emailSender = createWorkerEmailSender(env, config, request);

  // Bidirectional hybrid password hasher:
  // - `pbkdf2` (Free Tier <2ms Web Crypto) hashes with PBKDF2 and verifies both PBKDF2 & scrypt
  // - `scrypt` (Paid Tier) hashes with scrypt and verifies both scrypt & existing PBKDF2 hashes
  // Guarantees zero user lockouts when upgrading or switching PASSWORD_HASHER.
  const pbkdf2Hasher = createPbkdf2PasswordHasher({
    legacyVerify: verifyScryptPassword,
  });
  const passwordHasher =
    config.passwordHasher === "pbkdf2"
      ? pbkdf2Hasher
      : {
          hash: hashScryptPassword,
          verify: async ({ hash, password }: { hash: string; password: string }) => {
            if (hash.startsWith(`${PBKDF2_PREFIX}:`)) {
              return pbkdf2Hasher.verify({ hash, password });
            }
            return verifyScryptPassword({ hash, password });
          },
        };

  // Per-request base URL: a request that arrived through `proxyAuth()` on an allowlisted
  // PROXY_ORIGINS origin keeps every redirect, callback and email link on that first-party origin.
  // Anything else (including spoofed hosts) uses the canonical BETTER_AUTH_URL.
  const authBaseUrl = resolveAuthBaseUrl(config, request);

  // Exact trusted origins for this request (also used as the WebAuthn expected origins so
  // passkeys work from first-party consumer origins mounted via `proxyAuth()`).
  const trustedOrigins = resolveTrustedOriginsForRequest(
    request,
    config.trustedOriginPatterns,
    authBaseUrl,
  );
  if (!trustedOrigins.includes(config.baseUrl)) trustedOrigins.push(config.baseUrl);

  // Owner-editable email copy (EMAIL_TEMPLATES). Placeholders: {brand} {name} {email} {otp} {newEmail}.
  const emailCopy = (
    kind: string,
    defaults: { subject: string; heading: string; body: string; ctaLabel?: string },
    vars: Record<string, string | undefined> = {},
  ) =>
    applyEmailTemplate(config.emailTemplates[kind as EmailTemplateKind], defaults, {
      brand: config.brandName,
      ...vars,
    });

  const schedule = (promise: Promise<unknown>): void => {
    if (ctx) {
      ctx.waitUntil(promise.catch(() => {}));
    } else {
      void promise.catch(() => {});
    }
  };

  const maybePromoteVerifiedAdmin = async (user: {
    id: string;
    email: string;
    emailVerified?: boolean | null;
    role?: string | null;
  }): Promise<void> => {
    // SECURITY INVARIANT: Never promote unverified emails to admin!
    if (user.emailVerified !== true) return;
    if (user.role === "admin") return;
    if (!config.adminEmails.has(user.email.toLowerCase())) return;

    await env.DB.prepare(`UPDATE "user" SET "role" = 'admin', "updatedAt" = ? WHERE "id" = ?`)
      .bind(new Date().toISOString(), user.id)
      .run();

    await recordAuditLog(env, {
      event: "admin.bootstrapped",
      userId: user.id,
      request,
    });
  };

  return betterAuth({
    appName: config.brandName,
    baseURL: authBaseUrl,
    secret: config.secret,
    ...(config.rotatedSecrets.length > 0 ? { secrets: config.rotatedSecrets } : {}),
    database: env.DB,
    ...(config.sessionCookieCacheSeconds > 0
      ? {
          session: {
            cookieCache: {
              enabled: true,
              maxAge: config.sessionCookieCacheSeconds,
            },
          },
        }
      : {}),
    trustedOrigins,
    user: {
      changeEmail: {
        enabled: true,
        async sendChangeEmailConfirmation({ user, newEmail, url }) {
          const copy = emailCopy(
            "change-email",
            {
              subject: `Confirm your ${config.brandName} email change`,
              heading: "Confirm your email change",
              body: `Hi ${user.name || "there"}, confirm changing your ${config.brandName} email address to ${newEmail}.`,
              ctaLabel: "Confirm Email Change",
            },
            { name: user.name, email: user.email, newEmail },
          );
          const rendered = renderAuthEmail({
            brandName: config.brandName,
            brandAccentColor: config.brandAccentColor,
            heading: copy.heading,
            body: copy.body,
            ctaLabel: copy.ctaLabel,
            ctaUrl: url,
          });
          schedule(
            emailSender.send({
              to: user.email,
              subject: copy.subject,
              ...rendered,
              meta: { kind: "change-email", url },
            }),
          );
        },
      },
      deleteUser: {
        enabled: true,
        async sendDeleteAccountVerification({ user, url }) {
          const copy = emailCopy(
            "delete-account",
            {
              subject: `Confirm deleting your ${config.brandName} account`,
              heading: "Confirm account deletion",
              body: `Hi ${user.name || "there"}, we received a request to permanently delete your ${config.brandName} account. Click below to confirm.`,
              ctaLabel: "Confirm Deletion",
            },
            { name: user.name, email: user.email },
          );
          const rendered = renderAuthEmail({
            brandName: config.brandName,
            brandAccentColor: config.brandAccentColor,
            heading: copy.heading,
            body: copy.body,
            ctaLabel: copy.ctaLabel,
            ctaUrl: url,
          });
          schedule(
            emailSender.send({
              to: user.email,
              subject: copy.subject,
              ...rendered,
              meta: { kind: "delete-account", url },
            }),
          );
        },
      },
    },
    emailAndPassword: {
      enabled: config.passwordLogin,
      requireEmailVerification: config.requireEmailVerification,
      minPasswordLength: 8,
      maxPasswordLength: 128,
      ...(passwordHasher ? { password: passwordHasher } : {}),
      async sendResetPassword({ user, url }) {
        const copy = emailCopy(
          "reset-password",
          {
            subject: `Reset your ${config.brandName} password`,
            heading: "Reset your password",
            body: `Hi ${user.name || "there"}, click the button below to reset your password.`,
            ctaLabel: "Reset Password",
          },
          { name: user.name, email: user.email },
        );
        const rendered = renderAuthEmail({
          brandName: config.brandName,
          brandAccentColor: config.brandAccentColor,
          heading: copy.heading,
          body: copy.body,
          ctaLabel: copy.ctaLabel,
          ctaUrl: url,
        });
        schedule(
          emailSender.send({
            to: user.email,
            subject: copy.subject,
            ...rendered,
            meta: { kind: "reset-password", url },
          }),
        );
      },
      async onPasswordReset({ user }) {
        if (!config.emailSecurityAlerts || (!config.hasRealEmailTransport && !devInboxAllowed)) {
          return;
        }
        const copy = emailCopy(
          "security-alert",
          {
            subject: `Security alert: ${config.brandName} password updated`,
            heading: "Your password was updated",
            body: `Hi ${user.name || "there"}, the password for your ${config.brandName} account was just changed. If this wasn't you, reset your password immediately or contact an administrator.`,
          },
          { name: user.name, email: user.email },
        );
        const rendered = renderAuthEmail({
          brandName: config.brandName,
          brandAccentColor: config.brandAccentColor,
          heading: copy.heading,
          body: copy.body,
        });
        schedule(
          emailSender.send({
            to: user.email,
            subject: copy.subject,
            ...rendered,
            meta: { kind: "security-alert" },
          }),
        );
      },
    },
    emailVerification: {
      sendOnSignUp: config.hasRealEmailTransport || devInboxAllowed,
      autoSignInAfterVerification: true,
      async sendVerificationEmail({ user, url }) {
        const copy = emailCopy(
          "verify-email",
          {
            subject: `Verify your ${config.brandName} email`,
            heading: "Verify your email",
            body: `Welcome to ${config.brandName}! Confirm your email address to activate your account.`,
            ctaLabel: "Verify Email",
          },
          { name: user.name, email: user.email },
        );
        const rendered = renderAuthEmail({
          brandName: config.brandName,
          brandAccentColor: config.brandAccentColor,
          heading: copy.heading,
          body: copy.body,
          ctaLabel: copy.ctaLabel,
          ctaUrl: url,
        });
        schedule(
          emailSender.send({
            to: user.email,
            subject: copy.subject,
            ...rendered,
            meta: { kind: "verify-email", url },
          }),
        );
      },
      async afterEmailVerification(user) {
        if (!config.emailSecurityAlerts || (!config.hasRealEmailTransport && !devInboxAllowed)) {
          return;
        }
        const copy = emailCopy(
          "welcome",
          {
            subject: `Welcome to ${config.brandName}`,
            heading: `Welcome to ${config.brandName}`,
            body: `Hi ${user.name || "there"}, your email address is verified and your account is ready to use.`,
            ctaLabel: `Open ${config.brandName}`,
          },
          { name: user.name, email: user.email },
        );
        const rendered = renderAuthEmail({
          brandName: config.brandName,
          brandAccentColor: config.brandAccentColor,
          heading: copy.heading,
          body: copy.body,
          ctaLabel: copy.ctaLabel,
          ctaUrl: config.baseUrl,
        });
        schedule(
          emailSender.send({
            to: user.email,
            subject: copy.subject,
            ...rendered,
            meta: { kind: "welcome", url: config.baseUrl },
          }),
        );
      },
    },
    socialProviders: config.socialProviders,
    verification: {
      storeInDatabase: true,
    },
    rateLimit: {
      enabled: true,
      storage: "database",
      window: 60,
      max: 60,
      customRules: {
        "/sign-in/email": { window: 60, max: 10 },
        "/sign-in/email-otp": { window: 60, max: 10 },
        "/sign-up/email": { window: 60, max: 5 },
        "/request-password-reset": { window: 60, max: 5 },
        "/email-otp/send-verification-otp": { window: 60, max: 5 },
        "/sign-in/magic-link": { window: 60, max: 5 },
        "/sign-in/anonymous": { window: 60, max: 5 },
        "/two-factor/verify-totp": { window: 60, max: 10 },
        "/two-factor/verify-backup-code": { window: 60, max: 5 },
        "/device/code": { window: 60, max: 10 },
        "/device/token": { window: 60, max: 20 },
        // Must stay LAST: Better Auth uses the first matching key. D1 writes one row per
        // rate-limited request, so in `sensitive` mode only credential and email-sending endpoints
        // are counted in D1; everything else (get-session, jwks, sign-out, list-sessions ...) relies
        // on the zero-write Workers Rate Limiting flood shield.
        ...(config.d1RateLimitMode === "sensitive"
          ? {
              "/**": (req: Request, currentRule: { window: number; max: number }) =>
                isSensitiveAuthPath(req.url) ? currentRule : (false as const),
            }
          : {}),
      },
    },
    advanced: {
      useSecureCookies: authBaseUrl.startsWith("https://"),
      ...(config.cookieDomain
        ? {
            crossSubDomainCookies: {
              enabled: true,
              domain: config.cookieDomain,
            },
          }
        : {}),
      ipAddress: {
        ipAddressHeaders: [config.trustedProxyIpHeader ?? "cf-connecting-ip"],
      },
      ...(ctx
        ? {
            backgroundTasks: {
              handler: (promise: Promise<unknown>) => ctx.waitUntil(promise),
            },
          }
        : {}),
    },
    databaseHooks: {
      user: {
        create: {
          before: async (user) => {
            const normalizedEmail = user.email.toLowerCase();
            if (!config.allowSignup && !config.adminEmails.has(normalizedEmail)) {
              let waitlistApproved = false;
              if (config.waitlistEnabled) {
                const inviteCode = request?.headers.get("x-edge-auth-invite-code")?.trim() || "";
                if (inviteCode) {
                  const byCode = await env.DB.prepare(
                    `SELECT "id" FROM "waitlist_entry" WHERE "email" = ? AND "status" = 'approved' AND "inviteCode" = ? LIMIT 1`,
                  )
                    .bind(normalizedEmail, inviteCode)
                    .first<{ id: string }>();
                  waitlistApproved = Boolean(byCode);
                } else {
                  const byEmail = await env.DB.prepare(
                    `SELECT "id" FROM "waitlist_entry" WHERE "email" = ? AND "status" = 'approved' LIMIT 1`,
                  )
                    .bind(normalizedEmail)
                    .first<{ id: string }>();
                  waitlistApproved = Boolean(byEmail);
                }
              }
              if (!waitlistApproved) {
                throw new Error(
                  config.waitlistEnabled
                    ? "Sign-ups are invite-only. Join the waitlist or enter an approved invite code."
                    : "Sign-ups are currently disabled.",
                );
              }
            }
            // The reserved guest domain belongs exclusively to anonymous-plugin users, so it can
            // never be used to slip a real account past ALLOWED_EMAIL_DOMAINS.
            const isAnonymousGuest =
              (user as { isAnonymous?: boolean | null }).isAnonymous === true &&
              isGuestEmail(user.email);
            if (!isAnonymousGuest && isGuestEmail(user.email)) {
              throw new Error("Email domain is not allowed to register.");
            }
            if (config.allowedEmailDomains.size > 0 && !isAnonymousGuest) {
              const domain = user.email.split("@")[1]?.toLowerCase() ?? "";
              if (!config.allowedEmailDomains.has(domain)) {
                throw new Error("Email domain is not allowed to register.");
              }
            }
            return { data: user };
          },
          after: async (user) => {
            schedule(maybePromoteVerifiedAdmin(user));
            if (config.waitlistEnabled) {
              schedule(
                env.DB.prepare(
                  `UPDATE "waitlist_entry" SET "status" = 'redeemed', "inviteCode" = NULL WHERE "email" = ? AND "status" = 'approved'`,
                )
                  .bind(user.email.toLowerCase())
                  .run(),
              );
            }
            schedule(
              recordAuditLog(env, {
                event: "user.created",
                userId: user.id,
                request,
              }),
            );
            emitLifecycleEvent(env, config, ctx, "user.created", {
              userId: user.id,
              email: user.email,
              name: user.name,
              emailVerified: Boolean(user.emailVerified),
            });
          },
        },
        update: {
          before: async (user) => {
            if (typeof user.email === "string" && isGuestEmail(user.email)) {
              throw new Error("Email domain is not allowed.");
            }
            if (typeof user.email === "string" && config.allowedEmailDomains.size > 0) {
              const domain = user.email.split("@")[1]?.toLowerCase() ?? "";
              if (!config.allowedEmailDomains.has(domain)) {
                throw new Error("Email domain is not allowed.");
              }
            }
            return { data: user };
          },
          after: async (user) => {
            schedule(maybePromoteVerifiedAdmin(user));
            emitLifecycleEvent(env, config, ctx, "user.updated", {
              userId: user.id,
              email: user.email,
              name: user.name,
              emailVerified: Boolean(user.emailVerified),
            });
          },
        },
        delete: {
          after: async (user) => {
            schedule(
              recordAuditLog(env, {
                event: "user.deleted",
                userId: user.id,
                request,
              }),
            );
            emitLifecycleEvent(env, config, ctx, "user.deleted", {
              userId: user.id,
            });
          },
        },
      },
    },
    plugins: [
      admin(),
      ...(config.anonymousLogin ? [anonymous({ emailDomainName: GUEST_EMAIL_DOMAIN })] : []),
      bearer(),
      twoFactor({
        issuer: config.brandName,
      }),
      ...(config.checkBreachedPasswords
        ? [
            haveIBeenPwned({
              customPasswordCompromisedMessage:
                "This password appears in a known data breach. Please choose a different password.",
            }),
          ]
        : []),
      ...(config.deviceAuthEnabled
        ? [
            deviceAuthorization({
              verificationUri: `${authBaseUrl}/auth/device`,
              expiresIn: "15m",
              interval: "5s",
            }),
          ]
        : []),
      magicLink({
        async sendMagicLink({ email, url }) {
          const copy = emailCopy(
            "magic-link",
            {
              subject: `Sign in to ${config.brandName}`,
              heading: "Your magic sign-in link",
              body: `Click the link below to sign in to ${config.brandName}. This link expires shortly.`,
              ctaLabel: "Sign In",
            },
            { email },
          );
          const rendered = renderAuthEmail({
            brandName: config.brandName,
            brandAccentColor: config.brandAccentColor,
            heading: copy.heading,
            body: copy.body,
            ctaLabel: copy.ctaLabel,
            ctaUrl: url,
          });
          schedule(
            emailSender.send({
              to: email,
              subject: copy.subject,
              ...rendered,
              meta: { kind: "magic-link", url },
            }),
          );
        },
      }),
      emailOTP({
        async sendVerificationOTP({ email, otp, type }) {
          const copy = emailCopy(
            "otp",
            {
              subject: `${otp} is your ${config.brandName} verification code`,
              heading: "Your verification code",
              body: `Use this one-time code to complete your ${type.replaceAll("-", " ")} request.`,
            },
            { email, otp },
          );
          const rendered = renderAuthEmail({
            brandName: config.brandName,
            brandAccentColor: config.brandAccentColor,
            heading: copy.heading,
            body: copy.body,
            otp,
          });
          schedule(
            emailSender.send({
              to: email,
              subject: copy.subject,
              ...rendered,
              meta: { kind: "otp", otp },
            }),
          );
        },
      }),
      jwt({
        jwks: {
          // Ed25519 (EdDSA) executes in <1ms Web Crypto CPU (avoids RSA 2048 Free-Tier CPU timeouts!)
          keyPairConfig: {
            alg: "EdDSA",
            crv: "Ed25519",
          },
        },
      }),
      apiKey({
        defaultPrefix: "ea_",
        enableMetadata: true,
      }),
      passkey({
        rpID: config.passkeyRpId,
        rpName: config.passkeyRpName,
        origin: trustedOrigins,
      }),
      ...(config.organizationsEnabled
        ? [
            organization({
              async sendInvitationEmail(data) {
                const inviteUrl = `${config.baseUrl}/auth/sign-in?invitation=${encodeURIComponent(data.id)}`;
                const copy = emailCopy(
                  "org-invite",
                  {
                    subject: `Invitation to join ${data.organization.name} on ${config.brandName}`,
                    heading: `You're invited to join ${data.organization.name}`,
                    body: `${data.inviter.user.name || data.inviter.user.email} invited you to join ${data.organization.name} on ${config.brandName} as ${data.role}.`,
                    ctaLabel: "Accept Invitation",
                  },
                  { email: data.email },
                );
                const rendered = renderAuthEmail({
                  brandName: config.brandName,
                  brandAccentColor: config.brandAccentColor,
                  heading: copy.heading,
                  body: copy.body,
                  ctaLabel: copy.ctaLabel,
                  ctaUrl: inviteUrl,
                });
                schedule(
                  emailSender.send({
                    to: data.email,
                    subject: copy.subject,
                    ...rendered,
                    meta: { kind: "org-invite", url: inviteUrl },
                  }),
                );
              },
            }),
          ]
        : []),
      ...(config.customOAuthProviders.length > 0
        ? [
            genericOAuth({
              config: config.customOAuthProviders.map((provider) => ({
                ...provider,
                // IdPs are authoritative only for their declared `domains` (or explicit opt-in)
                mapProfileToUser: createCustomProviderProfileMapper(provider),
              })),
            }),
          ]
        : []),
    ],
  });
}

export type EdgeAuthInstance = ReturnType<typeof createAuth>;
