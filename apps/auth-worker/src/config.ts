import {
  isOriginAllowed,
  isPublicSuffixCookieDomain,
  parseTrustedOrigins,
  parseTrustedProxyIpHeader,
  parseTurnstileHostnames,
  type TrustedProxyIpHeader,
} from "@edge-auth/cloudflare";
import type { EdgeAuthEnv } from "./env.js";
import {
  BUILTIN_OAUTH_PROVIDERS,
  parseCustomOAuthProviders,
  resolveBuiltinSocialProviders,
  type CustomOAuthProviderConfig,
} from "./providers.js";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

/**
 * Reserved email domain for Better Auth anonymous (guest) users.
 * `.invalid` is reserved by RFC 6761, so no real mailbox can ever exist here.
 * Non-anonymous users are never allowed to register or switch to this domain.
 */
export const GUEST_EMAIL_DOMAIN = "anonymous.invalid";

export function isGuestEmail(email: string): boolean {
  return email.trim().toLowerCase().endsWith(`@${GUEST_EMAIL_DOMAIN}`);
}

/**
 * Gate 1 of the dev triple-gate: a compile-time constant injected ONLY by local dev tooling
 * (`pnpm dev` -> `wrangler dev --define __EDGE_AUTH_DEV_BUILD__:true`, and the Vitest config).
 * `wrangler deploy`, the Deploy button, and `pnpm build:workerd` never define it, so deployed
 * bundles have dev routes compiled off even if `EDGE_AUTH_DEV_MODE` is set by mistake.
 */
export function isDevBuild(): boolean {
  return typeof __EDGE_AUTH_DEV_BUILD__ !== "undefined" && __EDGE_AUTH_DEV_BUILD__ === true;
}

export const EMAIL_TEMPLATE_KINDS = [
  "verify-email",
  "reset-password",
  "magic-link",
  "otp",
  "change-email",
  "delete-account",
  "welcome",
  "security-alert",
  "org-invite",
] as const;

export type EmailTemplateKind = (typeof EMAIL_TEMPLATE_KINDS)[number];

export interface EmailTemplateOverride {
  subject?: string;
  heading?: string;
  body?: string;
  ctaLabel?: string;
}

const EMAIL_TEMPLATE_FIELD_LIMITS: Record<keyof EmailTemplateOverride, number> = {
  subject: 160,
  heading: 120,
  body: 1200,
  ctaLabel: 40,
};

/**
 * Parses `EMAIL_TEMPLATES` (JSON object keyed by email kind). Unknown kinds and fields are dropped,
 * values are length-capped and newlines are stripped from single-line fields (header-injection safe).
 */
export function parseEmailTemplates(
  raw: string | undefined,
): Partial<Record<EmailTemplateKind, EmailTemplateOverride>> {
  if (!raw?.trim()) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {};
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
  const out: Partial<Record<EmailTemplateKind, EmailTemplateOverride>> = {};
  for (const kind of EMAIL_TEMPLATE_KINDS) {
    const entry = (parsed as Record<string, unknown>)[kind];
    if (!entry || typeof entry !== "object") continue;
    const override: EmailTemplateOverride = {};
    for (const field of Object.keys(EMAIL_TEMPLATE_FIELD_LIMITS) as Array<
      keyof EmailTemplateOverride
    >) {
      const value = (entry as Record<string, unknown>)[field];
      if (typeof value !== "string" || !value.trim()) continue;
      const cleaned = field === "body" ? value : value.replace(/[\r\n]+/g, " ");
      override[field] = cleaned.trim().slice(0, EMAIL_TEMPLATE_FIELD_LIMITS[field]);
    }
    if (Object.keys(override).length > 0) out[kind] = override;
  }
  return out;
}

/**
 * Merges an owner template over the default copy and fills `{brand}`, `{name}`, `{email}`,
 * `{otp}`, `{newEmail}` placeholders. Values are plain text; `renderAuthEmail` escapes HTML.
 */
export function applyEmailTemplate(
  override: EmailTemplateOverride | undefined,
  defaults: { subject: string; heading: string; body: string; ctaLabel?: string },
  vars: Record<string, string | null | undefined>,
): { subject: string; heading: string; body: string; ctaLabel?: string } {
  if (!override) return defaults;
  const fill = (template: string) =>
    template.replace(/\{(brand|name|email|otp|newEmail)\}/g, (_m, key: string) => {
      const value = vars[key];
      if (key === "name") return value?.trim() || "there";
      return (value ?? "").replace(/[\r\n]+/g, " ");
    });
  return {
    subject: fill(override.subject ?? defaults.subject),
    heading: fill(override.heading ?? defaults.heading),
    body: fill(override.body ?? defaults.body),
    ...(defaults.ctaLabel !== undefined || override.ctaLabel
      ? { ctaLabel: fill(override.ctaLabel ?? defaults.ctaLabel ?? "") }
      : {}),
  };
}

export interface RotatedSecretEntry {
  version: number;
  value: string;
}

export interface PublicOAuthProvider {
  id: string;
  name: string;
  kind: "builtin" | "custom";
}

export interface ResolvedEdgeAuthConfig {
  secret: string;
  rotatedSecrets: RotatedSecretEntry[];
  baseUrl: string;
  isProduction: boolean;
  isDevModeFlag: boolean;
  autoMigrate: boolean;
  trustedProxyIpHeader?: TrustedProxyIpHeader;
  trustedProxyHops: number;
  trustedOriginPatterns: string[];
  /** Exact consumer origins that mount `proxyAuth()`; Better Auth uses them as the per-request base URL. */
  proxyOrigins: string[];
  /** `sensitive` (default): D1 rate-limit rows only for credential endpoints. `all`: every auth request. */
  d1RateLimitMode: "sensitive" | "all";
  emailTemplates: Partial<Record<EmailTemplateKind, EmailTemplateOverride>>;
  cookieDomain?: string;
  cookieDomainIgnoredPsl: boolean;
  adminEmails: Set<string>;
  adminImpersonation: boolean;
  allowSignup: boolean;
  waitlistEnabled: boolean;
  anonymousLogin: boolean;
  allowedEmailDomains: Set<string>;
  passwordLogin: boolean;
  passwordHasher: "pbkdf2" | "scrypt";
  checkBreachedPasswords: boolean;
  requireEmailVerification: boolean;
  sessionCookieCacheSeconds: number;
  auditLogRetentionDays: number;
  organizationsEnabled: boolean;
  deviceAuthEnabled: boolean;
  oauthProviderEnabled: boolean;
  oauthDynamicClientRegistration: boolean;
  hostedUiEnabled: boolean;
  publicLlmsTxt: boolean;
  brandName: string;
  brandLogoUrl?: string;
  brandAccentColor: string;
  passkeyRpId?: string;
  passkeyRpName: string;
  turnstile: {
    enabled: boolean;
    siteKey?: string;
    secret?: string;
    hostnames: string[];
  };
  socialProviders: Record<string, { clientId: string; clientSecret: string; tenantId?: string }>;
  customOAuthProviders: CustomOAuthProviderConfig[];
  oauthProviders: PublicOAuthProvider[];
  emailFrom?: string;
  emailReplyTo?: string;
  emailSecurityAlerts: boolean;
  emailWebhookUrl?: string;
  emailWebhookSecret?: string;
  emailWebhookAllowPrivate: boolean;
  hasRealEmailTransport: boolean;
}

function parseBool(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value.trim() === "") return fallback;
  const v = value.trim().toLowerCase();
  if (v === "true" || v === "1" || v === "yes") return true;
  if (v === "false" || v === "0" || v === "no") return false;
  return fallback;
}

function parseBoundedInt(
  value: string | undefined,
  fallback: number,
  min: number,
  max: number,
): number {
  if (value === undefined || value.trim() === "") return fallback;
  const parsed = Number.parseInt(value.trim(), 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(Math.max(parsed, min), max);
}

/**
 * Parses `BETTER_AUTH_SECRETS` in `version:secret,version:secret` format for zero-downtime key rotation.
 */
export function parseRotatedSecrets(raw: string | undefined): RotatedSecretEntry[] {
  if (!raw?.trim()) return [];
  const entries: RotatedSecretEntry[] = [];
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    const colon = trimmed.indexOf(":");
    if (colon <= 0) continue;
    const version = Number.parseInt(trimmed.slice(0, colon), 10);
    const value = trimmed.slice(colon + 1).trim();
    if (Number.isInteger(version) && version >= 1 && value.length >= 32) {
      entries.push({ version, value });
    }
  }
  return entries;
}

function parseCsvSet(value: string | undefined): Set<string> {
  if (!value) return new Set();
  return new Set(
    value
      .split(",")
      .map((item) => item.trim().toLowerCase())
      .filter(Boolean),
  );
}

/**
 * Checks whether a hostname is strictly a local loopback host.
 */
export function isLoopbackHostname(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname.toLowerCase());
}

/**
 * Triple-gate invariant for `/__dev/*` routes and dev email inbox:
 * 1. Build-time guard: bundle was built by local dev tooling (`isDevBuild()`)
 * 2. Env explicitly sets `EDGE_AUTH_DEV_MODE === "true"`
 * 3. Configured `BETTER_AUTH_URL` (if set) AND the incoming request hostname are strictly
 *    loopback (`localhost` / `127.0.0.1` / `::1`), never `*.workers.dev` or custom domains
 */
export function isTripleGatedDevAllowed(env: EdgeAuthEnv, request?: Request): boolean {
  if (!isDevBuild()) {
    return false;
  }

  if (env.EDGE_AUTH_DEV_MODE?.trim().toLowerCase() !== "true") {
    return false;
  }

  if (env.BETTER_AUTH_URL) {
    try {
      const configuredHost = new URL(env.BETTER_AUTH_URL).hostname;
      if (!isLoopbackHostname(configuredHost)) {
        return false;
      }
    } catch {
      return false;
    }
  }

  if (request) {
    try {
      const reqHost = new URL(request.url).hostname;
      if (!isLoopbackHostname(reqHost)) {
        return false;
      }
    } catch {
      return false;
    }
  }

  return true;
}

export function resolveConfig(env: EdgeAuthEnv, request?: Request): ResolvedEdgeAuthConfig {
  const rotatedSecrets = parseRotatedSecrets(env.BETTER_AUTH_SECRETS);
  const secret = env.BETTER_AUTH_SECRET?.trim() || rotatedSecrets[0]?.value || "";
  if (secret.length < 32) {
    throw new Error(
      "EDGE_AUTH_MISCONFIGURED: BETTER_AUTH_SECRET must be set and at least 32 characters.",
    );
  }

  const devAllowed = isTripleGatedDevAllowed(env, request);
  const isProduction = !devAllowed;

  let baseUrl = env.BETTER_AUTH_URL?.trim().replace(/\/+$/, "") ?? "";
  if (!baseUrl) {
    if (devAllowed && request) {
      baseUrl = new URL(request.url).origin;
    } else {
      throw new Error(
        "EDGE_AUTH_MISCONFIGURED: BETTER_AUTH_URL must be explicitly set in production to prevent Host-header poisoning.",
      );
    }
  }

  // Validate canonical baseUrl
  let parsedBase: URL;
  try {
    parsedBase = new URL(baseUrl);
  } catch {
    throw new Error("EDGE_AUTH_MISCONFIGURED: BETTER_AUTH_URL is not a valid URL.");
  }

  // PROXY_ORIGINS: exact origins only (no wildcards, no paths). HTTPS required in production.
  const proxyOrigins: string[] = [];
  for (const entry of (env.PROXY_ORIGINS ?? "").split(",")) {
    const trimmed = entry.trim();
    if (!trimmed || trimmed.includes("*")) continue;
    try {
      const u = new URL(trimmed);
      if (u.origin !== trimmed.replace(/\/+$/, "")) continue;
      // HTTPS only, except plain-http loopback origins for local multi-Worker dev
      // (wrangler's dev registry invokes service bindings without the dev build flag).
      if (
        u.protocol !== "https:" &&
        !(u.protocol === "http:" && (!isProduction || isLoopbackHostname(u.hostname)))
      ) {
        continue;
      }
      if (u.origin !== parsedBase.origin && !proxyOrigins.includes(u.origin)) {
        proxyOrigins.push(u.origin);
      }
    } catch {
      // Ignore malformed entries
    }
  }

  const rawCookieDomain = env.COOKIE_DOMAIN?.trim();
  const cookieDomainIgnoredPsl = Boolean(
    rawCookieDomain && isPublicSuffixCookieDomain(rawCookieDomain),
  );
  const cookieDomain = rawCookieDomain && !cookieDomainIgnoredPsl ? rawCookieDomain : undefined;

  const socialProviders = resolveBuiltinSocialProviders(env);
  const customOAuthProviders = parseCustomOAuthProviders(env.CUSTOM_OAUTH_PROVIDERS, {
    isProduction,
  });
  const oauthProviders: PublicOAuthProvider[] = [
    ...BUILTIN_OAUTH_PROVIDERS.filter((def) => Boolean(socialProviders[def.id])).map((def) => ({
      id: def.id,
      name: def.name,
      kind: "builtin" as const,
    })),
    ...customOAuthProviders
      .filter((c) => !c.hideFromLoginButtons)
      .map((c) => ({
        id: c.providerId,
        name: c.name,
        kind: "custom" as const,
      })),
  ];

  const emailFrom = env.EMAIL_FROM?.trim() || undefined;
  const emailReplyTo = env.EMAIL_REPLY_TO?.trim() || undefined;
  const emailWebhookUrl = env.EMAIL_WEBHOOK_URL?.trim() || undefined;
  const emailWebhookSecret = env.EMAIL_WEBHOOK_SECRET?.trim() || undefined;
  const emailWebhookAllowPrivate = parseBool(env.EMAIL_WEBHOOK_ALLOW_PRIVATE, false);
  const hasRealEmailTransport = Boolean(
    emailFrom && (env.EMAIL || env.RESEND_API_KEY?.trim() || emailWebhookUrl),
  );
  const emailSecurityAlerts = parseBool(env.EMAIL_SECURITY_ALERTS, false);

  // Auto-require email verification only when a real email transport is configured
  // (avoids day-1 lockout if user hasn't configured Resend/CF Email/Webhook yet).
  const requireEmailVerification = parseBool(env.REQUIRE_EMAIL_VERIFICATION, hasRealEmailTransport);

  const turnstileSiteKey = env.TURNSTILE_SITE_KEY?.trim() || undefined;
  const turnstileSecret = env.TURNSTILE_SECRET?.trim() || undefined;
  const configuredTurnstileHostnames = parseTurnstileHostnames(env.TURNSTILE_HOSTNAMES, {
    isProduction,
  });
  const turnstileHostnames =
    configuredTurnstileHostnames.length > 0
      ? configuredTurnstileHostnames
      : isProduction
        ? [parsedBase.hostname]
        : [parsedBase.hostname, "localhost", "127.0.0.1"];

  const passwordHasher =
    env.PASSWORD_HASHER?.trim().toLowerCase() === "scrypt" ? "scrypt" : "pbkdf2";

  const accentRaw = env.BRAND_ACCENT_COLOR?.trim() ?? "#f6821f";
  const brandAccentColor = /^#[0-9a-fA-F]{6}$/.test(accentRaw) ? accentRaw : "#f6821f";

  const logoRaw = env.BRAND_LOGO_URL?.trim();
  let brandLogoUrl: string | undefined;
  if (logoRaw) {
    if (logoRaw.startsWith("/") && !logoRaw.startsWith("//")) {
      brandLogoUrl = logoRaw;
    } else {
      try {
        const parsedLogo = new URL(logoRaw);
        if (parsedLogo.protocol === "https:") {
          brandLogoUrl = parsedLogo.toString();
        }
      } catch {
        // Ignore invalid logo URL
      }
    }
  }

  return {
    secret,
    rotatedSecrets,
    baseUrl: parsedBase.origin,
    isProduction,
    isDevModeFlag: env.EDGE_AUTH_DEV_MODE?.trim().toLowerCase() === "true",
    autoMigrate: parseBool(env.AUTO_MIGRATE, false),
    trustedProxyIpHeader: parseTrustedProxyIpHeader(env.TRUSTED_PROXY_IP_HEADER),
    trustedProxyHops: parseBoundedInt(env.TRUSTED_PROXY_HOPS, 1, 1, 10),
    trustedOriginPatterns: [...parseTrustedOrigins(env.TRUSTED_ORIGINS), ...proxyOrigins],
    proxyOrigins,
    d1RateLimitMode: env.D1_RATE_LIMIT?.trim().toLowerCase() === "all" ? "all" : "sensitive",
    emailTemplates: parseEmailTemplates(env.EMAIL_TEMPLATES),
    cookieDomain,
    cookieDomainIgnoredPsl,
    adminEmails: parseCsvSet(env.ADMIN_EMAILS),
    adminImpersonation: parseBool(env.ADMIN_IMPERSONATION, false),
    allowSignup: parseBool(env.ALLOW_SIGNUP, true),
    waitlistEnabled: parseBool(env.WAITLIST_ENABLED, false),
    // Opt-in: each anonymous sign-in writes a user + session row to D1 (wallet-DoS surface)
    anonymousLogin: parseBool(env.ANONYMOUS_LOGIN, false),
    allowedEmailDomains: parseCsvSet(env.ALLOWED_EMAIL_DOMAINS),
    passwordLogin: parseBool(env.PASSWORD_LOGIN, true),
    passwordHasher,
    checkBreachedPasswords: parseBool(env.CHECK_BREACHED_PASSWORDS, false),
    requireEmailVerification,
    sessionCookieCacheSeconds: parseBoundedInt(env.SESSION_COOKIE_CACHE_SECONDS, 0, 0, 3600),
    auditLogRetentionDays: parseBoundedInt(env.AUDIT_LOG_RETENTION_DAYS, 90, 1, 3650),
    organizationsEnabled: parseBool(env.ORGANIZATIONS_ENABLED, false),
    deviceAuthEnabled: parseBool(env.DEVICE_AUTH_ENABLED, false),
    oauthProviderEnabled: parseBool(env.OAUTH_PROVIDER_ENABLED, false),
    oauthDynamicClientRegistration: parseBool(env.OAUTH_DYNAMIC_CLIENT_REGISTRATION, true),
    hostedUiEnabled: parseBool(env.HOSTED_UI_ENABLED, true),
    publicLlmsTxt: parseBool(env.PUBLIC_LLMS_TXT, true),
    brandName: env.BRAND_NAME?.trim() || "edge-auth",
    brandLogoUrl,
    brandAccentColor,
    passkeyRpId: env.PASSKEY_RP_ID?.trim() || parsedBase.hostname,
    passkeyRpName: env.PASSKEY_RP_NAME?.trim() || env.BRAND_NAME?.trim() || "edge-auth",
    turnstile: {
      enabled: Boolean(turnstileSiteKey && turnstileSecret),
      siteKey: turnstileSiteKey,
      secret: turnstileSecret,
      hostnames: turnstileHostnames,
    },
    socialProviders,
    customOAuthProviders,
    oauthProviders,
    emailFrom,
    emailReplyTo,
    emailSecurityAlerts,
    emailWebhookUrl,
    emailWebhookSecret,
    emailWebhookAllowPrivate,
    hasRealEmailTransport,
  };
}

/**
 * Validates a hosted post-auth `redirect` / `returnTo` URL against `baseUrl`, `TRUSTED_ORIGINS`,
 * and `PROXY_ORIGINS`. Blocks open redirects, protocol-relative URLs (`//evil.com`),
 * non-HTTP(S) schemes (`javascript:`, `data:`), and embedded credentials.
 */
export function isAllowedRedirectUrl(
  rawUrl: string | null | undefined,
  config: ResolvedEdgeAuthConfig,
): string | null {
  if (!rawUrl) return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  // Block protocol-relative (`//evil.com`) and backslash bypasses (`/\evil.com`)
  if (trimmed.startsWith("//") || trimmed.startsWith("/\\")) return null;

  let parsed: URL;
  try {
    parsed = trimmed.startsWith("/") ? new URL(trimmed, config.baseUrl) : new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.username || parsed.password) return null;
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
  if (config.isProduction && parsed.protocol !== "https:" && !isLoopbackHostname(parsed.hostname)) {
    return null;
  }

  const allowedPatterns = [config.baseUrl, ...config.trustedOriginPatterns];
  if (!isOriginAllowed(parsed.origin, allowedPatterns)) {
    return null;
  }
  return parsed.toString();
}
