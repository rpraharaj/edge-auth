import {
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
  cookieDomain?: string;
  cookieDomainIgnoredPsl: boolean;
  adminEmails: Set<string>;
  allowSignup: boolean;
  anonymousLogin: boolean;
  allowedEmailDomains: Set<string>;
  passwordLogin: boolean;
  passwordHasher: "pbkdf2" | "scrypt";
  requireEmailVerification: boolean;
  sessionCookieCacheSeconds: number;
  auditLogRetentionDays: number;
  organizationsEnabled: boolean;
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

  const rawCookieDomain = env.COOKIE_DOMAIN?.trim();
  const cookieDomainIgnoredPsl = Boolean(
    rawCookieDomain && isPublicSuffixCookieDomain(rawCookieDomain),
  );
  const cookieDomain =
    rawCookieDomain && !cookieDomainIgnoredPsl ? rawCookieDomain : undefined;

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
  const requireEmailVerification = parseBool(
    env.REQUIRE_EMAIL_VERIFICATION,
    hasRealEmailTransport,
  );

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
    trustedOriginPatterns: parseTrustedOrigins(env.TRUSTED_ORIGINS),
    cookieDomain,
    cookieDomainIgnoredPsl,
    adminEmails: parseCsvSet(env.ADMIN_EMAILS),
    allowSignup: parseBool(env.ALLOW_SIGNUP, true),
    // Opt-in: each anonymous sign-in writes a user + session row to D1 (wallet-DoS surface)
    anonymousLogin: parseBool(env.ANONYMOUS_LOGIN, false),
    allowedEmailDomains: parseCsvSet(env.ALLOWED_EMAIL_DOMAINS),
    passwordLogin: parseBool(env.PASSWORD_LOGIN, true),
    passwordHasher,
    requireEmailVerification,
    sessionCookieCacheSeconds: parseBoundedInt(env.SESSION_COOKIE_CACHE_SECONDS, 0, 0, 3600),
    auditLogRetentionDays: parseBoundedInt(env.AUDIT_LOG_RETENTION_DAYS, 90, 1, 3650),
    organizationsEnabled: parseBool(env.ORGANIZATIONS_ENABLED, false),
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
