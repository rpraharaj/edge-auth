import { isSafeWebhookUrl } from "@edge-auth/cloudflare";
import type { EdgeAuthEnv } from "./env.js";

export type ProviderCategory = "popular" | "developer" | "social" | "enterprise";

export interface BuiltinProviderDefinition {
  id: string;
  name: string;
  envPrefix: string;
  category: ProviderCategory;
  consoleUrl: string;
  setupNote: string;
  optionalEnvVars?: string[];
}

export interface CustomOAuthProviderConfig {
  providerId: string;
  name: string;
  discoveryUrl?: string;
  authorizationUrl?: string;
  tokenUrl?: string;
  userInfoUrl?: string;
  clientId: string;
  clientSecret: string;
  scopes: string[];
  pkce: boolean;
  requireIdTokenVerification?: boolean;
  /** Optional email domains routed to this enterprise SSO provider (e.g. ["acme.com"]) */
  domains?: string[];
  /** When true, hides the button from the public login screen while still enabling email-domain SSO discovery */
  hideFromLoginButtons?: boolean;
  /**
   * Explicit opt-in to trust this IdP's `email_verified` claim for ANY email domain.
   * Default `false`: the claim is trusted only for emails inside `domains`.
   */
  trustEmailVerified?: boolean;
}

function emailDomainOf(email: unknown): string | null {
  if (typeof email !== "string") return null;
  const trimmed = email.trim().toLowerCase();
  const atIdx = trimmed.lastIndexOf("@");
  if (atIdx <= 0 || atIdx === trimmed.length - 1) return null;
  return trimmed.slice(atIdx + 1);
}

/**
 * Security invariant: a custom OIDC / OAuth IdP is an authority ONLY for the email domains
 * it declares (or every domain when the operator sets `trustEmailVerified: true`).
 * Outside that scope its `email_verified` claim is ignored, which blocks:
 * - implicit account linking into an existing user (Better Auth links only verified emails), and
 * - `ADMIN_EMAILS` promotion (requires `emailVerified === true`).
 */
export function isCustomProviderAuthoritativeForEmail(
  provider: Pick<CustomOAuthProviderConfig, "domains" | "trustEmailVerified">,
  email: unknown,
): boolean {
  if (provider.trustEmailVerified === true) return true;
  const domain = emailDomainOf(email);
  if (!domain) return false;
  return provider.domains?.includes(domain) ?? false;
}

/**
 * Better Auth `genericOAuth` `mapProfileToUser` hook enforcing
 * `isCustomProviderAuthoritativeForEmail`.
 */
export function createCustomProviderProfileMapper(
  provider: Pick<CustomOAuthProviderConfig, "domains" | "trustEmailVerified">,
): (profile: Record<string, unknown>) => { emailVerified?: boolean } {
  return (profile) =>
    isCustomProviderAuthoritativeForEmail(provider, profile.email) ? {} : { emailVerified: false };
}

/**
 * Single declarative registry of zero-code built-in Better Auth social providers.
 *
 * Adding any provider listed here requires ZERO code changes — just set
 * `<PREFIX>_CLIENT_ID` and `<PREFIX>_CLIENT_SECRET` via `wrangler secret put`
 * (or run `pnpm setup:provider`). Developers who want custom scopes or claim mapping can
 * extend this single file.
 */
export const BUILTIN_OAUTH_PROVIDERS: readonly BuiltinProviderDefinition[] = [
  {
    id: "google",
    name: "Google",
    envPrefix: "GOOGLE",
    category: "popular",
    consoleUrl: "https://console.cloud.google.com/apis/credentials",
    setupNote:
      "Create an OAuth 2.0 Web Application client and add the Callback URL as an Authorized redirect URI.",
  },
  {
    id: "github",
    name: "GitHub",
    envPrefix: "GITHUB",
    category: "popular",
    consoleUrl: "https://github.com/settings/developers",
    setupNote:
      "Register a new OAuth App (or GitHub App) and paste the Callback URL as the Authorization callback URL.",
  },
  {
    id: "apple",
    name: "Apple",
    envPrefix: "APPLE",
    category: "popular",
    consoleUrl: "https://developer.apple.com/account/resources/identifiers/list/serviceId",
    setupNote:
      "Use your Apple Services ID as APPLE_CLIENT_ID and your signed client secret JWT as APPLE_CLIENT_SECRET.",
  },
  {
    id: "microsoft",
    name: "Microsoft",
    envPrefix: "MICROSOFT",
    category: "enterprise",
    consoleUrl:
      "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade",
    setupNote:
      "Register an Entra ID Web app. Optional: set MICROSOFT_TENANT_ID (defaults to 'common').",
    optionalEnvVars: ["MICROSOFT_TENANT_ID"],
  },
  {
    id: "discord",
    name: "Discord",
    envPrefix: "DISCORD",
    category: "popular",
    consoleUrl: "https://discord.com/developers/applications",
    setupNote:
      "Open OAuth2 -> General in your Discord application and add the Callback URL under Redirects.",
  },
  {
    id: "linkedin",
    name: "LinkedIn",
    envPrefix: "LINKEDIN",
    category: "popular",
    consoleUrl: "https://www.linkedin.com/developers/apps",
    setupNote:
      "Enable 'Sign In with LinkedIn using OpenID Connect' under Products and add the Callback URL.",
  },
  {
    id: "twitter",
    name: "X (Twitter)",
    envPrefix: "TWITTER",
    category: "social",
    consoleUrl: "https://developer.x.com/en/portal/dashboard",
    setupNote:
      "Enable OAuth 2.0 User Authentication Settings (Web App) and register the Callback URL.",
  },
  {
    id: "slack",
    name: "Slack",
    envPrefix: "SLACK",
    category: "enterprise",
    consoleUrl: "https://api.slack.com/apps",
    setupNote: "Add the Callback URL under OAuth & Permissions -> Redirect URLs.",
  },
  {
    id: "gitlab",
    name: "GitLab",
    envPrefix: "GITLAB",
    category: "developer",
    consoleUrl: "https://gitlab.com/-/user_settings/applications",
    setupNote:
      "Create an application with read_user scope and paste the Callback URL as Redirect URI.",
  },
  {
    id: "linear",
    name: "Linear",
    envPrefix: "LINEAR",
    category: "developer",
    consoleUrl: "https://linear.app/settings/api/applications",
    setupNote: "Create a Linear OAuth2 application and add the Callback URL.",
  },
  {
    id: "notion",
    name: "Notion",
    envPrefix: "NOTION",
    category: "developer",
    consoleUrl: "https://www.notion.so/profile/integrations",
    setupNote:
      "Create a Public integration in Notion and register the Callback URL as Redirect URI.",
  },
  {
    id: "figma",
    name: "Figma",
    envPrefix: "FIGMA",
    category: "developer",
    consoleUrl: "https://www.figma.com/developers/apps",
    setupNote: "Create a Figma OAuth app and register the Callback URL.",
  },
  {
    id: "facebook",
    name: "Facebook",
    envPrefix: "FACEBOOK",
    category: "social",
    consoleUrl: "https://developers.facebook.com/apps/",
    setupNote:
      "Add Facebook Login product and paste the Callback URL under Valid OAuth Redirect URIs.",
  },
  {
    id: "spotify",
    name: "Spotify",
    envPrefix: "SPOTIFY",
    category: "social",
    consoleUrl: "https://developer.spotify.com/dashboard",
    setupNote:
      "Create an app in Spotify Developer Dashboard and add the Callback URL under Redirect URIs.",
  },
  {
    id: "twitch",
    name: "Twitch",
    envPrefix: "TWITCH",
    category: "social",
    consoleUrl: "https://dev.twitch.tv/console/apps",
    setupNote: "Register a Twitch application and set the Callback URL as OAuth Redirect URL.",
  },
  {
    id: "cloudflare",
    name: "Cloudflare",
    envPrefix: "CLOUDFLARE",
    category: "developer",
    consoleUrl: "https://dash.cloudflare.com/",
    setupNote: "Configure your Cloudflare OAuth client ID and secret with the Callback URL.",
  },
] as const;

const BUILTIN_IDS = new Set(BUILTIN_OAUTH_PROVIDERS.map((p) => p.id));
const CUSTOM_PROVIDER_ID_RE = /^[a-z0-9][a-z0-9_-]{1,31}$/;

/**
 * Resolves all enabled built-in Better Auth social providers from env vars.
 */
export function resolveBuiltinSocialProviders(
  env: EdgeAuthEnv,
): Record<string, { clientId: string; clientSecret: string; tenantId?: string }> {
  const envMap = env as unknown as Record<string, string | undefined>;
  const resolved: Record<string, { clientId: string; clientSecret: string; tenantId?: string }> =
    {};

  for (const def of BUILTIN_OAUTH_PROVIDERS) {
    const clientId = envMap[`${def.envPrefix}_CLIENT_ID`]?.trim();
    const clientSecret = envMap[`${def.envPrefix}_CLIENT_SECRET`]?.trim();
    if (!clientId || !clientSecret) continue;

    if (def.id === "microsoft") {
      const tenantId = env.MICROSOFT_TENANT_ID?.trim();
      resolved[def.id] = {
        clientId,
        clientSecret,
        ...(tenantId ? { tenantId } : {}),
      };
    } else {
      resolved[def.id] = { clientId, clientSecret };
    }
  }

  return resolved;
}

/**
 * Parses `CUSTOM_OAUTH_PROVIDERS` JSON secret for arbitrary OIDC / OAuth 2.0 providers
 * (Okta, Auth0, Keycloak, Authentik, AWS Cognito, corporate SSO) via Better Auth `genericOAuth`.
 *
 * Security invariants:
 * - Strictly validates providerId format & rejects collisions with built-in provider IDs
 * - Enforces HTTPS & anti-SSRF checks on discoveryUrl/authorizationUrl/tokenUrl/userInfoUrl
 * - Enables PKCE by default and requires ID-token verification when discoveryUrl is used
 */
export function parseCustomOAuthProviders(
  rawJson: string | undefined,
  options: { isProduction: boolean },
): CustomOAuthProviderConfig[] {
  if (!rawJson?.trim()) return [];

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];

  const seen = new Set<string>();
  const out: CustomOAuthProviderConfig[] = [];

  for (const entry of parsed.slice(0, 12)) {
    if (!entry || typeof entry !== "object") continue;
    const item = entry as Record<string, unknown>;

    const providerId =
      typeof item.providerId === "string" ? item.providerId.trim().toLowerCase() : "";
    const clientId = typeof item.clientId === "string" ? item.clientId.trim() : "";
    const clientSecret = typeof item.clientSecret === "string" ? item.clientSecret.trim() : "";
    if (
      !providerId ||
      !CUSTOM_PROVIDER_ID_RE.test(providerId) ||
      BUILTIN_IDS.has(providerId) ||
      seen.has(providerId) ||
      !clientId ||
      !clientSecret
    ) {
      continue;
    }

    const discoveryUrl =
      typeof item.discoveryUrl === "string" ? item.discoveryUrl.trim() : undefined;
    const authorizationUrl =
      typeof item.authorizationUrl === "string" ? item.authorizationUrl.trim() : undefined;
    const tokenUrl = typeof item.tokenUrl === "string" ? item.tokenUrl.trim() : undefined;
    const userInfoUrl = typeof item.userInfoUrl === "string" ? item.userInfoUrl.trim() : undefined;

    const urlsToCheck = [discoveryUrl, authorizationUrl, tokenUrl, userInfoUrl].filter(
      (u): u is string => Boolean(u),
    );
    if (urlsToCheck.length === 0) continue;
    if (!discoveryUrl && (!authorizationUrl || !tokenUrl)) continue;
    if (urlsToCheck.some((u) => !isSafeWebhookUrl(u, { isProduction: options.isProduction }))) {
      continue;
    }

    const rawName =
      typeof item.name === "string"
        ? item.name
            .replace(/[\r\n]+/g, " ")
            .trim()
            .slice(0, 48)
        : "";
    const scopes = Array.isArray(item.scopes)
      ? item.scopes
          .filter((s): s is string => typeof s === "string" && s.trim().length > 0)
          .map((s) => s.trim())
          .slice(0, 20)
      : ["openid", "email", "profile"];

    const rawDomains = Array.isArray(item.domains)
      ? item.domains
          .filter((d): d is string => typeof d === "string")
          .map((d) => d.trim().toLowerCase().replace(/^@+/, ""))
          .filter((d) =>
            /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
              d,
            ),
          )
          .slice(0, 25)
      : [];
    const hideFromLoginButtons = item.hideFromLoginButtons === true;
    const trustEmailVerified = item.trustEmailVerified === true;

    seen.add(providerId);
    out.push({
      providerId,
      name: rawName || providerId.charAt(0).toUpperCase() + providerId.slice(1),
      ...(discoveryUrl ? { discoveryUrl } : {}),
      ...(authorizationUrl ? { authorizationUrl } : {}),
      ...(tokenUrl ? { tokenUrl } : {}),
      ...(userInfoUrl ? { userInfoUrl } : {}),
      clientId,
      clientSecret,
      scopes,
      pkce: item.pkce !== false,
      ...(discoveryUrl ? { requireIdTokenVerification: true } : {}),
      ...(rawDomains.length > 0 ? { domains: rawDomains } : {}),
      ...(hideFromLoginButtons ? { hideFromLoginButtons: true } : {}),
      ...(trustEmailVerified ? { trustEmailVerified: true } : {}),
    });
  }

  return out;
}

/**
 * Matches a user email's domain against configured enterprise SSO providers
 * (`CUSTOM_OAUTH_PROVIDERS` entries that declare `domains`).
 */
export function discoverSsoProviderByEmail(
  email: string,
  customProviders: readonly CustomOAuthProviderConfig[],
): { id: string; name: string } | null {
  const trimmed = email.trim().toLowerCase();
  const atIdx = trimmed.lastIndexOf("@");
  if (atIdx <= 0 || atIdx === trimmed.length - 1) return null;
  const domain = trimmed.slice(atIdx + 1);
  if (!domain?.includes(".")) return null;

  for (const provider of customProviders) {
    if (provider.domains?.includes(domain)) {
      return { id: provider.providerId, name: provider.name };
    }
  }
  return null;
}
