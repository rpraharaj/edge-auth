import type {
  CloudflareSendEmailBinding,
  WebhookQueueBinding,
  WorkersRateLimitBinding,
} from "@edge-auth/cloudflare";

export interface EdgeAuthEnv {
  // Required Cloudflare Bindings
  DB: D1Database;
  ASSETS?: Fetcher;

  // Optional Cloudflare Bindings
  AUTH_RATE_LIMITER?: WorkersRateLimitBinding;
  EMAIL?: CloudflareSendEmailBinding;
  AUTH_EVENTS_QUEUE?: WebhookQueueBinding;

  // Required Secrets / Core Config
  BETTER_AUTH_SECRET?: string;
  BETTER_AUTH_SECRETS?: string;
  BETTER_AUTH_URL?: string;
  TRUSTED_ORIGINS?: string;
  PROXY_ORIGINS?: string;
  D1_RATE_LIMIT?: string;
  COOKIE_DOMAIN?: string;

  // Admin & Access Policies
  ADMIN_EMAILS?: string;
  ADMIN_IMPERSONATION?: string;
  ALLOW_SIGNUP?: string;
  WAITLIST_ENABLED?: string;
  ANONYMOUS_LOGIN?: string;
  ALLOWED_EMAIL_DOMAINS?: string;
  PASSWORD_LOGIN?: string;
  PASSWORD_HASHER?: string;
  CHECK_BREACHED_PASSWORDS?: string;
  REQUIRE_EMAIL_VERIFICATION?: string;
  SESSION_COOKIE_CACHE_SECONDS?: string;
  AUDIT_LOG_RETENTION_DAYS?: string;
  ORGANIZATIONS_ENABLED?: string;
  DEVICE_AUTH_ENABLED?: string;
  OAUTH_PROVIDER_ENABLED?: string;
  OAUTH_DYNAMIC_CLIENT_REGISTRATION?: string;

  // Self-Hosted workerd & Reverse-Proxy Controls
  AUTO_MIGRATE?: string;
  TRUSTED_PROXY_IP_HEADER?: string;
  TRUSTED_PROXY_HOPS?: string;

  // UI, Branding & Discovery Toggles
  HOSTED_UI_ENABLED?: string;
  PUBLIC_LLMS_TXT?: string;
  BRAND_NAME?: string;
  BRAND_LOGO_URL?: string;
  BRAND_ACCENT_COLOR?: string;
  PASSKEY_RP_ID?: string;
  PASSKEY_RP_NAME?: string;

  // Dev Mode (triple-gated: requires build flag + env var + loopback host)
  EDGE_AUTH_DEV_MODE?: string;

  // Social OAuth Providers (auto-enabled when both ID + secret exist)
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  APPLE_CLIENT_ID?: string;
  APPLE_CLIENT_SECRET?: string;
  MICROSOFT_CLIENT_ID?: string;
  MICROSOFT_CLIENT_SECRET?: string;
  MICROSOFT_TENANT_ID?: string;
  DISCORD_CLIENT_ID?: string;
  DISCORD_CLIENT_SECRET?: string;
  LINKEDIN_CLIENT_ID?: string;
  LINKEDIN_CLIENT_SECRET?: string;
  TWITTER_CLIENT_ID?: string;
  TWITTER_CLIENT_SECRET?: string;
  SLACK_CLIENT_ID?: string;
  SLACK_CLIENT_SECRET?: string;
  GITLAB_CLIENT_ID?: string;
  GITLAB_CLIENT_SECRET?: string;
  LINEAR_CLIENT_ID?: string;
  LINEAR_CLIENT_SECRET?: string;
  NOTION_CLIENT_ID?: string;
  NOTION_CLIENT_SECRET?: string;
  FIGMA_CLIENT_ID?: string;
  FIGMA_CLIENT_SECRET?: string;
  FACEBOOK_CLIENT_ID?: string;
  FACEBOOK_CLIENT_SECRET?: string;
  SPOTIFY_CLIENT_ID?: string;
  SPOTIFY_CLIENT_SECRET?: string;
  TWITCH_CLIENT_ID?: string;
  TWITCH_CLIENT_SECRET?: string;
  CLOUDFLARE_CLIENT_ID?: string;
  CLOUDFLARE_CLIENT_SECRET?: string;

  // Custom OIDC / OAuth 2.0 providers (JSON array for Okta, Auth0, Keycloak, Cognito, SSO)
  CUSTOM_OAUTH_PROVIDERS?: string;

  // Turnstile Bot Protection
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET?: string;
  TURNSTILE_HOSTNAMES?: string;

  // Email (Cloudflare Email Service binding `EMAIL`, Resend HTTP, or Signed Email Webhook)
  EMAIL_FROM?: string;
  EMAIL_REPLY_TO?: string;
  EMAIL_SECURITY_ALERTS?: string;
  EMAIL_TEMPLATES?: string;
  RESEND_API_KEY?: string;
  EMAIL_WEBHOOK_URL?: string;
  EMAIL_WEBHOOK_SECRET?: string;
  EMAIL_WEBHOOK_ALLOW_PRIVATE?: string;

  // Lifecycle Webhooks
  WEBHOOK_URL?: string;
  WEBHOOK_SECRET?: string;
}
