# Login Providers & Zero-Code Setup Guide

`edge-auth` supports **6 built-in authentication methods**, **16 zero-code social/enterprise OAuth providers**, and **unlimited custom OIDC / OAuth 2.0 providers** (Okta, Auth0, Keycloak, Authentik, AWS Cognito, corporate SSO) — all configurable via Wrangler secrets or the `pnpm setup:provider` CLI with **zero code changes**.

---

## Fastest Way to Set Up Any Provider

### Option A — Admin Dashboard (Visual, 1-Click Copy)
Open `/admin` → **Providers & Setup** to see every provider's live status, exact 1-click copyable **Callback URL**, direct link to each provider's Developer Console, and ready-to-run CLI commands.

### Option B — Interactive CLI (Humans)
```bash
pnpm setup:provider                      # Interactive wizard
pnpm setup:provider --provider github    # Configure a specific provider
pnpm setup:provider --provider email     # Configure Cloudflare Email Service / Resend
pnpm setup:provider --provider turnstile # Configure Cloudflare Turnstile
```

### Option C — Deterministic CLI (AI Coding Agents & CI)
```bash
# 1. Discover exact Callback URLs and secret names as JSON
pnpm setup:provider --list --json --base-url https://auth.yourdomain.com

# 2. Configure a built-in provider non-interactively
pnpm setup:provider --provider github --target local \
  --client-id "$GITHUB_ID" --client-secret "$GITHUB_SECRET"

# 3. Configure Custom OIDC (Okta / Auth0 / Keycloak / Cognito)
pnpm setup:provider --provider custom-oidc --target prod \
  --base-url https://auth.yourdomain.com \
  --id okta --name "Okta SSO" \
  --discovery-url "https://your-org.okta.com/.well-known/openid-configuration" \
  --client-id "$OKTA_ID" --client-secret "$OKTA_SECRET"
```

---

## 16 Zero-Code Built-in OAuth Providers

Every provider uses the exact Callback URL:
```text
https://<YOUR_BETTER_AUTH_URL>/api/auth/callback/<providerId>
```
*(In local dev: `http://localhost:8787/api/auth/callback/<providerId>`)*

| Provider | `providerId` | Required Wrangler Secrets | Developer Console |
| :--- | :--- | :--- | :--- |
| **Google** | `google` | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | [Google Cloud Credentials](https://console.cloud.google.com/apis/credentials) |
| **GitHub** | `github` | `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | [GitHub Developer Settings](https://github.com/settings/developers) |
| **Apple** | `apple` | `APPLE_CLIENT_ID`, `APPLE_CLIENT_SECRET` | [Apple Services IDs](https://developer.apple.com/account/resources/identifiers/list/serviceId) |
| **Microsoft** | `microsoft` | `MICROSOFT_CLIENT_ID`, `MICROSOFT_CLIENT_SECRET` *(opt: `MICROSOFT_TENANT_ID`)* | [Microsoft Entra App Registrations](https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade) |
| **Discord** | `discord` | `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET` | [Discord Developer Portal](https://discord.com/developers/applications) |
| **LinkedIn** | `linkedin` | `LINKEDIN_CLIENT_ID`, `LINKEDIN_CLIENT_SECRET` | [LinkedIn Developers](https://www.linkedin.com/developers/apps) |
| **X (Twitter)** | `twitter` | `TWITTER_CLIENT_ID`, `TWITTER_CLIENT_SECRET` | [X Developer Portal](https://developer.x.com/en/portal/dashboard) |
| **Slack** | `slack` | `SLACK_CLIENT_ID`, `SLACK_CLIENT_SECRET` | [Slack API Apps](https://api.slack.com/apps) |
| **GitLab** | `gitlab` | `GITLAB_CLIENT_ID`, `GITLAB_CLIENT_SECRET` | [GitLab Applications](https://gitlab.com/-/user_settings/applications) |
| **Linear** | `linear` | `LINEAR_CLIENT_ID`, `LINEAR_CLIENT_SECRET` | [Linear OAuth Apps](https://linear.app/settings/api/applications) |
| **Notion** | `notion` | `NOTION_CLIENT_ID`, `NOTION_CLIENT_SECRET` | [Notion Integrations](https://www.notion.so/profile/integrations) |
| **Figma** | `figma` | `FIGMA_CLIENT_ID`, `FIGMA_CLIENT_SECRET` | [Figma Developers](https://www.figma.com/developers/apps) |
| **Facebook** | `facebook` | `FACEBOOK_CLIENT_ID`, `FACEBOOK_CLIENT_SECRET` | [Meta for Developers](https://developers.facebook.com/apps/) |
| **Spotify** | `spotify` | `SPOTIFY_CLIENT_ID`, `SPOTIFY_CLIENT_SECRET` | [Spotify Dashboard](https://developer.spotify.com/dashboard) |
| **Twitch** | `twitch` | `TWITCH_CLIENT_ID`, `TWITCH_CLIENT_SECRET` | [Twitch Console](https://dev.twitch.tv/console/apps) |
| **Cloudflare** | `cloudflare` | `CLOUDFLARE_CLIENT_ID`, `CLOUDFLARE_CLIENT_SECRET` | [Cloudflare Dashboard](https://dash.cloudflare.com/) |

Once both secrets are set (via `wrangler secret put` or `.dev.vars`), the provider activates automatically on the backend **and** renders its branded button + SVG icon on `/auth/sign-in`.

---

## Unlimited Custom OIDC / OAuth 2.0 Providers (Enterprise SSO)

Connect **Okta, Auth0, Keycloak, Authentik, ZITADEL, AWS Cognito, or any internal OIDC/OAuth 2.0 server** with zero code changes via the `CUSTOM_OAUTH_PROVIDERS` JSON secret (powered by Better Auth's `genericOAuth` plugin with PKCE + strict ID-token verification):

1. Register this Callback URL in your Identity Provider:
   ```text
   https://<YOUR_BETTER_AUTH_URL>/api/auth/callback/<providerId>
   ```
2. Set `CUSTOM_OAUTH_PROVIDERS`:
   ```bash
   npx wrangler secret put CUSTOM_OAUTH_PROVIDERS
   ```
   Paste a JSON array (up to 12 custom providers):
   ```json
   [
     {
       "providerId": "okta",
       "name": "Okta SSO",
       "discoveryUrl": "https://your-org.okta.com/.well-known/openid-configuration",
       "clientId": "0oa...",
       "clientSecret": "...",
       "scopes": ["openid", "email", "profile"],
       "domains": ["acme.com"],
       "hideFromLoginButtons": false
     }
   ]
   ```

**Enterprise Email-Domain Auto-Discovery:**
- Add `"domains": ["acme.com"]` to any `CUSTOM_OAUTH_PROVIDERS` entry so entering `alice@acme.com` on `/auth/sign-in` automatically queries `POST /api/edge-auth/sso/discover` and offers a 1-click **"Continue with Okta SSO"** prompt.
- Set `"hideFromLoginButtons": true` to keep enterprise tenant names private on the public login page while still enabling domain-based SSO discovery.
- **Email trust is scoped to `domains`.** A custom IdP's `email_verified` claim is honored only for emails inside its `domains`. For any other email the user is created as unverified, so the IdP can neither link into an existing account with that email nor trigger `ADMIN_EMAILS` promotion. If you fully trust an IdP for every domain (e.g. your own Keycloak that verifies all addresses), set `"trustEmailVerified": true` on that entry.

**Common OIDC Discovery URLs:**
- **Okta:** `https://<org>.okta.com/.well-known/openid-configuration`
- **Auth0:** `https://<tenant>.us.auth0.com/.well-known/openid-configuration`
- **Keycloak:** `https://<host>/realms/<realm>/.well-known/openid-configuration`
- **AWS Cognito:** `https://cognito-idp.<region>.amazonaws.com/<userPoolId>/.well-known/openid-configuration`
- **Plain OAuth 2.0 (no discovery):** omit `discoveryUrl` and provide `authorizationUrl`, `tokenUrl`, and `userInfoUrl` instead.

> **Security note:** In production, all custom OIDC URLs are validated for HTTPS and checked against private/internal/metadata IP ranges (anti-SSRF). `pkce` defaults to `true` and `requireIdTokenVerification` is enabled for OIDC discovery providers.

---

## Extending with Custom Code (1 File)

If you want to add another Better Auth built-in provider (Better Auth bundles 35+ total, e.g., `atlassian`, `dropbox`, `reddit`, `salesforce`, `vercel`, `zoom`) or customize scopes/claim mapping, edit **one single file**:

- [`apps/auth-worker/src/providers.ts`](https://github.com/rpraharaj/edge-auth/blob/main/apps/auth-worker/src/providers.ts) — add one entry to `BUILTIN_OAUTH_PROVIDERS` (and optionally add its SVG icon in [`apps/auth-worker/ui/src/components/SocialIcons.tsx`](https://github.com/rpraharaj/edge-auth/blob/main/apps/auth-worker/ui/src/components/SocialIcons.tsx)).
