import type { ResolvedEdgeAuthConfig } from "../config.js";

/**
 * Generates a concise, public `/llms.txt` discovery document for coding agents.
 * Security invariant: exposes ONLY intentionally public discovery metadata
 * (never leaks secrets, missing config, internal bindings, or admin endpoints).
 */
export function renderLlmsTxt(config: ResolvedEdgeAuthConfig): string {
  const providers =
    config.oauthProviders.length > 0
      ? config.oauthProviders.map((p) => `${p.id} (${p.name})`).join(", ")
      : "none configured";

  return `# ${config.brandName} — edge-auth Discovery Document

> Drop-in Better Auth 1.7+ authentication service on Cloudflare Workers + D1.

## Public Endpoints
- Auth API Base: ${config.baseUrl}/api/auth/*
- OAuth Callback URL Pattern: ${config.baseUrl}/api/auth/callback/<providerId>
- Enterprise SSO Domain Discovery: POST ${config.baseUrl}/api/edge-auth/sso/discover {"email":"user@company.com"}
- JWKS (EdDSA / Ed25519): ${config.baseUrl}/.well-known/jwks.json
- Public UI Config: ${config.baseUrl}/api/edge-auth/config
- Health Check: ${config.baseUrl}/api/edge-auth/health
${config.hostedUiEnabled ? `- Hosted Sign-In UI: ${config.baseUrl}/auth/sign-in (supports ?redirect=<trusted-origin-url>)\n- Hosted Sign-Up UI: ${config.baseUrl}/auth/sign-up` : "- Hosted UI: disabled (headless API-only mode)"}${config.deviceAuthEnabled ? `\n- Device Authorization (RFC 8628 CLI/Agent Flow): POST ${config.baseUrl}/api/auth/device/code · Verify UI: ${config.baseUrl}/auth/device` : ""}${config.oauthProviderEnabled ? `\n- OAuth 2.1 / MCP Server Metadata: ${config.baseUrl}/.well-known/oauth-authorization-server\n- OAuth Protected Resource Metadata: ${config.baseUrl}/.well-known/oauth-protected-resource\n- OAuth Token Endpoint (PKCE S256): ${config.baseUrl}/api/oauth/token` : ""}${config.waitlistEnabled ? `\n- Public Waitlist: POST ${config.baseUrl}/api/edge-auth/waitlist` : ""}

## Enabled Authentication Capabilities
- Email + Password: ${config.passwordLogin ? "enabled" : "disabled (passwordless)"}
- Breached Password Check (HIBP k-anonymity): ${config.checkBreachedPasswords ? "enabled" : "disabled (set CHECK_BREACHED_PASSWORDS=true)"}
- Sign-Ups Open: ${config.allowSignup ? "yes" : config.waitlistEnabled ? "invite-only (waitlist enabled)" : "restricted"}
- Multi-Tenant Organizations (Teams & RBAC): ${config.organizationsEnabled ? "enabled (RPC verifyOrgMembership + middleware requireOrg / requiredOrgRole)" : "disabled (set ORGANIZATIONS_ENABLED=true)"}
- Active OAuth / SSO Providers: ${providers}
- Zero-Code Built-in Providers (set <PREFIX>_CLIENT_ID + <PREFIX>_CLIENT_SECRET): google, github, apple, microsoft, discord, linkedin, twitter, slack, gitlab, linear, notion, figma, facebook, spotify, twitch, cloudflare
- Custom OIDC / OAuth 2.0 SSO: set CUSTOM_OAUTH_PROVIDERS JSON array (supports optional "domains":["acme.com"] and "hideFromLoginButtons":true)
- Magic Link & Email OTP: ${config.hasRealEmailTransport ? "enabled" : "enabled in dev / requires email transport in prod"}
- Passkeys (WebAuthn): enabled (rpID: ${config.passkeyRpId ?? "auto"})
- Two-Step Sign-In (TOTP + backup codes): enabled (POST /api/auth/two-factor/enable, then /two-factor/verify-totp)
- Device Authorization Flow (CLI / Headless Agents): ${config.deviceAuthEnabled ? "enabled" : "disabled (set DEVICE_AUTH_ENABLED=true)"}
- OAuth 2.1 / MCP Authorization Server: ${config.oauthProviderEnabled ? `enabled (DCR: ${config.oauthDynamicClientRegistration ? "on" : "off"})` : "disabled (set OAUTH_PROVIDER_ENABLED=true)"}
- First-Party Proxy Origins (PROXY_ORIGINS): ${config.proxyOrigins.length > 0 ? config.proxyOrigins.join(", ") : "none"}
- Scoped API Keys (Agents / M2M): enabled (prefix: ea_, header: x-api-key or Authorization: Bearer ea_..., optional organizationId & allowedIps)
- Turnstile Protection on Human Forms: ${config.turnstile.enabled ? "enabled" : "disabled"}

## Integrate in a Cloudflare Worker (Zero-Hop Service Binding RPC + 1st-Party Proxy)

1. Install the consumer SDK:
\`\`\`bash
pnpm add @edge-auth/client
\`\`\`

2. Bind the Auth Worker in your consumer Worker's \`wrangler.jsonc\`:
\`\`\`jsonc
{
  "services": [
    { "binding": "AUTH", "service": "edge-auth", "entrypoint": "EdgeAuthService" },
    { "binding": "AUTH_HTTP", "service": "edge-auth" }
  ]
}
\`\`\`

3. Protect routes and optionally proxy \`/api/auth/*\` for 1st-party cookies (works even on \`*.workers.dev\`):
\`\`\`ts
import { Hono } from "hono";
import { edgeAuthMiddleware, proxyAuth } from "@edge-auth/client";

const app = new Hono<{ Bindings: { AUTH: any; AUTH_HTTP: any } }>();

app.all("/api/auth/*", proxyAuth());
app.use("/api/*", edgeAuthMiddleware());
app.get("/api/me", (c) => c.json({ identity: c.get("auth") }));
// Multi-tenant org RBAC: edgeAuthMiddleware({ requiredOrgRole: ["owner", "admin"] })
// Framework adapters: @edge-auth/client/adapters (Astro, SvelteKit, React Router, TanStack, Next.js, Durable Objects)
\`\`\`

## Verify Tokens in External Backends (Python / Go / Node — Local JWKS)
\`\`\`ts
import { createJwksVerifier } from "@edge-auth/client/jwks";

const verifier = createJwksVerifier({
  jwksUrl: "${config.baseUrl}/.well-known/jwks.json",
  issuer: "${config.baseUrl}",
});
const payload = await verifier.verify(bearerToken);
\`\`\`
`;
}
