import type { ResolvedEdgeAuthConfig } from "../config.js";

/**
 * Generates a concise, public `/llms.txt` discovery document for coding agents.
 * Security invariant: exposes ONLY intentionally public discovery metadata
 * (never leaks secrets, missing config, internal bindings, or admin endpoints).
 */
export function renderLlmsTxt(config: ResolvedEdgeAuthConfig): string {
  const providers =
    config.socialProviders && Object.keys(config.socialProviders).length > 0
      ? Object.keys(config.socialProviders).join(", ")
      : "none configured";

  return `# ${config.brandName} — edge-auth Discovery Document

> Drop-in Better Auth 1.7+ authentication service on Cloudflare Workers + D1.

## Public Endpoints
- Auth API Base: ${config.baseUrl}/api/auth/*
- JWKS (EdDSA / Ed25519): ${config.baseUrl}/.well-known/jwks.json
- Public UI Config: ${config.baseUrl}/api/edge-auth/config
- Health Check: ${config.baseUrl}/api/edge-auth/health
${config.hostedUiEnabled ? `- Hosted Sign-In UI: ${config.baseUrl}/auth/sign-in\n- Hosted Sign-Up UI: ${config.baseUrl}/auth/sign-up` : "- Hosted UI: disabled (headless API-only mode)"}

## Enabled Authentication Capabilities
- Email + Password: ${config.passwordLogin ? "enabled" : "disabled (passwordless)"}
- Sign-Ups Open: ${config.allowSignup ? "yes" : "restricted"}
- Social OAuth Providers: ${providers}
- Magic Link & Email OTP: enabled
- Passkeys (WebAuthn): enabled (rpID: ${config.passkeyRpId ?? "auto"})
- Scoped API Keys (Agents / M2M): enabled (prefix: ea_, header: x-api-key or Authorization: Bearer ea_...)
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
