# `@edge-auth/client`

Zero-dependency consumer SDK for [`edge-auth`](https://github.com/rpraharaj/edge-auth):

- **Service Binding RPC Middleware (`edgeAuthMiddleware`, `authenticateRequest`)** — authenticates human sessions (auto-forwarding `Set-Cookie` refreshes) and scoped agent API keys (`actorType: "agent"`) over zero-hop Cloudflare Service Bindings
- **1st-Party Auth Proxy (`proxyAuth`, `forwardAuthRequest`)** — mounts `/api/auth/*` on any consumer Worker so auth cookies remain first-party even on `*.workers.dev`. Covers same-request flows (password, email OTP, session, sign-out, passkeys); redirect flows (OAuth callbacks, magic / verification / reset links) still complete on `BETTER_AUTH_URL`
- **Stateless Web Crypto JWKS Verifier (`@edge-auth/client/jwks`)** — verifies EdDSA (`Ed25519`), ES256, and RS256 JWTs locally with zero external dependencies
- **Webhook Verifier (`verifyWebhookSignature`)** — constant-time HMAC-SHA256 verification with 5-minute replay protection. Deliveries can be retried: dedupe on `X-Edge-Auth-Delivery-Id`

See the [root repository](https://github.com/rpraharaj/edge-auth) for full documentation.
