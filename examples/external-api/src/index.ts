import { createJwksVerifier, verifyWebhookSignature } from "@edge-auth/client";

/**
 * Example: Verify edge-auth EdDSA (Ed25519) JWTs and lifecycle webhooks
 * inside any non-Cloudflare backend (Node 22+, Bun, Deno, AWS, Fly.io, Cloud Run).
 */
export function createExternalAuthGuard(authOrigin: string) {
  const verifier = createJwksVerifier({
    jwksUrl: `${authOrigin.replace(/\/+$/, "")}/.well-known/jwks.json`,
    issuer: authOrigin.replace(/\/+$/, ""),
  });

  return {
    async verifyBearerToken(authHeader: string | null) {
      if (!authHeader?.toLowerCase().startsWith("bearer ")) {
        return null;
      }
      return verifier.verify(authHeader.slice(7).trim());
    },

    async verifyLifecycleWebhook(request: Request, webhookSecret: string) {
      const body = await request.text();
      const ok = await verifyWebhookSignature({
        secret: webhookSecret,
        body,
        signatureHeader: request.headers.get("x-edge-auth-signature"),
        timestampHeader: request.headers.get("x-edge-auth-timestamp"),
      });
      if (!ok) {
        return null;
      }
      return JSON.parse(body) as { id: string; type: string; timestamp: string; data: unknown };
    },
  };
}
