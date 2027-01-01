import { betterAuth } from "better-auth";
import { admin, anonymous, bearer, emailOTP, jwt, magicLink, twoFactor } from "better-auth/plugins";
import { apiKey } from "@better-auth/api-key";
import { passkey } from "@better-auth/passkey";

/**
 * Static Node-safe Better Auth config (zero `cloudflare:workers` imports)
 * used exclusively for schema verification and CLI tooling.
 */
export const auth = betterAuth({
  secret: "cli-placeholder-secret-32-characters-long",
  rateLimit: {
    enabled: true,
    storage: "database",
  },
  verification: {
    storeInDatabase: true,
  },
  plugins: [
    admin(),
    anonymous(),
    bearer(),
    twoFactor(),
    magicLink({ sendMagicLink: async () => {} }),
    emailOTP({ sendVerificationOTP: async () => {} }),
    jwt({ jwks: { keyPairConfig: { alg: "EdDSA", crv: "Ed25519" } } }),
    apiKey({ defaultPrefix: "ea_", enableMetadata: true }),
    passkey(),
  ],
});
