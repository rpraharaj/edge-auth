/**
 * Zero-dependency Web Crypto JWKS JWT verifier for Cloudflare Workers, Node 22+,
 * Deno, Bun, and edge runtimes.
 *
 * Supports EdDSA (Ed25519), ES256 (P-256), and RS256.
 * Enforces algorithm allowlist (rejects `alg: "none"`), exp, nbf, iss, aud, and optional typ.
 */

export interface JwksVerifierOptions {
  /** Full URL to `/.well-known/jwks.json` on your edge-auth deployment. */
  jwksUrl: string;
  /** Expected `iss` claim (e.g., `https://auth.myapp.com`). */
  issuer: string;
  /** Optional expected `aud` claim. */
  audience?: string | string[];
  /** Optional required JWT `typ` header (e.g., `"JWT"` or `"at+jwt"`). */
  requiredTyp?: string;
  /** Clock skew tolerance in seconds (default: 30). */
  clockToleranceSec?: number;
  /** Cache TTL for JWKS keys in milliseconds (default: 5 minutes). */
  cacheTtlMs?: number;
  /** Minimum cooldown between forced JWKS refreshes on unknown `kid` (default: 10s). */
  refreshCooldownMs?: number;
  fetchImpl?: typeof fetch;
}

export interface VerifiedJwtPayload {
  sub: string;
  iss?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
  iat?: number;
  [claim: string]: unknown;
}

interface JwkEntry extends JsonWebKey {
  kid?: string;
  alg?: string;
  use?: string;
}

interface JwtHeader {
  alg?: string;
  kid?: string;
  typ?: string;
}

const ALLOWED_ALGS = new Set(["EdDSA", "ES256", "RS256"]);
const encoder = new TextEncoder();

function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodeJsonSegment<T>(segment: string): T | null {
  try {
    const bytes = base64UrlToBytes(segment);
    return JSON.parse(new TextDecoder().decode(bytes)) as T;
  } catch {
    return null;
  }
}

async function importJwkForAlg(jwk: JwkEntry, alg: string): Promise<CryptoKey | null> {
  try {
    if (alg === "EdDSA") {
      return await crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["verify"]);
    }
    if (alg === "ES256") {
      return await crypto.subtle.importKey(
        "jwk",
        jwk,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
    }
    if (alg === "RS256") {
      return await crypto.subtle.importKey(
        "jwk",
        jwk,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"],
      );
    }
    return null;
  } catch {
    return null;
  }
}

async function verifySignature(
  key: CryptoKey,
  alg: string,
  signature: Uint8Array<ArrayBuffer>,
  signingInput: Uint8Array<ArrayBuffer>,
): Promise<boolean> {
  if (alg === "EdDSA") {
    return crypto.subtle.verify({ name: "Ed25519" }, key, signature, signingInput);
  }
  if (alg === "ES256") {
    return crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      signature,
      signingInput,
    );
  }
  if (alg === "RS256") {
    return crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, signature, signingInput);
  }
  return false;
}

export function createJwksVerifier(options: JwksVerifierOptions) {
  const clockToleranceSec = options.clockToleranceSec ?? 30;
  const cacheTtlMs = options.cacheTtlMs ?? 5 * 60 * 1000;
  const refreshCooldownMs = options.refreshCooldownMs ?? 10_000;
  const fetchImpl = options.fetchImpl ?? fetch;

  let cachedKeys: JwkEntry[] = [];
  let cacheExpiresAt = 0;
  let lastFetchAt = 0;

  async function loadJwks(forceRefresh: boolean): Promise<JwkEntry[]> {
    const now = Date.now();
    if (!forceRefresh && cachedKeys.length > 0 && now < cacheExpiresAt) {
      return cachedKeys;
    }
    if (forceRefresh && now - lastFetchAt < refreshCooldownMs) {
      return cachedKeys;
    }
    lastFetchAt = now;
    const response = await fetchImpl(options.jwksUrl, {
      headers: { Accept: "application/json" },
      redirect: "error",
      signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) {
      throw new Error(`JWKS fetch failed with status ${response.status}`);
    }
    const body = (await response.json()) as { keys?: JwkEntry[] };
    cachedKeys = Array.isArray(body.keys) ? body.keys : [];
    cacheExpiresAt = now + cacheTtlMs;
    return cachedKeys;
  }

  return {
    async verify(token: string): Promise<VerifiedJwtPayload | null> {
      if (!token || token.length > 16_384) return null;
      const segments = token.split(".");
      if (segments.length !== 3) return null;

      const [headerSeg, payloadSeg, sigSeg] = segments as [string, string, string];
      const header = decodeJsonSegment<JwtHeader>(headerSeg);
      const payload = decodeJsonSegment<VerifiedJwtPayload>(payloadSeg);
      if (!header || !payload) return null;

      if (!header.alg || !ALLOWED_ALGS.has(header.alg)) {
        return null;
      }

      if (options.requiredTyp && header.typ !== options.requiredTyp) {
        return null;
      }

      let keys = await loadJwks(false);
      let jwk = header.kid
        ? keys.find((k) => k.kid === header.kid)
        : keys.length === 1
          ? keys[0]
          : undefined;

      if (!jwk && header.kid) {
        keys = await loadJwks(true);
        jwk = keys.find((k) => k.kid === header.kid);
      }
      if (!jwk) return null;

      // Reject non-signing keys (e.g. encryption keys) and algorithm mismatches
      if (jwk.use && jwk.use !== "sig") {
        return null;
      }
      if (jwk.alg && jwk.alg !== header.alg) {
        return null;
      }

      const cryptoKey = await importJwkForAlg(jwk, header.alg);
      if (!cryptoKey) return null;

      let sigBytes: Uint8Array<ArrayBuffer>;
      try {
        sigBytes = base64UrlToBytes(sigSeg);
      } catch {
        return null;
      }

      const signingInputBytes = encoder.encode(`${headerSeg}.${payloadSeg}`);
      const signingInputBuf = new Uint8Array(new ArrayBuffer(signingInputBytes.byteLength));
      signingInputBuf.set(signingInputBytes);

      const validSig = await verifySignature(cryptoKey, header.alg, sigBytes, signingInputBuf);
      if (!validSig) return null;

      const nowSec = Math.floor(Date.now() / 1000);
      if (typeof payload.exp !== "number" || payload.exp + clockToleranceSec < nowSec) {
        return null;
      }
      if (typeof payload.nbf === "number" && payload.nbf - clockToleranceSec > nowSec) {
        return null;
      }
      if (payload.iss !== options.issuer) {
        return null;
      }
      if (options.audience !== undefined) {
        const expectedAuds = Array.isArray(options.audience)
          ? options.audience
          : [options.audience];
        const tokenAuds = Array.isArray(payload.aud)
          ? payload.aud
          : typeof payload.aud === "string"
            ? [payload.aud]
            : [];
        const matched = expectedAuds.some((a) => tokenAuds.includes(a));
        if (!matched) return null;
      }
      if (typeof payload.sub !== "string" || payload.sub.length === 0) {
        return null;
      }

      return payload;
    },
  };
}
