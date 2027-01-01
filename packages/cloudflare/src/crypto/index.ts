const encoder = new TextEncoder();

export const PBKDF2_PREFIX = "pbkdf2-sha256";
export const DEFAULT_PBKDF2_ITERATIONS = 100_000; // Cloudflare Workers Web Crypto maximum
const MIN_PBKDF2_ITERATIONS = 10_000;
const MAX_PBKDF2_ITERATIONS = 100_000;
const SALT_BYTES = 16;
const DERIVED_KEY_BITS = 256;

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> | null {
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const buffer = new ArrayBuffer(hex.length / 2);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/** Generate cryptographically secure random hex string using Web Crypto CSPRNG. */
export function randomHex(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

/**
 * Constant-time equality comparison for equal-length byte buffers.
 * Uses Cloudflare Workers' `crypto.subtle.timingSafeEqual` when available,
 * falling back to constant-time bitwise XOR for portable Web Crypto runtimes.
 */
export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  const subtle = crypto.subtle as SubtleCrypto & {
    timingSafeEqual?: (
      a: ArrayBufferView | ArrayBuffer,
      b: ArrayBufferView | ArrayBuffer,
    ) => boolean;
  };
  if (typeof subtle.timingSafeEqual === "function") {
    return subtle.timingSafeEqual(a, b);
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

/**
 * Constant-time string comparison following Cloudflare Workers security guidelines:
 * hashes both inputs with SHA-256 first so length differences cannot leak via timing.
 */
export async function timingSafeEqualStrings(a: string, b: string): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);
  return timingSafeEqualBytes(new Uint8Array(hashA), new Uint8Array(hashB));
}

export async function signHmacSha256(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(payload));
  return bytesToHex(new Uint8Array(sig));
}

export async function verifyHmacSha256(
  secret: string,
  payload: string,
  signatureHex: string,
): Promise<boolean> {
  const expected = await signHmacSha256(secret, payload);
  return timingSafeEqualStrings(signatureHex.toLowerCase(), expected.toLowerCase());
}

export interface PasswordHasherOptions {
  /** Iterations for PBKDF2-SHA256 (default & Workers Web Crypto max: 100,000). */
  iterations?: number;
  /** Optional fallback verifier for legacy hashes (e.g. Better Auth scrypt). */
  legacyVerify?: (input: { hash: string; password: string }) => Promise<boolean>;
}

export interface PasswordHasher {
  hash: (password: string) => Promise<string>;
  verify: (input: { hash: string; password: string }) => Promise<boolean>;
}

async function derivePbkdf2(
  password: string,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const derived = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256",
    },
    keyMaterial,
    DERIVED_KEY_BITS,
  );
  return new Uint8Array(derived);
}

/**
 * Hardware-accelerated Web Crypto PBKDF2-SHA256 password hasher.
 * Executes in <2ms CPU on Cloudflare Workers, keeping auth safely inside
 * the 10ms Free Tier CPU budget.
 *
 * Self-describing storage format: `pbkdf2-sha256:<iterations>:<saltHex>:<hashHex>`
 */
const MAX_PASSWORD_LENGTH = 1024;

export function createPbkdf2PasswordHasher(options: PasswordHasherOptions = {}): PasswordHasher {
  const iterations = options.iterations ?? DEFAULT_PBKDF2_ITERATIONS;
  if (
    !Number.isInteger(iterations) ||
    iterations < MIN_PBKDF2_ITERATIONS ||
    iterations > MAX_PBKDF2_ITERATIONS
  ) {
    throw new RangeError(
      `PBKDF2 iterations must be an integer between ${MIN_PBKDF2_ITERATIONS} and ${MAX_PBKDF2_ITERATIONS}`,
    );
  }

  return {
    async hash(password: string): Promise<string> {
      if (password.length === 0 || password.length > MAX_PASSWORD_LENGTH) {
        throw new RangeError(
          `Password length must be between 1 and ${MAX_PASSWORD_LENGTH} characters.`,
        );
      }
      const saltBuffer = new ArrayBuffer(SALT_BYTES);
      const salt = new Uint8Array(saltBuffer);
      crypto.getRandomValues(salt);
      const derived = await derivePbkdf2(password, salt, iterations);
      return `${PBKDF2_PREFIX}:${iterations}:${bytesToHex(salt)}:${bytesToHex(derived)}`;
    },

    async verify({ hash, password }: { hash: string; password: string }): Promise<boolean> {
      if (password.length === 0 || password.length > MAX_PASSWORD_LENGTH) {
        return false;
      }
      if (!hash.startsWith(`${PBKDF2_PREFIX}:`)) {
        if (options.legacyVerify) {
          return options.legacyVerify({ hash, password });
        }
        return false;
      }

      const parts = hash.split(":");
      if (parts.length !== 4) {
        return false;
      }
      const [, iterStr, saltHex, expectedHex] = parts;
      const parsedIterations = Number(iterStr);
      if (
        !Number.isInteger(parsedIterations) ||
        parsedIterations < MIN_PBKDF2_ITERATIONS ||
        parsedIterations > MAX_PBKDF2_ITERATIONS
      ) {
        return false;
      }

      const salt = hexToBytes(saltHex ?? "");
      const expected = hexToBytes(expectedHex ?? "");
      if (
        !salt ||
        !expected ||
        salt.byteLength < 8 ||
        expected.byteLength !== DERIVED_KEY_BITS / 8
      ) {
        return false;
      }

      const derived = await derivePbkdf2(password, salt, parsedIterations);
      return timingSafeEqualBytes(derived, expected);
    },
  };
}
