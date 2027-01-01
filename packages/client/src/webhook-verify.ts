const encoder = new TextEncoder();

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

async function timingSafeEqualStrings(a: string, b: string): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);
  const viewA = new Uint8Array(hashA);
  const viewB = new Uint8Array(hashB);
  const subtle = crypto.subtle as SubtleCrypto & {
    timingSafeEqual?: (
      a: ArrayBufferView | ArrayBuffer,
      b: ArrayBufferView | ArrayBuffer,
    ) => boolean;
  };
  if (typeof subtle.timingSafeEqual === "function") {
    return subtle.timingSafeEqual(viewA, viewB);
  }
  let diff = 0;
  for (let i = 0; i < viewA.byteLength; i++) {
    diff |= viewA[i]! ^ viewB[i]!;
  }
  return diff === 0;
}

export interface VerifyWebhookOptions {
  secret: string;
  body: string;
  signatureHeader: string | null;
  timestampHeader: string | null;
  /** Maximum allowed clock skew / replay window in seconds (default: 300 = 5 minutes). */
  toleranceSeconds?: number;
  nowSeconds?: number;
}

/**
 * Verifies an HMAC-SHA256 `edge-auth` lifecycle webhook signature with replay protection
 * and constant-time comparison.
 */
export async function verifyWebhookSignature(options: VerifyWebhookOptions): Promise<boolean> {
  const {
    secret,
    body,
    signatureHeader,
    timestampHeader,
    toleranceSeconds = 300,
    nowSeconds = Math.floor(Date.now() / 1000),
  } = options;

  if (!secret || !signatureHeader || !timestampHeader) {
    return false;
  }

  const ts = Number(timestampHeader);
  if (!Number.isInteger(ts) || Math.abs(nowSeconds - ts) > toleranceSeconds) {
    return false;
  }

  if (!signatureHeader.startsWith("v1=")) {
    return false;
  }
  const providedHex = signatureHeader.slice(3).toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(providedHex)) {
    return false;
  }

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, encoder.encode(`${ts}.${body}`));
  const expectedHex = bytesToHex(new Uint8Array(sigBuf));

  return timingSafeEqualStrings(providedHex, expectedHex);
}
