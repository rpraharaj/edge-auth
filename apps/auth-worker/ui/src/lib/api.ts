export interface PublicOAuthProvider {
  id: string;
  name: string;
  kind: "builtin" | "custom";
}

export interface PublicAuthConfig {
  brandName: string;
  brandLogoUrl: string | null;
  brandAccentColor: string;
  hostedUiEnabled: boolean;
  passwordLogin: boolean;
  allowSignup: boolean;
  waitlistEnabled?: boolean;
  anonymousLogin?: boolean;
  organizationsEnabled?: boolean;
  deviceAuthEnabled?: boolean;
  oauthProviderEnabled?: boolean;
  adminImpersonation?: boolean;
  checkBreachedPasswords?: boolean;
  ssoDiscoveryEnabled?: boolean;
  socialProviders: string[];
  oauthProviders?: PublicOAuthProvider[];
  passkeys: boolean;
  passkeyRpId?: string | null;
  magicLink: boolean;
  emailOtp: boolean;
  turnstileSiteKey: string | null;
  devInboxEnabled: boolean;
}

export interface SessionData {
  user: {
    id: string;
    name: string;
    email: string;
    emailVerified: boolean;
    role?: string;
    banned?: boolean;
    twoFactorEnabled?: boolean;
  };
  session: {
    id: string;
    expiresAt: string;
    activeOrganizationId?: string | null;
    impersonatedBy?: string | null;
  };
}

export async function fetchPublicConfig(): Promise<PublicAuthConfig> {
  const res = await fetch("/api/edge-auth/config", { credentials: "include" });
  if (!res.ok) throw new Error("Failed to load auth configuration.");
  return (await res.json()) as PublicAuthConfig;
}

export async function checkRedirectUrl(rawUrl: string): Promise<string | null> {
  const res = await fetch("/api/edge-auth/redirect/check", {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: rawUrl }),
  }).catch(() => null);
  if (!res?.ok) return null;
  const data = (await res.json().catch(() => ({}))) as { allowed?: boolean; url?: string | null };
  return data.allowed && typeof data.url === "string" ? data.url : null;
}

export function isValidBase64Url(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length % 4 !== 1 &&
    /^[A-Za-z0-9_-]+$/.test(value)
  );
}

/**
 * WebAuthn Signal API synchronization helpers (Modern Web Guidance `passkey-management`).
 * Always uses server-provided `rpId` & valid unpadded Base64URL identifiers, and logs passive
 * sync errors via `console.warn` so unsupported or offline vaults never break UX.
 */
export async function signalAcceptedPasskeys(
  rpId: string,
  userIdBase64Url: string,
  credentialIds: string[],
): Promise<void> {
  const pkc =
    typeof window !== "undefined"
      ? (window.PublicKeyCredential as unknown as {
          signalAllAcceptedCredentials?: (opts: {
            rpId: string;
            userId: string;
            allAcceptedCredentialIds: string[];
          }) => Promise<void>;
        })
      : undefined;
  if (!pkc?.signalAllAcceptedCredentials) return;
  if (!rpId || !isValidBase64Url(userIdBase64Url) || !credentialIds.every(isValidBase64Url)) {
    return;
  }
  try {
    await pkc.signalAllAcceptedCredentials({
      rpId,
      userId: userIdBase64Url,
      allAcceptedCredentialIds: credentialIds,
    });
  } catch (err) {
    console.warn("SignalAllAcceptedCredentials sync warning:", err);
  }
}

export async function signalCurrentUserDetails(
  rpId: string,
  userIdBase64Url: string,
  name: string,
  displayName: string,
): Promise<void> {
  const pkc =
    typeof window !== "undefined"
      ? (window.PublicKeyCredential as unknown as {
          signalCurrentUserDetails?: (opts: {
            rpId: string;
            userId: string;
            name: string;
            displayName: string;
          }) => Promise<void>;
        })
      : undefined;
  if (!pkc?.signalCurrentUserDetails) return;
  if (!rpId || !isValidBase64Url(userIdBase64Url)) return;
  try {
    await pkc.signalCurrentUserDetails({
      rpId,
      userId: userIdBase64Url,
      name,
      displayName,
    });
  } catch (err) {
    console.warn("SignalCurrentUserDetails sync warning:", err);
  }
}

export async function discoverSsoProvider(
  email: string,
): Promise<{ id: string; name: string } | null> {
  const res = await fetch("/api/edge-auth/sso/discover", {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  });
  if (!res.ok) return null;
  const data = (await res.json().catch(() => ({}))) as {
    provider?: { id: string; name: string } | null;
  };
  return data.provider ?? null;
}

export async function fetchCurrentSession(): Promise<SessionData | null> {
  const res = await fetch("/api/auth/get-session", { credentials: "include" });
  if (!res.ok) return null;
  const data = (await res.json()) as SessionData | null;
  return data?.user ? data : null;
}

export function extractApiError(
  data: { message?: string; error?: string | { message?: string } } | null | undefined,
  fallback: string,
): string {
  if (!data) return fallback;
  if (typeof data.message === "string" && data.message.trim()) return data.message;
  if (typeof data.error === "string" && data.error.trim()) return data.error;
  if (typeof data.error === "object" && data.error?.message) return data.error.message;
  return fallback;
}

export async function postAuthJson<T = Record<string, unknown>>(
  path: string,
  body: Record<string, unknown>,
  turnstileToken?: string | null,
  extraHeaders?: Record<string, string>,
): Promise<{
  ok: boolean;
  status: number;
  data: T & { message?: string; error?: string | { message?: string } };
}> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(extraHeaders ?? {}),
  };
  if (turnstileToken) {
    headers["X-Turnstile-Token"] = turnstileToken;
  }
  const res = await fetch(path, {
    method: "POST",
    credentials: "include",
    headers,
    body: JSON.stringify(body),
  });
  const data = (await res.json().catch(() => ({}))) as T & {
    message?: string;
    error?: string | { message?: string };
  };
  return { ok: res.ok, status: res.status, data };
}

// ---------------------------------------------------------------------------
// Zero-dependency WebAuthn Passkey helpers for Better Auth (@better-auth/passkey)
// ---------------------------------------------------------------------------

export function isPasskeySupported(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof navigator !== "undefined" &&
    Boolean(navigator.credentials?.get) &&
    Boolean(navigator.credentials?.create)
  );
}

function base64UrlToBuffer(value: string): ArrayBuffer {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), "=");
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function bufferToBase64Url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function parseWebAuthnError(err: unknown, fallback: string): string {
  if (err instanceof DOMException) {
    if (err.name === "NotAllowedError" || err.name === "AbortError") {
      return "Passkey prompt was cancelled or timed out.";
    }
    if (err.name === "InvalidStateError") {
      return "A passkey for this account is already registered on this device.";
    }
    if (err.name === "SecurityError") {
      return "Passkeys require a secure HTTPS or localhost origin.";
    }
  }
  return err instanceof Error && err.message ? err.message : fallback;
}

export async function signInWithPasskey(): Promise<{ ok: boolean; error?: string }> {
  if (!isPasskeySupported()) {
    return { ok: false, error: "Passkeys are not supported in this browser." };
  }

  try {
    const optRes = await fetch("/api/auth/passkey/generate-authenticate-options", {
      method: "GET",
      credentials: "include",
    });
    const optionsJson = (await optRes.json().catch(() => null)) as Record<string, unknown> | null;
    if (!optRes.ok || !optionsJson || typeof optionsJson.challenge !== "string") {
      return {
        ok: false,
        error: extractApiError(optionsJson ?? undefined, "Unable to start passkey sign-in."),
      };
    }

    const pkc = PublicKeyCredential as unknown as {
      parseRequestOptionsFromJSON?: (
        json: Record<string, unknown>,
      ) => PublicKeyCredentialRequestOptions;
    };

    const publicKey: PublicKeyCredentialRequestOptions = pkc.parseRequestOptionsFromJSON
      ? pkc.parseRequestOptionsFromJSON(optionsJson)
      : {
          challenge: base64UrlToBuffer(optionsJson.challenge),
          rpId: typeof optionsJson.rpId === "string" ? optionsJson.rpId : undefined,
          timeout: typeof optionsJson.timeout === "number" ? optionsJson.timeout : undefined,
          userVerification: optionsJson.userVerification as UserVerificationRequirement | undefined,
          allowCredentials: Array.isArray(optionsJson.allowCredentials)
            ? (
                optionsJson.allowCredentials as Array<{
                  id: string;
                  type: PublicKeyCredentialType;
                  transports?: AuthenticatorTransport[];
                }>
              ).map((c) => ({
                ...c,
                id: base64UrlToBuffer(c.id),
              }))
            : undefined,
        };

    const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
    if (!cred) {
      return { ok: false, error: "Passkey authentication was cancelled." };
    }

    const assertion = cred.response as AuthenticatorAssertionResponse;
    const responseBody = {
      id: cred.id,
      rawId: bufferToBase64Url(cred.rawId),
      type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
      response: {
        clientDataJSON: bufferToBase64Url(assertion.clientDataJSON),
        authenticatorData: bufferToBase64Url(assertion.authenticatorData),
        signature: bufferToBase64Url(assertion.signature),
        userHandle: assertion.userHandle ? bufferToBase64Url(assertion.userHandle) : undefined,
      },
      clientExtensionResults: cred.getClientExtensionResults(),
    };

    const verified = await postAuthJson("/api/auth/passkey/verify-authentication", {
      response: responseBody,
    });
    if (!verified.ok) {
      return {
        ok: false,
        error: extractApiError(verified.data, "Passkey verification failed."),
      };
    }
    return { ok: true };
  } catch (err) {
    return { ok: false, error: parseWebAuthnError(err, "Passkey sign-in failed.") };
  }
}

export async function registerPasskey(
  passkeyName?: string,
): Promise<{ ok: boolean; error?: string }> {
  if (!isPasskeySupported()) {
    return { ok: false, error: "Passkeys are not supported in this browser." };
  }

  try {
    const query = passkeyName ? `?name=${encodeURIComponent(passkeyName)}` : "";
    const optRes = await fetch(`/api/auth/passkey/generate-register-options${query}`, {
      method: "GET",
      credentials: "include",
    });
    const optionsJson = (await optRes.json().catch(() => null)) as Record<string, unknown> | null;
    if (!optRes.ok || !optionsJson || typeof optionsJson.challenge !== "string") {
      return {
        ok: false,
        error: extractApiError(optionsJson ?? undefined, "Unable to start passkey registration."),
      };
    }

    const pkc = PublicKeyCredential as unknown as {
      parseCreationOptionsFromJSON?: (
        json: Record<string, unknown>,
      ) => PublicKeyCredentialCreationOptions;
    };

    const userObj = optionsJson.user as { id: string; name: string; displayName: string };
    const publicKey: PublicKeyCredentialCreationOptions = pkc.parseCreationOptionsFromJSON
      ? pkc.parseCreationOptionsFromJSON(optionsJson)
      : {
          challenge: base64UrlToBuffer(optionsJson.challenge),
          rp: optionsJson.rp as PublicKeyCredentialRpEntity,
          user: {
            id: base64UrlToBuffer(userObj.id),
            name: userObj.name,
            displayName: userObj.displayName,
          },
          pubKeyCredParams: optionsJson.pubKeyCredParams as PublicKeyCredentialParameters[],
          timeout: typeof optionsJson.timeout === "number" ? optionsJson.timeout : undefined,
          attestation: optionsJson.attestation as AttestationConveyancePreference | undefined,
          authenticatorSelection: optionsJson.authenticatorSelection as
            | AuthenticatorSelectionCriteria
            | undefined,
          excludeCredentials: Array.isArray(optionsJson.excludeCredentials)
            ? (
                optionsJson.excludeCredentials as Array<{
                  id: string;
                  type: PublicKeyCredentialType;
                  transports?: AuthenticatorTransport[];
                }>
              ).map((c) => ({
                ...c,
                id: base64UrlToBuffer(c.id),
              }))
            : undefined,
        };

    const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
    if (!cred) {
      return { ok: false, error: "Passkey registration was cancelled." };
    }

    const attestation = cred.response as AuthenticatorAttestationResponse;
    const responseBody = {
      id: cred.id,
      rawId: bufferToBase64Url(cred.rawId),
      type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
      response: {
        clientDataJSON: bufferToBase64Url(attestation.clientDataJSON),
        attestationObject: bufferToBase64Url(attestation.attestationObject),
        transports:
          typeof attestation.getTransports === "function" ? attestation.getTransports() : undefined,
      },
      clientExtensionResults: cred.getClientExtensionResults(),
    };

    const verified = await postAuthJson("/api/auth/passkey/verify-registration", {
      response: responseBody,
      ...(passkeyName ? { name: passkeyName } : {}),
    });
    if (!verified.ok) {
      return {
        ok: false,
        error: extractApiError(verified.data, "Failed to verify new passkey."),
      };
    }
    return { ok: true };
  } catch (err) {
    return { ok: false, error: parseWebAuthnError(err, "Passkey registration failed.") };
  }
}
