export interface PublicAuthConfig {
  brandName: string;
  brandLogoUrl: string | null;
  brandAccentColor: string;
  hostedUiEnabled: boolean;
  passwordLogin: boolean;
  allowSignup: boolean;
  socialProviders: string[];
  passkeys: boolean;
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
  };
  session: {
    id: string;
    expiresAt: string;
  };
}

export async function fetchPublicConfig(): Promise<PublicAuthConfig> {
  const res = await fetch("/api/edge-auth/config", { credentials: "include" });
  if (!res.ok) throw new Error("Failed to load auth configuration.");
  return (await res.json()) as PublicAuthConfig;
}

export async function fetchCurrentSession(): Promise<SessionData | null> {
  const res = await fetch("/api/auth/get-session", { credentials: "include" });
  if (!res.ok) return null;
  const data = (await res.json()) as SessionData | null;
  return data?.user ? data : null;
}

export async function postAuthJson<T = Record<string, unknown>>(
  path: string,
  body: Record<string, unknown>,
  turnstileToken?: string | null,
): Promise<{ ok: boolean; status: number; data: T & { message?: string; error?: string } }> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (turnstileToken) {
    headers["X-Turnstile-Token"] = turnstileToken;
  }
  const res = await fetch(path, {
    method: "POST",
    credentials: "include",
    headers,
    body: JSON.stringify(body),
  });
  const data = (await res.json().catch(() => ({}))) as T & { message?: string; error?: string };
  return { ok: res.ok, status: res.status, data };
}
