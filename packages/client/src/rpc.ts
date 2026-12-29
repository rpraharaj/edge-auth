export type ActorType = "human" | "agent";

export interface EdgeAuthUser {
  id: string;
  email: string;
  name: string;
  image: string | null;
  emailVerified: boolean;
  role: string;
  banned: boolean;
  isAnonymous?: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface EdgeAuthSession {
  id: string;
  userId: string;
  expiresAt: string;
  ipAddress: string | null;
  userAgent: string | null;
  activeOrganizationId?: string | null;
}

export interface VerifiedSessionResult {
  user: EdgeAuthUser;
  session: EdgeAuthSession;
  actorType: "human";
  /** Forwarded onto the consumer Worker's HTTP response to preserve sliding session refreshes. */
  setCookieHeaders: string[];
}

export interface VerifiedApiKeyResult {
  keyId: string;
  userId: string;
  name: string | null;
  scopes: string[];
  actorType: "agent";
  expiresAt: string | null;
}

export interface VerifiedIdentity {
  userId: string;
  role: string;
  actorType: ActorType;
  user?: EdgeAuthUser;
  session?: EdgeAuthSession;
  activeOrganizationId?: string | null;
  scopes?: string[];
  keyId?: string;
}

export interface DoctorCheck {
  check: string;
  status: "pass" | "warn" | "fail";
  message: string;
  fix?: string;
}

export interface DoctorReport {
  ok: boolean;
  checkedAt: string;
  transport: {
    email: string;
    passwordHasher: string;
    rateLimitBinding: boolean;
    turnstile: boolean;
  };
  enabledProviders: string[];
  checks: DoctorCheck[];
}

/**
 * Private WorkerEntrypoint RPC contract exposed by `EdgeAuthService` in `apps/auth-worker`.
 * All request/response shapes are plain structured-clone-safe DTOs.
 */
export interface EdgeAuthRpc {
  verifySession(headers: Record<string, string>): Promise<VerifiedSessionResult | null>;
  verifyApiKey(
    key: string,
    options?: { requiredScopes?: string[] },
  ): Promise<VerifiedApiKeyResult | null>;
  mintWsTicket(
    headers: Record<string, string>,
    audience: string,
  ): Promise<{ ticket: string; expiresAt: string } | null>;
  verifyWsTicket(ticket: string, audience: string): Promise<VerifiedIdentity | null>;
  getUser(userId: string): Promise<EdgeAuthUser | null>;
  revokeUserSessions(userId: string): Promise<{ revokedCount: number }>;
  doctor(): Promise<DoctorReport>;
}

/** Standard Cloudflare Service Binding targeting the default HTTP fetch handler of edge-auth. */
export interface EdgeAuthHttpBinding {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

const FORWARDED_AUTH_HEADERS = [
  "cookie",
  "authorization",
  "x-api-key",
  "origin",
  "user-agent",
  "cf-connecting-ip",
] as const;

/**
 * Extracts only the allowlisted auth headers from an incoming Request into a plain
 * structured-clone-safe Record for Service Binding RPC calls.
 */
export function extractAuthHeaders(request: Request): Record<string, string> {
  const out: Record<string, string> = {};
  for (const name of FORWARDED_AUTH_HEADERS) {
    const val = request.headers.get(name);
    if (val !== null) {
      out[name] = val;
    }
  }
  return out;
}
