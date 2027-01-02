import { extractAuthHeaders, type EdgeAuthRpc, type VerifiedIdentity } from "./rpc.js";

export interface AuthenticateRequestOptions {
  /** Allow API keys via `x-api-key` or `Authorization: Bearer <key>` (default: true). */
  allowApiKeys?: boolean;
  /**
   * Allow OAuth 2.1 / MCP Bearer tokens (`ea_at_...`) via `verifyOAuthToken` RPC (default: true).
   */
  allowOAuthTokens?: boolean;
  /**
   * Allow human browser sessions via `Cookie` / Bearer session token (default: true).
   * Set to `false` on machine/agent-only routes that strictly require scoped API keys or OAuth tokens.
   */
  allowHumanSessions?: boolean;
  /** Optional scopes required when authenticating via API key or OAuth token. */
  requiredScopes?: string[];
  /** Optional expected OAuth 2.1 / MCP resource audience (RFC 8707). */
  expectedResource?: string;
  /** Optional role required (e.g. `"admin"`). */
  requiredRole?: string;
  /** Require an active organization on the session or org-scoped API key. */
  requireOrg?: boolean;
  /** Require membership with one of these organization roles (implies `requireOrg: true`). */
  requiredOrgRole?: string | string[];
  /** Optional explicit organization ID to verify membership against (overrides session activeOrganizationId). */
  organizationId?: string;
}

export interface AuthenticateRequestResult {
  identity: VerifiedIdentity | null;
  setCookieHeaders: string[];
  status?: 401 | 403;
  errorCode?: string;
}

function extractApiKey(request: Request): string | null {
  const headerKey = request.headers.get("x-api-key")?.trim();
  if (headerKey) return headerKey;

  const auth = request.headers.get("authorization")?.trim();
  if (auth?.toLowerCase().startsWith("bearer ")) {
    const token = auth.slice(7).trim();
    // Distinguish prefixed API keys (ea_..., excluding OAuth tokens ea_at_...)
    if (token.startsWith("ea_") && !token.startsWith("ea_at_")) {
      return token;
    }
  }
  return null;
}

function extractOAuthAccessToken(request: Request): string | null {
  const auth = request.headers.get("authorization")?.trim();
  if (auth?.toLowerCase().startsWith("bearer ")) {
    const token = auth.slice(7).trim();
    if (token.startsWith("ea_at_")) {
      return token;
    }
  }
  return null;
}

async function enforceOrgRequirement(
  authBinding: EdgeAuthRpc,
  identity: VerifiedIdentity,
  setCookieHeaders: string[],
  options: AuthenticateRequestOptions,
): Promise<AuthenticateRequestResult> {
  const requiredRoles = options.requiredOrgRole
    ? Array.isArray(options.requiredOrgRole)
      ? options.requiredOrgRole
      : [options.requiredOrgRole]
    : undefined;
  const needsOrg = Boolean(options.requireOrg || requiredRoles?.length || options.organizationId);
  if (!needsOrg) {
    return { identity, setCookieHeaders };
  }

  const targetOrgId = options.organizationId ?? identity.activeOrganizationId ?? null;
  if (!targetOrgId) {
    return {
      identity: null,
      setCookieHeaders,
      status: 403,
      errorCode: "EDGE_AUTH_ORG_REQUIRED",
    };
  }

  if (typeof authBinding.verifyOrgMembership !== "function") {
    return {
      identity: null,
      setCookieHeaders,
      status: 403,
      errorCode: "EDGE_AUTH_ORG_FORBIDDEN",
    };
  }

  const membership = await authBinding.verifyOrgMembership(
    identity.userId,
    targetOrgId,
    requiredRoles,
  );
  if (!membership) {
    return {
      identity: null,
      setCookieHeaders,
      status: 403,
      errorCode: "EDGE_AUTH_ORG_FORBIDDEN",
    };
  }

  return {
    identity: {
      ...identity,
      activeOrganizationId: membership.organizationId,
      organizationRole: membership.role,
    },
    setCookieHeaders,
  };
}

/**
 * Framework-agnostic request authenticator calling `edge-auth` over private Service Binding RPC.
 * Returns any `Set-Cookie` headers emitted by sliding session refreshes so callers can forward them.
 */
export async function authenticateRequest(
  authBinding: EdgeAuthRpc,
  request: Request,
  options: AuthenticateRequestOptions = {},
): Promise<AuthenticateRequestResult> {
  const allowApiKeys = options.allowApiKeys ?? true;
  const allowOAuthTokens = options.allowOAuthTokens ?? true;
  const allowHumanSessions = options.allowHumanSessions ?? true;
  const clientIp = request.headers.get("cf-connecting-ip")?.trim() || undefined;

  if (allowOAuthTokens && typeof authBinding.verifyOAuthToken === "function") {
    const oauthToken = extractOAuthAccessToken(request);
    if (oauthToken) {
      const verified = await authBinding.verifyOAuthToken(oauthToken, {
        requiredScopes: options.requiredScopes,
        expectedResource: options.expectedResource,
      });
      if (!verified) {
        return {
          identity: null,
          setCookieHeaders: [],
          status: 401,
          errorCode: "EDGE_AUTH_INVALID_OAUTH_TOKEN",
        };
      }
      if (options.requiredRole) {
        const user = await authBinding.getUser(verified.userId);
        if (!user || user.banned || user.role !== options.requiredRole) {
          return {
            identity: null,
            setCookieHeaders: [],
            status: 403,
            errorCode: "EDGE_AUTH_FORBIDDEN",
          };
        }
        return enforceOrgRequirement(
          authBinding,
          {
            userId: verified.userId,
            role: user.role,
            actorType: "agent",
            user,
            scopes: verified.scopes,
            oauthClientId: verified.clientId,
          },
          [],
          options,
        );
      }
      return enforceOrgRequirement(
        authBinding,
        {
          userId: verified.userId,
          role: "user",
          actorType: "agent",
          scopes: verified.scopes,
          oauthClientId: verified.clientId,
        },
        [],
        options,
      );
    }
  }

  if (allowApiKeys) {
    const apiKey = extractApiKey(request);
    if (apiKey) {
      const verifiedKey = await authBinding.verifyApiKey(apiKey, {
        requiredScopes: options.requiredScopes,
        ...(clientIp ? { clientIp } : {}),
        ...(options.organizationId ? { organizationId: options.organizationId } : {}),
      });
      if (!verifiedKey) {
        return {
          identity: null,
          setCookieHeaders: [],
          status: 401,
          errorCode: "EDGE_AUTH_INVALID_API_KEY",
        };
      }
      if (options.requiredRole) {
        const user = await authBinding.getUser(verifiedKey.userId);
        if (!user || user.banned || user.role !== options.requiredRole) {
          return {
            identity: null,
            setCookieHeaders: [],
            status: 403,
            errorCode: "EDGE_AUTH_FORBIDDEN",
          };
        }
        return enforceOrgRequirement(
          authBinding,
          {
            userId: verifiedKey.userId,
            role: user.role,
            actorType: "agent",
            user,
            activeOrganizationId: verifiedKey.organizationId ?? null,
            scopes: verifiedKey.scopes,
            keyId: verifiedKey.keyId,
          },
          [],
          options,
        );
      }
      return enforceOrgRequirement(
        authBinding,
        {
          userId: verifiedKey.userId,
          role: "user",
          actorType: "agent",
          activeOrganizationId: verifiedKey.organizationId ?? null,
          scopes: verifiedKey.scopes,
          keyId: verifiedKey.keyId,
        },
        [],
        options,
      );
    }
  }

  if (!allowHumanSessions) {
    return {
      identity: null,
      setCookieHeaders: [],
      status: 401,
      errorCode: "EDGE_AUTH_API_KEY_REQUIRED",
    };
  }

  const sessionResult = await authBinding.verifySession(extractAuthHeaders(request));
  if (!sessionResult) {
    return {
      identity: null,
      setCookieHeaders: [],
      status: 401,
      errorCode: "EDGE_AUTH_UNAUTHENTICATED",
    };
  }

  if (sessionResult.user.banned) {
    return {
      identity: null,
      setCookieHeaders: sessionResult.setCookieHeaders,
      status: 403,
      errorCode: "EDGE_AUTH_USER_BANNED",
    };
  }

  if (options.requiredRole && sessionResult.user.role !== options.requiredRole) {
    return {
      identity: null,
      setCookieHeaders: sessionResult.setCookieHeaders,
      status: 403,
      errorCode: "EDGE_AUTH_FORBIDDEN",
    };
  }

  return enforceOrgRequirement(
    authBinding,
    {
      userId: sessionResult.user.id,
      role: sessionResult.user.role,
      actorType: "human",
      user: sessionResult.user,
      session: sessionResult.session,
      activeOrganizationId: sessionResult.session.activeOrganizationId ?? null,
    },
    sessionResult.setCookieHeaders,
    options,
  );
}

export interface HonoLikeContext {
  req: { raw: Request };
  res: Response;
  env?: object;
  set: (key: "auth", value: VerifiedIdentity | null) => void;
  json: (body: unknown, status?: number) => Response;
}

export interface EdgeAuthMiddlewareOptions<C extends HonoLikeContext = HonoLikeContext>
  extends AuthenticateRequestOptions {
  /** Resolves the private `EdgeAuthService` Service Binding from the Hono context. */
  binding?: (c: C) => EdgeAuthRpc;
  /** Binding name in `c.env` when `binding` callback is omitted (default: `"AUTH"`). */
  bindingName?: string;
  /** If true, unauthenticated requests proceed with `c.get("auth") === null`. */
  optional?: boolean;
}

/**
 * Hono middleware that authenticates requests over zero-hop Service Binding RPC
 * and automatically forwards any Better Auth `Set-Cookie` session refresh headers.
 */
export function edgeAuthMiddleware<C extends HonoLikeContext = HonoLikeContext>(
  options: EdgeAuthMiddlewareOptions<C> = {},
): (c: C, next: () => Promise<void>) => Promise<Response | void> {
  const bindingName = options.bindingName ?? "AUTH";
  return async (c: C, next: () => Promise<void>) => {
    const envMap = c.env as Record<string, unknown> | undefined;
    const rpc = options.binding?.(c) ?? (envMap?.[bindingName] as EdgeAuthRpc | undefined);
    if (!rpc) {
      throw new Error(
        `EDGE_AUTH_MISSING_BINDING: Service binding "${bindingName}" not found on env.`,
      );
    }
    const result = await authenticateRequest(rpc, c.req.raw, options);

    if (!result.identity) {
      if (options.optional && result.status === 401) {
        c.set("auth", null);
        await next();
        return;
      }
      const response = c.json(
        {
          error: result.errorCode ?? "EDGE_AUTH_UNAUTHENTICATED",
        },
        result.status ?? 401,
      );
      for (const cookie of result.setCookieHeaders) {
        response.headers.append("set-cookie", cookie);
      }
      return response;
    }

    c.set("auth", result.identity);
    await next();

    for (const cookie of result.setCookieHeaders) {
      c.res.headers.append("set-cookie", cookie);
    }
  };
}
