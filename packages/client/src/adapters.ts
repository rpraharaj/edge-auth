import {
  authenticateRequest,
  type AuthenticateRequestOptions,
  type AuthenticateRequestResult,
} from "./middleware.js";
import { extractAuthHeaders, type EdgeAuthRpc, type VerifiedIdentity } from "./rpc.js";

function appendSetCookies(response: Response, cookies: string[]): Response {
  if (cookies.length === 0) return response;
  const cloned = new Response(response.body, response);
  for (const cookie of cookies) {
    cloned.headers.append("set-cookie", cookie);
  }
  return cloned;
}

function buildAuthErrorResponse(result: AuthenticateRequestResult): Response {
  const res = new Response(
    JSON.stringify({ error: result.errorCode ?? "EDGE_AUTH_UNAUTHENTICATED" }),
    {
      status: result.status ?? 401,
      headers: { "Content-Type": "application/json" },
    },
  );
  for (const cookie of result.setCookieHeaders) {
    res.headers.append("set-cookie", cookie);
  }
  return res;
}

function resolveBinding(
  env: Record<string, unknown> | undefined,
  bindingName = "AUTH",
): EdgeAuthRpc {
  const rpc = env?.[bindingName] as EdgeAuthRpc | undefined;
  if (!rpc) {
    throw new Error(
      `EDGE_AUTH_MISSING_BINDING: Service binding "${bindingName}" not found on env.`,
    );
  }
  return rpc;
}

// ---------------------------------------------------------------------------
// 1. Astro Middleware Adapter (`src/middleware.ts`)
// ---------------------------------------------------------------------------
export interface AstroLikeContext {
  request: Request;
  locals: {
    auth?: VerifiedIdentity | null;
    runtime?: { env?: Record<string, unknown> };
  };
}

export interface AdapterAuthOptions extends AuthenticateRequestOptions {
  bindingName?: string;
  /** If true, unauthenticated requests continue with `auth = null`. Default true for full-stack hooks. */
  optional?: boolean;
  /** Optional path prefix filter (e.g. `"/api"`). Non-matching paths skip auth enforcement. */
  protectPrefixes?: string[];
}

export function createAstroAuthMiddleware(options: AdapterAuthOptions = {}) {
  const bindingName = options.bindingName ?? "AUTH";
  return async (context: AstroLikeContext, next: () => Promise<Response>): Promise<Response> => {
    const pathname = new URL(context.request.url).pathname;
    const isProtected = options.protectPrefixes
      ? options.protectPrefixes.some((p) => pathname.startsWith(p))
      : !options.optional;

    const rpc = resolveBinding(context.locals.runtime?.env, bindingName);
    const result = await authenticateRequest(rpc, context.request, options);
    if (!result.identity && isProtected) {
      return buildAuthErrorResponse(result);
    }

    context.locals.auth = result.identity;
    const response = await next();
    return appendSetCookies(response, result.setCookieHeaders);
  };
}

// ---------------------------------------------------------------------------
// 2. SvelteKit Handle Adapter (`src/hooks.server.ts`)
// ---------------------------------------------------------------------------
export interface SvelteKitLikeEvent {
  request: Request;
  locals: { auth?: VerifiedIdentity | null };
  platform?: { env?: Record<string, unknown> };
}

export function createSvelteKitAuthHandle(options: AdapterAuthOptions = {}) {
  const bindingName = options.bindingName ?? "AUTH";
  return async ({
    event,
    resolve,
  }: {
    event: SvelteKitLikeEvent;
    resolve: (event: SvelteKitLikeEvent) => Promise<Response>;
  }): Promise<Response> => {
    const pathname = new URL(event.request.url).pathname;
    const isProtected = options.protectPrefixes
      ? options.protectPrefixes.some((p) => pathname.startsWith(p))
      : !options.optional;

    const rpc = resolveBinding(event.platform?.env, bindingName);
    const result = await authenticateRequest(rpc, event.request, options);
    if (!result.identity && isProtected) {
      return buildAuthErrorResponse(result);
    }

    event.locals.auth = result.identity;
    const response = await resolve(event);
    return appendSetCookies(response, result.setCookieHeaders);
  };
}

// ---------------------------------------------------------------------------
// 3. React Router v7 / Remix Loader & Action Helper
// ---------------------------------------------------------------------------
export interface ReactRouterLikeArgs {
  request: Request;
  context?: { cloudflare?: { env?: Record<string, unknown> }; env?: Record<string, unknown> };
}

export async function getReactRouterAuth(
  args: ReactRouterLikeArgs,
  options: AdapterAuthOptions = {},
): Promise<AuthenticateRequestResult> {
  const env = args.context?.cloudflare?.env ?? args.context?.env;
  const rpc = resolveBinding(env, options.bindingName ?? "AUTH");
  return authenticateRequest(rpc, args.request, options);
}

export async function requireReactRouterAuth(
  args: ReactRouterLikeArgs,
  options: AdapterAuthOptions & { redirectTo?: string } = {},
): Promise<{ identity: VerifiedIdentity; setCookieHeaders: string[] }> {
  const result = await getReactRouterAuth(args, options);
  if (!result.identity) {
    if (options.redirectTo && result.status === 401) {
      const target = new URL(options.redirectTo, args.request.url);
      target.searchParams.set("redirect", args.request.url);
      throw new Response(null, {
        status: 302,
        headers: { Location: target.toString() },
      });
    }
    throw buildAuthErrorResponse(result);
  }
  return { identity: result.identity, setCookieHeaders: result.setCookieHeaders };
}

// ---------------------------------------------------------------------------
// 4. TanStack Start / Generic Fetch Handler Wrapper
// ---------------------------------------------------------------------------
export function createTanStackAuthHandler<E extends Record<string, unknown>>(
  handler: (
    request: Request,
    env: E,
    identity: VerifiedIdentity | null,
  ) => Promise<Response> | Response,
  options: AdapterAuthOptions = {},
): (request: Request, env: E) => Promise<Response> {
  const bindingName = options.bindingName ?? "AUTH";
  return async (request: Request, env: E): Promise<Response> => {
    const rpc = resolveBinding(env, bindingName);
    const result = await authenticateRequest(rpc, request, options);
    if (!result.identity && !options.optional) {
      return buildAuthErrorResponse(result);
    }
    const response = await handler(request, env, result.identity);
    return appendSetCookies(response, result.setCookieHeaders);
  };
}

// ---------------------------------------------------------------------------
// 5. Next.js / OpenNext on Cloudflare Workers Server Helper
// ---------------------------------------------------------------------------
export async function getNextServerAuth(
  request: Request,
  env: Record<string, unknown>,
  options: AdapterAuthOptions = {},
): Promise<AuthenticateRequestResult> {
  const rpc = resolveBinding(env, options.bindingName ?? "AUTH");
  return authenticateRequest(rpc, request, options);
}

// ---------------------------------------------------------------------------
// 6. Cloudflare Durable Objects & Agents SDK WebSocket Ticket Helper
// ---------------------------------------------------------------------------
export interface DurableObjectAuthOptions {
  /** Query parameter or header name carrying the single-use WS ticket (default: `"ticket"`). */
  ticketParam?: string;
}

/**
 * Helper pair for authenticating WebSockets / Durable Objects / Cloudflare Agents SDK:
 * - Edge Worker calls `prepareUpgrade(request, audience)` to mint a 30s single-use ticket
 *   and attach it onto a cloned Request for `stub.fetch(...)`.
 * - Durable Object calls `verifyUpgrade(request, audience)` to atomically consume the ticket
 *   and retrieve the verified `VerifiedIdentity` without repeated D1 session queries per message.
 */
export function createDurableObjectAuth(
  authBinding: EdgeAuthRpc,
  options: DurableObjectAuthOptions = {},
) {
  const ticketParam = options.ticketParam ?? "ticket";
  const ticketHeader = "x-edge-auth-ws-ticket";

  return {
    async prepareUpgrade(
      request: Request,
      audience: string,
    ): Promise<{ request: Request; expiresAt: string } | null> {
      const minted = await authBinding.mintWsTicket(extractAuthHeaders(request), audience);
      if (!minted) return null;
      const headers = new Headers(request.headers);
      headers.set(ticketHeader, minted.ticket);
      const forwarded = new Request(request.url, {
        method: request.method,
        headers,
      });
      return { request: forwarded, expiresAt: minted.expiresAt };
    },

    async verifyUpgrade(request: Request, audience: string): Promise<VerifiedIdentity | null> {
      const headerVal = request.headers.get(ticketHeader)?.trim();
      const urlVal = new URL(request.url).searchParams.get(ticketParam)?.trim();
      const ticket = headerVal || urlVal;
      if (!ticket) return null;
      return authBinding.verifyWsTicket(ticket, audience);
    },
  };
}
