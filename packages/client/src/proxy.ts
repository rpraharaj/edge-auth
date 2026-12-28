import type { EdgeAuthHttpBinding } from "./rpc.js";

export interface ProxyAuthOptions<C = { req: { raw: Request }; env?: object }> {
  /**
   * Resolves the Service Binding pointing to the edge-auth Worker's default HTTP handler.
   * Defaults to reading `c.env[bindingName]` (`"AUTH_HTTP"`).
   */
  binding?: (ctx: C) => EdgeAuthHttpBinding;
  /** Binding name in `c.env` when `binding` callback is omitted (default: `"AUTH_HTTP"`). */
  bindingName?: string;
  /**
   * By default, `proxyAuth` only forwards requests whose normalized pathname begins with
   * `/api/auth/` so misconfigured wildcard routes cannot accidentally expose `/api/edge-auth/admin/*`
   * or `/__dev/*`. Set `true` only if you intentionally proxy other edge-auth routes.
   */
  allowAllPaths?: boolean;
}

/**
 * Forward `/api/auth/*` requests from any consumer Worker to `edge-auth` over a Cloudflare
 * Service Binding. This keeps auth cookies **100% first-party** even on `*.workers.dev`
 * (which is on the Public Suffix List) or across separate root domains.
 */
export async function forwardAuthRequest(
  binding: EdgeAuthHttpBinding,
  request: Request,
  options: { allowAllPaths?: boolean } = {},
): Promise<Response> {
  if (!options.allowAllPaths) {
    const pathname = new URL(request.url).pathname.replace(/\/+/g, "/");
    if (pathname !== "/api/auth" && !pathname.startsWith("/api/auth/")) {
      return Response.json({ error: "EDGE_AUTH_PROXY_PATH_NOT_ALLOWED" }, { status: 404 });
    }
  }

  const forwarded = new Request(request.url, {
    method: request.method,
    headers: new Headers(request.headers),
    body:
      request.method === "GET" || request.method === "HEAD"
        ? undefined
        : request.body,
    redirect: "manual",
  });

  const response = await binding.fetch(forwarded);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: new Headers(response.headers),
  });
}

/**
 * Hono route handler for 1-line first-party `/api/auth/*` proxying:
 *
 * ```ts
 * app.all("/api/auth/*", proxyAuth()); // reads c.env.AUTH_HTTP by default
 * ```
 */
export function proxyAuth<
  C extends { req: { raw: Request }; env?: object } = {
    req: { raw: Request };
    env?: object;
  },
>(options: ProxyAuthOptions<C> = {}): (c: C) => Promise<Response> {
  const bindingName = options.bindingName ?? "AUTH_HTTP";
  return async (c: C) => {
    const envMap = c.env as Record<string, unknown> | undefined;
    const binding =
      options.binding?.(c) ?? (envMap?.[bindingName] as EdgeAuthHttpBinding | undefined);
    if (!binding || typeof binding.fetch !== "function") {
      throw new Error(
        `EDGE_AUTH_MISSING_BINDING: Service binding "${bindingName}" not found on env.`,
      );
    }
    return forwardAuthRequest(binding, c.req.raw, { allowAllPaths: options.allowAllPaths });
  };
}
