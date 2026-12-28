import { isOriginAllowed } from "@edge-auth/cloudflare";
import type { ResolvedEdgeAuthConfig } from "../config.js";

/**
 * Enforces CSRF origin validation on custom state-changing routes (`/api/edge-auth/admin/*`,
 * `/api/edge-auth/api-keys/*`) where Better Auth's built-in `/api/auth/*` CSRF middleware does not run.
 */
export function isCsrfRequestAllowed(
  request: Request,
  config: ResolvedEdgeAuthConfig,
): boolean {
  const method = request.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    return true;
  }

  const fetchSite = request.headers.get("sec-fetch-site")?.trim().toLowerCase();
  if (fetchSite === "cross-site") {
    return false;
  }

  const origin = request.headers.get("origin")?.trim();
  if (origin) {
    const allowed = [config.baseUrl, ...config.trustedOriginPatterns];
    return isOriginAllowed(origin, allowed);
  }

  const referer = request.headers.get("referer")?.trim();
  if (referer) {
    try {
      const refOrigin = new URL(referer).origin;
      const allowed = [config.baseUrl, ...config.trustedOriginPatterns];
      return isOriginAllowed(refOrigin, allowed);
    } catch {
      return false;
    }
  }

  // Non-browser API requests without Origin/Referer must only be allowed if Fetch Metadata
  // didn't mark them as cross-site (e.g. curl/tests/server-to-server).
  return fetchSite !== "none" ? true : !config.isProduction;
}
