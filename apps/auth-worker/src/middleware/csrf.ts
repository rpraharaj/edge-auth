import { isOriginAllowed } from "@edge-auth/cloudflare";
import type { ResolvedEdgeAuthConfig } from "../config.js";

/**
 * Enforces strict fail-closed CSRF validation on custom state-changing routes
 * (`/api/edge-auth/admin/*`, `/api/edge-auth/api-keys/*`) where Better Auth's
 * built-in `/api/auth/*` CSRF middleware does not run.
 *
 * Security invariants:
 * 1. `Sec-Fetch-Site: cross-site` is always rejected.
 * 2. When `Origin` or `Referer` is present, its origin MUST match `baseUrl` or `TRUSTED_ORIGINS`.
 * 3. When both `Origin` and `Referer` are absent:
 *    - `Sec-Fetch-Site: same-origin` is allowed.
 *    - `Sec-Fetch-Site: same-site` (sibling subdomain) is REJECTED unless matched by Origin/Referer.
 *    - Cookie-authenticated mutations in production MUST fail closed (never allow missing headers).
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

  const allowed = [config.baseUrl, ...config.trustedOriginPatterns];

  const origin = request.headers.get("origin")?.trim();
  if (origin) {
    return isOriginAllowed(origin, allowed);
  }

  const referer = request.headers.get("referer")?.trim();
  if (referer) {
    try {
      const refOrigin = new URL(referer).origin;
      return isOriginAllowed(refOrigin, allowed);
    } catch {
      return false;
    }
  }

  // No Origin and no Referer present:
  if (fetchSite === "same-origin") {
    return true;
  }
  if (fetchSite === "same-site") {
    return false;
  }

  // Cookie-bearing mutations without Origin, Referer, or Sec-Fetch-Site: same-origin
  // MUST fail closed in production.
  const hasCookie = Boolean(request.headers.get("cookie")?.trim());
  if (hasCookie && config.isProduction) {
    return false;
  }

  // Non-cookie server-to-server or local loopback dev test calls
  return !config.isProduction;
}
