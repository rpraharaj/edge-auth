const SINGLE_DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

const PUBLIC_SUFFIX_DOMAINS = new Set([
  "workers.dev",
  "pages.dev",
  "vercel.app",
  "netlify.app",
  "herokuapp.com",
  "fly.dev",
  "onrender.com",
  "github.io",
]);

export function parseTrustedOrigins(csv: string | undefined): string[] {
  if (!csv) return [];
  return csv
    .split(",")
    .map((entry) => entry.trim().replace(/\/+$/, ""))
    .filter(Boolean);
}

/**
 * Checks whether a cookie domain targets a known Public Suffix List (PSL) domain
 * where browsers reject shared parent-domain cookies (e.g. `.workers.dev`).
 */
export function isPublicSuffixCookieDomain(cookieDomain: string): boolean {
  const normalized = cookieDomain.trim().toLowerCase().replace(/^\.+/, "");
  return PUBLIC_SUFFIX_DOMAINS.has(normalized);
}

/**
 * Strict origin matcher supporting exact origins and single-label wildcards
 * (e.g., `https://*.pages.dev` or `https://*-preview.myapp.com`).
 *
 * Security invariant:
 * - Scheme and port must match exactly.
 * - Wildcard `*` matches strictly ONE valid DNS label (no dots, no path/suffix spoofing).
 */
export function isOriginAllowed(origin: string, patterns: readonly string[]): boolean {
  let candidate: URL;
  try {
    candidate = new URL(origin);
  } catch {
    return false;
  }
  if (candidate.protocol !== "https:" && candidate.protocol !== "http:") {
    return false;
  }
  const normalizedCandidate = candidate.origin.toLowerCase();

  for (const rawPattern of patterns) {
    const pattern = rawPattern.trim().replace(/\/+$/, "").toLowerCase();
    if (!pattern) continue;

    if (!pattern.includes("*")) {
      try {
        if (new URL(pattern).origin.toLowerCase() === normalizedCandidate) {
          return true;
        }
      } catch {
        continue;
      }
      continue;
    }

    // Wildcard pattern: only allow a single `*` inside the hostname
    const schemeEnd = pattern.indexOf("://");
    if (schemeEnd === -1) continue;
    const patternProtocol = pattern.slice(0, schemeEnd + 1); // e.g. "https:"
    if (patternProtocol !== candidate.protocol) continue;

    const hostAndPort = pattern.slice(schemeEnd + 3);
    if (hostAndPort.includes("/") || hostAndPort.split("*").length !== 2) {
      continue;
    }

    const colonIdx = hostAndPort.lastIndexOf(":");
    let patternHost = hostAndPort;
    let patternPort = "";
    if (colonIdx !== -1 && /^\d+$/.test(hostAndPort.slice(colonIdx + 1))) {
      patternHost = hostAndPort.slice(0, colonIdx);
      patternPort = hostAndPort.slice(colonIdx + 1);
    }

    if (patternPort !== candidate.port) continue;

    // Match `*.suffix` (strictly one DNS label before `.suffix`)
    if (patternHost.startsWith("*.")) {
      const suffix = patternHost.slice(1); // includes leading dot, e.g. ".pages.dev"
      const candidateHost = candidate.hostname.toLowerCase();
      if (!candidateHost.endsWith(suffix)) continue;
      const label = candidateHost.slice(0, candidateHost.length - suffix.length);
      if (SINGLE_DNS_LABEL_RE.test(label)) {
        return true;
      }
      continue;
    }

    // Match `prefix*suffix` within a single label (e.g., `*-preview.myapp.com`)
    const dotIdx = patternHost.indexOf(".");
    if (dotIdx === -1) continue;
    const firstLabelPattern = patternHost.slice(0, dotIdx);
    const restDomain = patternHost.slice(dotIdx); // includes leading dot
    const candidateHost = candidate.hostname.toLowerCase();
    if (!candidateHost.endsWith(restDomain)) continue;

    const candidateFirstLabel = candidateHost.slice(0, candidateHost.length - restDomain.length);
    if (!SINGLE_DNS_LABEL_RE.test(candidateFirstLabel)) continue;

    const [prefix, suffix] = firstLabelPattern.split("*");
    if (
      prefix !== undefined &&
      suffix !== undefined &&
      candidateFirstLabel.startsWith(prefix) &&
      candidateFirstLabel.endsWith(suffix) &&
      candidateFirstLabel.length >= prefix.length + suffix.length
    ) {
      return true;
    }
  }

  return false;
}

/**
 * Resolves a concrete trusted origins list for Better Auth while validating the
 * incoming request's Origin against strict wildcard rules.
 */
export function resolveTrustedOriginsForRequest(
  request: Request | undefined,
  configuredPatterns: readonly string[],
  baseUrl: string,
): string[] {
  const staticOrigins = new Set<string>([new URL(baseUrl).origin]);
  for (const p of configuredPatterns) {
    if (!p.includes("*")) {
      try {
        staticOrigins.add(new URL(p).origin);
      } catch {
        // Ignore malformed entries
      }
    }
  }

  const reqOrigin = request?.headers.get("origin");
  if (reqOrigin && isOriginAllowed(reqOrigin, configuredPatterns)) {
    try {
      staticOrigins.add(new URL(reqOrigin).origin);
    } catch {
      // Ignore invalid origin header
    }
  }

  return Array.from(staticOrigins);
}
