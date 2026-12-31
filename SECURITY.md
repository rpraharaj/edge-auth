# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.
Report security issues privately via GitHub Security Advisories on this repository with:
- A clear description of the vulnerability and affected files/routes
- Reproduction steps or proof of concept
- Any suggested remediation

We aim to acknowledge reports within 48 hours and provide a fix timeline promptly.

## Security Standards

`edge-auth` follows:
- [Cloudflare Workers Best Practices](https://github.com/cloudflare/skills) (`workers-best-practices`, `durable-objects`, `turnstile-spin`, `cloudflare-email-service`)
- [Cloudflare `security-audit-skill`](https://github.com/cloudflare/security-audit-skill) invariant-driven security auditing (see [`THREAT-MODEL.md`](./THREAT-MODEL.md))
- [Better Auth Security Reference](https://better-auth.com/docs/reference/security)

Before every release, run:
1. `pnpm typecheck`
2. `pnpm test` (includes Workers runtime security tests via `@cloudflare/vitest-plugin`)
3. `pnpm bundle:check` (verifies Worker compressed bundle budget < 3 MB)
4. Security diff/full audit against `THREAT-MODEL.md`
