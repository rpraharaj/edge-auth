# `@edge-auth/cloudflare`

Hardened Cloudflare-native primitives for Better Auth 1.7+:

- **Web Crypto PBKDF2-SHA256** (`createPbkdf2PasswordHasher`) — hardware-accelerated, <2ms CPU (Cloudflare Free Tier safe) with legacy hash fallback
- **Constant-Time Crypto** (`timingSafeEqualStrings`, `signHmacSha256`, `verifyHmacSha256`, `randomHex`)
- **Canonical Turnstile Siteverify** (`verifyTurnstileToken`, `parseTurnstileHostnames`) — aligned with `cloudflare/skills/turnstile-spin`
- **Strict Single-Label Wildcard Origins** (`isOriginAllowed`, `isPublicSuffixCookieDomain`)
- **Edge Rate Limit & Body Bounds** (`checkEdgeRateLimit`, `getClientIp`, `readBoundedText`)
- **Pluggable Email Sender** (`createEmailSender`, `renderAuthEmail`) — Cloudflare Email Service (`send_email`), Resend HTTP, or Dev Inbox
- **Signed Lifecycle Webhooks & Queues** (`dispatchLifecycleEvent`, `isSafeWebhookUrl`)
- **Opt-In Fixed-Shard SQLite Durable Object Adapter** (`@edge-auth/cloudflare/do`)

See the [root repository](https://github.com/rpraharaj/edge-auth) for full documentation.
