/**
 * Compile-time flag injected only by local dev tooling:
 * - `pnpm dev` / `pnpm dev:demo` -> `wrangler dev --define __EDGE_AUTH_DEV_BUILD__:true`
 * - `apps/auth-worker/vitest.config.ts` -> Vite `define`
 *
 * Production bundles (`wrangler deploy`, Deploy button, `pnpm build:workerd`) leave it undefined.
 */
declare const __EDGE_AUTH_DEV_BUILD__: boolean | undefined;
