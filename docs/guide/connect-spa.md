# Connect a single-page app

Use this when your front end is static (React, Vue, Svelte) and has no Worker of its own.

::: tip Have a Worker?
If your app already has a Worker, use [Connect a Cloudflare Worker](/guide/connect-worker) instead. It is simpler and the cookies are always first-party.
:::

## Pick a setup

Browsers only send login cookies to sites that share a parent domain. So host both on the same domain:

| Piece | Example |
| --- | --- |
| Your app | `https://app.example.com` |
| edge-auth | `https://auth.example.com` |

Then set these on edge-auth:

```bash
npx wrangler secret put TRUSTED_ORIGINS   # https://app.example.com
npx wrangler secret put COOKIE_DOMAIN     # .example.com
```

::: warning workers.dev and pages.dev
Browsers block shared cookies on `*.workers.dev` and `*.pages.dev`. Use a custom domain, or use a Worker with `proxyAuth()`.
:::

## Use the Better Auth client

```bash
pnpm add better-auth
```

```ts
import { createAuthClient } from "better-auth/client";
import { twoFactorClient } from "better-auth/client/plugins";

export const auth = createAuthClient({
  baseURL: "https://auth.example.com",
  plugins: [twoFactorClient()],
});

// Sign up and sign in
await auth.signUp.email({ name: "Lena", email, password });
const { data } = await auth.signIn.email({ email, password });

// If two-step sign-in is on, ask for the app code
if (data && "twoFactorRedirect" in data) {
  await auth.twoFactor.verifyTotp({ code });
}

// Who is signed in?
const session = await auth.getSession();

await auth.signOut();
```

## Or send people to the hosted pages

You do not have to build any forms. Link to the hosted pages:

```html
<a href="https://auth.example.com/auth/sign-in">Sign in</a>
```

After sign-in, the session cookie works on `app.example.com` too, because of `COOKIE_DOMAIN`.

## Call your API

If your API runs on Cloudflare, check the cookie with the [Worker guide](/guide/connect-worker). If it runs elsewhere, send a JWT and check it with the [external backend guide](/guide/connect-external-api).
