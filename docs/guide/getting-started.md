# Getting started

This guide puts edge-auth live on your Cloudflare account and makes you its first admin. It takes about 15 minutes.

**You need:** a Cloudflare account (the free plan works), [Node.js 22](https://nodejs.org), and [pnpm](https://pnpm.io/installation).

## 1. Get the code

```bash
git clone https://github.com/rpraharaj/edge-auth.git
cd edge-auth
pnpm install
```

::: tip One-click option
The **Deploy to Cloudflare** button in the [README](https://github.com/rpraharaj/edge-auth#readme) does steps 1 to 5 for you. It asks for the same values. Then skip to [step 6](#_6-sign-up-and-become-admin).
:::

## 2. Sign in to Cloudflare

```bash
npx wrangler login
```

A browser window opens. Allow access.

## 3. Create the database

```bash
npx wrangler d1 create edge-auth-db
```

The command prints a `database_id`. Open `wrangler.jsonc` and paste it in:

```jsonc
"d1_databases": [
  {
    "binding": "DB",
    "database_name": "edge-auth-db",
    "database_id": "paste-your-id-here",
    "migrations_dir": "apps/auth-worker/migrations"
  }
]
```

## 4. Deploy

```bash
pnpm run deploy
```

This builds the UI, creates the tables, and deploys the Worker. At the end it prints your URL, for example:

```
https://edge-auth.your-name.workers.dev
```

The site shows an error until you finish the next step. That is expected.

::: tip Workers Free cron limit (error 10072)
`wrangler.jsonc` includes a daily cleanup cron (`0 3 * * *`). Cloudflare Workers Free allows 5 cron triggers per account. If your account already uses all 5, the Worker still deploys and works, but Wrangler reports error `10072` on the schedule step. Remove or comment out `"triggers"` in `wrangler.jsonc` if you don't need the daily cleanup cron yet.
:::

## 5. Set your secrets

Run each command and paste the value when asked.

```bash
# A long random string that signs sessions. Keep it secret.
openssl rand -base64 33 | npx wrangler secret put BETTER_AUTH_SECRET

# The URL from step 4
npx wrangler secret put BETTER_AUTH_URL

# Your own email. It becomes the admin after you verify it.
npx wrangler secret put ADMIN_EMAILS
```

Secrets apply right away. You do not need to deploy again.

::: warning Keep BETTER_AUTH_SECRET safe
If it leaks, anyone can forge sessions. To replace it without logging everyone out, see `BETTER_AUTH_SECRETS` in the [configuration reference](/reference/configuration).
:::

## 6. Sign up and become admin

Open `https://<your-url>/auth/sign-in`, choose **Create account**, and use the email you put in `ADMIN_EMAILS`.

![Sign-up page](/screenshots/sign-up.png)

You become an admin only after your email is **verified**. Pick one of these:

- **With email set up** (recommended): add an email sender first ([Email guide](/guide/email)). Then click the link in the welcome email.
- **Without email**: mark yourself verified and admin by hand:

  ```bash
  npx wrangler d1 execute edge-auth-db --remote --command \
    "UPDATE \"user\" SET \"emailVerified\" = 1, \"role\" = 'admin' WHERE \"email\" = 'you@example.com'"
  ```

Reload the page. You now see your account page with an **Open admin** button.

![Account page](/screenshots/account.png)

## 7. Check your setup

Open **Admin → Doctor Diagnostics**. Each check tells you what is missing and how to fix it.

![Doctor diagnostics](/screenshots/admin-doctor.png)

You now have a working login service. Next steps:

- [Connect your first app](/guide/connect-worker)
- [Turn on Google, GitHub and others](/providers)
- [Build the example notes app](/tutorial/notes-app)
