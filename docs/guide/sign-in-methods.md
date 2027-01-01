# Sign-in methods and 2FA

![Sign-in page](/screenshots/sign-in.png)

| Method | On by default | What you need |
| --- | --- | --- |
| Email and password | Yes | Nothing. Turn off with `PASSWORD_LOGIN=false` |
| Passkeys (Face ID, Touch ID, device PIN) | Yes | HTTPS, or `localhost` in dev |
| Two-step sign-in (app codes) | Yes, each user turns it on | An authenticator app |
| Email code (6 digits) | With email set up | An [email sender](/guide/email) |
| Magic link | With email set up | An [email sender](/guide/email) |
| Google, GitHub and 14 more | When keys are set | [Provider keys](/providers) |
| Your own OIDC SSO (Okta, Entra, Keycloak) | When configured | [`CUSTOM_OAUTH_PROVIDERS`](/providers) |
| Guest accounts | No | `ANONYMOUS_LOGIN=true` |

## Two-step sign-in

Users turn it on from their account page:

1. Click **Turn on** next to **Two-step sign-in** and enter their password.
2. Scan the QR code with an authenticator app (1Password, Google Authenticator, Authy).
3. Type the 6-digit code and save the backup codes.

![Two-step setup](/screenshots/two-factor-setup.png)

After that, signing in asks for a code after the password. Each backup code works once. A user can tick **Trust this device for 30 days** to skip the code on that browser.

Before you deploy this version, create the two-step tables:

```bash
pnpm db:migrate:remote
```

## Passkeys

After signing in, users see **Sign in faster with a passkey** on their account page. They can also add one any time under **Security → Passkeys**.

If your app and edge-auth live on different subdomains, set `PASSKEY_RP_ID` to the shared parent domain (for example `example.com`).

## Who may sign up

| Setting | Effect |
| --- | --- |
| `ALLOW_SIGNUP=false` | Invite only. Admins invite people from the dashboard |
| `ALLOWED_EMAIL_DOMAINS=acme.com,acme.io` | Only these email domains may sign up |
| `TURNSTILE_SITE_KEY` + `TURNSTILE_SECRET` | Adds Cloudflare Turnstile bot checks to sign-up and sign-in |

## Devices

Users see every signed-in device on their account page. They can sign out one device, or all the others at once.
