# Email

edge-auth sends emails to verify addresses, reset passwords, sign in with magic links and email codes, and invite people. It works without email at first: in local dev every email goes to the [dev inbox](/guide/local-development#the-dev-inbox).

## Pick a sender

Set `EMAIL_FROM` and one sender. edge-auth uses the first one it finds, in this order:

| Sender | Set these | Good for |
| --- | --- | --- |
| Cloudflare Email Service | `send_email` binding in `wrangler.jsonc` | No API keys on Cloudflare |
| Resend | `RESEND_API_KEY` | Any recipient, easy setup |
| Your own relay | `EMAIL_WEBHOOK_URL` + `EMAIL_WEBHOOK_SECRET` | Postmark, SES, SMTP bridges |

### Resend (fastest)

```bash
npx wrangler secret put RESEND_API_KEY
npx wrangler secret put EMAIL_FROM     # e.g. My App <noreply@example.com>
```

### Cloudflare Email Service

1. In the Cloudflare dashboard, go to **Compute → Email Service** and add your sending domain.
2. In `wrangler.jsonc`, uncomment the `send_email` block and set your sender address.
3. Set `EMAIL_FROM` and deploy.

## Test it

Open **Admin → Doctor Diagnostics** and use **Send a test email**. If it fails, the error says what to fix.

## Change the wording

Set `EMAIL_TEMPLATES` to a JSON object. Each key is an email kind. You may set `subject`, `heading`, `body` and `ctaLabel`:

```json
{
  "magic-link": {
    "subject": "Your {brand} sign-in link",
    "body": "Hi {name}, tap the button to sign in."
  },
  "reset-password": { "heading": "Reset your {brand} password" }
}
```

Kinds: `verify-email`, `reset-password`, `magic-link`, `otp`, `change-email`, `delete-account`, `welcome`, `security-alert`, `org-invite`.

Placeholders: `{brand}`, `{name}`, `{email}`, `{otp}`, `{newEmail}`.

Set `EMAIL_SECURITY_ALERTS=true` to also email users when their password, role or ban status changes.
