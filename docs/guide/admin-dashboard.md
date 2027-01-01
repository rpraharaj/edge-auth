# Admin dashboard

Open `/admin` while signed in as an admin. To become one, see [Getting started, step 6](/guide/getting-started#_6-sign-up-and-become-admin).

## Users

Search, filter and page through everyone. Each row's **⋯** menu can resend verification, send a password reset, make or remove an admin, sign the user out everywhere, or ban them.

![Users tab](/screenshots/admin-users.png)

**Invite user** creates an account and emails a 48-hour link to set a password. It works even when sign-ups are closed.

Banning someone signs them out at once and turns off their API keys.

## Providers and setup

Shows every sign-in method and login provider, whether it is on, its callback URL, and the secrets it needs.

![Providers tab](/screenshots/admin-providers.png)

## Connect your app

Copy-ready code for Workers, single-page apps, outside backends and coding agents.

![Connect tab](/screenshots/admin-connect.png)

## Doctor diagnostics

Live checks for secrets, the database, email, rate limits and more. Each failed check shows the command that fixes it.

![Doctor tab](/screenshots/admin-doctor.png)

## Audit logs

Sign-ups, admin actions, API key changes and sign-outs, newest first. Filter by kind and load more as you scroll. Logs older than `AUDIT_LOG_RETENTION_DAYS` (90 by default) are deleted each night.

![Audit logs tab](/screenshots/admin-audit.png)
