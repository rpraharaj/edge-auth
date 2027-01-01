---
layout: home

hero:
  name: edge-auth
  text: Your own login service on Cloudflare
  tagline: Deploy once. Sign in users, admins and AI agents across every app. One Worker and one D1 database.
  image:
    src: /screenshots/sign-in.png
    alt: edge-auth sign-in page
  actions:
    - theme: brand
      text: Get started
      link: /guide/getting-started
    - theme: alt
      text: Build the notes app
      link: /tutorial/notes-app
    - theme: alt
      text: GitHub
      link: https://github.com/rpraharaj/edge-auth

features:
  - title: Runs on the free tier
    details: Password hashing and token signing fit inside the 10 ms Workers CPU limit. No KV, no Durable Objects.
  - title: Every way to sign in
    details: Password, passkeys, two-step codes, magic links, email codes, 16 OAuth providers and your own OIDC SSO.
  - title: Made for your other Workers
    details: Check sessions over a Service Binding with zero network hops, and keep cookies first-party with proxyAuth().
  - title: Admin dashboard included
    details: Invite users, ban, sign out devices, read audit logs and run health checks from the browser.
  - title: Keys for agents
    details: Give scripts and AI agents scoped ea_ API keys that you can revoke at any time.
  - title: Your data, your account
    details: Deploy to your own Cloudflare account, or self-host the same code with workerd and Docker.
---
