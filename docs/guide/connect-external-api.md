# Connect a backend outside Cloudflare

Use this for APIs on Node, Bun, Deno, Python, Go, AWS or Fly.io. Your backend checks a **JWT** (a signed token) on its own, with no call to edge-auth per request.

## How it works

1. The signed-in browser asks edge-auth for a token.
2. It sends that token to your API as `Authorization: Bearer <token>`.
3. Your API checks the signature with edge-auth's public keys at `/.well-known/jwks.json`.

Tokens are signed with Ed25519 and last 15 minutes.

## 1. Get a token in the browser

```ts
const res = await fetch("https://auth.example.com/api/auth/token", { credentials: "include" });
const { token } = await res.json();

await fetch("https://api.example.com/orders", {
  headers: { Authorization: `Bearer ${token}` },
});
```

## 2. Check it in your API

### TypeScript (Node 22+, Bun, Deno, Workers)

```ts
import { createJwksVerifier } from "@edge-auth/client/jwks";

const verifier = createJwksVerifier({
  jwksUrl: "https://auth.example.com/.well-known/jwks.json",
  issuer: "https://auth.example.com",
  audience: "https://auth.example.com",
});

const header = request.headers.get("authorization") ?? "";
const claims = await verifier.verify(header.replace(/^Bearer /i, ""));
if (!claims) return new Response("Unauthorized", { status: 401 });

console.log(claims.sub, claims.email); // user id and email
```

The verifier caches the keys for 5 minutes and refetches them when edge-auth rotates keys.

### Python

```python
import jwt  # pip install "pyjwt[crypto]"

AUTH = "https://auth.example.com"
keys = jwt.PyJWKClient(f"{AUTH}/.well-known/jwks.json")

def current_user(bearer: str) -> dict:
    key = keys.get_signing_key_from_jwt(bearer)
    return jwt.decode(bearer, key, algorithms=["EdDSA"], issuer=AUTH, audience=AUTH)
```

Any JOSE library with EdDSA support works the same way.

::: warning Issuer and PROXY_ORIGINS
A token carries the origin it was minted on as `iss` and `aud`. If your front end gets tokens through `proxyAuth()` on `https://app.example.com`, check for that origin, or ask for tokens from the edge-auth origin directly.
:::

## 3. React to user changes (optional)

edge-auth can call your API when users are created, updated or deleted. Set `WEBHOOK_URL` and `WEBHOOK_SECRET`, then check each call:

```ts
import { verifyWebhookSignature } from "@edge-auth/client";

const body = await request.text();
const ok = await verifyWebhookSignature({
  secret: process.env.WEBHOOK_SECRET!,
  body,
  signatureHeader: request.headers.get("x-edge-auth-signature"),
  timestampHeader: request.headers.get("x-edge-auth-timestamp"),
});
if (!ok) return new Response("Bad signature", { status: 401 });

const event = JSON.parse(body); // { id, type: "user.created", data: {...} }
```

Failed calls are retried up to 3 times with the same `X-Edge-Auth-Delivery-Id`. Store that id to skip repeats.
