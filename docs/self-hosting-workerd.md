# Self-Hosting `edge-auth` on Your Own Infrastructure (`workerd`)

Cloudflare's open-source Workers runtime (**[`workerd`](https://workerd.dev)**) lets you deploy `edge-auth` directly on **your own Docker host, Linux VM, VPC, or Kubernetes cluster** — standalone or as a **multi-machine cluster** backed by S3, Cloudflare R2, or Google Cloud Storage — using the **exact same codebase** as Cloudflare Workers.

> [!NOTE]
> Per Cloudflare's [`workerd` documentation](https://workerd.dev/docs/limitations/), built-in **D1**, **Static Assets**, **Rate Limits**, **Cron Triggers**, and **bucket-backed clustering** are currently marked **experimental** (`--experimental`), and `workerd` is designed for running your own trusted application (not an untrusted multi-tenant sandbox).

---

## 1. Quick Start with Docker Compose (Single Node)

```bash
# 1. Create your self-hosted runtime environment file (never commit this file)
cp .dev.vars.example .env.workerd
```

Edit `.env.workerd` with your production values:
```env
BETTER_AUTH_SECRET="replace-with-openssl-rand-base64-33"
BETTER_AUTH_URL="https://auth.yourdomain.com"
TRUSTED_ORIGINS="https://app.yourdomain.com,https://auth.yourdomain.com"
ADMIN_EMAILS="admin@yourdomain.com"

# Recommended when running behind Caddy / Nginx / Traefik / K8s Ingress
TRUSTED_PROXY_IP_HEADER="x-forwarded-for"
TRUSTED_PROXY_HOPS="1"

# Email transport (workerd does not implement Cloudflare's send_email binding)
EMAIL_FROM="Your App <noreply@yourdomain.com>"
RESEND_API_KEY="re_..."
# Or use any custom SMTP bridge / Postmark / Mailgun / SES relay:
# EMAIL_WEBHOOK_URL="https://mail-relay.yourdomain.com/send"
# EMAIL_WEBHOOK_SECRET="replace-with-32-char-secret"
# EMAIL_WEBHOOK_ALLOW_PRIVATE="true" # Only if relay is on a private Docker/VPC network

# Optional: Enable B2B Multi-Tenant Organizations & RBAC
# ORGANIZATIONS_ENABLED="true"
```

Start the container:
```bash
docker compose up --build -d
```

What happens automatically:
- `pnpm build:workerd` bundles the Worker and Static Assets UI into `/app` with `"no_bundle": true`.
- `AUTO_MIGRATE="true"` bootstraps all D1 SQLite tables and indexes idempotently on first request (since `workerd` ignores `migrations_dir`).
- Persistent D1 SQLite state is stored on the `/data` volume (`--data-dir=/data`) with a read-only root filesystem and dropped Linux capabilities.

---

## 2. Running Directly with `workerd` CLI (No Docker)

```bash
pnpm build && pnpm build:workerd

# Serve locally or on a Linux VM with systemd
npx workerd serve --experimental apps/auth-worker/dist/workerd \
  --data-dir ./workerd-data \
  --env-file ./.env.workerd \
  -s http=127.0.0.1:8080
```

---

## 3. Reverse Proxy for TLS & Real Client IP (Caddy / Nginx)

`workerd` serves plain HTTP by default and does not inject Cloudflare's `cf-connecting-ip` header. Place a reverse proxy in front to terminate HTTPS and forward client IPs:

### Caddy (`Caddyfile`)
```caddyfile
auth.yourdomain.com {
    reverse_proxy 127.0.0.1:8080
}
```
Caddy automatically appends the peer IP to `X-Forwarded-For`, so set `TRUSTED_PROXY_IP_HEADER="x-forwarded-for"` and `TRUSTED_PROXY_HOPS="1"`.

### Nginx
```nginx
server {
    listen 443 ssl http2;
    server_name auth.yourdomain.com;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```
With `X-Real-IP` overwritten strictly by Nginx (`$remote_addr`), set `TRUSTED_PROXY_IP_HEADER="x-real-ip"`.

> [!IMPORTANT]
> Never expose `workerd` directly to the public internet with `TRUSTED_PROXY_IP_HEADER` set — clients could forge the header if they bypass your reverse proxy. Bind `workerd` to `127.0.0.1` or a private VPC/Kubernetes service IP.

---

## 4. Multi-Machine Clustering & Kubernetes (S3 / R2 / GCS)

Point multiple `workerd` instances at a shared object storage bucket that supports conditional writes (Cloudflare R2, Amazon S3, or Google Cloud Storage). `workerd` automatically persists D1 SQLite state into the bucket and elects a leader without an external consensus service:

```bash
export WORKERD_CLUSTER_KEY="$(openssl rand -hex 32)"
export WORKERD_CLUSTER_BUCKET="s3://my-bucket/edge-auth"
export AWS_ENDPOINT_URL="https://<ACCOUNT_ID>.r2.cloudflarestorage.com"
export AWS_REGION="auto"
export AWS_ACCESS_KEY_ID="..."
export AWS_SECRET_ACCESS_KEY="..."

docker run -d --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 8080:8080 -p 7000:7000 \
  -v "$PWD/.env.workerd:/run/secrets/edge-auth.env:ro" \
  -e WORKERD_CLUSTER_KEY -e WORKERD_CLUSTER_BUCKET \
  -e AWS_ENDPOINT_URL -e AWS_REGION -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY \
  edge-auth:latest \
  --experimental --data-dir=/data \
  --env-file=/run/secrets/edge-auth.env \
  --cluster-addr=10.0.0.1:7000
```

> [!WARNING]
> `workerd` cluster peer traffic on port `7000` is authenticated with `WORKERD_CLUSTER_KEY` but unencrypted. Always run cluster peers on a private network (VPC, Kubernetes `NetworkPolicy`, WireGuard, or Tailscale).

### Minimal Kubernetes Deployment Snippet
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: edge-auth
spec:
  replicas: 3
  selector:
    matchLabels:
      app: edge-auth
  template:
    metadata:
      labels:
        app: edge-auth
    spec:
      terminationGracePeriodSeconds: 40
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
      containers:
        - name: edge-auth
          image: ghcr.io/your-org/edge-auth:latest
          args:
            - --experimental
            - --data-dir=/data
            - --env-file=/run/secrets/edge-auth.env
            - --cluster-addr=$(POD_IP):7000
          ports:
            - name: http
              containerPort: 8080
            - name: cluster
              containerPort: 7000
          readinessProbe:
            httpGet:
              path: /ready
              port: cluster
            periodSeconds: 2
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          env:
            - name: POD_IP
              valueFrom:
                fieldRef:
                  fieldPath: status.podIP
            - name: WORKERD_CLUSTER_BUCKET
              value: "s3://your-bucket/edge-auth"
            - name: WORKERD_CLUSTER_KEY_FILE
              value: /etc/workerd-cluster/key
          volumeMounts:
            - name: data
              mountPath: /data
            - name: edge-auth-env
              mountPath: /run/secrets
              readOnly: true
            - name: cluster-key
              mountPath: /etc/workerd-cluster
              readOnly: true
      volumes:
        - name: data
          emptyDir: {}
        - name: edge-auth-env
          secret:
            secretName: edge-auth-env
        - name: cluster-key
          secret:
            secretName: workerd-cluster-key
```

---

## 5. Connecting Consumer Apps to Self-Hosted `edge-auth`

- **External APIs (Node, Go, Python, Rust, Docker services):** Verify JWTs locally with `<1ms` EdDSA JWKS verification via `@edge-auth/client/jwks` (`https://auth.yourdomain.com/.well-known/jwks.json`) — zero extra configuration needed.
- **Co-located Workers in `workerd`:** Wrangler JSON serves one Worker per config. If you want multiple Workers calling each other via Service Bindings inside the same `workerd` process, use a native Cap'n Proto `config.capnp` (see [`workerd.dev/docs/cloudflare-compat`](https://workerd.dev/docs/cloudflare-compat/)).
