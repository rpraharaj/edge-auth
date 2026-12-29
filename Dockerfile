# syntax=docker/dockerfile:1.7
# Multi-stage Dockerfile for self-hosting edge-auth on Cloudflare's open-source `workerd` runtime.
# Runs on distroless non-root `docker.io/cloudflare/workerd` (linux/amd64 & linux/arm64).

FROM node:22-slim AS builder
WORKDIR /src

RUN corepack enable

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json wrangler.jsonc ./
COPY packages/cloudflare/package.json ./packages/cloudflare/package.json
COPY packages/client/package.json ./packages/client/package.json
COPY apps/auth-worker/package.json ./apps/auth-worker/package.json
COPY examples/hono-rpc/package.json ./examples/hono-rpc/package.json
COPY examples/external-api/package.json ./examples/external-api/package.json

RUN pnpm install --frozen-lockfile

COPY packages ./packages
COPY apps ./apps
COPY scripts ./scripts

RUN pnpm build && pnpm build:workerd

# Distroless, non-root (UID/GID 65532) official Cloudflare workerd runtime
FROM docker.io/cloudflare/workerd:latest

COPY --from=builder /src/apps/auth-worker/dist/workerd /app

EXPOSE 8080

# Official image entrypoint runs: `workerd serve /app --socket-addr=http=*:8080`
# Pass `--env-file /run/secrets/edge-auth.env` or mount an env file via docker-compose / Kubernetes.
CMD ["--experimental", "--data-dir=/data"]
