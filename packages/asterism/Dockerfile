# --- build stage ---
FROM node:24.18.0-alpine AS builder
WORKDIR /app

RUN corepack enable

COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
# Every workspace member's manifest is needed: the lockfile has an importer for
# each, and --frozen-lockfile fails if one is missing on disk.
COPY packages/asterism/package.json ./packages/asterism/
COPY packages/asterism-verify/package.json ./packages/asterism-verify/
RUN pnpm install --frozen-lockfile
# Before any source COPY: the prod node_modules depends only on the manifests and
# lockfile, so a source-only change reuses this layer (and the runtime layer copied
# from it) instead of re-shipping ~380MB on every pull.
# --legacy: pnpm 10 refuses plain deploy unless inject-workspace-packages is set; asterism has no workspace deps.
RUN pnpm deploy --legacy --filter @mahasamuha/asterism --prod /app/deploy

COPY tsconfig.base.json ./
COPY packages/asterism/src ./packages/asterism/src
COPY packages/asterism/tsconfig.json ./packages/asterism/
COPY packages/asterism/prisma ./packages/asterism/prisma
COPY packages/asterism/prisma.config.ts ./packages/asterism/

# src/generated/prisma is gitignored and imported by db.ts, so the client must be
# generated before tsc runs. prisma.config.ts reads DATABASE_URL, but generate never
# connects — a placeholder is enough (the real value is supplied at runtime).
RUN DATABASE_URL=postgresql://build:build@localhost:5432/build \
    pnpm --filter @mahasamuha/asterism exec prisma generate
RUN pnpm --filter @mahasamuha/asterism build

# --- runtime stage ---
FROM node:24.18.0-alpine
WORKDIR /app

COPY --from=builder /app/deploy/node_modules ./node_modules
COPY --from=builder /app/packages/asterism/dist ./dist
COPY --from=builder /app/packages/asterism/prisma ./prisma
# prisma migrate deploy (docker-entrypoint.sh) reads the datasource URL from this config.
COPY --from=builder /app/packages/asterism/prisma.config.ts ./
COPY packages/asterism/config ./config
COPY --chmod=755 packages/asterism/docker-entrypoint.sh ./
# Operator CLIs: docker compose exec asterism asterism-cli <command> ...
COPY --chmod=755 packages/asterism/asterism-cli.sh /usr/local/bin/asterism-cli
# No chown: /app stays root-owned and read-only to the node user (nothing writes
# there), and a chown -R would duplicate node_modules into a second layer.

USER node

EXPOSE 3000
ENTRYPOINT ["./docker-entrypoint.sh"]
