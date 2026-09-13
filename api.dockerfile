# syntax=docker/dockerfile:1
#
# api — the control plane: workspaces, users, buckets, back storages, service
# accounts, confinement policies, and the schema the gateway reads its three
# views from.
#
# Build from the repository root; the whole workspace is the build context.
#
#   docker build -f api.dockerfile -t confidential-s3-api .
#   docker run --rm -p 3000:3000 \
#     -e DATABASE_URL=... -e MASTER_KEY=... \
#     -e BOOTSTRAP_ADMIN_EMAIL=... -e BOOTSTRAP_TOKEN=... confidential-s3-api
#
# The control plane owns the schema and runs its migrations on boot
# (`DB_RUN_MIGRATIONS`, on by default), so there is no separate migrate command
# and nothing for a Job to sequence: whatever starts first waits for PostgreSQL.

ARG NODE_IMAGE=node:22.22-bookworm-slim

# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS builder
WORKDIR /src

RUN corepack enable

# The whole workspace: `pnpm install --frozen-lockfile` resolves every package
# the lockfile names, so leaving one out is a lockfile mismatch rather than a
# smaller install. Nothing but the two packages built below reaches the runner.
COPY pnpm-lock.yaml pnpm-workspace.yaml package.json tsconfig.base.json biome.json ./
COPY contracts ./contracts
COPY libs ./libs
COPY apps ./apps
COPY tests ./tests

RUN --mount=type=cache,target=/pnpm-store,sharing=locked \
    pnpm config set store-dir /pnpm-store \
 && pnpm install --frozen-lockfile

# The control plane imports `@confidential-s3/contracts` as a compiled package,
# so its dist has to exist before the API is built and before it is deployed.
RUN pnpm --filter @confidential-s3/contracts build \
 && pnpm --filter @confidential-s3/api build

# `pnpm deploy` resolves the workspace link to `contracts` into a real directory
# and prunes the dev dependencies, which is the shape a runner without pnpm can
# run. `--legacy` because this workspace does not use injected dependencies.
RUN --mount=type=cache,target=/pnpm-store,sharing=locked \
    pnpm --filter @confidential-s3/api --prod --legacy deploy /runtime

# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS runner
WORKDIR /app

ENV NODE_ENV=production \
    PORT=3000

RUN groupadd --system --gid 1001 nodejs \
 && useradd --system --uid 1001 --gid nodejs --no-create-home api

COPY --from=builder --chown=api:nodejs /runtime/node_modules ./node_modules
COPY --from=builder --chown=api:nodejs /runtime/dist ./dist
COPY --from=builder --chown=api:nodejs /runtime/package.json ./package.json

USER api
EXPOSE 3000

# `/readyz` does a real database round trip; `/healthz` only reports the process.
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/readyz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "dist/main.js"]
