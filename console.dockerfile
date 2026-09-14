# syntax=docker/dockerfile:1
#
# console — the browser console: sign-in, workspaces, buckets, the file browser,
# service accounts and their confinement policies.
#
# Build from the repository root; the whole workspace is the build context.
#
#   docker build -f console.dockerfile -t confidential-s3-console .
#   docker run --rm -p 4300:4300 \
#     -e API_BASE_URL=http://api:3000/api \
#     -e S3_PUBLIC_ENDPOINT=https://s3.example.com \
#     -e EVIDENCE_SOURCE_URL=https://cloud.example/evidence/{token} confidential-s3-console
#
# The build takes no configuration. The console is a back-end-for-front-end: the
# browser only ever talks to this server, which reads `API_BASE_URL`,
# `S3_PUBLIC_ENDPOINT` and `EVIDENCE_SOURCE_URL` from its environment per
# request — so **one published
# digest serves any hostname**, which is what lets a listing pin the image and
# still let the customer choose their own address at deploy time.

ARG NODE_IMAGE=node:22.22-bookworm-slim

# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS builder
WORKDIR /src

RUN corepack enable

COPY pnpm-lock.yaml pnpm-workspace.yaml package.json tsconfig.base.json biome.json ./
COPY contracts ./contracts
COPY libs ./libs
COPY apps ./apps
COPY tests ./tests

RUN --mount=type=cache,target=/pnpm-store,sharing=locked \
    pnpm config set store-dir /pnpm-store \
 && pnpm install --frozen-lockfile

ENV NEXT_TELEMETRY_DISABLED=1

# `@confidential-s3/contracts` is transpiled from source by Next, but its
# `exports` map resolves the default condition to `dist/`, which the API-side
# imports in shared modules still take.
RUN pnpm --filter @confidential-s3/contracts build \
 && pnpm --filter @confidential-s3/console build

# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS runner
WORKDIR /app

ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=4300 \
    HOSTNAME=0.0.0.0

RUN groupadd --system --gid 1001 nodejs \
 && useradd --system --uid 1001 --gid nodejs --no-create-home nextjs

# `output: 'standalone'` with `outputFileTracingRoot` at the workspace root emits
# a self-contained tree that keeps the monorepo layout: the server and its traced
# `node_modules` land under `apps/console/`. Static assets are not traced, and
# are copied separately next to the server that serves them.
COPY --from=builder --chown=nextjs:nodejs /src/apps/console/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /src/apps/console/.next/static ./apps/console/.next/static

USER nextjs
EXPOSE 4300

# `/login` rather than `/`: it is the one route served without a session cookie,
# so a healthy console answers it with a 200 rather than a redirect.
HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||4300)+'/login').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "apps/console/server.js"]
