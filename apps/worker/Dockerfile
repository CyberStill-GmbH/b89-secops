# syntax=docker/dockerfile:1.7
FROM --platform=linux/amd64 node:24.21.0-trixie-slim@sha256:8ec5d7557396cfe32d21c3f9c13072355ceab22b584578ca4bb28af31120cffe AS build

ENV COREPACK_HOME=/corepack
WORKDIR /workspace

RUN corepack enable && corepack prepare pnpm@12.10.0 --activate

# Copy workspace manifests first so dependency installation is cached across source edits.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc .nvmrc ./
COPY apps/api/package.json apps/api/package.json
COPY apps/worker/package.json apps/worker/package.json
COPY modules/access/package.json modules/access/package.json
COPY modules/connectors/package.json modules/connectors/package.json
COPY modules/detection/package.json modules/detection/package.json
COPY modules/soar/package.json modules/soar/package.json
COPY modules/soc/package.json modules/soc/package.json
COPY modules/telemetry/package.json modules/telemetry/package.json
COPY packages/contracts/package.json packages/contracts/package.json
COPY platform/audit/package.json platform/audit/package.json
COPY platform/configuration/package.json platform/configuration/package.json
COPY platform/database/package.json platform/database/package.json
COPY platform/testing/package.json platform/testing/package.json

RUN pnpm install --filter @b89/worker... --frozen-lockfile

COPY . .
RUN pnpm --filter '@b89/worker...' run build \
    && pnpm --filter @b89/worker deploy --prod --legacy /runtime \
    && node scripts/docker/prune-deploy.mjs /runtime

FROM --platform=linux/amd64 gcr.io/distroless/nodejs24-debian13:nonroot@sha256:5fdb66b60fd1637afb585b529db7d4a3c58df77d6deecae93e6fb918844497fe AS runtime

ENV NODE_ENV=production \
    B89_PROFILE=production
WORKDIR /app

COPY --from=build --chown=1000:1000 /runtime/ ./

USER 1000:1000
STOPSIGNAL SIGTERM
CMD ["dist/main.js"]
