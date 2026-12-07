# syntax=docker/dockerfile:1.7
FROM --platform=linux/amd64 node:26.13.1-trixie-slim@sha256:e6bedef217677b276c591795e169840edd9096dbf13f29df8ef8d1856b8820bc AS build

ENV COREPACK_HOME=/corepack
WORKDIR /workspace

RUN corepack enable && corepack prepare pnpm@12.4.2 --activate

# Copy workspace manifests first so dependency installation is cached across source edits.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc .nvmrc ./
COPY apps/api/package.json apps/api/package.json
COPY apps/worker/package.json apps/worker/package.json
COPY modules/connectors/package.json modules/connectors/package.json
COPY modules/access/package.json modules/access/package.json
COPY modules/telemetry/package.json modules/telemetry/package.json
COPY modules/detection/package.json modules/detection/package.json
COPY modules/soar/package.json modules/soar/package.json
COPY modules/soc/package.json modules/soc/package.json
COPY platform/database/package.json platform/database/package.json
COPY platform/testing/package.json platform/testing/package.json
COPY packages/contracts/package.json packages/contracts/package.json
COPY platform/audit/package.json platform/audit/package.json
COPY platform/configuration/package.json platform/configuration/package.json

RUN pnpm install --filter @b89/api... --frozen-lockfile

# Bundle CA global de RDS, fijado por hash: si AWS lo rota, el build falla hasta revisar y
# actualizar el hash a propósito. Se descarga aquí para fijar permisos legibles por el usuario
# sin privilegios (directorio 0755, archivo 0644): `ADD --chmod` también cambia el directorio
# y lo deja sin permiso de ejecución.
ADD --checksum=sha256:90a6f1a7978a1b1b096dca6c57511ca48d3b8cf052f8e704baf358f34ea2f21b     https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem /b89-certs/rds-global-bundle.pem
RUN chmod 0755 /b89-certs && chmod 0644 /b89-certs/rds-global-bundle.pem

COPY . .
RUN pnpm --filter '@b89/api...' run build \
    && pnpm --filter @b89/api deploy --prod --legacy /runtime \
    && node scripts/docker/prune-deploy.mjs /runtime

# The dashboard can download verified, platform-specific Ferrispector packages from the
# capability-checked DLP API. Every upstream YARA-X archive is pinned by SHA-256. The builder
# checks each ZIP with the installer contract and writes release-manifest.json plus a CycloneDX
# SBOM; B89_BUILD_COMMIT ties that manifest to the source commit (.git is not in the context).
ARG B89_BUILD_COMMIT=unknown
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates python3 \
    && B89_BUILD_COMMIT="$B89_BUILD_COMMIT" python3 infra/wazuh/endpoint/ferrispector/build-release-packages.py /tmp/ferrispector-packages \
    && apt-get purge -y python3 \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

FROM --platform=linux/amd64 gcr.io/distroless/nodejs24-debian13:nonroot@sha256:088a01637f22908632ba09018be2e0b516f2fa6f7869c191d29491139db43c78 AS runtime

# Bundle CA de RDS con permisos ya fijados en la etapa de build (C-1).
COPY --from=build /b89-certs/ /etc/b89/

ENV NODE_ENV=production \
    B89_PROFILE=production \
    B89_API_HOST=0.0.0.0 \
    B89_API_PORT=3000 \
    NODE_EXTRA_CA_CERTS=/etc/b89/rds-global-bundle.pem
WORKDIR /app

COPY --from=build --chown=1000:1000 /runtime/ ./
COPY --from=build --chown=1000:1000 /tmp/ferrispector-packages/ /app/ferrispector-packages/

USER 1000:1000
EXPOSE 3000
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["/nodejs/bin/node", "-e", "fetch('http://127.0.0.1:3000/health/live').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]
CMD ["dist/main.js"]
