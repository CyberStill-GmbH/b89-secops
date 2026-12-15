# syntax=docker/dockerfile:1.7

# RabbitDLP: what the console's "DLP de endpoints" downloads. Each platform gets the verified
# endpoint ZIP (input for unattended deployment) and a graphical installer built from it:
# Inno Setup wizard (.exe) for Windows, macOS Installer package (.pkg) and a self-extracting
# wizard (.run) for Linux. Inno Setup runs under Wine in this pinned image; every upstream
# YARA-X archive is pinned by SHA-256. The builder checks each ZIP with the installer contract and
# writes release-manifest.json plus a CycloneDX SBOM; B89_BUILD_COMMIT ties the manifest to the
# source commit (.git is not in the context). RABBITDLP_REQUIRE_INSTALLERS fails the image if a
# wizard is missing, so the console never falls back to serving a ZIP.
FROM --platform=linux/amd64 amake/innosetup:innosetup6-bookworm@sha256:d2cbee59d65d6f3d93b590d16116b0f0494dca5cba527b944fac5f4a29aff26f AS rabbitdlp
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates python3 \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o xclient -m 0755 /rabbitdlp-packages
COPY --chown=xclient infra/wazuh/endpoint/ferrispector/ /src/ferrispector/
USER xclient
ARG B89_BUILD_COMMIT=unknown
# Agente Wazuh de la misma versión que el administrador, dentro del instalador de Windows.
ARG WAZUH_MSI_SHA256=a696449694e797b70cc16eddc95e52ef53e6ef97ff65c0b0b2b4d6b9e23b0885
RUN python3 -c "import urllib.request; urllib.request.urlretrieve('https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.8-1.msi', '/tmp/wazuh-agent-4.14.8-1.msi')" \
    && echo "$WAZUH_MSI_SHA256  /tmp/wazuh-agent-4.14.8-1.msi" | sha256sum -c -
RUN iscc="$(find "$HOME/.wine/drive_c" -iname ISCC.exe -print -quit)" \
    && test -n "$iscc" \
    && B89_BUILD_COMMIT="$B89_BUILD_COMMIT" RABBITDLP_ISCC="wine '$iscc'" RABBITDLP_ISCC_PATHS=wine \
       RABBITDLP_WAZUH_MSI=/tmp/wazuh-agent-4.14.8-1.msi \
       RABBITDLP_REQUIRE_INSTALLERS=1 python3 /src/ferrispector/build-release-packages.py /rabbitdlp-packages

FROM --platform=linux/amd64 node:24.21.0-trixie-slim@sha256:8ec5d7557396cfe32d21c3f9c13072355ceab22b584578ca4bb28af31120cffe AS build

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
COPY --from=rabbitdlp --chown=1000:1000 /rabbitdlp-packages/ /app/ferrispector-packages/

USER 1000:1000
EXPOSE 3000
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["/nodejs/bin/node", "-e", "fetch('http://127.0.0.1:3000/health/live').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]
CMD ["dist/main.js"]
