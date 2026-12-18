import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import { FastifyAdapter, type NestFastifyApplication } from '@nestjs/platform-fastify';
import type { ApiConfig } from '@b89/configuration';
import { AppModule } from './app.module.js';
import type { ApiLifecycle } from './lifecycle.js';
import type { SecOpsRuntime } from './runtime/secops-runtime.js';
import {
  installTextFingerprintTransport,
  type TextFingerprintTransport,
} from './soc/dlp-text-fingerprint.js';

export async function composeApi(
  _config: ApiConfig,
  lifecycle: ApiLifecycle,
  runtime?: SecOpsRuntime,
) {
  const adapter = new FastifyAdapter({
    bodyLimit: 1024 * 1024,
    requestTimeout: 15_000,
    logger: false,
    forceCloseConnections: 'idle',
    // El BFF decide la IP del cliente con su propia política de proxies confiables
    // (C-25); delegarlo en Fastify haría confiable cualquier X-Forwarded-For.
    trustProxy: false,
  });
  // Fastify no emite X-Powered-By. CORS permanece deshabilitado.
  // Readiness incluye el estado SOC: con PostgreSQL caído la API no se declara lista.
  const contributors = runtime
    ? [
        () =>
          runtime.soc.ready().then(
            () => true,
            () => false,
          ),
      ]
    : [];
  const application = await NestFactory.create<NestFastifyApplication>(
    AppModule.compose(lifecycle, contributors, runtime),
    adapter,
    { logger: false, abortOnError: false },
  );
  installTextFingerprintTransport(
    application.getHttpAdapter().getInstance() as unknown as TextFingerprintTransport,
  );
  return application;
}
