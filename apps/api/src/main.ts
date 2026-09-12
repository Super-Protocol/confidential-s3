import 'reflect-metadata';

import { Logger } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
import { APP_CONFIG, type AppConfig } from './config/env';

/** Kubernetes probes live at the root; everything else is under `/api`. */
const PROBE_ROUTES = ['healthz', 'readyz'];

async function bootstrap(): Promise<void> {
  const app = await NestFactory.create(AppModule);
  const config = app.get<AppConfig>(APP_CONFIG);

  app.setGlobalPrefix('api', { exclude: PROBE_ROUTES });
  app.enableShutdownHooks();

  await app.listen(config.port);
  Logger.log(`control plane listening on ${config.port}`, 'Bootstrap');
}

void bootstrap();
